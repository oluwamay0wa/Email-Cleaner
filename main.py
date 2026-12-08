import asyncio
import difflib
import json
import os
import re
import secrets
import time
from dataclasses import dataclass, field
from email.utils import parseaddr
from typing import Optional

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import Flow
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError
from pydantic import BaseModel
from starlette.middleware.sessions import SessionMiddleware

SCOPES = ["https://www.googleapis.com/auth/gmail.modify"]
CLIENT_SECRETS_FILE = "client_secret.json"
REDIRECT_URI = os.getenv("REDIRECT_URI", "http://localhost:8000/auth/callback")
SESSION_SECRET = os.getenv("SESSION_SECRET", "dev-local-secret-key-change-in-prod")

if REDIRECT_URI.startswith("http://localhost"):
    os.environ["OAUTHLIB_INSECURE_TRANSPORT"] = "1"

if os.getenv("GOOGLE_CLIENT_SECRET_JSON") and not os.path.exists(CLIENT_SECRETS_FILE):
    with open(CLIENT_SECRETS_FILE, "w") as f:
        f.write(os.environ["GOOGLE_CLIENT_SECRET_JSON"])

app = FastAPI(title="Email-Cleaner")
app.add_middleware(SessionMiddleware, secret_key=SESSION_SECRET)  # type: ignore
templates = Jinja2Templates(directory="templates")


@dataclass
class SenderInfo:
    email: str
    name: str = ""
    count: int = 0
    unsubscribe_url: Optional[str] = None


@dataclass
class ScanSession:
    creds_json: str
    senders: dict[str, SenderInfo] = field(default_factory=dict)
    scanned_count: int = 0
    is_scanning: bool = False
    status_text: str = "Idle"


class LookupRequest(BaseModel):
    query: str


class WipeRequest(BaseModel):
    email: str


# In-memory store keyed by session_id (no database needed for a one-off cleanup)
SESSIONS: dict[str, ScanSession] = {}


def get_active_session(request: Request) -> ScanSession:
    """Retrieves the authenticated ScanSession or raises 401."""
    sid = request.session.get("sid")
    if not isinstance(sid, str) or sid not in SESSIONS:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return SESSIONS[sid]


def build_gmail_service(creds_json: str):
    creds = Credentials.from_authorized_user_info(json.loads(creds_json), SCOPES)
    return build("gmail", "v1", credentials=creds)


def extract_unsubscribe_url(header_val: str) -> Optional[str]:
    """Extracts an HTTP or HTTPS unsubscribe URL from a List-Unsubscribe header."""
    matches = re.findall(r"<(https?://[^>]+)>", header_val)
    return matches[0] if matches else None


def fetch_all_sender_ids(service, clean_email: str) -> list[str]:
    """Searches the entire mailbox for all non-trash message IDs from an exact sender."""
    all_ids: list[str] = []
    page_token = None
    while True:
        res = (
            service.users()
            .messages()
            .list(
                userId="me",
                maxResults=500,
                pageToken=page_token,
                q=f"from:{clean_email} -in:trash",
            )
            .execute()
        )
        all_ids.extend([m["id"] for m in res.get("messages", [])])
        page_token = res.get("nextPageToken")
        if not page_token:
            break
    return all_ids


def scan_chunk_sync(service, message_ids: list[str], session: ScanSession):
    """Fetches headers for a batch of message IDs and updates the session state."""

    def callback(_req_id, response, exception):
        if exception is not None:
            return
        headers = response.get("payload", {}).get("headers", [])
        from_header = ""
        unsub_header = ""

        for h in headers:
            name = h["name"].lower()
            if name == "from":
                from_header = h["value"]
            elif name == "list-unsubscribe":
                unsub_header = h["value"]

        display_name, email_addr = parseaddr(from_header)
        email_addr = email_addr.lower().strip()
        if not email_addr:
            return

        if email_addr not in session.senders:
            session.senders[email_addr] = SenderInfo(
                email=email_addr,
                name=display_name or email_addr,
            )

        info = session.senders[email_addr]
        info.count += 1
        if not info.name and display_name:
            info.name = display_name
        if unsub_header and not info.unsubscribe_url:
            info.unsubscribe_url = extract_unsubscribe_url(unsub_header)

    batch = service.new_batch_http_request(callback=callback)
    for msg_id in message_ids:
        batch.add(
            service.users()
            .messages()
            .get(
                userId="me",
                id=msg_id,
                format="metadata",
                metadataHeaders=["From", "List-Unsubscribe"],
            )
        )
    batch.execute()
    session.scanned_count += len(message_ids)


async def progressive_background_scan(session_id: str, max_messages: int = 1200):
    """Scans recent emails quickly first, then throttles older emails to stay under quota."""
    session = SESSIONS.get(session_id)
    if not session:
        return

    session.is_scanning = True
    session.status_text = "Listing recent messages..."
    service = build_gmail_service(session.creds_json)

    message_ids: list[str] = []
    page_token = None

    while len(message_ids) < max_messages:
        res = await asyncio.to_thread(
            lambda pt=page_token: service.users()
            .messages()
            .list(userId="me", maxResults=500, pageToken=pt, q="-in:trash -in:spam")
            .execute()
        )
        msgs = res.get("messages", [])
        message_ids.extend([m["id"] for m in msgs])
        page_token = res.get("nextPageToken")
        if not page_token:
            break

    # Phase 1: Scan the first 150 emails immediately for fast UI results
    fast_batch = message_ids[:150]
    for i in range(0, len(fast_batch), 50):
        if session_id not in SESSIONS:
            return
        session.status_text = f"Fast scan: {session.scanned_count}/{len(message_ids)}..."
        await asyncio.to_thread(scan_chunk_sync, service, fast_batch[i : i + 50], session)
        await asyncio.sleep(0.5)

    # Phase 2: Throttle remaining messages (~250/min) to avoid 403 rateLimitExceeded
    remaining = message_ids[150:]
    for i in range(0, len(remaining), 25):
        if session_id not in SESSIONS:
            return
        session.status_text = f"Background scan: {session.scanned_count}/{len(message_ids)}..."
        await asyncio.to_thread(scan_chunk_sync, service, remaining[i : i + 25], session)
        await asyncio.sleep(6.0)

    session.is_scanning = False
    session.status_text = f"Completed ({session.scanned_count} recent messages scanned)"


# --- Routes ---


@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    sid = request.session.get("sid")
    is_logged_in = isinstance(sid, str) and sid in SESSIONS
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={"is_logged_in": is_logged_in},
    )


@app.get("/login")
async def login(request: Request):
    flow = Flow.from_client_secrets_file(
        CLIENT_SECRETS_FILE, scopes=SCOPES, redirect_uri=REDIRECT_URI
    )
    auth_url, state = flow.authorization_url(
        access_type="offline", include_granted_scopes="true", prompt="consent"
    )
    request.session["oauth_state"] = state
    request.session["code_verifier"] = flow.code_verifier
    return RedirectResponse(auth_url)


@app.get("/auth/callback")
async def auth_callback(request: Request):
    flow = Flow.from_client_secrets_file(
        CLIENT_SECRETS_FILE,
        scopes=SCOPES,
        state=request.session.get("oauth_state"),
        redirect_uri=REDIRECT_URI,
    )
    flow.code_verifier = request.session.get("code_verifier")
    flow.fetch_token(authorization_response=str(request.url))
    creds = flow.credentials

    sid = secrets.token_urlsafe(16)
    request.session["sid"] = sid
    SESSIONS[sid] = ScanSession(creds_json=creds.to_json())

    # Start progressive scanning in the background
    asyncio.create_task(progressive_background_scan(sid, max_messages=2500))
    return RedirectResponse("/")


@app.get("/api/status")
async def get_status(request: Request):
    session = get_active_session(request)
    ranked = sorted(session.senders.values(), key=lambda s: s.count, reverse=True)
    return {
        "is_scanning": session.is_scanning,
        "status_text": session.status_text,
        "scanned_count": session.scanned_count,
        "senders": [
            {
                "email": s.email,
                "name": s.name,
                "count": s.count,
                "unsubscribe_url": s.unsubscribe_url,
            }
            for s in ranked[:50]
        ],
    }


CATEGORY_LABELS = {
    "CATEGORY_PERSONAL": "Primary",
    "CATEGORY_PROMOTIONS": "Promotions",
    "CATEGORY_SOCIAL": "Social",
    "CATEGORY_UPDATES": "Updates",
    "CATEGORY_FORUMS": "Forums",
}


@app.get("/api/inbox-breakdown")
async def get_inbox_breakdown(request: Request):
    """Fetches exact message counts and percentages across Gmail inbox categories (5 quota units total)."""
    session = get_active_session(request)
    service = build_gmail_service(session.creds_json)

    def fetch_categories():
        results = []
        batch = service.new_batch_http_request()

        def handle_label(request_id, response, exception):
            if exception is not None:
                return
            results.append(
                {
                    "id": request_id,
                    "label": CATEGORY_LABELS.get(request_id, request_id),
                    "total": response.get("messagesTotal", 0),
                    "unread": response.get("messagesUnread", 0),
                }
            )

        for label_id in CATEGORY_LABELS:
            batch.add(
                service.users().labels().get(userId="me", id=label_id),
                request_id=label_id,
                callback=handle_label,
            )
        batch.execute()
        return results

    categories = await asyncio.to_thread(fetch_categories)

    # Sort consistently in standard Gmail tab order
    order = list(CATEGORY_LABELS.keys())
    categories.sort(key=lambda c: order.index(c["id"]) if c["id"] in order else 99)

    grand_total = sum(c["total"] for c in categories) or 1
    for c in categories:
        c["percentage"] = round((c["total"] / grand_total) * 100, 1)

    return {
        "grand_total": sum(c["total"] for c in categories),
        "categories": categories,
    }


@app.post("/api/resolve-sender")
async def resolve_sender(payload: LookupRequest, request: Request):
    """Matches user input against scanned senders with typo tolerance, or queries Gmail directly."""
    session = get_active_session(request)

    raw_query = payload.query.strip().lower()
    if not raw_query:
        raise HTTPException(status_code=400, detail="Enter a sender email or brand name.")

    known_emails = list(session.senders.keys())

    # 1. Exact match in scanned senders
    if raw_query in session.senders:
        matches = [raw_query]
        exact = True
    else:
        exact = False
        # 2. Substring match on email or display name
        substring_matches = [
            e
            for e, info in session.senders.items()
            if raw_query in e or raw_query in info.name.lower()
        ]
        # 3. Fuzzy typo match
        fuzzy_matches = difflib.get_close_matches(raw_query, known_emails, n=4, cutoff=0.55)
        matches = list(dict.fromkeys(substring_matches + fuzzy_matches))[:4]

    # 4. Fallback: search Gmail directly if nothing matched in the local scan
    if not matches:
        service = build_gmail_service(session.creds_json)
        res = await asyncio.to_thread(
            lambda: service.users()
            .messages()
            .list(userId="me", maxResults=5, q=f"from:{raw_query} -in:trash")
            .execute()
        )
        found_msgs = res.get("messages", [])
        if found_msgs:
            msg = await asyncio.to_thread(
                lambda: service.users()
                .messages()
                .get(
                    userId="me",
                    id=found_msgs[0]["id"],
                    format="metadata",
                    metadataHeaders=["From"],
                )
                .execute()
            )
            from_val = next(
                (
                    h["value"]
                    for h in msg.get("payload", {}).get("headers", [])
                    if h["name"].lower() == "from"
                ),
                "",
            )
            _, parsed_email = parseaddr(from_val)
            if parsed_email:
                matches = [parsed_email.lower()]
                exact = parsed_email.lower() == raw_query

    return {"exact": exact, "matches": matches}


@app.get("/api/preview")
async def preview_sender(email: str, request: Request):
    """Fetches the total count in the mailbox and a sample email for confirmation."""
    session = get_active_session(request)
    clean_email = email.strip().lower()
    service = build_gmail_service(session.creds_json)

    all_ids = await asyncio.to_thread(fetch_all_sender_ids, service, clean_email)

    if not all_ids:
        return {"email": clean_email, "total_count": 0, "sample": None}

    sample_msg = await asyncio.to_thread(
        lambda: service.users()
        .messages()
        .get(
            userId="me",
            id=all_ids[0],
            format="metadata",
            metadataHeaders=["Subject", "Date", "From", "List-Unsubscribe"],
        )
        .execute()
    )

    headers = {
        h["name"].lower(): h["value"]
        for h in sample_msg.get("payload", {}).get("headers", [])
    }
    unsub_url = extract_unsubscribe_url(headers.get("list-unsubscribe", ""))

    return {
        "email": clean_email,
        "total_count": len(all_ids),
        "unsubscribe_url": unsub_url,
        "sample": {
            "from": headers.get("from", clean_email),
            "subject": headers.get("subject", "(No Subject)"),
            "date": headers.get("date", ""),
            "snippet": sample_msg.get("snippet", "(No preview snippet available)"),
        },
    }


@app.post("/api/wipe")
async def wipe_sender(payload: WipeRequest, request: Request):
    """Moves every email from the confirmed sender across the entire mailbox to Trash."""
    session = get_active_session(request)
    clean_email = payload.email.strip().lower()
    service = build_gmail_service(session.creds_json)

    all_ids = await asyncio.to_thread(fetch_all_sender_ids, service, clean_email)

    def trash_sync():
        for i in range(0, len(all_ids), 1000):
            chunk = all_ids[i : i + 1000]
            for attempt in range(5):
                try:
                    service.users().messages().batchModify(
                        userId="me",
                        body={
                            "ids": chunk,
                            "addLabelIds": ["TRASH"],
                            "removeLabelIds": ["INBOX"],
                        },
                    ).execute()
                    break
                except HttpError as e:
                    if e.resp.status in (403, 429) and "rateLimitExceeded" in str(e):
                        time.sleep(15 * (attempt + 1))
                    else:
                        raise

    if all_ids:
        await asyncio.to_thread(trash_sync)

    session.senders.pop(clean_email, None)
    return {"trashed_count": len(all_ids), "email": clean_email}


@app.get("/privacy", response_class=HTMLResponse)
async def privacy_policy(request: Request):
    return templates.TemplateResponse(request=request, name="privacy.html")


@app.get("/terms", response_class=HTMLResponse)
async def terms_of_service(request: Request):
    return templates.TemplateResponse(request=request, name="terms.html")


@app.get("/logout")
async def logout(request: Request):
    sid = request.session.pop("sid", None)
    if isinstance(sid, str):
        SESSIONS.pop(sid, None)
    return RedirectResponse("/")