# Email-Cleaner

A FastAPI web application that connects to Gmail via Google OAuth 2.0 to visualize mailbox category distribution, progressively scan high-volume senders, surface unsubscribe links, and safely move unwanted emails to Trash.

## Features

* **Google OAuth 2.0 Authentication:** Connects directly via Google's official consent flow (`gmail.modify` scope) without ever collecting or storing user passwords.
* **Entire Mailbox Breakdown:** Fetches exact message counts and percentages across **Primary**, **Promotions**, **Social**, **Updates**, and **Forums** in under a second using Gmail label metadata.
* **Quota-Safe Progressive Scanning:** Scans the most recent 150 messages immediately for instant UI feedback, then throttles older batches in the background to respect Gmail's 6,000 quota units/minute per-user limit.
* **Typo-Tolerant Sender Search & Preview:** Matches partial brand names or misspelled email addresses using fuzzy matching, previews the latest email subject and snippet before action, extracts `List-Unsubscribe` links, and moves all historical messages from confirmed senders to Trash.
* **Zero Persistent Storage:** All email metadata and session tokens live strictly in temporary server memory (`RAM`) during the active session and are purged upon disconnect.

## Tech Stack

* **Backend:** Python 3.11+, FastAPI, Uvicorn, Starlette Sessions
* **Google Integration:** `google-api-python-client`, `google-auth-oauthlib`
* **Frontend:** Jinja2 Templates, Tailwind CSS (CDN), Chart.js

## Project Structure

```text
Email-Cleaner/
├── main.py               # FastAPI application, OAuth flow, and Gmail API workers
├── requirements.txt      # Python dependencies
├── .gitignore            # Excludes secrets, virtual environments, and cache files
└── templates/
    ├── index.html        # Main dashboard, category chart, search, and preview UI
    ├── privacy.html      # Privacy Policy
    └── terms.html        # Terms of Service