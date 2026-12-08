# Email-Cleaner

A FastAPI web application that connects to Gmail via Google OAuth 2.0 to visualize mailbox category distribution, progressively scan high-volume senders, surface one-click unsubscribe links, and safely bulk-trash unwanted emails.

**Live Demo:** [https://email-cleaner-837z.onrender.com](https://email-cleaner-837z.onrender.com)

## Features

* **Google OAuth 2.0 Authentication:** Connects directly via Google's official consent flow (`gmail.modify` scope) without ever collecting or storing user passwords.
* **Interactive Entire Mailbox Breakdown:** Fetches exact message counts and percentages across **Primary**, **Promotions**, **Social**, **Updates**, and **Forums** in under a second using Gmail label metadata. Clicking any category filters the sender scan directly to that tab.
* **Quota-Safe Progressive Scanning + Scan Deeper:** Scans the most recent 150 messages immediately for instant UI feedback, then throttles older batches up to 1,200 messages per pass to respect Gmail's 6,000 quota units/minute per-user limit. Includes a **Scan 1,200 Older** button to resume pagination deeper into your archive.
* **Progress Tracking & Bulk Multi-Select Wipe:** Real-time scan progress bar plus checkboxes on discovered senders to move multiple spam sources to Trash in a single batch.
* **Typo-Tolerant Sender Search & Preview:** Matches partial brand names or misspelled email addresses using fuzzy matching, previews the latest email subject and snippet before action, extracts `List-Unsubscribe` links, and moves all historical messages from confirmed senders to Trash (recoverable for 30 days).
* **Zero Persistent Storage:** All email metadata and session tokens live strictly in temporary server memory (`RAM`) during the active session and are purged upon disconnect.

## Tech Stack

* **Backend:** Python 3.11+, FastAPI, Uvicorn, Starlette Sessions
* **Google Integration:** `google-api-python-client`, `google-auth`, `google-auth-oauthlib`
* **Frontend:** Jinja2 Templates, Tailwind CSS (CDN), Chart.js

## Project Structure

```text
Email-Cleaner/
├── main.py               # FastAPI application, OAuth flow, and Gmail API workers
├── requirements.txt      # Python dependencies
├── README.md             # Project documentation
├── .gitignore            # Excludes secrets, virtual environments, and cache files
└── templates/
    ├── index.html        # Dashboard, interactive chart, bulk wipe, and preview UI
    ├── privacy.html      # Privacy Policy
    └── terms.html        # Terms of Service