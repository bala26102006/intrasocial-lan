# IntraSocial

LAN-based internal social media and end-to-end encrypted direct messaging platform built with Python, FastAPI, Streamlit, and SQLite.

## Quick Start

Install dependencies (first time only):

```powershell
python -m pip install -r requirements.txt
```

Start both the FastAPI REST API (`0.0.0.0:8080`) and the Streamlit web interface (`0.0.0.0:8501`) with a single command:

```powershell
python run.py
```

Or on Windows PowerShell:

```powershell
.\start.ps1
```

To run the two services manually in separate terminals:

```powershell
# Terminal 1: FastAPI REST API (port 8080)
python -m uvicorn intrasocial.api:app --host 0.0.0.0 --port 8080

# Terminal 2: Streamlit Web Interface (port 8501, headless)
python -m streamlit run intrasocial/app.py --server.address 0.0.0.0 --server.port 8501 --server.headless true
```

Once running:
- Local Web UI: `http://127.0.0.1:8501`
- Local API Docs: `http://127.0.0.1:8080/docs`
- LAN access URLs are printed automatically in the terminal on startup.

## Architecture & Python Concepts

- **OOP (`intrasocial/models.py`)**: `BaseEntity`, `User`, `Post`, `Comment`, `Message`, and `Role` domain classes with validation and serialization.
- **Decorators (`intrasocial/decorators.py`)**: `@require_auth`, `@require_role`, `@rate_limit`, and `@audit_action`.
- **Generators (`intrasocial/generators.py`)**: Cursor-based `feed_page_generator`, `stream_feed_items`, `async_feed_generator`, and `message_history_generator`.
- **Async I/O (`intrasocial/database.py`, `intrasocial/client.py`)**: `aiosqlite` async storage and `httpx.AsyncClient` with `asyncio.gather` for concurrent API fetches.
- **REST API (`intrasocial/api.py`)**: Auth, user profiles, public key directory, feed posts/comments/likes, E2EE message relay, admin RBAC, and external webhook endpoints (`/api/v1/integrations/announce`, `/api/v1/integrations/feed-summary`).
- **End-to-End Encryption (`intrasocial/security.py`)**: Salted `scrypt` password hashing, HMAC-SHA256 bearer tokens, and **X25519 + HKDF-SHA256 + AES-256-GCM** encrypted direct messages.

## Running Tests

```powershell
python -m pytest -v
```
