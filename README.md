# VirusTotal Telegram Scanner Bot

A lightweight, async Python Telegram bot that scans `.zip` and `.exe` files using the **VirusTotal API v3** (Free/Public tier). Designed to run smoothly on both **localhost** and low-resource **cloud hosting** (such as `bot-hosting.net` 256 MB RAM / 512 MB disk).

## Features
- Accepts `.zip` and `.exe` document uploads up to **20 MB** (Telegram Bot API limit).
- Streams downloads to unique temporary files on disk and computes **SHA-256** in 8 KB chunks (low RAM usage).
- Checks existing VirusTotal reports by hash first to save API quota.
- Streams multipart uploads directly from disk if unknown, deleting temporary files immediately in `try...finally`.
- Polls analysis results asynchronously so other users are not blocked.
- Never executes or extracts uploaded files.
- Works out of the box with `.env` locally and platform environment variables in the cloud (`override=False`).

## Project Structure
```text
.
├── main.py             # Bot entrypoint, Telegram handlers, formatting, lifecycle
├── virustotal_api.py   # Async VirusTotal API v3 client & scan result parser
├── requirements.txt    # Pinned lightweight Python dependencies
├── .env.example        # Safe environment variable template (commit to GitHub)
├── .env                # Local credentials (ignored by .gitignore — do NOT commit)
├── .gitignore          # Excludes secrets, caches, venvs, and temp files
└── README.md           # Setup, hosting, and usage instructions
```

## Prerequisites
1. **Python 3.10+**
2. **Telegram Bot Token** — create a bot with [@BotFather](https://t.me/BotFather) and copy the token.
3. **VirusTotal API Key** — sign up at [virustotal.com](https://www.virustotal.com/) and copy your API key from your profile.

## Local Setup & Running
1. Clone or download this repository and open a terminal inside the project folder.
2. *(Recommended)* Create and activate a virtual environment:
   ```bash
   python -m venv .venv
   # Linux / macOS:
   source .venv/bin/activate
   # Windows (PowerShell):
   .venv\Scripts\Activate.ps1
   ```
3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
4. Configure environment variables:
   - Edit `.env` (or copy `.env.example` to `.env` if cloning fresh from GitHub).
   - Replace the placeholder values for `BOT_TOKEN` and `VT_API_KEY`.
5. Run the bot:
   ```bash
   python main.py
   ```

## Uploading to GitHub Safely
`.gitignore` is already configured to exclude `.env`, virtual environments, `__pycache__`, logs, and temporary files while keeping `.env.example`.

Before pushing, verify `.env` is **not** staged:
```bash
git status
```
If `.env` ever appears in `git status`, do not commit it. Never share or commit your `BOT_TOKEN` or `VT_API_KEY`.

## Cloud Hosting Deployment
This bot uses **long polling** (no webhook or open HTTP port required), so it runs directly as a Python worker.

### Option A: `bot-hosting.net` / Pterodactyl Panel
1. Upload the project files (or connect your GitHub repo).
2. Set the startup file to `main.py` (Python 3.10+).
3. Dependencies in `requirements.txt` will be installed automatically (or run `pip install -r requirements.txt`).
4. Add environment variables in the hosting panel (preferred over uploading `.env`):
   - `BOT_TOKEN` = your Telegram bot token
   - `VT_API_KEY` = your VirusTotal API key
5. Start the server. Only run **one instance** per `BOT_TOKEN` to avoid Telegram `Conflict` errors.

### Option B: VPS / Railway / Render Background Worker
1. Deploy from your GitHub repository.
2. Set build/install command: `pip install -r requirements.txt`
3. Set start command: `python main.py`
4. Configure `BOT_TOKEN` and `VT_API_KEY` in the platform's environment variable settings.

### Optional Environment Variables
All optional settings have safe defaults in code:
| Variable | Default | Description |
|---|---|---|
| `LOG_LEVEL` | `INFO` | Logging level (`DEBUG`, `INFO`, `WARNING`, `ERROR`) |
| `MAX_CONCURRENT_UPDATES` | `4` | Max simultaneous updates processed (keep low on 256 MB RAM) |
| `POLL_INTERVAL_SECONDS` | `15` | Seconds between VirusTotal analysis polls |
| `MAX_POLL_ATTEMPTS` | `8` | Max polling attempts before returning the report link |

## Usage
1. Open your bot in Telegram and send `/start` or `/help`.
2. Send a `.zip` or `.exe` file as a **document** (max **20 MB**).
3. Wait as the bot updates a single status message:
   `Downloading → Hashing → Checking VirusTotal → Uploading → Scanning → Result`
4. Read the summary with the verdict (`Clean`, `Suspicious`, `Malicious`, or `Inconclusive`), detection ratio, up to 5 flagged engines, SHA-256 hash, and direct VirusTotal report link.

## Limitations & Notes
- **File size:** Maximum **20 MB** (Telegram Bot API limit).
- **Rate limit:** VirusTotal free tier allows **4 requests/minute** (500/day). If reached, wait a minute and retry.
- **Password-protected `.zip` files** cannot be inspected by VirusTotal.
- If a file stays queued after polling finishes, the bot returns the SHA-256 hash and VirusTotal link so you can check it shortly afterward.
