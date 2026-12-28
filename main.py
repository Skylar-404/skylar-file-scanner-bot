"""
Telegram Malware Scanner Bot (Telethon / MTProto + VirusTotal API v3 Free Tier).
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import tempfile
import time
import uuid
from pathlib import Path

import aiohttp
from dotenv import load_dotenv
from telethon import TelegramClient, events
from telethon.errors import FloodWaitError, MessageNotModifiedError

from virustotal_api import (
    VirusTotalClient,
    VTAPIError,
    VTAuthError,
    VTRateLimitError,
    build_report_url,
    parse_scan_summary,
)


# Environment & Configuration (Localhost + Cloud Hosting Compatible)


BASE_DIR = Path(__file__).resolve().parent
load_dotenv(dotenv_path=BASE_DIR / ".env", override=False)

_PLACEHOLDER_VALUES = {
    "your_telegram_bot_token_here",
    "your_virustotal_api_key_here",
    "your_api_hash_here",
}


def _get_required_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value or value in _PLACEHOLDER_VALUES:
        raise RuntimeError(
            f"Startup failed: {name} environment variable is missing or still set "
            f"to its placeholder value. Set {name} in your .env file (local) or "
            "hosting control panel (cloud)."
        )
    return value


def _get_int_env(
    name: str, default: int, *, min_value: int = 1, max_value: int = 120
) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise RuntimeError(
            f"Startup failed: {name} must be an integer, got {raw!r}."
        ) from exc
    if not (min_value <= value <= max_value):
        raise RuntimeError(
            f"Startup failed: {name} must be between {min_value} and {max_value}, "
            f"got {value}."
        )
    return value


def _resolve_log_level() -> int:
    level_name = os.environ.get("LOG_LEVEL", "INFO").strip().upper()
    level = getattr(logging, level_name, None)
    return level if isinstance(level, int) else logging.INFO

# .env
BOT_TOKEN = _get_required_env("BOT_TOKEN")
API_ID = int(_get_required_env("API_ID"))
API_HASH = _get_required_env("API_HASH")
VT_API_KEY = _get_required_env("VT_API_KEY")

MAX_CONCURRENT_SCANS = _get_int_env("MAX_CONCURRENT_UPDATES", 4, min_value=1, max_value=16)
POLL_INTERVAL_SECONDS = _get_int_env("POLL_INTERVAL_SECONDS", 15, min_value=5, max_value=60)
MAX_POLL_ATTEMPTS = _get_int_env("MAX_POLL_ATTEMPTS", 8, min_value=1, max_value=30)

ALLOWED_EXTENSIONS = (
    ".zip",
    ".rar",
    ".7z",
    ".tar",
    ".tar.gz",
    ".tgz",
    ".gz",
    ".exe",
    ".msi",
    ".apk",
)

# 32 MB is the max direct upload size for VirusTotal API v3 /files endpoint.
MAX_FILE_SIZE_BYTES = 32 * 1024 * 1024
HASH_CHUNK_SIZE = 8192
STALE_TEMP_MAX_AGE_SECONDS = 300  # 5 minutes

TEMP_DIR = Path(tempfile.gettempdir()) / "vt_scanner_bot"
SESSION_PATH = str(BASE_DIR / "bot_session")

logging.basicConfig(
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    level=_resolve_log_level(),
)
logging.getLogger("telethon").setLevel(logging.WARNING)
logger = logging.getLogger(__name__)


# Globals initialized in main()


client = TelegramClient(SESSION_PATH, API_ID, API_HASH)
vt_client = VirusTotalClient(
    VT_API_KEY,
    poll_interval_seconds=POLL_INTERVAL_SECONDS,
    max_poll_attempts=MAX_POLL_ATTEMPTS,
)
scan_semaphore = asyncio.Semaphore(MAX_CONCURRENT_SCANS)


# Helper Functions


def cleanup_stale_temp_files(max_age_seconds: int = STALE_TEMP_MAX_AGE_SECONDS) -> None:
    TEMP_DIR.mkdir(parents=True, exist_ok=True)
    cutoff = time.time() - max_age_seconds
    for item in TEMP_DIR.iterdir():
        if not item.is_file():
            continue
        try:
            if item.stat().st_mtime < cutoff:
                item.unlink(missing_ok=True)
        except OSError as exc:
            logger.warning("Failed to remove stale temp file %s: %s", item.name, exc)


def safe_unlink(path: Path) -> None:
    try:
        path.unlink(missing_ok=True)
    except OSError as exc:
        logger.warning("Failed to delete temp file %s: %s", path.name, exc)


def compute_sha256(file_path: Path) -> str:
    digest = hashlib.sha256()
    with file_path.open("rb") as f:
        while chunk := f.read(HASH_CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()


def format_mb(size_bytes: int) -> str:
    return f"{size_bytes / (1024 * 1024):.2f} MB"


async def update_status(
    message,
    text: str,
    parse_mode: str | None = None,
    link_preview: bool = False,
) -> None:
    try:
        await message.edit(
            text,
            parse_mode=parse_mode,
            link_preview=link_preview,
        )
    except MessageNotModifiedError:
        pass
    except FloodWaitError as exc:
        logger.warning("Telegram FloodWait while editing message: %ds", exc.seconds)
    except Exception as exc:
        logger.warning("Telegram error while editing status message: %s", exc)


# Report Formatting (Markdown)


def _escape_code(text: str) -> str:
    return text.replace("`", "'")


def format_scan_report(
    file_name: str,
    sha256: str,
    vt_payload: dict,
    from_cache: bool,
) -> str:
    summary = parse_scan_summary(vt_payload, max_flagged=5)

    verdict_icons = {
        "Malicious": "🚨",
        "Suspicious": "⚠️",
        "Inconclusive": "❔",
        "Clean": "✅",
    }
    verdict_text = f"{verdict_icons.get(summary.verdict, '❔')} {summary.verdict}"

    ratio_text = f"{summary.malicious} / {summary.total_engines}"
    if summary.suspicious > 0:
        ratio_text += f" ({summary.suspicious} suspicious)"

    source_note = "Cached report" if from_cache else "Fresh scan"
    report_url = build_report_url(sha256)

    lines = [
        f"**VirusTotal Scan Result** ({source_note})",
        "",
        f"📄 File: `{_escape_code(file_name)}`",
        # f"🔑 SHA-256: `{sha256}`",
        f"🛡️ Verdict: **{verdict_text}**",
        f"📊 Detection Ratio: `{ratio_text}`",
    ]

    if summary.flagged_engines:
        lines.append("")
        lines.append("🚩 **Flagged Engines (up to 5):**")
        for engine in summary.flagged_engines:
            lines.append(f"• {engine}")
        if summary.total_flagged > len(summary.flagged_engines):
            remaining = summary.total_flagged - len(summary.flagged_engines)
            lines.append(f"• __...and {remaining} more__")

    lines.extend(
        [
            "",
            f"🔗 [View Full VirusTotal Report]({report_url})",
            "",
            "__Note: Ham send file mean pw yat tic...__",
        ]
    )
    return "\n".join(lines)


def format_pending_report(file_name: str, sha256: str) -> str:
    report_url = build_report_url(sha256)
    return "\n".join(
        [
            "**Scan Still In Progress**",
            "",
            f"📄 **File:** `{_escape_code(file_name)}`",
            f"🔑 **SHA-256:** `{sha256}`",
            "",
            "⏳ VirusTotal is still analyzing this file. Check the full report link shortly:",
            f"🔗 [View VirusTotal Report]({report_url})",
            "",
            "__Note: Password-protected archives cannot be inspected by VirusTotal.__",
        ]
    )


# Telegram Handlers


@client.on(events.NewMessage(pattern=r"^/(start|help)(@\w+)?$"))
async def start_command(event: events.NewMessage.Event) -> None:
    supported = ", ".join(ALLOWED_EXTENSIONS)
    await event.reply(
        f"👨‍✈️ Send file mk o scan virus oy (up to {format_mb(MAX_FILE_SIZE_BYTES)})\n\n"
        f"🥰 Kom jg mk scam o yat mean rg\n\n"
        f"• Supported formats: {supported}\n"
        "• Jam o scan oy tea kom p'khom yat o kab\n"
        "• Ham dak pw nhe nhai yat oun ot scan file oy 😡\n"
        "• O sl b smer smer knea..."
    )


@client.on(events.NewMessage(func=lambda e: e.document is not None))
async def handle_document(event: events.NewMessage.Event) -> None:
    raw_name = event.file.name or "uploaded_file"
    file_name = Path(raw_name).name
    lower_name = file_name.lower()

    ext = next((e for e in ALLOWED_EXTENSIONS if lower_name.endswith(e)), None)
    if not ext:
        # Respond in private personal chat
        if event.is_private:
                await event.reply(
                    "❌ Unsupported file type. Supported formats: " + ", ".join(ALLOWED_EXTENSIONS)
                )
        # Ignore .pdf, .docx, .., for all personal chat and group chat
        # await event.reply(
        #     "❌ Unsupported file type. Supported formats: " + ", ".join(ALLOWED_EXTENSIONS)
        # )
        return

    file_size = event.file.size
    if file_size is not None and file_size > MAX_FILE_SIZE_BYTES:
        await event.reply(
            f"❌ Ot scan te file thom pek ({format_mb(file_size)}). "
            f"Oun scan ban tah {format_mb(MAX_FILE_SIZE_BYTES)} te."
        )
        return

    async with scan_semaphore:
        temp_path = TEMP_DIR / f"{uuid.uuid4().hex}{ext}"
        status_msg = await event.reply("Jam tic oun scan sin...!")

        try:
            # 1. Stream directly from Telegram (MTProto) to disk.
            TEMP_DIR.mkdir(parents=True, exist_ok=True)
            await event.download_media(file=str(temp_path))

            actual_size = temp_path.stat().st_size if temp_path.exists() else 0
            if actual_size == 0:
                await update_status(status_msg, "❌ File kmean ey pg ng? Kit ey?")
                return
            if actual_size > MAX_FILE_SIZE_BYTES:
                await update_status(
                    status_msg,
                    f"❌ File thom pek ot scan te ({format_mb(actual_size)}). "
                    f"oun scan ta {format_mb(MAX_FILE_SIZE_BYTES)} te.",
                )
                return

            # 2. Compute SHA-256 in 8 KB chunks on a worker thread.
            await update_status(status_msg, "🔐 Hashing file (SHA-256)...")
            sha256 = await asyncio.to_thread(compute_sha256, temp_path)

            # 3. Query VirusTotal by hash first to save upload & analysis quota.
            await update_status(status_msg, "🔎 Checking...")
            existing_report = await vt_client.get_file_report(sha256)

            if existing_report is not None:
                safe_unlink(temp_path)
                report_text = format_scan_report(
                    file_name=file_name,
                    sha256=sha256,
                    vt_payload=existing_report,
                    from_cache=True,
                )
                await update_status(status_msg, report_text, parse_mode="md")
                return

            # 4. File not found (404): upload stream to VirusTotal, then delete immediately.
            await update_status(status_msg, "☁️ Uploading file to VirusTotal...")
            try:
                analysis_id = await vt_client.upload_file(temp_path, file_name)
            finally:
                safe_unlink(temp_path)

            # 5. Poll analysis endpoint asynchronously.
            await update_status(
                status_msg,
                "🧪 Scanning with VirusTotal engines (this can take up to 2 minutes)...",
            )
            analysis_payload = await vt_client.poll_analysis(analysis_id)

            if analysis_payload is None:
                await update_status(
                    status_msg,
                    format_pending_report(file_name, sha256),
                    parse_mode="md",
                )
                return

            report_text = format_scan_report(
                file_name=file_name,
                sha256=sha256,
                vt_payload=analysis_payload,
                from_cache=False,
            )
            await update_status(status_msg, report_text, parse_mode="md")

        except VTAuthError:
            logger.error("VirusTotal authentication failed (HTTP 401). Check VT_API_KEY.")
            await update_status(
                status_msg,
                "❌ Scan failed: VirusTotal API key is invalid or unauthorized. "
                "Please contact the bot administrator.",
            )
        except VTRateLimitError:
            logger.warning("VirusTotal rate limit exceeded (HTTP 429).")
            await update_status(
                status_msg,
                "⏳ VirusTotal free-tier rate limit reached (4 requests/minute). "
                "Please wait a minute and try again.",
            )
        except VTAPIError as exc:
            logger.error("VirusTotal API error: %s", exc)
            await update_status(
                status_msg,
                f"⚠️ VirusTotal returned an error (HTTP {exc.status_code}). Please try again later.",
            )
        except (asyncio.TimeoutError, aiohttp.ClientError) as exc:
            logger.warning("Network/timeout error communicating with VirusTotal: %s", exc)
            await update_status(
                status_msg,
                "⚠️ Network timeout while communicating with VirusTotal. Please try again.",
            )
        except FloodWaitError as exc:
            logger.warning("Telegram FloodWait for '%s': %ds", file_name, exc.seconds)
            await update_status(
                status_msg,
                f"⏳ Telegram rate limit hit. Please wait {exc.seconds}s and try again.",
            )
        except Exception:
            logger.exception("Unexpected error processing file '%s'", file_name)
            await update_status(
                status_msg,
                "❌ An unexpected error occurred while scanning your file.",
            )
        finally:
            safe_unlink(temp_path)


# Entrypoint


async def run_bot() -> None:
    cleanup_stale_temp_files()
    await vt_client.start()
    try:
        logger.info(
            "Starting Telethon VirusTotal Scanner Bot (max_concurrent=%d, poll=%ds x %d)...",
            MAX_CONCURRENT_SCANS,
            POLL_INTERVAL_SECONDS,
            MAX_POLL_ATTEMPTS,
        )
        await client.start(bot_token=BOT_TOKEN)
        await client.run_until_disconnected()
    finally:
        await vt_client.close()
        cleanup_stale_temp_files()
        logger.info("Bot shut down cleanly.")

if __name__ == "__main__":
    try:
        asyncio.run(run_bot())
    except KeyboardInterrupt:
        logger.info("Bot stopped by user.")