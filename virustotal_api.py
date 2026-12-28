"""
Async VirusTotal API v3 client tailored for free/public-tier bots.

Features:
- Shared aiohttp.ClientSession with bounded connection pool and timeouts.
- Hash-first report lookups to conserve API quota.
- Streaming multipart uploads directly from disk (never buffers 20 MB in RAM).
- Asynchronous analysis polling with sliding-window HTTP 429 backoff.
- Unified parser for both /files/{sha256} and /analyses/{analysis_id} responses.
"""

from __future__ import annotations

import asyncio
import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import aiohttp

logger = logging.getLogger(__name__)

VT_BASE_URL = "https://www.virustotal.com/api/v3"
VT_GUI_FILE_URL = "https://www.virustotal.com/gui/file"
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


# ---------------------------------------------------------------------------
# Custom Exceptions
# ---------------------------------------------------------------------------


class VTError(Exception):
    """Base exception for VirusTotal API errors."""


class VTAuthError(VTError):
    """Raised when VirusTotal returns HTTP 401 (invalid API key)."""


class VTRateLimitError(VTError):
    """Raised when VirusTotal returns HTTP 429 (quota/rate limit exceeded)."""


class VTAPIError(VTError):
    """Raised for unexpected HTTP or payload errors from VirusTotal."""

    def __init__(self, status_code: int, message: str) -> None:
        self.status_code = status_code
        super().__init__(f"VirusTotal API error (HTTP {status_code}): {message}")


# ---------------------------------------------------------------------------
# Scan Summary Model & Parser
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ScanSummary:
    """Normalized summary extracted from a VirusTotal file or analysis payload."""

    verdict: str  # "Clean", "Suspicious", "Malicious", or "Inconclusive"
    malicious: int
    suspicious: int
    total_engines: int
    flagged_engines: tuple[str, ...]
    total_flagged: int


def parse_scan_summary(vt_payload: dict[str, Any], max_flagged: int = 5) -> ScanSummary:
    """
    Extract normalized detection statistics and flagged engines from either:
    - GET /api/v3/files/{sha256}        (attributes.last_analysis_stats/results)
    - GET /api/v3/analyses/{analysis_id} (attributes.stats/results)
    """
    attrs = vt_payload.get("data", {}).get("attributes", {})
    stats: dict[str, Any] = attrs.get("last_analysis_stats") or attrs.get("stats") or {}
    results: dict[str, Any] = (
        attrs.get("last_analysis_results") or attrs.get("results") or {}
    )

    malicious = int(stats.get("malicious", 0))
    suspicious = int(stats.get("suspicious", 0))
    undetected = int(stats.get("undetected", 0))
    harmless = int(stats.get("harmless", 0))
    timeout_count = int(stats.get("timeout", 0)) + int(stats.get("confirmed-timeout", 0))

    total_engines = malicious + suspicious + undetected + harmless + timeout_count
    if total_engines == 0:
        total_engines = sum(
            int(v) for v in stats.values() if isinstance(v, (int, float))
        )

    if malicious > 0:
        verdict = "Malicious"
    elif suspicious > 0:
        verdict = "Suspicious"
    elif total_engines == 0:
        verdict = "Inconclusive"
    else:
        verdict = "Clean"

    malicious_engines: list[str] = []
    suspicious_engines: list[str] = []
    for engine_key, entry in results.items():
        if not isinstance(entry, dict):
            continue
        category = entry.get("category")
        engine_name = entry.get("engine_name") or engine_key
        detection = entry.get("result")
        label = f"{engine_name} ({detection})" if detection else str(engine_name)
        if category == "malicious":
            malicious_engines.append(label)
        elif category == "suspicious":
            suspicious_engines.append(label)

    flagged = malicious_engines + suspicious_engines
    return ScanSummary(
        verdict=verdict,
        malicious=malicious,
        suspicious=suspicious,
        total_engines=total_engines,
        flagged_engines=tuple(flagged[:max_flagged]),
        total_flagged=len(flagged),
    )


def build_report_url(sha256: str) -> str:
    """Return the public VirusTotal GUI report link for a SHA-256 digest."""
    return f"{VT_GUI_FILE_URL}/{sha256.lower()}"


# ---------------------------------------------------------------------------
# Async VirusTotal API v3 Client
# ---------------------------------------------------------------------------


class VirusTotalClient:
    """Lightweight async wrapper around VirusTotal API v3."""

    def __init__(
        self,
        api_key: str,
        *,
        poll_interval_seconds: int = 15,
        max_poll_attempts: int = 8,
        request_timeout_seconds: float = 30.0,
        upload_timeout_seconds: float = 300.0,
        connection_limit: int = 10,
    ) -> None:
        cleaned_key = api_key.strip()
        if not cleaned_key:
            raise ValueError("VirusTotal API key must not be empty.")
        self._api_key = cleaned_key
        self._poll_interval = max(1, poll_interval_seconds)
        self._max_poll_attempts = max(1, max_poll_attempts)
        self._request_timeout_seconds = request_timeout_seconds
        self._upload_timeout_seconds = upload_timeout_seconds
        self._connection_limit = max(1, connection_limit)
        self._session: aiohttp.ClientSession | None = None

    @property
    def _headers(self) -> dict[str, str]:
        return {
            "x-apikey": self._api_key,
            "accept": "application/json",
        }

    def _require_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            raise RuntimeError(
                "VirusTotalClient session is not initialized. Call await client.start() first."
            )
        return self._session

    async def start(self) -> None:
        """Create the underlying aiohttp session if not already open."""
        if self._session is not None and not self._session.closed:
            return
        connector = aiohttp.TCPConnector(limit=self._connection_limit)
        timeout = aiohttp.ClientTimeout(
            total=self._request_timeout_seconds,
            sock_connect=15,
        )
        self._session = aiohttp.ClientSession(connector=connector, timeout=timeout)

    async def close(self) -> None:
        """Close the underlying aiohttp session cleanly."""
        if self._session is not None and not self._session.closed:
            await self._session.close()
        self._session = None

    async def __aenter__(self) -> VirusTotalClient:
        await self.start()
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.close()

    @staticmethod
    async def _parse_error_message(response: aiohttp.ClientResponse) -> str:
        """Extract a concise error message from a VirusTotal JSON error response."""
        try:
            payload = await response.json()
            err = payload.get("error", {})
            return (
                err.get("message")
                or err.get("code")
                or response.reason
                or "Unknown error"
            )
        except Exception:
            return response.reason or "Unknown error"

    async def _raise_for_status(self, response: aiohttp.ClientResponse) -> None:
        if response.status == 401:
            raise VTAuthError("Invalid VirusTotal API key.")
        if response.status == 429:
            raise VTRateLimitError("VirusTotal API rate limit exceeded.")
        detail = await self._parse_error_message(response)
        raise VTAPIError(response.status, detail)

    async def get_file_report(self, sha256: str) -> dict[str, Any] | None:
        """
        Look up an existing file report on VirusTotal by SHA-256.
        Returns the JSON payload on HTTP 200, or None on HTTP 404.
        """
        digest = sha256.strip().lower()
        if not _SHA256_RE.match(digest):
            raise ValueError(f"Invalid SHA-256 digest: {sha256!r}")

        session = self._require_session()
        url = f"{VT_BASE_URL}/files/{digest}"
        async with session.get(url, headers=self._headers) as resp:
            if resp.status == 200:
                return await resp.json()
            if resp.status == 404:
                return None
            await self._raise_for_status(resp)
        return None  # unreachable

    async def upload_file(self, file_path: Path, original_name: str) -> str:
        """
        Stream a local file to VirusTotal's /files endpoint without buffering it in RAM.
        Returns the VirusTotal analysis ID.
        """
        session = self._require_session()
        url = f"{VT_BASE_URL}/files"
        safe_name = Path(original_name).name or file_path.name
        upload_timeout = aiohttp.ClientTimeout(
            total=self._upload_timeout_seconds,
            sock_connect=15,
            sock_read=60,
        )

        # Binary handle allows aiohttp to stream chunks directly from disk.
        # The context manager guarantees the handle closes before callers unlink the file
        # (critical on Windows localhost as well as Linux hosts).
        with file_path.open("rb") as f:
            form = aiohttp.FormData()
            form.add_field(
                "file",
                f,
                filename=safe_name,
                content_type="application/octet-stream",
            )
            async with session.post(
                url, headers=self._headers, data=form, timeout=upload_timeout
            ) as resp:
                if resp.status == 200:
                    payload = await resp.json()
                    analysis_id = payload.get("data", {}).get("id")
                    if not analysis_id:
                        raise VTAPIError(
                            200, "Missing analysis ID in VirusTotal response."
                        )
                    return str(analysis_id)
                await self._raise_for_status(resp)
        raise VTAPIError(0, "Unexpected empty response during file upload.")

    async def poll_analysis(self, analysis_id: str) -> dict[str, Any] | None:
        """
        Poll GET /analyses/{analysis_id} asynchronously until completed or timed out.
        Sleeps before each check so VT can initialize the scan and to honor 4 req/min.
        Returns the completed analysis payload, or None if still queued after all attempts.
        """
        session = self._require_session()
        url = f"{VT_BASE_URL}/analyses/{analysis_id}"

        for attempt in range(1, self._max_poll_attempts + 1):
            await asyncio.sleep(self._poll_interval)
            async with session.get(url, headers=self._headers) as resp:
                if resp.status == 200:
                    payload = await resp.json()
                    status = (
                        payload.get("data", {})
                        .get("attributes", {})
                        .get("status", "")
                        .lower()
                    )
                    if status == "completed":
                        return payload
                    logger.info(
                        "Analysis %s status is '%s' (attempt %d/%d)",
                        analysis_id,
                        status or "unknown",
                        attempt,
                        self._max_poll_attempts,
                    )
                    continue
                if resp.status == 429 and attempt < self._max_poll_attempts:
                    # The initial hash check + upload + polls can briefly hit the
                    # 4 req/min sliding window; back off once before retrying.
                    logger.warning(
                        "HTTP 429 while polling %s (attempt %d/%d); backing off %ds.",
                        analysis_id,
                        attempt,
                        self._max_poll_attempts,
                        self._poll_interval,
                    )
                    await asyncio.sleep(self._poll_interval)
                    continue
                await self._raise_for_status(resp)

        return None
