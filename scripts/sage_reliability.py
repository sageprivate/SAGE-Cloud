#!/usr/bin/env python3
"""
S.A.G.E Cloud — Core Reliability, Error Classification, State Machine, Lease & Verification Engine.
Zero external non-stdlib dependencies at import time (HTTP session injected by caller),
so unit tests run cleanly without production credentials or optional packages.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import math
import os
import random
import re
import secrets
import subprocess
import time
from dataclasses import dataclass
from enum import Enum
from typing import Any
from urllib.parse import urlparse


_SECRET_PATTERNS = [
    (re.compile(r"bot\d+:[A-Za-z0-9_-]{20,}", re.I), "bot[REDACTED]"),
    (re.compile(r"(CloudFront-(?:Policy|Signature|Key-Pair-Id)|Signature|Policy|Key-Pair-Id|Expires|token|api_key|key|secret|auth|password)=([^&;\s\"']+)", re.I), r"\1=[REDACTED]"),
    (re.compile(r"\b(Set-Cookie|Cookie)\s*:\s*[^\r\n]+", re.I), r"\1: [REDACTED]"),
    (re.compile(r"\bsgk_[a-f0-9]{12,}\b", re.I), "sgk_[REDACTED]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b"), "gh_[REDACTED]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "github_pat_[REDACTED]"),
    (re.compile(r"\b1[A-Za-z0-9_-]{120,}=*\b"), "[TG_SESSION_REDACTED]"),
    (re.compile(r"(X-MSM-Relay-Key|X-Sage-Key|Authorization)\s*[:=]\s*[^\s,;\"']+", re.I), r"\1=[REDACTED]"),
]


def redact_secrets(text: Any, max_len: int = 400) -> str:
    s = str(text or "")
    for pat, repl in _SECRET_PATTERNS:
        s = pat.sub(repl, s)
    if len(s) > max_len:
        return s[:max_len] + "..."
    return s


def safe_host(url: str) -> str:
    try:
        return (urlparse(str(url or "")).netloc or "unknown").lower()
    except Exception:
        return "unknown"


def new_request_id(prefix: str = "req") -> str:
    return f"{prefix}_{secrets.token_hex(4)}"


class ErrorCategory(str, Enum):
    AUTH_401 = "AUTH_401"
    FORBIDDEN_403 = "FORBIDDEN_403"
    NOT_FOUND_404 = "NOT_FOUND_404"
    RATE_LIMIT_429 = "RATE_LIMIT_429"
    UPSTREAM_5XX = "UPSTREAM_5XX"
    NETWORK_TRANSIENT = "NETWORK_TRANSIENT"
    INCOMPLETE_RESPONSE = "INCOMPLETE_RESPONSE"
    SIGNED_URL_EXPIRED = "SIGNED_URL_EXPIRED"
    MISSING_AUTH_KEY = "MISSING_AUTH_KEY"
    TELEGRAM_FLOODWAIT = "TELEGRAM_FLOODWAIT"
    TELEGRAM_ERROR = "TELEGRAM_ERROR"
    D1_ERROR = "D1_ERROR"
    LOCK_CONFLICT = "LOCK_CONFLICT"
    VALIDATION_ERROR = "VALIDATION_ERROR"
    VERIFICATION_FAILED = "VERIFICATION_FAILED"
    WORKFLOW_TIMEOUT = "WORKFLOW_TIMEOUT"
    PERMANENT_CLIENT_ERROR = "PERMANENT_CLIENT_ERROR"


@dataclass
class ErrorDiagnostic:
    stage: str
    provider: str
    http_status: int | None
    category: ErrorCategory
    retry_count: int
    retryable: bool
    retry_delay_sec: float
    request_id: str
    message: str
    recommendation: str = ""

    def to_dict(self) -> dict:
        return {
            "stage": self.stage,
            "provider": self.provider,
            "http_status": self.http_status,
            "category": self.category.value,
            "retry_count": self.retry_count,
            "retryable": self.retryable,
            "retry_delay_sec": round(self.retry_delay_sec, 2),
            "request_id": self.request_id,
            "message": redact_secrets(self.message, 320),
            "recommendation": self.recommendation,
        }

    def format_line(self) -> str:
        st = self.http_status if self.http_status is not None else "-"
        return (
            f"[{self.stage}] provider={self.provider} status={st} cat={self.category.value} "
            f"retry={self.retry_count} retryable={self.retryable} delay={self.retry_delay_sec:.1f}s "
            f"req={self.request_id} msg={redact_secrets(self.message, 220)}"
        )


class PipelineError(RuntimeError):
    def __init__(self, diag: ErrorDiagnostic):
        self.diag = diag
        super().__init__(diag.format_line())


def parse_retry_after(headers: dict | Any, body_json: dict | None = None, default_sec: float = 5.0, max_sec: float = 120.0) -> float:
    if isinstance(body_json, dict):
        params = body_json.get("parameters")
        if isinstance(params, dict) and params.get("retry_after") is not None:
            try:
                val = float(params["retry_after"])
                if val > 0:
                    return min(max_sec, val + 1.0)
            except Exception:
                pass
    if headers:
        raw = None
        if hasattr(headers, "get"):
            raw = headers.get("Retry-After") or headers.get("retry-after")
        if raw is not None:
            try:
                val = float(str(raw).strip())
                if val > 0:
                    return min(max_sec, val)
            except Exception:
                pass
    return min(max_sec, max(1.0, default_sec))


def compute_backoff_delay(attempt: int, base_sec: float = 1.0, max_sec: float = 30.0, jitter: bool = True) -> float:
    delay = min(max_sec, base_sec * (2 ** max(0, attempt)))
    if jitter:
        delay = delay * (0.75 + random.random() * 0.5)
    return min(max_sec, max(0.25, delay))


def classify_http_error(
    *,
    stage: str,
    provider: str,
    status: int,
    retry_count: int = 0,
    headers: Any = None,
    body_text: str = "",
    body_json: dict | None = None,
    sig_expired: bool = False,
    request_id: str = "",
) -> ErrorDiagnostic:
    req_id = request_id or new_request_id("http")
    clean_msg = redact_secrets(body_text or f"HTTP {status}", 240)
    low = clean_msg.lower()

    if status == 429:
        delay = parse_retry_after(headers, body_json, default_sec=compute_backoff_delay(retry_count, 3.0, 45.0))
        cat = ErrorCategory.TELEGRAM_FLOODWAIT if "telegram" in provider.lower() else ErrorCategory.RATE_LIMIT_429
        return ErrorDiagnostic(
            stage=stage, provider=provider, http_status=429, category=cat,
            retry_count=retry_count, retryable=True, retry_delay_sec=delay,
            request_id=req_id, message=clean_msg,
            recommendation="Respect Retry-After/FloodWait and reduce request concurrency."
        )

    if status in (401, 403):
        if "missingkey" in low or "missing key-pair-id" in low or "key-pair-id query parameter" in low:
            return ErrorDiagnostic(
                stage=stage, provider=provider, http_status=status,
                category=ErrorCategory.MISSING_AUTH_KEY,
                retry_count=retry_count, retryable=False, retry_delay_sec=0.0,
                request_id=req_id, message=clean_msg,
                recommendation="CloudFront Key-Pair-Id query parameter or signed cookie missing; ensure authorized signed master URL or relay refresh provides valid CloudFront credentials."
            )
        if sig_expired or any(k in low for k in ("expired", "accessdenied", "signature", "policy")):
            return ErrorDiagnostic(
                stage=stage, provider=provider, http_status=status,
                category=ErrorCategory.SIGNED_URL_EXPIRED,
                retry_count=retry_count, retryable=True, retry_delay_sec=1.5,
                request_id=req_id, message=clean_msg,
                recommendation="Refresh expiring signed URL via authorized /g/relay-fetch?nocache=1 endpoint."
            )
        cat = ErrorCategory.AUTH_401 if status == 401 else ErrorCategory.FORBIDDEN_403
        if any(k in provider.lower() for k in ("github", "telegram", "sage", "d1")):
            rec = f"Verify credentials/permissions for {provider} (token, PAT scope, or Bot channel admin rights)."
        else:
            rec = "Check authorized relay key/source permissions or refresh source URL via authorized endpoint."
        return ErrorDiagnostic(
            stage=stage, provider=provider, http_status=status, category=cat,
            retry_count=retry_count, retryable=False, retry_delay_sec=0.0,
            request_id=req_id, message=clean_msg, recommendation=rec,
        )

    if status in (404, 410):
        is_temp_tg = "telegram" in provider.lower() and ("file_path" in low or "/file/bot" in low or status == 404)
        is_stale_seg = stage in ("hls_segment", "dash_segment")
        retryable = bool(is_temp_tg or (is_stale_seg and retry_count == 0))
        rec = (
            "Refresh Telegram file_path via getFile." if is_temp_tg else
            "Check if lecture URL/manifest is stale or source resource was removed upstream."
        )
        return ErrorDiagnostic(
            stage=stage, provider=provider, http_status=status, category=ErrorCategory.NOT_FOUND_404,
            retry_count=retry_count, retryable=retryable,
            retry_delay_sec=1.5 if retryable else 0.0,
            request_id=req_id, message=clean_msg, recommendation=rec,
        )

    if status == 400 and ("upstream /api/fetch" in low or "temporarily unavailable" in low):
        delay = compute_backoff_delay(retry_count, 2.0, 30.0)
        return ErrorDiagnostic(
            stage=stage, provider=provider, http_status=status, category=ErrorCategory.UPSTREAM_5XX,
            retry_count=retry_count, retryable=True, retry_delay_sec=delay,
            request_id=req_id, message=clean_msg,
            recommendation="Upstream stream playlist not ready yet — retry on next cycle."
        )

    if status in (408, 500, 502, 503, 504, 520, 521, 522, 523, 524, 525):
        delay = compute_backoff_delay(retry_count, 1.5, 30.0)
        return ErrorDiagnostic(
            stage=stage, provider=provider, http_status=status, category=ErrorCategory.UPSTREAM_5XX,
            retry_count=retry_count, retryable=True, retry_delay_sec=delay,
            request_id=req_id, message=clean_msg,
            recommendation="Transient upstream/infrastructure error — retry with exponential backoff."
        )

    return ErrorDiagnostic(
        stage=stage, provider=provider, http_status=status, category=ErrorCategory.PERMANENT_CLIENT_ERROR,
        retry_count=retry_count, retryable=False, retry_delay_sec=0.0,
        request_id=req_id, message=clean_msg,
        recommendation="Inspect malformed URL, payload schema, or upstream contract."
    )


def classify_exception(
    *,
    stage: str,
    provider: str,
    exc: Exception,
    retry_count: int = 0,
    request_id: str = "",
) -> ErrorDiagnostic:
    if isinstance(exc, PipelineError):
        return exc.diag
    req_id = request_id or new_request_id("exc")
    name = type(exc).__name__
    msg = redact_secrets(f"{name}: {exc}", 260)
    low = msg.lower()

    if "floodwait" in low:
        m = re.search(r"(\d+)\s*s", low)
        wait_s = min(120.0, float(m.group(1)) + 2.0) if m else compute_backoff_delay(retry_count, 5.0, 60.0)
        return ErrorDiagnostic(
            stage=stage, provider=provider, http_status=429, category=ErrorCategory.TELEGRAM_FLOODWAIT,
            retry_count=retry_count, retryable=True, retry_delay_sec=wait_s,
            request_id=req_id, message=msg, recommendation="Pause for Telegram FloodWait duration."
        )

    if any(k in low for k in ("timeout", "timed out", "connection", "reset", "dns", "gaierror", "eof", "serverdisconnected", "clientoserror", "broken pipe")):
        return ErrorDiagnostic(
            stage=stage, provider=provider, http_status=None, category=ErrorCategory.NETWORK_TRANSIENT,
            retry_count=retry_count, retryable=True,
            retry_delay_sec=compute_backoff_delay(retry_count, 1.5, 25.0),
            request_id=req_id, message=msg,
            recommendation="Transient network/socket error — retry with bounded exponential backoff."
        )

    if any(k in low for k in ("incomplete", "truncated", "content-length", "mismatch", "cut off")):
        return ErrorDiagnostic(
            stage=stage, provider=provider, http_status=None, category=ErrorCategory.INCOMPLETE_RESPONSE,
            retry_count=retry_count, retryable=True,
            retry_delay_sec=compute_backoff_delay(retry_count, 1.0, 15.0),
            request_id=req_id, message=msg,
            recommendation="Incomplete transfer detected — resume or re-fetch affected segment/range."
        )

    return ErrorDiagnostic(
        stage=stage, provider=provider, http_status=None, category=ErrorCategory.VALIDATION_ERROR,
        retry_count=retry_count, retryable=False, retry_delay_sec=0.0,
        request_id=req_id, message=msg,
        recommendation="Inspect error details before retrying."
    )


def validate_response_completeness(
    body_bytes: bytes,
    headers: Any,
    status: int = 200,
    expected_range_len: int | None = None,
) -> tuple[bool, str]:
    actual = len(body_bytes)
    if actual <= 0:
        return False, "Empty response body (0 bytes)"

    ce_raw = str((headers.get("Content-Encoding") if hasattr(headers, "get") else "") or "").strip().lower()
    is_compressed = bool(ce_raw and ce_raw != "identity")
    cl_raw = headers.get("Content-Length") if hasattr(headers, "get") else None
    if not is_compressed and cl_raw is not None and str(cl_raw).strip().isdigit():
        expected_cl = int(str(cl_raw).strip())
        if expected_cl > 0 and actual != expected_cl:
            return False, f"Incomplete response body: received {actual} bytes != Content-Length {expected_cl}"

    if status == 206 and expected_range_len is not None and expected_range_len > 0:
        if actual != expected_range_len:
            return False, f"Incomplete 206 Range body: received {actual} bytes != expected {expected_range_len}"

    return True, ""


class BackupState(str, Enum):
    QUEUED = "QUEUED"
    RETRY_QUEUED = "RETRY_QUEUED"
    DOWNLOADING = "DOWNLOADING"
    DOWNLOAD_VERIFIED = "DOWNLOAD_VERIFIED"
    UPLOADING_CHUNKS = "UPLOADING_CHUNKS"
    CHUNKS_PARTIALLY_UPLOADED = "CHUNKS_PARTIALLY_UPLOADED"
    CHUNKS_UPLOADED = "CHUNKS_UPLOADED"
    FULL_VIDEO_UPLOADED = "FULL_VIDEO_UPLOADED"
    D1_REGISTERED = "D1_REGISTERED"
    VERIFYING = "VERIFYING"
    VERIFIED = "VERIFIED"
    FAILED_RETRYABLE = "FAILED_RETRYABLE"
    FAILED_PERMANENT = "FAILED_PERMANENT"


TERMINAL_STATES: set[BackupState] = {
    BackupState.VERIFIED,
    BackupState.FAILED_PERMANENT,
}

RESUMABLE_STATES: set[BackupState] = {
    BackupState.QUEUED,
    BackupState.RETRY_QUEUED,
    BackupState.DOWNLOADING,
    BackupState.DOWNLOAD_VERIFIED,
    BackupState.UPLOADING_CHUNKS,
    BackupState.CHUNKS_PARTIALLY_UPLOADED,
    BackupState.CHUNKS_UPLOADED,
    BackupState.FULL_VIDEO_UPLOADED,
    BackupState.D1_REGISTERED,
    BackupState.VERIFYING,
    BackupState.FAILED_RETRYABLE,
}

VALID_TRANSITIONS: dict[BackupState, set[BackupState]] = {
    BackupState.QUEUED: {BackupState.DOWNLOADING, BackupState.UPLOADING_CHUNKS, BackupState.VERIFYING, BackupState.FAILED_RETRYABLE, BackupState.FAILED_PERMANENT},
    BackupState.RETRY_QUEUED: {BackupState.DOWNLOADING, BackupState.UPLOADING_CHUNKS, BackupState.VERIFYING, BackupState.FAILED_RETRYABLE, BackupState.FAILED_PERMANENT},
    BackupState.DOWNLOADING: {BackupState.DOWNLOADING, BackupState.DOWNLOAD_VERIFIED, BackupState.FAILED_RETRYABLE, BackupState.FAILED_PERMANENT},
    BackupState.DOWNLOAD_VERIFIED: {BackupState.DOWNLOADING, BackupState.UPLOADING_CHUNKS, BackupState.CHUNKS_PARTIALLY_UPLOADED, BackupState.CHUNKS_UPLOADED, BackupState.FULL_VIDEO_UPLOADED, BackupState.D1_REGISTERED, BackupState.FAILED_RETRYABLE, BackupState.FAILED_PERMANENT},
    BackupState.UPLOADING_CHUNKS: {BackupState.DOWNLOADING, BackupState.UPLOADING_CHUNKS, BackupState.CHUNKS_PARTIALLY_UPLOADED, BackupState.CHUNKS_UPLOADED, BackupState.FAILED_RETRYABLE, BackupState.FAILED_PERMANENT},
    BackupState.CHUNKS_PARTIALLY_UPLOADED: {BackupState.DOWNLOADING, BackupState.UPLOADING_CHUNKS, BackupState.CHUNKS_PARTIALLY_UPLOADED, BackupState.CHUNKS_UPLOADED, BackupState.FAILED_RETRYABLE, BackupState.FAILED_PERMANENT},
    BackupState.CHUNKS_UPLOADED: {BackupState.DOWNLOADING, BackupState.D1_REGISTERED, BackupState.FULL_VIDEO_UPLOADED, BackupState.VERIFYING, BackupState.FAILED_RETRYABLE, BackupState.FAILED_PERMANENT},
    BackupState.FULL_VIDEO_UPLOADED: {BackupState.D1_REGISTERED, BackupState.VERIFYING, BackupState.FAILED_RETRYABLE, BackupState.FAILED_PERMANENT},
    BackupState.D1_REGISTERED: {BackupState.DOWNLOADING, BackupState.VERIFYING, BackupState.FULL_VIDEO_UPLOADED, BackupState.FAILED_RETRYABLE, BackupState.FAILED_PERMANENT},
    BackupState.VERIFYING: {BackupState.VERIFYING, BackupState.VERIFIED, BackupState.FAILED_RETRYABLE, BackupState.FAILED_PERMANENT},
    BackupState.VERIFIED: set(),
    BackupState.FAILED_RETRYABLE: {BackupState.RETRY_QUEUED, BackupState.DOWNLOADING, BackupState.UPLOADING_CHUNKS, BackupState.CHUNKS_PARTIALLY_UPLOADED, BackupState.D1_REGISTERED, BackupState.VERIFYING, BackupState.FAILED_PERMANENT},
    BackupState.FAILED_PERMANENT: set(),
}


def is_valid_transition(from_state: BackupState, to_state: BackupState) -> bool:
    if from_state in TERMINAL_STATES:
        return False
    if from_state == to_state:
        return True
    return to_state in VALID_TRANSITIONS.get(from_state, set())


def validate_chunk_manifest(chunks: list[dict], expected_file_size: int) -> tuple[bool, str]:
    if not chunks:
        return False, "Chunk manifest is empty"
    if expected_file_size <= 0:
        return False, f"Invalid expected_file_size: {expected_file_size}"

    ordered = sorted(chunks, key=lambda c: int(c.get("chunk_index", -1)))
    expected_start = 0
    total_sum = 0
    seen = set()

    for idx, ch in enumerate(ordered):
        c_idx = int(ch.get("chunk_index", -1))
        if c_idx != idx or c_idx in seen:
            return False, f"Non-contiguous or duplicate chunk_index: expected {idx}, got {c_idx}"
        seen.add(c_idx)

        b_start = int(ch.get("byte_start", -1))
        b_end = int(ch.get("byte_end", -1))
        c_size = int(ch.get("chunk_size", ch.get("expected_size", 0)))
        fid = str(ch.get("bot_file_id") or "").strip()

        if not fid:
            return False, f"Chunk {idx} missing bot_file_id"
        if c_size <= 0:
            return False, f"Chunk {idx} invalid size: {c_size}"
        if b_start != expected_start:
            return False, f"Chunk {idx} byte_start {b_start} != expected {expected_start}"
        if (b_end - b_start + 1) != c_size:
            return False, f"Chunk {idx} byte range length ({b_end - b_start + 1}) != chunk_size ({c_size})"

        expected_start = b_end + 1
        total_sum += c_size

    if total_sum != expected_file_size:
        return False, f"Total chunk size ({total_sum}) != original file size ({expected_file_size})"
    return True, "ok"


class BackupJobTracker:
    def __init__(self, http: Any, sage_url: str, sage_key: str):
        self.http = http
        self.sage_url = (sage_url or "").strip().rstrip("/")
        self.sage_key = (sage_key or "").strip()
        self.enabled = bool(self.http and self.sage_url and self.sage_key)
        self.job_id: str = ""
        self.parent_job_id: str = ""
        self.backup_id: str = ""
        self.state: BackupState = BackupState.QUEUED
        self.resumed: bool = False
        self.retried: bool = False
        self.skipped_terminal: bool = False
        self.terminal_job: dict | None = None
        self.existing_sha256: str = ""
        self.existing_file_size: int = 0
        self.checkpoints: dict[int, dict] = {}

    async def _post_json(self, path: str, payload: dict, retries: int = 3, timeout_sec: int = 25) -> dict:
        last_err: Exception | None = None
        url = f"{self.sage_url}{path}"
        for attempt in range(retries):
            req_id = new_request_id("d1")
            try:
                async with self.http.post(
                    url,
                    headers={"X-Sage-Key": self.sage_key, "Content-Type": "application/json"},
                    json=payload,
                    timeout=self._timeout(timeout_sec),
                ) as resp:
                    txt = await resp.text()
                    try:
                        data = json.loads(txt) if txt else {}
                    except Exception:
                        data = {}
                    if resp.status < 300:
                        return data
                    if resp.status == 409:
                        raise ValueError(str(data.get("error") or f"State transition conflict (HTTP 409): {txt[:200]}"))
                    diag = classify_http_error(
                        stage=f"d1:{path}", provider=safe_host(url), status=resp.status,
                        retry_count=attempt, headers=resp.headers, body_text=txt,
                        body_json=data if isinstance(data, dict) else None, request_id=req_id,
                    )
                    if not diag.retryable or attempt + 1 >= retries:
                        raise PipelineError(diag)
                    await asyncio.sleep(diag.retry_delay_sec)
            except (PipelineError, ValueError):
                raise
            except Exception as exc:
                diag = classify_exception(stage=f"d1:{path}", provider=safe_host(url), exc=exc, retry_count=attempt, request_id=req_id)
                last_err = PipelineError(diag)
                if not diag.retryable or attempt + 1 >= retries:
                    raise last_err
                await asyncio.sleep(diag.retry_delay_sec)
        raise last_err or RuntimeError(f"D1 API request failed: {path}")

    @staticmethod
    def _timeout(sec: int):
        try:
            import aiohttp
            return aiohttp.ClientTimeout(total=sec)
        except Exception:
            return sec

    def _hydrate_from_response(self, res: dict, fallback_job_id: str = ""):
        job = res.get("job") or {}
        self.job_id = str(job.get("job_id") or fallback_job_id or f"job_{secrets.token_hex(6)}")
        self.parent_job_id = str(job.get("parent_job_id") or res.get("parent_job_id") or "")
        self.backup_id = str(job.get("backup_id") or f"sg_{secrets.token_hex(6)}")
        try:
            self.state = BackupState(str(job.get("state") or "QUEUED"))
        except ValueError:
            self.state = BackupState.QUEUED
        self.resumed = bool(res.get("resumed"))
        self.retried = bool(res.get("retried"))
        self.skipped_terminal = bool(res.get("skipped_terminal"))
        self.terminal_job = res.get("terminal_job") if isinstance(res.get("terminal_job"), dict) else None
        self.existing_sha256 = str(job.get("sha256") or "")
        self.existing_file_size = int(job.get("file_size") or 0)
        self.checkpoints = {}
        for ck in (res.get("chunks") or []):
            if ck.get("status") in ("UPLOADED", "VERIFIED") and ck.get("bot_file_id"):
                self.checkpoints[int(ck["chunk_index"])] = {
                    "chunk_index": int(ck["chunk_index"]),
                    "bot_file_id": str(ck["bot_file_id"]),
                    "msg_id": ck.get("msg_id"),
                    "byte_start": int(ck["byte_start"]),
                    "byte_end": int(ck["byte_end"]),
                    "chunk_size": int(ck.get("expected_size") or ck.get("chunk_size") or 0),
                    "chunk_sha256": ck.get("chunk_sha256"),
                    "status": ck.get("status"),
                }

    async def init_or_resume(
        self,
        *,
        title: str,
        mode: str,
        ext_key: str = "",
        batch_id: str = "",
        video_id: str = "",
        job_id: str = "",
        idempotency_key: str = "",
        force_new: bool = False,
        explicit_retry: bool = False,
        run_id: str = "",
    ) -> dict:
        if not self.enabled:
            self.job_id = job_id or f"local_{secrets.token_hex(6)}"
            self.backup_id = f"sg_{secrets.token_hex(6)}"
            self.state = BackupState.RETRY_QUEUED if explicit_retry else BackupState.QUEUED
            self.resumed = False
            self.retried = bool(explicit_retry)
            self.skipped_terminal = False
            return {"resumed": False, "job_id": self.job_id, "backup_id": self.backup_id}

        res = await self._post_json("/api/jobs/init", {
            "title": title,
            "mode": mode,
            "ext_key": ext_key,
            "batch_id": batch_id,
            "video_id": video_id,
            "job_id": job_id,
            "idempotency_key": idempotency_key,
            "force_new": force_new,
            "explicit_retry": explicit_retry,
            "run_id": run_id,
        })
        self._hydrate_from_response(res, fallback_job_id=job_id)

        # Client-side safety net: even against an older Worker build, NEVER treat a terminal FAILED_PERMANENT job as resumed!
        if self.state == BackupState.FAILED_PERMANENT:
            self.resumed = False
            self.skipped_terminal = True
            self.terminal_job = self.terminal_job or (res.get("job") or {})
        return res

    async def retry_failed_job(self, failed_job_id: str, *, title: str = "", mode: str = "", run_id: str = "") -> dict:
        """Controlled explicit retry for a terminal FAILED_PERMANENT (or FAILED_RETRYABLE) job."""
        if not self.enabled:
            self.parent_job_id = failed_job_id
            self.job_id = f"local_retry_{secrets.token_hex(6)}"
            self.backup_id = f"sg_{secrets.token_hex(6)}"
            self.state = BackupState.RETRY_QUEUED
            self.resumed = False
            self.retried = True
            self.skipped_terminal = False
            return {"ok": True, "retried": True, "parent_job_id": failed_job_id, "job_id": self.job_id}

        res = await self._post_json(f"/api/jobs/{failed_job_id}/retry", {
            "title": title,
            "mode": mode,
            "run_id": run_id,
        })
        self._hydrate_from_response(res)
        return res

    def reusable_chunks_for_file(self, file_size: int, sha256: str, chunk_size: int) -> dict[int, dict]:
        if not self.checkpoints:
            return {}
        if self.existing_sha256 and sha256 and self.existing_sha256 != sha256:
            return {}
        if self.existing_file_size and self.existing_file_size != file_size:
            return {}
        valid: dict[int, dict] = {}
        for idx, ck in self.checkpoints.items():
            exp_start = idx * chunk_size
            exp_len = min(chunk_size, file_size - exp_start)
            exp_end = exp_start + exp_len - 1
            if (
                exp_len > 0
                and ck["byte_start"] == exp_start
                and ck["byte_end"] == exp_end
                and ck["chunk_size"] == exp_len
                and ck.get("bot_file_id")
            ):
                valid[idx] = ck
        return valid

    async def transition(self, next_state: BackupState, **fields) -> None:
        if not is_valid_transition(self.state, next_state):
            raise ValueError(f"Invalid backup state transition: {self.state.value} -> {next_state.value}")
        if self.enabled and self.job_id:
            payload = {"state": next_state.value, **fields}
            res = await self._post_json(f"/api/jobs/{self.job_id}/state", payload)
            if res.get("invalidated_chunks"):
                self.checkpoints.clear()
        self.state = next_state

    async def record_chunk(self, chunk_meta: dict) -> None:
        idx = int(chunk_meta["chunk_index"])
        self.checkpoints[idx] = dict(chunk_meta)
        if not self.enabled or not self.job_id:
            return
        await self._post_json(f"/api/jobs/{self.job_id}/chunk", {
            "chunk_index": idx,
            "byte_start": int(chunk_meta["byte_start"]),
            "byte_end": int(chunk_meta["byte_end"]),
            "expected_size": int(chunk_meta["chunk_size"]),
            "chunk_sha256": chunk_meta.get("chunk_sha256"),
            "bot_file_id": chunk_meta["bot_file_id"],
            "msg_id": chunk_meta.get("msg_id"),
            "status": "UPLOADED",
        })

    async def mark_verified(self, *, backup_id: str, probe: dict | None = None, range_checks: dict | None = None, full_msg_id: int | None = None) -> dict:
        if self.enabled and self.job_id:
            res = await self._post_json(f"/api/jobs/{self.job_id}/verify", {
                "backup_id": backup_id,
                "probe": probe,
                "range_checks": range_checks,
                "full_msg_id": full_msg_id,
            })
            if not res.get("verified"):
                raise PipelineError(ErrorDiagnostic(
                    stage="verify_promote", provider=safe_host(self.sage_url), http_status=422,
                    category=ErrorCategory.VERIFICATION_FAILED, retry_count=0, retryable=True,
                    retry_delay_sec=5.0, request_id=new_request_id("ver"),
                    message=str(res.get("error") or "Server rejected VERIFIED promotion"),
                    recommendation="Inspect probe & chunk manifest before retrying verification."
                ))
            self.state = BackupState.VERIFIED
            return res
        self.state = BackupState.VERIFIED
        return {"ok": True, "verified": True}


class LeaseManager:
    def __init__(
        self,
        http: Any,
        sage_url: str,
        sage_key: str,
        lock_key: str,
        title: str,
        owner_id: str = "",
        job_id: str = "",
        lease_ms: int = 10 * 60 * 1000,
        heartbeat_sec: float = 180.0,
    ):
        self.http = http
        self.sage_url = (sage_url or "").strip().rstrip("/")
        self.sage_key = (sage_key or "").strip()
        self.lock_key = (lock_key or "").strip()
        self.title = title
        run_id = os.environ.get("GITHUB_RUN_ID", "local")
        run_att = os.environ.get("GITHUB_RUN_ATTEMPT", "1")
        self.owner_id = owner_id or f"gh:{run_id}:{run_att}:{secrets.token_hex(4)}"
        self.job_id = job_id
        self.lease_ms = lease_ms
        self.heartbeat_sec = max(0.05, heartbeat_sec)
        self.acquired = False
        self.lease_lost = False
        self._hb_task: asyncio.Task | None = None
        self._stop_evt = asyncio.Event()

    @staticmethod
    def _timeout(sec: int):
        try:
            import aiohttp
            return aiohttp.ClientTimeout(total=sec)
        except Exception:
            return sec

    async def acquire(self, *, claim_dispatch: bool = True, force: bool = False, retries: int = 3) -> dict:
        if not (self.http and self.sage_url and self.sage_key and self.lock_key):
            return {"ok": True, "acquired": True, "local_only": True}

        last_err: Exception | None = None
        for attempt in range(retries):
            req_id = new_request_id("lock")
            try:
                async with self.http.post(
                    f"{self.sage_url}/api/lock/acquire",
                    headers={"X-Sage-Key": self.sage_key, "Content-Type": "application/json"},
                    json={
                        "lock_key": self.lock_key,
                        "title": self.title,
                        "owner_id": self.owner_id,
                        "job_id": self.job_id,
                        "lease_ms": self.lease_ms,
                        "claim_dispatch": claim_dispatch,
                        "force": force,
                    },
                    timeout=self._timeout(15),
                ) as resp:
                    txt = await resp.text()
                    data = json.loads(txt) if txt else {}
                    if resp.status >= 400:
                        diag = classify_http_error(
                            stage="lock_acquire", provider=safe_host(self.sage_url),
                            status=resp.status, retry_count=attempt, headers=resp.headers,
                            body_text=txt, body_json=data if isinstance(data, dict) else None,
                            request_id=req_id,
                        )
                        if not diag.retryable or attempt + 1 >= retries:
                            raise PipelineError(diag)
                        await asyncio.sleep(diag.retry_delay_sec)
                        continue
                    if data.get("acquired"):
                        self.acquired = True
                        self._start_heartbeat()
                    return data
            except PipelineError:
                raise
            except Exception as exc:
                diag = classify_exception(stage="lock_acquire", provider=safe_host(self.sage_url), exc=exc, retry_count=attempt, request_id=req_id)
                last_err = PipelineError(diag)
                if attempt + 1 >= retries:
                    raise last_err
                await asyncio.sleep(diag.retry_delay_sec)

        raise last_err or PipelineError(ErrorDiagnostic(
            stage="lock_acquire", provider=safe_host(self.sage_url), http_status=None,
            category=ErrorCategory.LOCK_CONFLICT, retry_count=retries, retryable=True,
            retry_delay_sec=5.0, request_id=new_request_id("lock"),
            message="Mandatory upload deduplication lock could not be verified.",
            recommendation="Retry once S.A.G.E Cloud D1 API is reachable."
        ))

    def _start_heartbeat(self) -> None:
        if self._hb_task is not None:
            return
        self._stop_evt.clear()
        self._hb_task = asyncio.create_task(self._heartbeat_loop())

    async def renew_once(self) -> bool:
        if not (self.acquired and self.http and self.sage_url and self.sage_key and self.lock_key):
            return False
        async with self.http.post(
            f"{self.sage_url}/api/lock/renew",
            headers={"X-Sage-Key": self.sage_key, "Content-Type": "application/json"},
            json={"lock_key": self.lock_key, "owner_id": self.owner_id, "lease_ms": self.lease_ms},
            timeout=self._timeout(15),
        ) as resp:
            if resp.status == 409:
                self.lease_lost = True
                return False
            return resp.status < 300

    async def _heartbeat_loop(self) -> None:
        while not self._stop_evt.is_set():
            try:
                await asyncio.wait_for(self._stop_evt.wait(), timeout=self.heartbeat_sec)
                break
            except asyncio.TimeoutError:
                pass
            try:
                ok = await self.renew_once()
                if not ok and self.lease_lost:
                    break
            except Exception:
                pass

    async def release(self) -> bool:
        self._stop_evt.set()
        if self._hb_task is not None:
            self._hb_task.cancel()
            try:
                await self._hb_task
            except (asyncio.CancelledError, Exception):
                pass
            self._hb_task = None

        if not (self.acquired and self.http and self.sage_url and self.sage_key and self.lock_key):
            return False
        try:
            async with self.http.post(
                f"{self.sage_url}/api/lock/release",
                headers={"X-Sage-Key": self.sage_key, "Content-Type": "application/json"},
                json={"lock_key": self.lock_key, "owner_id": self.owner_id},
                timeout=self._timeout(10),
            ) as resp:
                self.acquired = False
                return resp.status < 300
        except Exception:
            self.acquired = False
            return False


def validate_mp4_artifact(
    mp4_path: str,
    *,
    expected_duration_sec: float = 0.0,
    duration_tolerance_ratio: float = 0.06,
    min_tolerance_sec: float = 15.0,
    probe_fn=None,
) -> dict:
    if not mp4_path or not os.path.exists(mp4_path):
        raise PipelineError(ErrorDiagnostic(
            stage="mp4_validate", provider="local_ffmpeg", http_status=None,
            category=ErrorCategory.VALIDATION_ERROR, retry_count=0, retryable=False,
            retry_delay_sec=0.0, request_id=new_request_id("mp4"),
            message="Output MP4 file does not exist.",
            recommendation="Check FFmpeg remux logs and source download."
        ))

    file_size = os.path.getsize(mp4_path)
    if file_size < 4096:
        raise PipelineError(ErrorDiagnostic(
            stage="mp4_validate", provider="local_ffmpeg", http_status=None,
            category=ErrorCategory.VALIDATION_ERROR, retry_count=0, retryable=True,
            retry_delay_sec=5.0, request_id=new_request_id("mp4"),
            message=f"Output MP4 is too small ({file_size} bytes) — likely truncated or invalid.",
            recommendation="Verify source download returned actual media segments."
        ))

    with open(mp4_path, "rb") as fh:
        head = fh.read(32)
    if b"ftyp" not in head[4:16]:
        raise PipelineError(ErrorDiagnostic(
            stage="mp4_validate", provider="local_ffmpeg", http_status=None,
            category=ErrorCategory.VALIDATION_ERROR, retry_count=0, retryable=True,
            retry_delay_sec=5.0, request_id=new_request_id("mp4"),
            message="Output file does not have a valid MP4 'ftyp' container header.",
            recommendation="Check whether source returned HTML/error payload instead of video."
        ))

    if probe_fn is not None:
        info = probe_fn(mp4_path)
    else:
        try:
            out = subprocess.check_output(
                [
                    "ffprobe", "-v", "error",
                    "-show_entries", "stream=codec_type,codec_name,width,height:format=duration,size",
                    "-of", "json", mp4_path,
                ],
                text=True,
                stderr=subprocess.PIPE,
            )
            info = json.loads(out)
        except Exception as exc:
            raise PipelineError(ErrorDiagnostic(
                stage="mp4_validate", provider="ffprobe", http_status=None,
                category=ErrorCategory.VALIDATION_ERROR, retry_count=0, retryable=True,
                retry_delay_sec=5.0, request_id=new_request_id("ffp"),
                message=f"FFprobe failed on built MP4: {exc}",
                recommendation="Do not upload corrupt MP4; inspect downloaded segments and remux step."
            ))

    streams = info.get("streams") or []
    v_streams = [s for s in streams if s.get("codec_type") == "video"]
    if not v_streams:
        raise PipelineError(ErrorDiagnostic(
            stage="mp4_validate", provider="ffprobe", http_status=None,
            category=ErrorCategory.VALIDATION_ERROR, retry_count=0, retryable=False,
            retry_delay_sec=0.0, request_id=new_request_id("ffp"),
            message="FFprobe found no valid video stream in built MP4.",
            recommendation="Verify source stream contains video tracks."
        ))

    raw_dur = (info.get("format") or {}).get("duration")
    try:
        duration_sec = float(raw_dur) if raw_dur is not None else 0.0
    except Exception:
        duration_sec = 0.0

    if not math.isfinite(duration_sec) or duration_sec <= 1.0:
        raise PipelineError(ErrorDiagnostic(
            stage="mp4_validate", provider="ffprobe", http_status=None,
            category=ErrorCategory.VALIDATION_ERROR, retry_count=0, retryable=True,
            retry_delay_sec=5.0, request_id=new_request_id("ffp"),
            message=f"Invalid MP4 duration reported by FFprobe: {duration_sec:.2f}s",
            recommendation="Re-download source and verify segments are not corrupted."
        ))

    if expected_duration_sec > 30.0:
        tol = max(min_tolerance_sec, expected_duration_sec * duration_tolerance_ratio)
        diff = abs(duration_sec - expected_duration_sec)
        if duration_sec < (expected_duration_sec - tol):
            raise PipelineError(ErrorDiagnostic(
                stage="mp4_validate", provider="ffprobe", http_status=None,
                category=ErrorCategory.INCOMPLETE_RESPONSE, retry_count=0, retryable=True,
                retry_delay_sec=5.0, request_id=new_request_id("ffp"),
                message=(
                    f"Truncated MP4 detected: actual duration {duration_sec:.1f}s < "
                    f"expected {expected_duration_sec:.1f}s (diff={diff:.1f}s, tol={tol:.1f}s)"
                ),
                recommendation="Missing segments or truncated source download — aborting upload to prevent corrupt backup."
            ))

    width = int(v_streams[0].get("width") or 0)
    height = int(v_streams[0].get("height") or 0)
    return {
        "file_size": file_size,
        "duration": int(round(duration_sec)),
        "duration_exact": duration_sec,
        "width": width,
        "height": height,
        "video_codec": str(v_streams[0].get("codec_name") or ""),
    }


async def verify_remote_backup(
    http: Any,
    *,
    sage_url: str,
    backup_id: str,
    mp4_path: str,
    expected_file_size: int,
    expected_chunks: int,
    retries: int = 3,
) -> dict:
    base = sage_url.rstrip("/")
    stream_url = f"{base}/v/{backup_id}.mp4"
    probe_url = f"{stream_url}?probe=1"
    provider = safe_host(base)

    def _timeout(sec: int):
        try:
            import aiohttp
            return aiohttp.ClientTimeout(total=sec)
        except Exception:
            return sec

    probe_data = None
    for attempt in range(retries):
        req_id = new_request_id("prb")
        try:
            async with http.get(probe_url, timeout=_timeout(30)) as resp:
                txt = await resp.text()
                data = json.loads(txt) if txt else {}
                if resp.status == 200 and data.get("ok") is True:
                    probe_data = data
                    break
                diag = classify_http_error(
                    stage="verify_probe", provider=provider, status=resp.status,
                    retry_count=attempt, headers=resp.headers, body_text=txt,
                    body_json=data if isinstance(data, dict) else None, request_id=req_id,
                )
                if not diag.retryable or attempt + 1 >= retries:
                    raise PipelineError(ErrorDiagnostic(
                        stage="verify_probe", provider=provider, http_status=resp.status,
                        category=ErrorCategory.VERIFICATION_FAILED, retry_count=attempt,
                        retryable=diag.retryable, retry_delay_sec=diag.retry_delay_sec,
                        request_id=req_id, message=f"Probe failed: {redact_secrets(txt, 220)}",
                        recommendation="Check Telegram Bot file_id accessibility and chunk metadata in D1."
                    ))
                await asyncio.sleep(diag.retry_delay_sec)
        except PipelineError:
            raise
        except Exception as exc:
            diag = classify_exception(stage="verify_probe", provider=provider, exc=exc, retry_count=attempt, request_id=req_id)
            if attempt + 1 >= retries:
                raise PipelineError(ErrorDiagnostic(
                    stage="verify_probe", provider=provider, http_status=None,
                    category=ErrorCategory.VERIFICATION_FAILED, retry_count=attempt,
                    retryable=True, retry_delay_sec=diag.retry_delay_sec,
                    request_id=req_id, message=f"Probe exception: {diag.message}",
                    recommendation="Retry verification once S.A.G.E Cloud delivery worker responds."
                ))
            await asyncio.sleep(diag.retry_delay_sec)

    assert probe_data is not None
    checks = {
        "fileSizeMatch": int(probe_data.get("fileSize") or 0) == expected_file_size,
        "sizeMatchesChunks": probe_data.get("sizeMatchesChunks") is True,
        "chunkCountMatch": int(probe_data.get("totalChunks") or 0) == expected_chunks,
        "contiguousChunks": probe_data.get("contiguousChunks") is True,
        "headValid": probe_data.get("headValid") is True,
        "tailCheckOk": probe_data.get("tailCheckOk") is True,
        "midCheckOk": probe_data.get("midCheckOk", True) is True,
    }
    failed_checks = [k for k, v in checks.items() if not v]
    if failed_checks:
        raise PipelineError(ErrorDiagnostic(
            stage="verify_probe", provider=provider, http_status=200,
            category=ErrorCategory.VERIFICATION_FAILED, retry_count=0, retryable=False,
            retry_delay_sec=0.0, request_id=new_request_id("prb"),
            message=f"Probe integrity checks failed: {', '.join(failed_checks)}",
            recommendation="Do not mark VERIFIED; inspect chunk metadata and re-upload missing/corrupt chunks."
        ))

    head_len = min(65536, expected_file_size)
    tail_len = min(4096, expected_file_size)
    tail_start = max(0, expected_file_size - tail_len)

    with open(mp4_path, "rb") as fh:
        local_head = fh.read(head_len)
        fh.seek(tail_start)
        local_tail = fh.read(tail_len)

    async def _verify_range(label: str, start: int, end: int, expected_bytes: bytes) -> dict:
        exp_len = end - start + 1
        exp_sha = hashlib.sha256(expected_bytes).hexdigest()
        for attempt in range(retries):
            req_id = new_request_id("rng")
            try:
                async with http.get(
                    stream_url,
                    headers={"Range": f"bytes={start}-{end}"},
                    timeout=_timeout(30),
                ) as resp:
                    raw = await resp.read()
                    if resp.status not in (200, 206):
                        diag = classify_http_error(
                            stage=f"verify_range_{label}", provider=provider, status=resp.status,
                            retry_count=attempt, headers=resp.headers, body_text=raw[:200].decode("utf-8", errors="ignore"),
                            request_id=req_id,
                        )
                        if not diag.retryable or attempt + 1 >= retries:
                            raise PipelineError(ErrorDiagnostic(
                                stage=f"verify_range_{label}", provider=provider, http_status=resp.status,
                                category=ErrorCategory.VERIFICATION_FAILED, retry_count=attempt,
                                retryable=diag.retryable, retry_delay_sec=diag.retry_delay_sec,
                                request_id=req_id, message=f"Range {label} returned HTTP {resp.status}",
                                recommendation="Check /v/[id].js Telegram delivery logs."
                            ))
                        await asyncio.sleep(diag.retry_delay_sec)
                        continue
                    if len(raw) != exp_len:
                        raise PipelineError(ErrorDiagnostic(
                            stage=f"verify_range_{label}", provider=provider, http_status=resp.status,
                            category=ErrorCategory.VERIFICATION_FAILED, retry_count=attempt,
                            retryable=True, retry_delay_sec=2.0, request_id=req_id,
                            message=f"Range {label} length mismatch: got {len(raw)}, expected {exp_len}",
                            recommendation="Truncated stream response detected during verification."
                        ))
                    got_sha = hashlib.sha256(raw).hexdigest()
                    if got_sha != exp_sha:
                        raise PipelineError(ErrorDiagnostic(
                            stage=f"verify_range_{label}", provider=provider, http_status=resp.status,
                            category=ErrorCategory.VERIFICATION_FAILED, retry_count=attempt,
                            retryable=False, retry_delay_sec=0.0, request_id=req_id,
                            message=f"Range {label} SHA-256 mismatch: remote {got_sha[:12]} != local {exp_sha[:12]}",
                            recommendation="Uploaded chunk bytes do not match local MP4 — re-upload required."
                        ))
                    return {"ok": True, "bytes": len(raw), "sha256": got_sha[:16], "status": resp.status}
            except PipelineError as pe:
                if not pe.diag.retryable or attempt + 1 >= retries:
                    raise
                await asyncio.sleep(pe.diag.retry_delay_sec)
            except Exception as exc:
                diag = classify_exception(stage=f"verify_range_{label}", provider=provider, exc=exc, retry_count=attempt, request_id=req_id)
                if attempt + 1 >= retries:
                    raise PipelineError(ErrorDiagnostic(
                        stage=f"verify_range_{label}", provider=provider, http_status=None,
                        category=ErrorCategory.VERIFICATION_FAILED, retry_count=attempt,
                        retryable=True, retry_delay_sec=diag.retry_delay_sec,
                        request_id=req_id, message=diag.message,
                        recommendation="Retry range verification."
                    ))
                await asyncio.sleep(diag.retry_delay_sec)
        raise RuntimeError(f"Range verification {label} exhausted retries")

    head_res = await _verify_range("head", 0, head_len - 1, local_head)
    tail_res = await _verify_range("tail", tail_start, expected_file_size - 1, local_tail)

    return {
        "probe": probe_data,
        "range_checks": {"ok": True, "head": head_res, "tail": tail_res},
    }


@dataclass
class LectureReport:
    title: str
    ext_id_masked: str
    job_id: str = ""
    backup_id: str = ""
    source_type: str = "unknown"
    download_status: str = "pending"
    downloaded_bytes: int = 0
    expected_bytes: int = 0
    sha256: str = ""
    segments_ok: int = 0
    segments_total: int = 0
    chunks_ok: int = 0
    chunks_total: int = 0
    chunks_reused: int = 0
    full_tg_status: str = "skipped"
    full_msg_id: int | None = None
    d1_status: str = "pending"
    verification_status: str = "pending"
    state: str = BackupState.QUEUED.value
    backup_url: str = ""
    failure_category: str = ""
    failure_detail: str = ""
    recovery_recommendation: str = ""
    elapsed_sec: int = 0

    def to_safe_dict(self) -> dict:
        return {
            "title": self.title,
            "ext_id": self.ext_id_masked,
            "job_id": self.job_id,
            "backup_id": self.backup_id,
            "source_type": self.source_type,
            "download_status": self.download_status,
            "downloaded_bytes": self.downloaded_bytes,
            "expected_bytes": self.expected_bytes,
            "sha256": self.sha256[:16] if self.sha256 else "",
            "segments": f"{self.segments_ok}/{self.segments_total}" if self.segments_total else "n/a",
            "chunks": f"{self.chunks_ok}/{self.chunks_total} (reused={self.chunks_reused})" if self.chunks_total else "n/a",
            "full_tg_status": self.full_tg_status,
            "full_msg_id": self.full_msg_id,
            "d1_status": self.d1_status,
            "verification_status": self.verification_status,
            "state": self.state,
            "backup_url": redact_secrets(self.backup_url, 160),
            "failure_category": self.failure_category,
            "failure_detail": redact_secrets(self.failure_detail, 260),
            "recovery_recommendation": self.recovery_recommendation,
            "elapsed_sec": self.elapsed_sec,
        }

    def format_markdown(self) -> str:
        lines = [
            f"### Lecture Backup Report: {self.title}",
            f"- **External ID:** `{self.ext_id_masked}` | **Job:** `{self.job_id}` | **State:** `{self.state}`",
            f"- **Source Type:** `{self.source_type}` | **Download:** `{self.download_status}` ({self.downloaded_bytes} / {self.expected_bytes or self.downloaded_bytes} bytes)",
            f"- **SHA-256:** `{self.sha256[:16] or '—'}` | **Segments:** `{self.segments_ok}/{self.segments_total or 0}`",
            f"- **Telegram Chunks:** `{self.chunks_ok}/{self.chunks_total}` (reused `{self.chunks_reused}`) | **Full TG Video:** `{self.full_tg_status}`" + (f" (`#{self.full_msg_id}`)" if self.full_msg_id else ""),
            f"- **D1 Registration:** `{self.d1_status}` | **Verification:** `{self.verification_status}` | **Elapsed:** `{self.elapsed_sec}s`",
        ]
        if self.backup_url:
            lines.append(f"- **Backup URL:** `{redact_secrets(self.backup_url, 160)}`")
        if self.failure_category:
            lines.append(f"- **Failure Category:** `{self.failure_category}` — {redact_secrets(self.failure_detail, 240)}")
            if self.recovery_recommendation:
                lines.append(f"- **Recovery Recommendation:** {self.recovery_recommendation}")
        return "\n".join(lines)
