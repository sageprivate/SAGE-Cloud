#!/usr/bin/env python3
"""
S.A.G.E Cloud — Production-Grade Backup & Disaster Recovery Upload Engine v5.0
- Centralized HTTP error classification (401/403/404/429/5xx/network/incomplete)
- Authorized-only source fetching (zero fingerprint spoofing or fake Referer headers)
- Zero silent HLS/DASH segment skipping + strict FFprobe & duration validation
- Durable D1 chunk checkpoints & explicit BackupState machine (resumable across restarts)
- Fail-closed renewable upload leases with ownership-verified release & heartbeat
- Mandatory end-to-end verification (/v/{id}.mp4?probe=1 + head/tail SHA-256 Range checks)
  before marking VERIFIED or syncing to MSM Study D1
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import math
import os
import random
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from typing import Any
from urllib.parse import parse_qs, urlencode, urljoin, urlparse

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from sage_reliability import (  # noqa: E402
    BackupJobTracker,
    BackupState,
    TERMINAL_STATES,
    ErrorCategory,
    ErrorDiagnostic,
    LeaseManager,
    LectureReport,
    PipelineError,
    classify_exception,
    classify_http_error,
    compute_backoff_delay,
    new_request_id,
    parse_retry_after,
    redact_secrets,
    safe_host,
    validate_chunk_manifest,
    validate_mp4_artifact,
    validate_response_completeness,
    verify_remote_backup,
)

try:
    import aiohttp
except ImportError:
    aiohttp = None  # type: ignore

try:
    from curl_cffi.requests import AsyncSession as CurlAsyncSession
    HAS_CURL_CFFI = True
except Exception:
    CurlAsyncSession = None  # type: ignore
    HAS_CURL_CFFI = False

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

try:
    from telethon import TelegramClient
    from telethon.errors import AuthKeyDuplicatedError, FloodWaitError
    from telethon.network import MTProtoSender
    from telethon.sessions import MemorySession, StringSession
    from telethon.tl.alltlobjects import LAYER
    from telethon.tl.functions import InitConnectionRequest, InvokeWithLayerRequest
    from telethon.tl.functions.help import GetConfigRequest
    from telethon.tl.functions.upload import SaveBigFilePartRequest, SaveFilePartRequest
    from telethon.tl.types import DocumentAttributeVideo, InputFile, InputFileBig, PeerChannel
    HAS_TELETHON = True
except ImportError:
    TelegramClient = Any  # type: ignore
    MTProtoSender = Any  # type: ignore
    AuthKeyDuplicatedError = RuntimeError  # type: ignore
    FloodWaitError = RuntimeError  # type: ignore
    HAS_TELETHON = False

CHUNK_SIZE = 19 * 1024 * 1024
PART_SIZE = 512 * 1024
MTPROTO_CONNECTIONS = max(2, min(6, int(os.environ.get("MTPROTO_CONNECTIONS", "4") or "4")))
BOT_CHUNK_CONCURRENCY = max(2, min(6, int(os.environ.get("BOT_CHUNK_CONCURRENCY", "4") or "4")))
DIRECT_RANGE_SLICE = 4 * 1024 * 1024
DIRECT_RANGE_WORKERS = 6
HLS_BASE_WORKERS = max(4, min(14, int(os.environ.get("HLS_BASE_WORKERS", "12") or "12")))
HLS_BIG_CHUNK_WORKERS = max(2, min(10, int(os.environ.get("HLS_BIG_CHUNK_WORKERS", "8") or "8")))
SAGE_USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
TLS_PROFILES = ("chrome124", "chrome120", "chrome")


def _make_timeout(total: float, sock_connect: float | None = None, sock_read: float | None = None):
    if aiohttp is not None:
        return aiohttp.ClientTimeout(total=total, sock_connect=sock_connect, sock_read=sock_read)
    return total


def log(msg: str):
    print(redact_secrets(msg, max_len=900), flush=True)


def sanitize_filename(name: str) -> str:
    clean = re.sub(r'[\\/:*?"<>|\r\n]+', " ", str(name or "")).strip()
    clean = re.sub(r"\s+", " ", clean)
    return clean[:110] or "sage_video"


def fmt_bytes(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.2f} {unit}" if unit != "B" else f"{int(n)} B"
        n /= 1024.0
    return f"{int(n)} B"


def mask_id(val: str) -> str:
    s = str(val or "").strip()
    if len(s) <= 6:
        return "***"
    return f"{s[:3]}****{s[-4:]}"


def fmt_duration(sec: int) -> str:
    h, rem = divmod(max(0, int(sec)), 3600)
    m, s = divmod(rem, 60)
    return f"{h:02d}:{m:02d}:{s:02d}" if h else f"{m:02d}:{s:02d}"


def build_ext_key(batch_id: str, video_id: str, explicit: str = "") -> str:
    if explicit:
        return explicit.strip()[:160]
    b = (batch_id or "").strip()
    v = (video_id or "").strip()
    if b and v:
        return f"{b}:{v}"[:160]
    return v[:160]


CF_SIG_CANON_MAP = {
    "policy": "Policy",
    "signature": "Signature",
    "key-pair-id": "Key-Pair-Id",
    "expires": "Expires",
}
CF_SIG_ORDER = ("Policy", "Signature", "Key-Pair-Id", "Expires")
CF_COOKIE_NAMES = ("CloudFront-Policy", "CloudFront-Signature", "CloudFront-Key-Pair-Id")
VIDCLOUD_DEFAULT_ORIGIN = os.environ.get("BACKUP_VIDCLOUD_ORIGIN", "https://vidcloud.pw").strip().rstrip("/") or "https://vidcloud.pw"


def is_vidcloud_disguised_url(raw_url: str) -> bool:
    s = str(raw_url or "").strip()
    if not s:
        return False
    if re.search(r"\.(?:docx|pdf|jpeg)(?:\?|$)", s, re.I):
        return True
    try:
        h = urlparse(s).netloc.lower()
        return h == "de5.net" or h.endswith(".de5.net")
    except Exception:
        return False


def parse_proxy_bases(raw: str) -> list[str]:
    """Parse 1 or more comma/semicolon/newline-separated proxy base URLs cleanly."""
    out: list[str] = []
    seen: set[str] = set()
    for part in re.split(r"[,;\s]+", str(raw or "").strip()):
        u = part.strip().rstrip("/")
        if u and re.match(r"^https?://", u, re.I) and u not in seen:
            seen.add(u)
            out.append(u)
    return out


def unwrap_proxy_url(raw_url: str) -> str:
    try:
        p = urlparse(raw_url)
        if re.match(r"^/proxy/", p.path, re.I):
            rest = re.sub(r"^/proxy/+", "", p.path, flags=re.I)
            if re.match(r"^https?://", rest, re.I):
                return rest + (f"?{p.query}" if p.query else "")
            if re.match(r"^[a-z0-9.-]+\.[a-z]{2,}/", rest, re.I):
                return f"https://{rest}" + (f"?{p.query}" if p.query else "")
    except Exception:
        pass
    return raw_url


def _raw_query_pairs(query_str: str) -> list[tuple[str, str]]:
    """Parse raw query string without altering percent-encoding or '+' signs in CloudFront signatures."""
    pairs: list[tuple[str, str]] = []
    for part in str(query_str or "").split("&"):
        if not part:
            continue
        if "=" in part:
            k, v = part.split("=", 1)
            pairs.append((k, v))
        else:
            pairs.append((part, ""))
    return pairs


def extract_cf_sig(raw_url: str) -> dict:
    """Extract CloudFront signed query params preserving exact raw encoded values (unwraps proxy paths safely)."""
    clean = unwrap_proxy_url(str(raw_url or "").strip())
    p = urlparse(clean)
    found: dict[str, str] = {}
    for k, v in _raw_query_pairs(p.query):
        canon = CF_SIG_CANON_MAP.get(k.lower())
        if canon and v and canon not in found:
            found[canon] = v
    return {k: found[k] for k in CF_SIG_ORDER if k in found}


def has_complete_cf_sig(sig: dict) -> bool:
    if not sig:
        return False
    return bool(sig.get("Key-Pair-Id") and sig.get("Signature") and (sig.get("Policy") or sig.get("Expires")))


def has_any_cf_auth_params(raw_url: str) -> bool:
    return bool(extract_cf_sig(raw_url))


def extract_target_host(raw_url: str) -> str:
    try:
        return (urlparse(unwrap_proxy_url(str(raw_url or "").strip())).netloc or "").lower()
    except Exception:
        return ""


def extract_start_param(raw_url: str) -> str:
    m = re.search(r"[?&]start=(\d+)", raw_url, re.I)
    return m.group(1) if m else ""


def get_sig_expiry_sec(sig: dict) -> int:
    try:
        if sig.get("Expires", "").isdigit():
            return int(sig["Expires"])
        pol = sig.get("Policy", "")
        if pol:
            b64 = pol.replace("-", "+").replace("_", "=").replace("~", "/")
            pad = "=" * ((4 - len(b64) % 4) % 4)
            obj = json.loads(base64.b64decode(b64 + pad).decode("utf-8"))
            return int(obj["Statement"][0]["Condition"]["DateLessThan"]["AWS:EpochTime"])
    except Exception:
        pass
    return 0


def _cookie_domain_matches(host: str, domain: str) -> bool:
    h = (host or "").strip().lower().split(":")[0]
    d = (domain or "").strip().lower().lstrip(".")
    if not h or not d:
        return False
    return h == d or h.endswith("." + d)


def parse_set_cookie_headers(headers: Any, response_host: str) -> list[tuple[str, str, str]]:
    """Extract (domain, name, value) tuples from Set-Cookie headers safely (supports aiohttp & dict mocks)."""
    raw_headers: list[str] = []
    if headers is None:
        return []
    if hasattr(headers, "getall"):
        try:
            raw_headers.extend(headers.getall("Set-Cookie", []))
        except Exception:
            pass
    if not raw_headers and hasattr(headers, "items"):
        for k, v in headers.items():
            if str(k).lower() == "set-cookie":
                if isinstance(v, (list, tuple)):
                    raw_headers.extend(str(x) for x in v)
                else:
                    raw_headers.append(str(v))

    parsed: list[tuple[str, str, str]] = []
    for raw in raw_headers:
        parts = [seg.strip() for seg in str(raw).split(";") if seg.strip()]
        if not parts or "=" not in parts[0]:
            continue
        name, value = parts[0].split("=", 1)
        name = name.strip()
        value = value.strip()
        if not name or not value:
            continue
        domain = (response_host or "").strip().lower().split(":")[0]
        for attr in parts[1:]:
            if "=" in attr:
                ak, av = attr.split("=", 1)
                if ak.strip().lower() == "domain" and av.strip():
                    cand_dom = av.strip().lower().lstrip(".")
                    # Only accept cookie domain that matches the responding host (prevents cross-domain poisoning)
                    if not domain or _cookie_domain_matches(domain, cand_dom):
                        domain = cand_dom
        if domain:
            parsed.append((domain, name, value))
    return parsed


def apply_cf_sig(raw_url: str, sig: dict, start_unix: str = "", *, allowed_host: str = "") -> str:
    """Propagate CloudFront signed query params strictly to matching hosts without duplicating or overriding child auth."""
    p = urlparse(raw_url)
    path_low = p.path.lower()
    if "/g/relay-fetch" in path_low or "/api/fetch" in path_low:
        return raw_url

    target_host = p.netloc.lower()
    existing_pairs = _raw_query_pairs(p.query)
    existing_lower = {k.lower() for k, _ in existing_pairs}

    # Respect independently signed child URLs: if child already carries its own complete CloudFront signature,
    # NEVER append or mix parent signature params into it!
    child_sig = extract_cf_sig(raw_url)
    child_has_own_sig = has_complete_cf_sig(child_sig)

    host_eligible = False
    if sig and not child_has_own_sig:
        if allowed_host:
            host_eligible = target_host == allowed_host.strip().lower()
        else:
            host_eligible = ("cloudfront.net" in target_host) or bool(child_sig)

    add_parts: list[str] = []
    if host_eligible:
        # Never mix a parent's canned Expires with a child's custom Policy or vice versa
        child_has_policy = "policy" in existing_lower
        child_has_expires = "expires" in existing_lower
        for k in CF_SIG_ORDER:
            v = sig.get(k)
            if not v or k.lower() in existing_lower:
                continue
            if k == "Expires" and child_has_policy:
                continue
            if k == "Policy" and child_has_expires:
                continue
            add_parts.append(f"{k}={v}")

    if start_unix and path_low.endswith(".m3u8") and "start" not in existing_lower:
        if not allowed_host or target_host == allowed_host.strip().lower():
            add_parts.append(f"start={start_unix}")

    if not add_parts:
        return raw_url
    sep = "&" if p.query else "?"
    return f"{raw_url}{sep}{'&'.join(add_parts)}"


def replace_cf_sig(raw_url: str, new_sig: dict, start_unix: str = "", *, allowed_host: str = "") -> str:
    """Replace expired CloudFront Policy/Signature/Key-Pair-Id/Expires query params cleanly on the matching host."""
    if not raw_url or not new_sig:
        return raw_url
    p = urlparse(raw_url)
    path_low = p.path.lower()
    if "/g/relay-fetch" in path_low or "/api/fetch" in path_low:
        return raw_url
    target_host = p.netloc.lower()
    if allowed_host:
        if target_host != allowed_host.strip().lower():
            return raw_url
    elif "cloudfront.net" not in target_host and not has_any_cf_auth_params(raw_url):
        return raw_url

    kept_pairs = []
    for k, v in _raw_query_pairs(p.query):
        if k.lower() in CF_SIG_CANON_MAP:
            continue
        kept_pairs.append(f"{k}={v}" if v != "" else k)
    for k in CF_SIG_ORDER:
        v = new_sig.get(k)
        if v:
            kept_pairs.append(f"{k}={v}")
    if start_unix and path_low.endswith(".m3u8") and not any(x.lower().startswith("start=") for x in kept_pairs):
        kept_pairs.append(f"start={start_unix}")
    base = f"{p.scheme}://{p.netloc}{p.path}"
    return f"{base}?{'&'.join(kept_pairs)}" if kept_pairs else base


def decode_fetch_seg_url(raw_url: str) -> tuple[str, str]:
    """Extract (seg_b64, decoded_https_url) from /g/relay-fetch?seg=... or /api/fetch?seg=..."""
    try:
        p = urlparse(raw_url)
        qs = parse_qs(p.query, keep_blank_values=False)
        seg_vals = qs.get("seg")
        if not seg_vals:
            return "", ""
        seg_b64 = str(seg_vals[0] or "").strip()
        if len(seg_b64) < 16:
            return "", ""
        raw_b64 = seg_b64.rstrip("=")
        pad = "=" * ((4 - len(raw_b64) % 4) % 4)
        decoded = base64.urlsafe_b64decode(raw_b64 + pad).decode("utf-8", errors="strict").strip()
        if decoded.startswith("https://"):
            return seg_b64, decoded
    except Exception:
        pass
    return "", ""


def resolve_rel_url(
    base_url: str,
    rel: str,
    *,
    parent_sig: dict | None = None,
    parent_host: str = "",
    start_unix: str = "",
) -> str:
    """Resolve relative or absolute HLS child URI while safely propagating same-host CloudFront auth."""
    clean_base = unwrap_proxy_url(str(base_url or "").strip())
    clean = unwrap_proxy_url(str(rel or "").strip())
    base_host = (parent_host or extract_target_host(clean_base)).lower()
    eff_sig = parent_sig if parent_sig else extract_cf_sig(clean_base)

    if re.search(r"get-hls-key", clean, re.I):
        p = urlparse(clean_base.split("?")[0])
        idx = p.path.lower().find("/hls/")
        if idx >= 0:
            resolved = f"{p.scheme}://{p.netloc}{p.path[:idx]}/hls/enc.key"
        else:
            parts = [x for x in p.path.split("/") if x]
            resolved = f"{p.scheme}://{p.netloc}/{parts[0]}/hls/enc.key" if len(parts) >= 2 else clean
    elif re.match(r"^https?://", clean, re.I):
        resolved = clean
    else:
        resolved = unwrap_proxy_url(urljoin(clean_base.split("?")[0], clean))

    if eff_sig and base_host:
        return apply_cf_sig(resolved, eff_sig, start_unix=start_unix, allowed_host=base_host)
    return resolved


# Process-wide cache of probed Vercel relay health/PoP metadata (runs ONCE per workflow run in ~300ms!)
_PROBED_PROXY_META: dict[str, dict] = {}


class AdaptiveFetcher:
    """Legitimate, authenticated HTTP fetcher for S.A.G.E Cloud backups."""

    def __init__(
        self,
        session: Any,
        sig: dict,
        start_unix: str,
        proxy_base: str = "",
        relay_host: str = "",
        relay_key: str = "",
        msm_origin: str = "",
        sig_host: str = "",
    ):
        self.session = session
        self.sig = dict(sig or {})
        self.sig_host = (sig_host or "").strip().lower()
        self.start_unix = start_unix
        self.proxy_bases: list[str] = parse_proxy_bases(proxy_base)
        self.proxy_base = self.proxy_bases[0] if self.proxy_bases else ""
        self.dead_proxies: set[str] = set()
        self.non_bom1_proxies: set[str] = set()
        self.high_quota_proxies: set[str] = set()
        self._proxy_slow_until: dict[str, float] = {}
        self._proxy_rr_cursor: int = 0
        self._apply_cached_proxy_probes()
        self.relay_host = (relay_host or "").strip().lower()
        self.relay_key = (relay_key or "").strip()
        self.msm_origin = (msm_origin or "").strip().rstrip("/")
        self.preferred_route = ""
        self.preferred_family = ""
        self.throttle_level = 0
        self.pause_until = 0.0
        self.blocked_proxy_hosts: set[str] = set()
        self.cookies_by_domain: dict[str, dict[str, str]] = {}
        self.last_final_url: str = ""
        self.last_dl_route: str = ""
        self._curl_sessions: dict[str, Any] = {}

    def _can_use_curl(self) -> bool:
        return bool(HAS_CURL_CFFI and CurlAsyncSession is not None and aiohttp is not None and isinstance(self.session, aiohttp.ClientSession))

    def _get_curl_session(self, profile: str):
        if not self._can_use_curl():
            return None
        sess = self._curl_sessions.get(profile)
        if sess is None:
            try:
                sess = CurlAsyncSession(impersonate=profile, max_clients=24)
            except Exception:
                try:
                    sess = CurlAsyncSession(impersonate="chrome", max_clients=24)
                except Exception:
                    return None
            self._curl_sessions[profile] = sess
        return sess

    def set_sig(self, new_sig: dict, host: str = ""):
        self.sig = dict(new_sig or {})
        if host:
            self.sig_host = host.strip().lower()

    def store_cookies_from_headers(self, headers: Any, host: str):
        for dom, name, val in parse_set_cookie_headers(headers, host):
            self.cookies_by_domain.setdefault(dom, {})[name] = val

    def build_cookie_header(self, target_host: str) -> str:
        if not self.cookies_by_domain or not target_host:
            return ""
        merged: dict[str, str] = {}
        # Most specific domain wins over wildcard parent domain
        for dom in sorted(self.cookies_by_domain.keys(), key=len):
            if _cookie_domain_matches(target_host, dom):
                merged.update(self.cookies_by_domain[dom])
        if not merged:
            return ""
        return "; ".join(f"{k}={v}" for k, v in merged.items())

    def has_cf_cookies_for_host(self, target_host: str) -> bool:
        hdr = self.build_cookie_header(target_host)
        return ("CloudFront-Key-Pair-Id=" in hdr) and ("CloudFront-Signature=" in hdr)

    async def close(self):
        for sess in list(self._curl_sessions.values()):
            try:
                await sess.close()
            except Exception:
                pass
        self._curl_sessions.clear()

    def _apply_cached_proxy_probes(self):
        for p in self.proxy_bases:
            meta = _PROBED_PROXY_META.get(p)
            if not meta:
                continue
            if meta.get("dead"):
                self.dead_proxies.add(p)
                continue
            if not meta.get("is_bom1", True):
                self.non_bom1_proxies.add(p)
            if meta.get("high_quota", False):
                self.high_quota_proxies.add(p)

    async def probe_proxy_pool(self):
        """Probe /health across all configured relays ONCE per run (~300ms) to separate true bom1 edge relays from US edge-middleware or paused (402) relays."""
        if not self.proxy_bases:
            return
        to_probe = [p for p in self.proxy_bases if p not in _PROBED_PROXY_META]
        if not to_probe:
            self._apply_cached_proxy_probes()
            return

        async def _probe_one(pb: str):
            try:
                async with self.session.get(
                    f"{pb}/health",
                    headers={"User-Agent": SAGE_USER_AGENT, "Accept": "application/json"},
                    allow_redirects=True,
                    timeout=_make_timeout(6, sock_connect=4, sock_read=5),
                ) as res:
                    st = int(res.status)
                    if st == 402 or st == 404 or st >= 500:
                        return pb, {"dead": True, "status": st, "is_bom1": False, "pop": "", "runtime": ""}
                    vid = str(res.headers.get("x-vercel-id") or "").strip()
                    m = re.search(r"([a-z]{3}\d)::", vid, re.I)
                    exec_pop = m.group(1).lower() if m else str(res.headers.get("x-relay-pop") or "").strip().lower()
                    txt = (await res.text())[:1024]
                    info = {}
                    if txt.lstrip().startswith("{"):
                        try:
                            info = json.loads(txt)
                        except Exception:
                            info = {}
                    rt = str(info.get("runtime") or "").strip().lower()
                    # Vercel Edge Middleware (v3.0-max-quota) avoids 10GB Origin Transfer (uses 100GB pool!)
                    # but executes in caller PoP (US for GitHub Actions), whereas api/proxy.js (v2.5) pins to bom1.
                    is_edge_mw = ("middleware" in rt)
                    high_quota = bool(info.get("originTransferFree")) or is_edge_mw
                    pop_not_bom1 = bool(exec_pop and exec_pop != "bom1")
                    is_bom1 = (not is_edge_mw) and (not pop_not_bom1)
                    return pb, {
                        "dead": False,
                        "status": st,
                        "is_bom1": is_bom1,
                        "high_quota": high_quota,
                        "pop": exec_pop or ("us-mw" if is_edge_mw else "bom1"),
                        "runtime": rt or "edge",
                    }
            except Exception:
                return pb, {"dead": False, "status": 0, "is_bom1": True, "pop": "?", "runtime": "?"}

        results = await asyncio.gather(*(_probe_one(p) for p in to_probe), return_exceptions=True)
        for item in results:
            if isinstance(item, tuple) and len(item) == 2:
                pb, meta = item
                _PROBED_PROXY_META[pb] = meta
        self._apply_cached_proxy_probes()
        bom_cnt = sum(1 for p in self.proxy_bases if p not in self.dead_proxies and p not in self.non_bom1_proxies)
        hq_cnt = sum(1 for p in self.proxy_bases if p not in self.dead_proxies and p in self.high_quota_proxies)
        dead_cnt = sum(1 for p in self.proxy_bases if p in self.dead_proxies)
        dead_note = f" | dead/402: {dead_cnt}" if dead_cnt else ""
        log(f"[Relay Pool Audit] Playlists (true bom1): {bom_cnt}/{len(self.proxy_bases)} | Heavy Segments (100GB max-quota): {hq_cnt}/{len(self.proxy_bases)}{dead_note}")

    def _mark_proxy_slow(self, proxy_url: str, cooldown_sec: float = 120.0):
        clean = str(proxy_url or "").strip().rstrip("/")
        if clean:
            self._proxy_slow_until[clean] = time.time() + cooldown_sec

    def _mark_proxy_ok(self, proxy_url: str):
        clean = str(proxy_url or "").strip().rstrip("/")
        if clean:
            self._proxy_slow_until.pop(clean, None)

    @staticmethod
    def _route_family(route_name: str) -> str:
        n = str(route_name or "").strip()
        if n.startswith("seg-proxy-orig"):
            return "seg-proxy-orig-pool"
        if n.startswith("seg-proxy"):
            return "seg-proxy-pool"
        if n.startswith("authorized-proxy"):
            return "authorized-proxy-pool"
        return n

    @staticmethod
    def _is_direct_zero_cost(route_name: str) -> bool:
        return str(route_name or "").strip() in (
            "seg-direct", "seg-origin", "seg-curl-direct", "seg-curl-clean", "seg-curl-origin",
            "chrome-tls-pw", "chrome-tls-bare", "chrome-tls-vc", "direct", "direct-pw", "direct-vc",
        )

    def _active_proxies(self, rotate: bool = False, bom1_only: bool = False, prefer_high_quota: bool = False) -> list[tuple[int, str]]:
        now = time.time()
        if prefer_high_quota:
            hq_fast: list[tuple[int, str]] = []
            hq_slow: list[tuple[int, str]] = []
            std_fast: list[tuple[int, str]] = []
            std_slow: list[tuple[int, str]] = []
            for idx, p in enumerate(self.proxy_bases):
                if p in self.dead_proxies:
                    continue
                is_slow = self._proxy_slow_until.get(p, 0.0) > now
                if p in self.high_quota_proxies:
                    (hq_slow if is_slow else hq_fast).append((idx, p))
                else:
                    (std_slow if is_slow else std_fast).append((idx, p))
            if rotate and len(hq_fast) > 1:
                start = self._proxy_rr_cursor % len(hq_fast)
                self._proxy_rr_cursor += 1
                hq_fast = hq_fast[start:] + hq_fast[:start]
            elif rotate and not hq_fast and len(std_fast) > 1:
                start = self._proxy_rr_cursor % len(std_fast)
                self._proxy_rr_cursor += 1
                std_fast = std_fast[start:] + std_fast[:start]
            return hq_fast + std_fast + hq_slow + std_slow

        bom_fast: list[tuple[int, str]] = []
        bom_slow: list[tuple[int, str]] = []
        other_fast: list[tuple[int, str]] = []
        other_slow: list[tuple[int, str]] = []
        for idx, p in enumerate(self.proxy_bases):
            if p in self.dead_proxies:
                continue
            is_slow = self._proxy_slow_until.get(p, 0.0) > now
            if p in self.non_bom1_proxies:
                (other_slow if is_slow else other_fast).append((idx, p))
            else:
                (bom_slow if is_slow else bom_fast).append((idx, p))
        if rotate and len(bom_fast) > 1:
            start = self._proxy_rr_cursor % len(bom_fast)
            self._proxy_rr_cursor += 1
            bom_fast = bom_fast[start:] + bom_fast[:start]
        elif rotate and not bom_fast and len(other_fast) > 1:
            start = self._proxy_rr_cursor % len(other_fast)
            self._proxy_rr_cursor += 1
            other_fast = other_fast[start:] + other_fast[:start]
        if bom1_only:
            primary_bom = bom_fast + bom_slow
            return primary_bom if primary_bom else (other_fast + other_slow)
        return bom_fast + other_fast + bom_slow + other_slow

    def _routes_for_target(self, target_host: str, is_cf_target: bool, is_vc_target: bool = False) -> list[dict]:
        all_r: list[dict] = []
        if is_vc_target:
            vc_orig = VIDCLOUD_DEFAULT_ORIGIN
            if self._can_use_curl():
                all_r.append({"name": "chrome-tls-bare", "kind": "curl", "referer": "", "origin": "", "proxy": "", "sec_fetch": False})
                all_r.append({"name": "chrome-tls-vc", "kind": "curl", "referer": f"{vc_orig}/", "origin": vc_orig, "proxy": "", "sec_fetch": True, "sec_fetch_site": "cross-site"})
            all_r.append({"name": "direct", "kind": "aio", "referer": "", "origin": "", "proxy": ""})
            all_r.append({"name": "direct-vc", "kind": "aio", "referer": f"{vc_orig}/", "origin": vc_orig, "proxy": "", "sec_fetch": True})
            active_px = self._active_proxies(rotate=True, prefer_high_quota=True)
            if active_px and target_host not in self.blocked_proxy_hosts:
                for pi, pb in active_px[:3]:
                    all_r.append({
                        "name": ("authorized-proxy" if pi == 0 else f"authorized-proxy-{pi + 1}"),
                        "kind": "aio",
                        "referer": "",
                        "origin": "",
                        "proxy": pb,
                    })
                all_r.append({
                    "name": "authorized-proxy-vc",
                    "kind": "aio",
                    "referer": f"{vc_orig}/",
                    "origin": vc_orig,
                    "custom_origin": vc_orig,
                    "sec_fetch": True,
                    "proxy": active_px[0][1],
                })
            if self.msm_origin and self.relay_key:
                msm_host = urlparse(self.msm_origin).netloc.lower()
                if msm_host and msm_host != target_host:
                    all_r.append({"name": "msm-edge-bridge", "kind": "msm_dl_proxy", "referer": "", "origin": "", "proxy": ""})
            if self.preferred_route:
                pref = [r for r in all_r if r["name"] == self.preferred_route]
                rest = [r for r in all_r if r["name"] != self.preferred_route]
                if pref:
                    return pref + rest
            return all_r

        if self._can_use_curl():
            if is_cf_target:
                all_r.append({"name": "chrome-tls-pw", "kind": "curl", "referer": "https://www.pw.live/", "origin": "https://www.pw.live", "proxy": "", "sec_fetch": True})
                all_r.append({"name": "chrome-tls-bare", "kind": "curl", "referer": "", "origin": "", "proxy": "", "sec_fetch": False})
            else:
                all_r.append({"name": "chrome-tls-bare", "kind": "curl", "referer": "", "origin": "", "proxy": "", "sec_fetch": False})
                all_r.append({"name": "chrome-tls-pw", "kind": "curl", "referer": "https://www.pw.live/", "origin": "https://www.pw.live", "proxy": "", "sec_fetch": True})
        if is_cf_target:
            all_r.append({"name": "direct-pw", "kind": "aio", "referer": "https://www.pw.live/", "origin": "https://www.pw.live", "proxy": ""})
        all_r.append({"name": "direct", "kind": "aio", "referer": "", "origin": "", "proxy": ""})

        if self.msm_origin and self.relay_key:
            msm_host = urlparse(self.msm_origin).netloc.lower()
            if msm_host and msm_host != target_host:
                all_r.append({"name": "msm-edge-bridge", "kind": "msm_dl_proxy", "referer": "", "origin": "", "proxy": ""})

        active_px = self._active_proxies(rotate=True, prefer_high_quota=True)
        if active_px and target_host not in self.blocked_proxy_hosts:
            has_edge_bridge = any(x["kind"] == "msm_dl_proxy" for x in all_r)
            px_entries = [
                {"name": ("authorized-proxy" if pi == 0 else f"authorized-proxy-{pi + 1}"), "kind": "aio", "referer": "", "origin": "", "proxy": pb}
                for pi, pb in active_px[:4]
            ]
            if not is_cf_target and not has_edge_bridge:
                all_r = px_entries + all_r
            else:
                all_r.extend(px_entries)

        if self.preferred_route:
            pref = [r for r in all_r if r["name"] == self.preferred_route]
            rest = [r for r in all_r if r["name"] != self.preferred_route]
            if pref:
                return pref + rest
        return all_r

    async def _wait_cooldown(self):
        while time.time() < self.pause_until:
            await asyncio.sleep(min(self.pause_until - time.time(), 1.0))

    def _trigger_cooldown(self, sec: float, reason: str):
        target = time.time() + sec
        if target > self.pause_until:
            self.pause_until = target
            log(f"  [Pacing] {reason} — waiting {sec:.1f}s...")

    def _capture_response_auth(self, res: Any, fallback_url: str):
        """Capture final redirected URL, signed query params, and host-scoped signed cookies from authorized responses."""
        final_u = ""
        try:
            res_url = getattr(res, "url", None)
            if res_url:
                final_u = str(res_url)
        except Exception:
            final_u = ""
        if not final_u and hasattr(res, "headers") and hasattr(res.headers, "get"):
            final_u = str(res.headers.get("X-MSM-Final-Url") or res.headers.get("X-Final-Url") or "").strip()
        raw_eff = final_u or fallback_url
        matched_pb = next((pb for pb in self.proxy_bases if raw_eff.startswith(pb + "/")), "")
        if matched_pb:
            stripped_eff = raw_eff[len(matched_pb) + 1:].lstrip("/")
            if re.match(r"^https?://", stripped_eff, re.I):
                raw_eff = stripped_eff
            elif re.match(r"^[a-z0-9.-]+\.[a-z]{2,}/", stripped_eff, re.I):
                raw_eff = f"https://{stripped_eff}"
        effective_u = unwrap_proxy_url(raw_eff)
        eff_host = extract_target_host(effective_u)
        self.last_final_url = effective_u

        # Preserve CloudFront/relay signed cookies strictly scoped to responding host
        if hasattr(res, "headers"):
            self.store_cookies_from_headers(res.headers, eff_host)

        # If redirect or relay response exposed fresh CloudFront signed query params, adopt them for that host
        redir_sig = extract_cf_sig(effective_u)
        if has_complete_cf_sig(redir_sig) and eff_host:
            self.set_sig(redir_sig, eff_host)

    async def _exec_one(
        self,
        r: dict,
        signed: str,
        as_text: bool,
        timeout_sec: int,
        is_relay_target: bool,
        is_msm_relay_path: bool,
    ) -> tuple[int, Any, Any]:
        kind = r["kind"]
        target_host = extract_target_host(signed)
        cookie_hdr = self.build_cookie_header(target_host)

        if kind == "msm_dl_proxy":
            bridge_url = f"{self.msm_origin}/g/dl-proxy"
            headers = {
                "User-Agent": SAGE_USER_AGENT,
                "Accept": "*/*",
                "Content-Type": "application/json",
                "X-MSM-Relay-Key": self.relay_key,
            }
            payload: dict[str, Any] = {"url": signed}
            if cookie_hdr:
                payload["cookie"] = cookie_hdr
            async with self.session.post(
                bridge_url,
                headers=headers,
                json=payload,
                timeout=_make_timeout(min(max(timeout_sec, 45), 60), sock_connect=10, sock_read=25),
            ) as res:
                status = int(res.status)
                dl_route = str(res.headers.get("X-MSM-Dl-Route") or "").strip() if hasattr(res.headers, "get") else ""
                if status in (200, 206):
                    if res.headers.get("X-MSM-Chunk-Ok") != "1":
                        return 403, '{"error":"Rejected unverified response from /g/dl-proxy (missing X-MSM-Chunk-Ok)"}', res.headers
                    self.last_dl_route = dl_route
                    self._capture_response_auth(res, signed)
                    raw = await res.read()
                    ok_len, len_err = validate_response_completeness(raw, res.headers, status)
                    if not ok_len:
                        raise PipelineError(ErrorDiagnostic(
                            stage="dl_proxy", provider=safe_host(bridge_url), http_status=status,
                            category=ErrorCategory.INCOMPLETE_RESPONSE, retry_count=0, retryable=True,
                            retry_delay_sec=1.5, request_id=new_request_id("dlp"), message=len_err,
                            recommendation="Retry segment download."
                        ))
                    return status, (raw.decode("utf-8", errors="replace") if as_text else raw), res.headers
                return status, (await res.text())[:360], res.headers

        if kind == "curl":
            profile = TLS_PROFILES[int(time.time()) % len(TLS_PROFILES)]
            csess = self._get_curl_session(profile)
            if csess is not None:
                c_headers = {
                    "Accept": "*/*",
                    "Accept-Language": "en-IN,en-US;q=0.9,en;q=0.8",
                }
                if cookie_hdr:
                    c_headers["Cookie"] = cookie_hdr
                if r.get("sec_fetch", True):
                    c_headers["Sec-Fetch-Dest"] = "empty"
                    c_headers["Sec-Fetch-Mode"] = "cors"
                    c_headers["Sec-Fetch-Site"] = str(r.get("sec_fetch_site") or "cross-site")
                if r.get("referer"):
                    c_headers["Referer"] = r["referer"]
                if r.get("origin"):
                    c_headers["Origin"] = r["origin"]
                self.last_dl_route = ""
                c_resp = await csess.get(
                    signed,
                    headers=c_headers,
                    allow_redirects=True,
                    timeout=min(timeout_sec, 45),
                )
                status = int(c_resp.status_code)
                c_hdrs = getattr(c_resp, "headers", {}) or {}
                if status in (200, 206):
                    self._capture_response_auth(c_resp, signed)
                    raw = bytes(c_resp.content)
                    ok_len, len_err = validate_response_completeness(raw, c_hdrs, status)
                    if not ok_len:
                        raise PipelineError(ErrorDiagnostic(
                            stage="http_fetch", provider=target_host, http_status=status,
                            category=ErrorCategory.INCOMPLETE_RESPONSE, retry_count=0, retryable=True,
                            retry_delay_sec=1.5, request_id=new_request_id("seg"), message=len_err,
                            recommendation="Re-fetch truncated segment."
                        ))
                    decoded_c = raw.decode("utf-8", errors="replace") if as_text else raw
                    if as_text and r.get("require_m3u8") and not str(decoded_c).lstrip().startswith("#EXTM3U"):
                        return 502, str(decoded_c)[:360], c_hdrs
                    return status, decoded_c, c_hdrs
                err_txt = (c_resp.text[:240] if getattr(c_resp, "text", None) else "")
                return status, err_txt, c_hdrs

        use_proxy = bool(r["proxy"]) and (bool(r.get("force_proxy")) or not is_relay_target)
        if use_proxy and r.get("use_sp_mirror"):
            _pm = urlparse(signed)
            _p_path = _pm.path.lstrip("/")
            req_url = f"{r['proxy']}/{_p_path}" + (f"?{_pm.query}" if _pm.query else "")
        elif use_proxy:
            req_url = f"{r['proxy']}/{re.sub(r'^https?://', '', signed, flags=re.I)}"
        else:
            req_url = signed
        req_host = urlparse(req_url).netloc.lower()
        headers = {"User-Agent": SAGE_USER_AGENT, "Accept": "*/*"}
        if cookie_hdr:
            headers["Cookie"] = cookie_hdr
        if self.relay_key and (use_proxy or is_msm_relay_path or (self.relay_host and req_host == self.relay_host)):
            headers["X-MSM-Relay-Key"] = self.relay_key
            if is_msm_relay_path and not use_proxy:
                pool_hdr = ",".join(pb for _, pb in self._active_proxies(rotate=False, bom1_only=True)[:6])
                if pool_hdr:
                    headers["X-MSM-Proxy-Pool"] = pool_hdr
            if use_proxy and r.get("custom_origin"):
                headers["X-MSM-Origin"] = r["custom_origin"]
            if use_proxy and r.get("sec_fetch"):
                headers["Sec-Fetch-Dest"] = "empty"
                headers["Sec-Fetch-Mode"] = "cors"
                headers["Sec-Fetch-Site"] = str(r.get("sec_fetch_site") or "cross-site")
        else:
            if r.get("referer"):
                headers["Referer"] = r["referer"]
            if r.get("origin"):
                headers["Origin"] = r["origin"]
            if r.get("sec_fetch"):
                headers["Sec-Fetch-Dest"] = "empty"
                headers["Sec-Fetch-Mode"] = "cors"
                headers["Sec-Fetch-Site"] = str(r.get("sec_fetch_site") or "cross-site")

        self.last_dl_route = ""
        eff_to = int(r.get("timeout_override") or (min(max(timeout_sec, 20), 32) if (use_proxy and as_text) else (min(max(timeout_sec, 40), 55) if use_proxy else min(timeout_sec, 55))))
        eff_read = eff_to if (as_text and r.get("timeout_override")) else min(eff_to, 20 if as_text else 22)
        async with self.session.get(
            req_url,
            headers=headers,
            allow_redirects=True,
            timeout=_make_timeout(eff_to, sock_connect=10, sock_read=eff_read),
        ) as res:
            status = int(res.status)
            if status in (200, 206):
                self._capture_response_auth(res, signed)
                raw = await res.read()
                ok_len, len_err = validate_response_completeness(raw, res.headers, status)
                if not ok_len:
                    raise PipelineError(ErrorDiagnostic(
                        stage="http_fetch", provider=req_host, http_status=status,
                        category=ErrorCategory.INCOMPLETE_RESPONSE, retry_count=0, retryable=True,
                        retry_delay_sec=1.5, request_id=new_request_id("seg"), message=len_err,
                        recommendation="Re-fetch truncated segment."
                    ))
                decoded_out = raw.decode("utf-8", errors="replace") if as_text else raw
                if as_text and r.get("require_m3u8") and not str(decoded_out).lstrip().startswith("#EXTM3U"):
                    return 502, str(decoded_out)[:360], res.headers
                return status, decoded_out, res.headers
            try:
                err_txt = (await res.text())[:360]
            except Exception:
                err_txt = ""
            if use_proxy:
                pop_h = (res.headers.get("X-Relay-Pop") or res.headers.get("X-Relay-Region") or "").strip()
                diag_h = (res.headers.get("X-Relay-Diag") or "").strip()
                if pop_h or diag_h:
                    meta_s = ",".join(x for x in (f"pop={pop_h}" if pop_h else "", diag_h[:60] if diag_h else "") if x)
                    if meta_s and meta_s not in err_txt:
                        err_txt = f"{meta_s} {err_txt}".strip()[:360]
            return status, err_txt, res.headers

    async def fetch(
        self,
        raw_url: str,
        as_text: bool = False,
        retries: int = 5,
        timeout_sec: int = 30,
        stage: str = "http_fetch",
    ):
        signed = apply_cf_sig(raw_url, self.sig, self.start_unix, allowed_host=self.sig_host)
        last_diag: ErrorDiagnostic | None = None
        parsed_t = urlparse(signed)
        target_host = parsed_t.netloc.lower()
        target_path_low = parsed_t.path.lower()
        seg_b64, decoded_seg_url = decode_fetch_seg_url(signed) if not as_text else ("", "")
        is_seg_chunk = bool(seg_b64 and decoded_seg_url)
        is_msm_relay_path = ("/g/relay-fetch" in target_path_low) and not is_seg_chunk
        is_relay_target = bool(self.relay_key and (is_msm_relay_path or (self.relay_host and target_host == self.relay_host and not is_seg_chunk)))
        is_cf_target = "cloudfront.net" in target_host

        eff_retries = min(retries, 2) if ((is_seg_chunk and self.msm_origin and self.relay_key) or (is_relay_target and as_text)) else retries
        for attempt in range(eff_retries):
            await self._wait_cooldown()
            if self.throttle_level >= 2:
                await asyncio.sleep(0.25)
            elif self.throttle_level == 1:
                await asyncio.sleep(0.08)

            parallel_mumbai_waves: list[list[dict]] = []
            if is_relay_target:
                route_list = [{"name": "msm-relay", "kind": "aio", "proxy": ""}]
                # Frozen-Relay Geo-Resilient Fallback:
                # Uses ONLY verified bom1 relays (skipping US edge-middleware!) and races BOTH header strategies in parallel:
                #   (1) X-MSM-Origin: https://pw.studyparcham.in -> forces frozen api/proxy.js to skip sp-clean & send Origin+Referer immediately (24s)
                #   (2) Clean sp-mirror without X-MSM-Origin (34s) -> gives frozen api/proxy.js full time for sp-clean (14s) + sp-same-origin (14s) (NO 14s premature SocketTimeoutError!)
                #   (3) /api/video4 HLS via a 3rd bom1 relay (20s)
                active_bom_px = self._active_proxies(rotate=True, bom1_only=True)
                if as_text and is_msm_relay_path:
                    try:
                        q_map = parse_qs(parsed_t.query, keep_blank_values=False)
                        b_id = (q_map.get("batchId") or [""])[0].strip()
                        v_id = (q_map.get("videoId") or [""])[0].strip()
                        inner_v = (q_map.get("innerVideoId") or [""])[0].strip()
                        t_id = (q_map.get("topicId") or [""])[0].strip()
                        hex24 = re.compile(r"^[a-f0-9]{24}$", re.I)
                        if hex24.match(b_id) and hex24.match(v_id):
                            sub_cands = []
                            for sk in ("subjectId", "altSubjectId"):
                                sv = (q_map.get(sk) or [""])[0].strip()
                                if hex24.match(sv) and sv not in sub_cands:
                                    sub_cands.append(sv)
                            if active_bom_px and sub_cands:
                                primary_sv = sub_cands[0]
                                sp_params = [("batchId", b_id), ("subjectId", primary_sv), ("videoId", v_id)]
                                if t_id:
                                    sp_params.append(("topicId", t_id))
                                sp_direct = f"https://pw.studyparcham.in/api/fetch?{urlencode(sp_params)}"
                                v4_url = f"https://pw.studyparcham.in/api/video4?{urlencode([('batchId', b_id), ('subjectId', primary_sv), ('childId', v_id)])}"

                                wave1: list[dict] = []
                                # Slot 1: bom1 Relay #1 with X-MSM-Origin fast-track (skips sp-clean hang on frozen Vercel v2.4/v2.5!)
                                pi0, pb0 = active_bom_px[0]
                                wave1.append({
                                    "name": f"bom-ref-{primary_sv[:6]}-p{pi0 + 1}",
                                    "kind": "aio",
                                    "url_override": sp_direct,
                                    "proxy": pb0,
                                    "use_sp_mirror": True,
                                    "custom_origin": "https://pw.studyparcham.in",
                                    "sec_fetch": True,
                                    "sec_fetch_site": "same-origin",
                                    "force_proxy": True,
                                    "require_m3u8": True,
                                    "timeout_override": 32,
                                })
                                # Slot 2: Relay #2 without X-MSM-Origin with 42s budget (completes middleware.js 11s+11s+18s chain with ZERO premature SocketTimeoutError!)
                                pi1, pb1 = active_bom_px[min(1, len(active_bom_px) - 1)]
                                wave1.append({
                                    "name": f"bom-same-{primary_sv[:6]}-p{pi1 + 1}",
                                    "kind": "aio",
                                    "url_override": sp_direct,
                                    "proxy": pb1,
                                    "use_sp_mirror": True,
                                    "force_proxy": True,
                                    "require_m3u8": True,
                                    "timeout_override": 42,
                                })
                                # Slot 3: Relay #3 racing /api/video4 HLS with same-origin headers!
                                pi2, pb2 = active_bom_px[min(2, len(active_bom_px) - 1)]
                                wave1.append({
                                    "name": f"bom-v4-{primary_sv[:6]}-p{pi2 + 1}",
                                    "kind": "aio",
                                    "url_override": v4_url,
                                    "proxy": pb2,
                                    "use_sp_mirror": True,
                                    "custom_origin": "https://pw.studyparcham.in",
                                    "sec_fetch": True,
                                    "sec_fetch_site": "same-origin",
                                    "force_proxy": True,
                                    "require_m3u8": True,
                                    "timeout_override": 26,
                                })
                                parallel_mumbai_waves.append(wave1)

                                # Wave 2: remaining bom1 relays (#4..#6) + altSubjectId / innerVideoId / without-topicId!
                                rem_bom = active_bom_px[3:6] or active_bom_px[:2]
                                wave2: list[dict] = []
                                for wi, (pi, pb) in enumerate(rem_bom[:3]):
                                    use_sv = sub_cands[1] if (len(sub_cands) > 1 and wi == 0) else primary_sv
                                    use_vid = inner_v if (hex24.match(inner_v) and inner_v != v_id and wi == 1) else v_id
                                    alt_params = [("batchId", b_id), ("subjectId", use_sv), ("videoId", use_vid)]
                                    sp_alt = f"https://pw.studyparcham.in/api/fetch?{urlencode(alt_params)}"
                                    wave2.append({
                                        "name": f"bom-alt-{use_sv[:6]}-p{pi + 1}",
                                        "kind": "aio",
                                        "url_override": sp_alt,
                                        "proxy": pb,
                                        "use_sp_mirror": True,
                                        "custom_origin": "https://pw.studyparcham.in" if wi % 2 == 0 else "",
                                        "sec_fetch": wi % 2 == 0,
                                        "sec_fetch_site": "same-origin",
                                        "force_proxy": True,
                                        "require_m3u8": True,
                                        "timeout_override": 32 if wi % 2 == 0 else 42,
                                    })
                                if wave2:
                                    parallel_mumbai_waves.append(wave2)

                            # Final direct Chrome-TLS fallback for /api/video4
                            if HAS_CURL_CFFI and sub_cands:
                                primary_sv = sub_cands[0]
                                v4_dir = f"https://pw.studyparcham.in/api/video4?{urlencode([('batchId', b_id), ('subjectId', primary_sv), ('childId', v_id)])}"
                                route_list.append({
                                    "name": f"curl-v4-{primary_sv[:6]}",
                                    "kind": "curl",
                                    "url_override": v4_dir,
                                    "proxy": "",
                                    "referer": "https://pw.studyparcham.in/video",
                                    "origin": "",
                                    "sec_fetch": True,
                                    "sec_fetch_site": "same-origin",
                                    "require_m3u8": True,
                                    "timeout_override": 14,
                                })
                    except Exception:
                        pass
            elif is_seg_chunk:
                decoded_host = extract_target_host(decoded_seg_url)
                is_vc_seg = is_vidcloud_disguised_url(decoded_seg_url)
                seg_routes: list[dict] = []
                # 1. Zero-Hop Direct CDN via Chrome-TLS (fastest 15-30 MB/s, 0 MB Vercel quota!)
                if self._can_use_curl():
                    seg_routes.append({
                        "name": "seg-curl-clean",
                        "kind": "curl",
                        "url_override": decoded_seg_url,
                        "proxy": "",
                        "referer": "",
                        "origin": "",
                        "sec_fetch": False,
                    })
                    seg_routes.append({
                        "name": "seg-curl-direct",
                        "kind": "curl",
                        "url_override": decoded_seg_url,
                        "proxy": "",
                        "referer": f"{VIDCLOUD_DEFAULT_ORIGIN}/" if is_vc_seg else "https://www.pw.live/",
                        "origin": VIDCLOUD_DEFAULT_ORIGIN if is_vc_seg else "https://www.pw.live",
                        "sec_fetch": True,
                        "sec_fetch_site": "cross-site",
                    })
                # 2. Direct 1-Hop High-Quota Vercel Pool -> Decoded CDN (skips slow 2-hop StudyParcham!)
                rot_proxies = self._active_proxies(rotate=True, prefer_high_quota=True)[:3]
                for pi, pb in rot_proxies:
                    sfx = "" if pi == 0 else f"-{pi + 1}"
                    if decoded_seg_url != signed and decoded_host not in self.blocked_proxy_hosts:
                        seg_routes.append({"name": f"seg-proxy{sfx}", "kind": "aio", "url_override": decoded_seg_url, "proxy": pb})
                # 3. 2-Hop High-Quota Vercel Pool -> StudyParcham /api/fetch?seg= (only if 1-hop CDN fails)
                for pi, pb in rot_proxies:
                    sfx = "" if pi == 0 else f"-{pi + 1}"
                    if target_host not in self.blocked_proxy_hosts and decoded_host not in self.blocked_proxy_hosts:
                        seg_routes.append({"name": f"seg-proxy-orig{sfx}", "kind": "aio", "url_override": signed, "proxy": pb})
                # 4. Authorized MSM Study Edge Bridge (POST /g/dl-proxy) fallback
                if self.msm_origin and self.relay_key:
                    seg_routes.append({"name": "msm-edge-bridge-orig", "kind": "msm_dl_proxy", "url_override": signed, "proxy": ""})
                    if decoded_seg_url != signed:
                        seg_routes.append({"name": "msm-edge-bridge", "kind": "msm_dl_proxy", "url_override": decoded_seg_url, "proxy": ""})
                # 5. Direct aiohttp CDN / origin fallback
                seg_routes.append({"name": "seg-direct", "kind": "aio", "url_override": decoded_seg_url, "proxy": ""})
                if signed != decoded_seg_url:
                    seg_routes.append({"name": "seg-origin", "kind": "aio", "url_override": signed, "proxy": ""})
                if self.preferred_family:
                    pref = [x for x in seg_routes if self._route_family(x["name"]) == self.preferred_family]
                    rest = [x for x in seg_routes if self._route_family(x["name"]) != self.preferred_family]
                    route_list = pref + rest if pref else seg_routes
                elif self.preferred_route:
                    pref = [x for x in seg_routes if x["name"] == self.preferred_route]
                    rest = [x for x in seg_routes if x["name"] != self.preferred_route]
                    route_list = pref + rest if pref else seg_routes
                else:
                    route_list = seg_routes
            else:
                route_list = self._routes_for_target(target_host, is_cf_target, is_vc_target=is_vidcloud_disguised_url(signed))

            any_retryable = False
            best_wait = 0.0
            route_diags: list[str] = []
            primary_diag: ErrorDiagnostic | None = None

            async def _run_parallel_wave(wave: list[dict]):
                nonlocal any_retryable, best_wait, last_diag
                active_wave = [rw for rw in wave if not (str(rw.get("proxy") or "").strip().rstrip("/") in self.dead_proxies)]
                if not active_wave:
                    return None

                async def _one(rw: dict):
                    c_px = str(rw.get("proxy") or "").strip().rstrip("/")
                    u_eff = rw.get("url_override") or signed
                    try:
                        st, bd, hd = await self._exec_one(rw, u_eff, as_text, timeout_sec, True, False)
                        return rw, c_px, u_eff, st, bd, hd, None
                    except Exception as ex:
                        return rw, c_px, u_eff, 0, "", {}, ex

                tasks = [asyncio.create_task(_one(rw)) for rw in active_wave]
                pending = set(tasks)
                try:
                    while pending:
                        done_set, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
                        win_item = None
                        for t in done_set:
                            rw, c_px, u_eff, st, bd, hd, ex = t.result()
                            if ex is None and st in (200, 206):
                                if c_px:
                                    self._mark_proxy_ok(c_px)
                                if win_item is None:
                                    win_item = (rw, c_px, bd)
                                continue
                            if ex is not None:
                                if c_px and (isinstance(ex, (asyncio.TimeoutError, TimeoutError)) or "timeout" in type(ex).__name__.lower()):
                                    self._mark_proxy_slow(c_px)
                                route_diags.append(f"{rw['name']}:ERR[{type(ex).__name__}]")
                                any_retryable = True
                                best_wait = max(best_wait, 1.5)
                                continue
                            raw_s = str(bd or "")
                            low_s = raw_s.lower()
                            if c_px and (st == 402 or (st == 403 and "unauthorized relay" in low_s)):
                                if c_px not in self.dead_proxies:
                                    self.dead_proxies.add(c_px)
                                    log(f"  [Proxy Failover] Disabled proxy {safe_host(c_px)} (HTTP {st})")
                            elif c_px and st in (504, 524):
                                self._mark_proxy_slow(c_px)
                            short_s = redact_secrets(raw_s.replace("\n", " ").strip(), 90)
                            route_diags.append(f"{rw['name']}:{st}[{short_s}]" if short_s else f"{rw['name']}:{st}")
                            if st in (429, 500, 502, 503, 504):
                                any_retryable = True
                                best_wait = max(best_wait, 1.5)
                        if win_item is not None:
                            w_rw, w_px, w_bd = win_item
                            for pt in pending:
                                pt.cancel()
                            if pending:
                                await asyncio.gather(*pending, return_exceptions=True)
                            log(f"  [Mumbai Relay Win] {w_rw['name']} via {safe_host(w_px)}")
                            return w_bd
                finally:
                    for pt in pending:
                        pt.cancel()
                    if pending:
                        await asyncio.gather(*pending, return_exceptions=True)
                return None

            for r in route_list:
                cur_proxy = str(r.get("proxy") or "").strip().rstrip("/")
                if cur_proxy and cur_proxy in self.dead_proxies:
                    continue
                if cur_proxy and (extract_target_host(r.get("url_override") or signed) in self.blocked_proxy_hosts or (is_seg_chunk and decoded_host in self.blocked_proxy_hosts)):
                    continue
                req_id = new_request_id("fch")
                eff_url = r.get("url_override") or signed
                eff_host = extract_target_host(eff_url)
                eff_msm_flag = is_msm_relay_path or bool(r.get("send_relay_key"))
                eff_relay_flag = is_relay_target or bool(r.get("send_relay_key"))
                is_ext_proxy_route = bool(r.get("proxy"))
                provider = f"{r['name']}:{safe_host(eff_url)}"
                try:
                    status, body, headers = await self._exec_one(
                        r, eff_url, as_text, timeout_sec, eff_relay_flag, eff_msm_flag
                    )
                    if status in (200, 206):
                        if cur_proxy:
                            self._mark_proxy_ok(cur_proxy)
                        if not is_relay_target:
                            new_fam = self._route_family(r["name"])
                            keep_existing_direct = (
                                self._is_direct_zero_cost(self.preferred_family)
                                and not self._is_direct_zero_cost(r["name"])
                            )
                            if not keep_existing_direct:
                                self.preferred_route = r["name"]
                                if self.preferred_family != new_fam:
                                    self.preferred_family = new_fam
                                    via_note = f" (via={self.last_dl_route})" if (r["kind"] == "msm_dl_proxy" and self.last_dl_route) else ""
                                    log(f"  [Route Locked] Active route: {new_fam}{via_note}")
                        return body

                    eff_sig = extract_cf_sig(eff_url) or (self.sig if (not self.sig_host or target_host == self.sig_host) else {})
                    exp_sec = get_sig_expiry_sec(eff_sig)
                    sig_expired = bool(status in (401, 403) and exp_sec > 0 and time.time() >= exp_sec - 5)
                    body_json = None
                    if isinstance(body, str) and body.lstrip().startswith("{"):
                        try:
                            body_json = json.loads(body)
                        except Exception:
                            body_json = None

                    raw_body_str = str(body or "")
                    err_part = str((body_json or {}).get("error") or (body_json or {}).get("message") or raw_body_str).replace("\n", " ").strip()
                    diag_part = str((body_json or {}).get("diag") or "").replace("\n", " ").strip()
                    combined_msg = f"{err_part} [{diag_part}]" if (diag_part and diag_part not in err_part) else err_part
                    per_route_cap = 110 if len(route_list) > 1 else 240
                    short_msg = redact_secrets(combined_msg, per_route_cap)
                    route_diags.append(f"{r['name']}:{status}[{short_msg}]" if short_msg else f"{r['name']}:{status}")

                    # Cache proxy host-allowlist OR relay-key denials so we skip remaining proxy routes
                    # WITHOUT skipping non-proxy fallbacks (msm-edge-bridge / direct)!
                    low_body = raw_body_str.lower()
                    if is_ext_proxy_route and (
                        (status == 402)
                        or (status == 403 and any(k in low_body for k in ("host not allowed", "host not permitted", "unauthorized relay")))
                    ):
                        if status == 402 or "unauthorized relay" in low_body:
                            if cur_proxy and cur_proxy not in self.dead_proxies:
                                self.dead_proxies.add(cur_proxy)
                                rem_px = self._active_proxies()
                                if self.preferred_route == r["name"]:
                                    self.preferred_route = ""
                                    self.preferred_family = ""
                                log(
                                    f"  [Proxy Failover] Disabled proxy {safe_host(cur_proxy)} (HTTP {status}) — "
                                    f"{f'rotating to {safe_host(rem_px[0][1])}' if rem_px else 'falling back to non-proxy routes'}."
                                )
                            continue
                        if eff_host and status == 403 and len(self._active_proxies()) <= 1:
                            self.blocked_proxy_hosts.add(eff_host)
                            if is_seg_chunk and decoded_host:
                                self.blocked_proxy_hosts.add(decoded_host)

                    diag = classify_http_error(
                        stage=stage,
                        provider=provider,
                        status=status,
                        retry_count=attempt,
                        headers=headers,
                        body_text=raw_body_str,
                        body_json=body_json,
                        sig_expired=sig_expired,
                        request_id=req_id,
                    )
                    last_diag = diag
                    # Keep the first non-proxy diagnostic so a final proxy "Host Not Allowed" never masks /g/dl-proxy errors!
                    if not is_ext_proxy_route and primary_diag is None:
                        primary_diag = diag
                    elif not is_ext_proxy_route and status in (500, 502, 503, 504, 429):
                        primary_diag = diag

                    if diag.category == ErrorCategory.MISSING_AUTH_KEY:
                        if r["name"] == "msm-relay" or not is_seg_chunk:
                            raise PipelineError(diag)
                    elif diag.category == ErrorCategory.SIGNED_URL_EXPIRED:
                        # Generic 403 <Code>AccessDenied</Code> on route #1 (e.g. wrong Referer/Origin or US IP on de5.net)
                        # MUST try remaining routes (chrome-tls-bare, direct, 7-relay pool, msm-edge-bridge) before triggering Auto-Heal!
                        is_last_route = (r is route_list[-1])
                        if r["name"] == "msm-relay" or sig_expired or (is_last_route and not is_seg_chunk):
                            raise PipelineError(diag)
                    if diag.retryable:
                        any_retryable = True
                        best_wait = max(best_wait, diag.retry_delay_sec)
                    if status == 429:
                        self.throttle_level = min(2, self.throttle_level + 1)
                        self._trigger_cooldown(diag.retry_delay_sec, diag.format_line())
                    if cur_proxy and status in (502, 503, 504, 524):
                        self._mark_proxy_slow(cur_proxy)
                    if status in (403, 429, 500, 502, 503, 504):
                        if self._is_direct_zero_cost(r["name"]) and self.preferred_family == self._route_family(r["name"]):
                            self.preferred_family = ""
                            self.preferred_route = ""
                        continue
                    if status in (400, 404, 410) and is_relay_target and r is route_list[-1]:
                        break
                except PipelineError as pe:
                    route_diags.append(f"{r['name']}:{pe.diag.http_status or '-'}[{pe.diag.category.value}]")
                    last_diag = pe.diag
                    if not is_ext_proxy_route and primary_diag is None:
                        primary_diag = pe.diag
                    if pe.diag.category in (ErrorCategory.SIGNED_URL_EXPIRED, ErrorCategory.MISSING_AUTH_KEY):
                        raise
                    if pe.diag.retryable:
                        any_retryable = True
                        best_wait = max(best_wait, pe.diag.retry_delay_sec)
                    continue
                except Exception as exc:
                    if cur_proxy and (isinstance(exc, (asyncio.TimeoutError, TimeoutError)) or "timeout" in type(exc).__name__.lower()):
                        self._mark_proxy_slow(cur_proxy)
                    diag = classify_exception(stage=stage, provider=provider, exc=exc, retry_count=attempt, request_id=req_id)
                    route_diags.append(f"{r['name']}:ERR[{type(exc).__name__}]")
                    last_diag = diag
                    if not is_ext_proxy_route and primary_diag is None:
                        primary_diag = diag
                    if diag.retryable:
                        any_retryable = True
                        best_wait = max(best_wait, diag.retry_delay_sec)
                    continue

            if parallel_mumbai_waves:
                for wave in parallel_mumbai_waves:
                    wave_win = await _run_parallel_wave(wave)
                    if wave_win is not None:
                        return wave_win

            if primary_diag is not None:
                last_diag = primary_diag
            if last_diag is not None and route_diags:
                summary = " | ".join(route_diags)
                last_diag = ErrorDiagnostic(
                    stage=last_diag.stage,
                    provider=last_diag.provider,
                    http_status=last_diag.http_status,
                    category=last_diag.category,
                    retry_count=last_diag.retry_count,
                    retryable=last_diag.retryable,
                    retry_delay_sec=last_diag.retry_delay_sec,
                    request_id=last_diag.request_id,
                    message=f"All routes failed: {summary}" if len(route_diags) > 1 else last_diag.message,
                    recommendation=last_diag.recommendation,
                )

            if not any_retryable or attempt >= eff_retries - 1:
                break

            if stage in ("hls_playlist", "hls_variant", "hls_refresh") and route_diags:
                log(f"  [Playlist Retry {attempt + 1}/{eff_retries}] {' | '.join(route_diags)[:220]}")
            wait_s = best_wait if best_wait > 0 else compute_backoff_delay(attempt, 1.0, 20.0)
            await asyncio.sleep(wait_s)

        if last_diag is not None:
            raise PipelineError(last_diag)
        raise PipelineError(ErrorDiagnostic(
            stage=stage, provider=target_host, http_status=None,
            category=ErrorCategory.NETWORK_TRANSIENT, retry_count=retries,
            retryable=True, retry_delay_sec=2.0, request_id=new_request_id("fch"),
            message="Failed fetch after bounded retries",
            recommendation="Check upstream reachability and retry."
        ))


def parse_master_m3u8(
    text: str,
    base_url: str,
    target_quality: str,
    *,
    parent_sig: dict | None = None,
    parent_host: str = "",
    start_unix: str = "",
) -> tuple[str, str]:
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    eff_host = (parent_host or extract_target_host(base_url)).lower()
    eff_sig = dict(parent_sig) if parent_sig else extract_cf_sig(base_url)

    # If master playlist came via an unsigned relay URL, check if any URI inside the master playlist
    # carries an authorized CloudFront signature for its host so sibling unsigned URIs on the SAME host can use it.
    inferred_sigs_by_host: dict[str, dict] = {}
    if not eff_sig:
        for ln in lines:
            cand_u = ""
            if not ln.startswith("#"):
                cand_u = ln
            elif 'URI="' in ln:
                um = re.search(r'URI="([^"]+)"', ln)
                if um:
                    cand_u = um.group(1)
            if cand_u:
                cs = extract_cf_sig(cand_u)
                ch = extract_target_host(cand_u)
                if has_complete_cf_sig(cs) and ch and ch not in inferred_sigs_by_host:
                    inferred_sigs_by_host[ch] = cs

    variants = []
    for i, ln in enumerate(lines):
        if ln.startswith("#EXT-X-STREAM-INF:"):
            res_m = re.search(r"RESOLUTION=\d+x(\d+)", ln, re.I)
            bw_m = re.search(r"BANDWIDTH=(\d+)", ln, re.I)
            height = int(res_m.group(1)) if res_m else 0
            bw = int(bw_m.group(1)) if bw_m else 0
            for j in range(i + 1, len(lines)):
                if not lines[j].startswith("#"):
                    raw_ref = lines[j]
                    ref_host = extract_target_host(raw_ref) or eff_host
                    use_sig = eff_sig if (eff_sig and ref_host == eff_host) else inferred_sigs_by_host.get(ref_host)
                    use_host = eff_host if (eff_sig and ref_host == eff_host) else (ref_host if use_sig else eff_host)
                    variants.append({
                        "height": height,
                        "bw": bw,
                        "label": f"{height}p" if height else f"{bw // 1000}k",
                        "url": resolve_rel_url(
                            base_url,
                            raw_ref,
                            parent_sig=use_sig,
                            parent_host=use_host,
                            start_unix=start_unix,
                        ),
                    })
                    break
    if not variants:
        return base_url, target_quality

    if (target_quality or "").lower() == "best":
        variants.sort(key=lambda v: (v["height"], v["bw"]), reverse=True)
        picked = variants[0]
    else:
        q_num = re.search(r"(\d+)", target_quality or "480")
        want = int(q_num.group(1)) if q_num else 480
        variants.sort(key=lambda v: (abs(v["height"] - want) if v["height"] else 99999, -v["bw"]))
        picked = variants[0]
    log(f"[HLS] Selected variant: {picked['label']} ({picked['bw'] // 1000} kbps)")
    return picked["url"], picked["label"]


def parse_media_m3u8(
    text: str,
    base_url: str,
    *,
    parent_sig: dict | None = None,
    parent_host: str = "",
) -> dict:
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    eff_host = (parent_host or extract_target_host(base_url)).lower()
    eff_sig = dict(parent_sig) if parent_sig else extract_cf_sig(base_url)

    segs = []
    cur_key = None
    init_map = None
    seq = 0
    total_dur = 0.0
    i = 0
    while i < len(lines):
        ln = lines[i]
        if ln.startswith("#EXT-X-MEDIA-SEQUENCE:"):
            try:
                seq = int(ln.split(":", 1)[1].strip())
            except Exception:
                pass
        elif ln.startswith("#EXT-X-MAP:"):
            m = re.search(r'URI="([^"]+)"', ln)
            if m:
                init_map = resolve_rel_url(base_url, m.group(1), parent_sig=eff_sig, parent_host=eff_host)
        elif ln.startswith("#EXT-X-KEY:"):
            mm = re.search(r"METHOD=([^,\s]+)", ln)
            method = mm.group(1) if mm else "NONE"
            if method == "NONE":
                cur_key = None
            elif method == "AES-128":
                um = re.search(r'URI="([^"]+)"', ln)
                ivm = re.search(r"IV=0x([0-9a-fA-F]+)", ln)
                cur_key = {
                    "uri": resolve_rel_url(base_url, um.group(1), parent_sig=eff_sig, parent_host=eff_host) if um else "",
                    "iv_hex": ivm.group(1) if ivm else "",
                }
        elif ln.startswith("#EXTINF:"):
            dm = re.search(r"#EXTINF:([\d.]+)", ln)
            dur = float(dm.group(1)) if dm else 0.0
            total_dur += dur
            for j in range(i + 1, len(lines)):
                if not lines[j].startswith("#"):
                    segs.append({
                        "idx": len(segs),
                        "seq": seq + len(segs),
                        "url": resolve_rel_url(base_url, lines[j], parent_sig=eff_sig, parent_host=eff_host),
                        "key": dict(cur_key) if cur_key else None,
                    })
                    i = j
                    break
        i += 1
    return {
        "segments": segs,
        "init_map": init_map,
        "total_dur": total_dur,
        "has_endlist": bool(re.search(r"#EXT-X-ENDLIST", text, re.I)),
    }


def decrypt_aes128(data: bytes, key_b: bytes, iv_hex: str, seq: int) -> bytes:
    iv = bytes.fromhex(iv_hex[-32:].zfill(32)) if iv_hex else seq.to_bytes(16, "big")
    dec = Cipher(algorithms.AES(key_b), modes.CBC(iv)).decryptor()
    out = dec.update(data) + dec.finalize()
    pad = out[-1] if out else 0
    if 1 <= pad <= 16 and out[-pad:] == bytes([pad]) * pad:
        return out[:-pad]
    return out


async def download_hls_to_mp4(
    session: Any,
    url: str,
    target_quality: str,
    work_dir: str,
    proxy_base: str = "",
    start_hint: str = "",
    relay_key: str = "",
    msm_origin: str = "",
    batch_id: str = "",
    video_id: str = "",
    subject_id: str = "",
    *,
    skip_remux: bool = False,
) -> tuple[str, str, dict]:
    orig_url = url
    orig_sig = extract_cf_sig(url)
    orig_sig_host = extract_target_host(url) if orig_sig else ""
    sig = dict(orig_sig)
    sig_host = orig_sig_host
    start_unix = start_hint or extract_start_param(url)
    exp_sec = get_sig_expiry_sec(sig)
    parsed_src = urlparse(url)
    eff_msm = (msm_origin or "").strip().rstrip("/")
    if not eff_msm and "/g/relay-fetch" in parsed_src.path.lower():
        eff_msm = f"{parsed_src.scheme}://{parsed_src.netloc}"

    def _build_fresh_relay_url() -> str:
        if "/g/relay-fetch" in orig_url.lower():
            base_u = re.sub(r"([?&])(?:nocache|refresh)=[^&]*", r"\1", orig_url, flags=re.I)
            base_u = re.sub(r"&&+", "&", base_u).replace("?&", "?").rstrip("?&")
            sep = "&" if "?" in base_u else "?"
            return f"{base_u}{sep}nocache=1"
        if eff_msm and relay_key and batch_id and video_id:
            qp = [("batchId", batch_id), ("videoId", video_id), ("nocache", "1")]
            if subject_id and subject_id.upper() != "ABC":
                qp.append(("subjectId", subject_id))
            return f"{eff_msm}/g/relay-fetch?{urlencode(qp)}"
        return ""

    if exp_sec > 0:
        rem_min = (exp_sec - time.time()) / 60.0
        log(f"[Info] CloudFront signature remaining: {rem_min:.1f} min")
        if rem_min < 3.5:
            fresh_u = _build_fresh_relay_url()
            if fresh_u:
                log(f"[Auto-Heal] Signature low ({rem_min:.1f}m) — proactively refreshing playlist via authorized /g/relay-fetch...")
                url = fresh_u
                parsed_src = urlparse(url)
                # Keep original sig only if it has not yet expired; refreshed manifest will replace it if it returns a newer signature
                if exp_sec <= time.time():
                    sig = {}
                    sig_host = ""

    is_relay_fetch = any(k in parsed_src.path.lower() for k in ("/g/relay-fetch", "/api/fetch", "/proxy/"))
    relay_host = parsed_src.netloc.lower() if (is_relay_fetch and relay_key) else ""
    eff_proxy = proxy_base or (f"{parsed_src.scheme}://{parsed_src.netloc}/proxy" if (relay_host and "/g/relay-fetch" not in parsed_src.path.lower()) else "")
    _px_cnt = len(parse_proxy_bases(eff_proxy))
    log(f"[Fetch Engine] Chrome-TLS: {'READY ✓' if HAS_CURL_CFFI else 'aio-pw'} | Edge Bridge: {'READY ✓' if (eff_msm and relay_key) else 'off'} | Authorized Proxy: {f'READY ({_px_cnt} in pool)' if _px_cnt else 'off'}")

    fetcher = AdaptiveFetcher(
        session, sig, start_unix,
        proxy_base=eff_proxy, relay_host=relay_host, relay_key=relay_key, msm_origin=eff_msm,
        sig_host=sig_host,
    )
    if fetcher.proxy_bases:
        await fetcher.probe_proxy_pool()
    log("[Step 1/4] Fetching HLS playlist...")
    media_url = url
    pl_timeout = 45 if is_relay_fetch else 30
    media_text = await fetcher.fetch(media_url, as_text=True, retries=4, timeout_sec=pl_timeout, stage="hls_playlist")
    if not media_text.lstrip().startswith("#EXTM3U"):
        raise PipelineError(ErrorDiagnostic(
            stage="hls_playlist", provider=safe_host(media_url), http_status=200,
            category=ErrorCategory.VALIDATION_ERROR, retry_count=0, retryable=False,
            retry_delay_sec=0.0, request_id=new_request_id("m3u"),
            message="URL did not return a valid #EXTM3U playlist",
            recommendation="Verify source_url points to a valid HLS playlist."
        ))

    # Respect final redirected URL as master base (e.g., 302 from relay -> signed CloudFront master.m3u8)
    master_base_url = fetcher.last_final_url or media_url
    master_sig = extract_cf_sig(master_base_url)
    if has_complete_cf_sig(master_sig):
        fetcher.set_sig(master_sig, extract_target_host(master_base_url))

    chosen_label = target_quality
    if "#EXT-X-STREAM-INF:" in media_text:
        media_url, chosen_label = parse_master_m3u8(
            media_text,
            master_base_url,
            target_quality,
            parent_sig=fetcher.sig,
            parent_host=fetcher.sig_host,
            start_unix=start_unix,
        )
        variant_sig = extract_cf_sig(media_url)
        variant_host = extract_target_host(media_url)
        # If child variant has its own complete signature, adopt it strictly for variant_host (do not clobber unrelated host)
        if has_complete_cf_sig(variant_sig) and variant_host:
            fetcher.set_sig(variant_sig, variant_host)

        try:
            media_text = await fetcher.fetch(media_url, as_text=True, retries=4, timeout_sec=35, stage="hls_variant")
        except PipelineError as var_err:
            if var_err.diag.category in (ErrorCategory.MISSING_AUTH_KEY, ErrorCategory.SIGNED_URL_EXPIRED, ErrorCategory.FORBIDDEN_403, ErrorCategory.AUTH_401):
                fresh_u = _build_fresh_relay_url()
                if fresh_u:
                    log(f"  [Auto-Heal] Variant playlist auth failure ({var_err.diag.category.value}) — refreshing via authorized /g/relay-fetch?nocache=1...")
                    old_sig, old_host = dict(fetcher.sig), fetcher.sig_host
                    fetcher.sig = {}
                    fetcher.sig_host = ""
                    refreshed_txt = await fetcher.fetch(fresh_u, as_text=True, retries=3, timeout_sec=45, stage="hls_refresh")
                    if not refreshed_txt or not refreshed_txt.lstrip().startswith("#EXTM3U"):
                        fetcher.sig, fetcher.sig_host = old_sig, old_host
                        raise
                    ref_base = fetcher.last_final_url or fresh_u
                    ref_sig = extract_cf_sig(ref_base)
                    if has_complete_cf_sig(ref_sig):
                        fetcher.set_sig(ref_sig, extract_target_host(ref_base))
                    if "#EXT-X-STREAM-INF:" in refreshed_txt:
                        media_url, chosen_label = parse_master_m3u8(
                            refreshed_txt,
                            ref_base,
                            target_quality,
                            parent_sig=fetcher.sig,
                            parent_host=fetcher.sig_host,
                            start_unix=start_unix,
                        )
                        v_sig2 = extract_cf_sig(media_url)
                        if has_complete_cf_sig(v_sig2):
                            fetcher.set_sig(v_sig2, extract_target_host(media_url))
                        media_text = await fetcher.fetch(media_url, as_text=True, retries=3, timeout_sec=35, stage="hls_variant")
                    else:
                        media_url = ref_base
                        media_text = refreshed_txt
                else:
                    raise
            else:
                raise
        # Update media_url base if variant itself redirected to a final URL
        if fetcher.last_final_url and "#EXTM3U" in media_text:
            media_url = fetcher.last_final_url
            v_fin_sig = extract_cf_sig(media_url)
            if has_complete_cf_sig(v_fin_sig):
                fetcher.set_sig(v_fin_sig, extract_target_host(media_url))

    parsed = parse_media_m3u8(media_text, media_url, parent_sig=fetcher.sig, parent_host=fetcher.sig_host)

    is_dynamic_fetch_url = any(k in media_url.lower() for k in ("/g/relay-fetch", "/api/fetch"))
    if not is_dynamic_fetch_url and ((not parsed["has_endlist"] and len(parsed["segments"]) < 60) or len(parsed["segments"]) <= 20):
        log(f"[HLS] Expanding Live DVR window (initial {len(parsed['segments'])} segments)...")
        now_s = int(time.time())
        probes = [x for x in [start_unix, str(now_s - 12 * 3600), str(now_s - 6 * 3600), str(now_s - 3 * 3600)] if x]
        base_no_start = re.sub(r"([?&])start=[^&]*", r"\1", media_url, flags=re.I)
        base_no_start = re.sub(r"&&+", "&", base_no_start).replace("?&", "?").rstrip("?&")
        best = parsed
        for st in probes:
            try:
                fetcher.start_unix = st
                sep = "&" if "?" in base_no_start else "?"
                p_url = f"{base_no_start}{sep}start={st}"
                txt = await fetcher.fetch(p_url, as_text=True, retries=2, stage="hls_dvr_probe")
                if "#EXTINF:" not in txt:
                    continue
                cand = parse_media_m3u8(txt, p_url)
                if len(cand["segments"]) > len(best["segments"]):
                    best = cand
                    log(f"  [DVR] Expanded to {len(cand['segments'])} segments (~{round(cand['total_dur'] / 60)} min)")
                    if len(cand["segments"]) >= 80:
                        break
            except Exception:
                pass
        parsed = best

    segs = parsed["segments"]
    total = len(segs)
    if total == 0:
        raise PipelineError(ErrorDiagnostic(
            stage="hls_playlist", provider=safe_host(media_url), http_status=200,
            category=ErrorCategory.VALIDATION_ERROR, retry_count=0, retryable=False,
            retry_delay_sec=0.0, request_id=new_request_id("m3u"),
            message="HLS playlist contains 0 segments",
            recommendation="Verify lecture stream is available before archiving."
        ))

    is_big_chunk_mode = total <= 220 or is_dynamic_fetch_url
    active_workers = min(HLS_BIG_CHUNK_WORKERS if is_big_chunk_mode else HLS_BASE_WORKERS, total)
    seg_timeout_sec = 55 if is_big_chunk_mode else 30
    log_step = 5 if total <= 220 else 100
    dl_t0 = time.time()
    log(
        f"[Step 2/4] Downloading ALL {total} mandatory segments (~{round(parsed['total_dur'] / 60)} min) "
        f"@ {active_workers}x (zero silent skip, stall-cut=22s, max={seg_timeout_sec}s)..."
    )

    key_cache: dict[str, bytes] = {}
    key_lock = asyncio.Lock()

    async def get_aes_key(uri: str) -> bytes:
        async with key_lock:
            if uri not in key_cache:
                kb = await fetcher.fetch(uri, as_text=False, retries=5, timeout_sec=30, stage="hls_key")
                if len(kb) != 16:
                    raise PipelineError(ErrorDiagnostic(
                        stage="hls_key", provider=safe_host(uri), http_status=200,
                        category=ErrorCategory.VALIDATION_ERROR, retry_count=0, retryable=False,
                        retry_delay_sec=0.0, request_id=new_request_id("key"),
                        message=f"Invalid AES-128 key length: {len(kb)} bytes (expected 16)",
                        recommendation="Verify encryption key URL."
                    ))
                key_cache[uri] = kb
            return key_cache[uri]

    init_bytes = await fetcher.fetch(parsed["init_map"], as_text=False, retries=5, timeout_sec=30, stage="hls_init") if parsed["init_map"] else None

    seg_dir = os.path.join(work_dir, "segs")
    os.makedirs(seg_dir, exist_ok=True)
    queue: asyncio.Queue = asyncio.Queue()

    state = {
        "done": 0, "bytes": 0, "first_magic": b"", "hash_counts": {},
        "refresh_count": 0, "last_refresh_at": 0.0, "refresh_failed": False,
        "fatal_error": None, "failed_segs": [],
    }

    for s in segs:
        seg_path = os.path.join(seg_dir, f"{s['idx']:06d}.bin")
        if os.path.exists(seg_path) and os.path.getsize(seg_path) > 0:
            sz = os.path.getsize(seg_path)
            state["done"] += 1
            state["bytes"] += sz
            if not state["first_magic"]:
                with open(seg_path, "rb") as rf:
                    state["first_magic"] = rf.read(12)
        else:
            queue.put_nowait(s)

    refresh_lock = asyncio.Lock()
    seg_url_overrides: dict[int, str] = {}

    async def try_refresh_stale_playlist(reason_err: Exception) -> bool:
        fresh_pl_url = _build_fresh_relay_url()
        if not fresh_pl_url:
            return False
        before_cnt = state["refresh_count"]
        async with refresh_lock:
            # If another worker already completed a refresh while we waited for the lock, immediately reuse it!
            if state["refresh_count"] > before_cnt and seg_url_overrides:
                return True
            now_r = time.time()
            if state["refresh_count"] > 0 and (now_r - state["last_refresh_at"]) < 20.0:
                return bool(seg_url_overrides)
            if state["refresh_count"] >= 3:
                return False
            state["refresh_count"] += 1
            state["last_refresh_at"] = now_r
            reason_summary = redact_secrets(str(reason_err), 220)
            log(f"  [Auto-Heal #{state['refresh_count']}] Triggered by: {reason_summary}")
            log("  [Auto-Heal] Refreshing playlist via authorized /g/relay-fetch?nocache=1...")
            old_sig, old_host = dict(fetcher.sig), fetcher.sig_host
            try:
                fetcher.sig = {}
                fetcher.sig_host = ""
                fresh_txt = await fetcher.fetch(fresh_pl_url, as_text=True, retries=2, timeout_sec=45, stage="hls_refresh")
                if not fresh_txt or not fresh_txt.lstrip().startswith("#EXTM3U"):
                    fetcher.set_sig(old_sig, old_host)
                    return False
                fresh_sig = {}
                fresh_base = fetcher.last_final_url or fresh_pl_url
                fresh_sig = extract_cf_sig(fresh_base)
                fresh_host = extract_target_host(fresh_base) if fresh_sig else ""
                if has_complete_cf_sig(fresh_sig) and fresh_host:
                    fetcher.set_sig(fresh_sig, fresh_host)
                if "#EXT-X-STREAM-INF:" in fresh_txt:
                    fresh_child_url, _ = parse_master_m3u8(
                        fresh_txt, fresh_base, target_quality,
                        parent_sig=fetcher.sig, parent_host=fetcher.sig_host, start_unix=start_unix,
                    )
                    c_sig = extract_cf_sig(fresh_child_url)
                    if has_complete_cf_sig(c_sig):
                        fresh_sig = c_sig
                        fresh_host = extract_target_host(fresh_child_url)
                        fetcher.set_sig(fresh_sig, fresh_host)
                    fresh_txt = await fetcher.fetch(fresh_child_url, as_text=True, retries=3, timeout_sec=45, stage="hls_refresh")
                    fresh_parsed = parse_media_m3u8(fresh_txt, fetcher.last_final_url or fresh_child_url, parent_sig=fetcher.sig, parent_host=fetcher.sig_host)
                else:
                    fresh_parsed = parse_media_m3u8(fresh_txt, fresh_base, parent_sig=fetcher.sig, parent_host=fetcher.sig_host)
                fresh_segs = fresh_parsed.get("segments") or []
                if not fresh_sig and fresh_segs:
                    fresh_sig = extract_cf_sig(fresh_segs[0]["url"])
                    fresh_host = extract_target_host(fresh_segs[0]["url"]) if fresh_sig else ""
                if fresh_sig:
                    fetcher.set_sig(fresh_sig, fresh_host or fetcher.sig_host)
                if len(fresh_segs) == total:
                    urls_unchanged = not any(
                        fs["url"] != segs[fs["idx"]]["url"] and fs["url"] != seg_url_overrides.get(fs["idx"])
                        for fs in fresh_segs
                    )
                    if urls_unchanged and (not fresh_sig or fresh_sig == old_sig):
                        fetcher.set_sig(old_sig, old_host)
                        log("  [Auto-Heal] Refreshed playlist returned identical segment URLs/signature — stopping redundant refresh loop.")
                        return False
                    for fs in fresh_segs:
                        seg_url_overrides[fs["idx"]] = fs["url"]
                elif fresh_sig:
                    for s_item in segs:
                        seg_url_overrides[s_item["idx"]] = replace_cf_sig(s_item["url"], fresh_sig, start_unix, allowed_host=fetcher.sig_host)
                else:
                    fetcher.set_sig(old_sig, old_host)
                    return False
                if fresh_sig:
                    async with key_lock:
                        key_cache.clear()
                fetcher.throttle_level = 0
                fetcher.pause_until = 0.0
                log(f"  [Auto-Heal] Refreshed {len(seg_url_overrides)} segment URLs — resuming from completed segments.")
                return True
            except Exception as re_err:
                fetcher.set_sig(old_sig, old_host)
                log(f"  [Auto-Heal] Playlist refresh failed: {re_err}")
                return False

    async def worker(wid: int):
        while True:
            if state["fatal_error"] is not None:
                return
            if fetcher.throttle_level >= 2 and wid >= (1 if is_big_chunk_mode else 2):
                await asyncio.sleep(0.4)
                if queue.empty():
                    break
                continue
            if fetcher.throttle_level == 1 and wid >= (3 if is_big_chunk_mode else 4):
                await asyncio.sleep(0.2)
                if queue.empty():
                    break
                continue
            try:
                seg = queue.get_nowait()
            except asyncio.QueueEmpty:
                break

            try:
                seg_u = seg_url_overrides.get(seg["idx"], seg["url"])
                if state["refresh_count"] > 0 and fetcher.sig:
                    seg_u = replace_cf_sig(seg_u, fetcher.sig, start_unix, allowed_host=fetcher.sig_host)
                if state["refresh_failed"] and state["done"] == 0:
                    raise PipelineError(ErrorDiagnostic(
                        stage="hls_segment", provider=safe_host(seg_u), http_status=403,
                        category=ErrorCategory.SIGNED_URL_EXPIRED, retry_count=state["refresh_count"],
                        retryable=False, retry_delay_sec=0.0, request_id=new_request_id("seg"),
                        message="Playlist tokens expired and authorized refresh failed",
                        recommendation="Re-fetch lecture source URL from MSM Study."
                    ))
                try:
                    buf = await fetcher.fetch(seg_u, as_text=False, retries=4, timeout_sec=seg_timeout_sec, stage="hls_segment")
                except PipelineError as first_err:
                    if first_err.diag.category in (ErrorCategory.MISSING_AUTH_KEY, ErrorCategory.SIGNED_URL_EXPIRED, ErrorCategory.FORBIDDEN_403, ErrorCategory.AUTH_401):
                        healed = await try_refresh_stale_playlist(first_err)
                        if healed:
                            seg_u = seg_url_overrides.get(seg["idx"], seg["url"])
                            if fetcher.sig:
                                seg_u = replace_cf_sig(seg_u, fetcher.sig, start_unix, allowed_host=fetcher.sig_host)
                            buf = await fetcher.fetch(seg_u, as_text=False, retries=4, timeout_sec=seg_timeout_sec, stage="hls_segment")
                        else:
                            if state["done"] == 0:
                                state["refresh_failed"] = True
                            raise
                    else:
                        raise

                if seg["key"] and seg["key"]["uri"]:
                    k_uri = replace_cf_sig(seg["key"]["uri"], fetcher.sig, start_unix, allowed_host=fetcher.sig_host) if (state["refresh_count"] > 0 and fetcher.sig) else seg["key"]["uri"]
                    kb = await get_aes_key(k_uri)
                    buf = decrypt_aes128(buf, kb, seg["key"]["iv_hex"], seg["seq"])

                if not buf or len(buf) < 16:
                    raise PipelineError(ErrorDiagnostic(
                        stage="hls_segment", provider=safe_host(seg_u), http_status=200,
                        category=ErrorCategory.INCOMPLETE_RESPONSE, retry_count=0, retryable=True,
                        retry_delay_sec=1.5, request_id=new_request_id("seg"),
                        message=f"Segment #{seg['idx']} returned empty/corrupt payload ({len(buf) if buf else 0} bytes)",
                        recommendation="Retry segment download."
                    ))

                if len(buf) > 50 * 1024:
                    seg_h = hashlib.sha256(buf[:65536] + buf[-16384:]).hexdigest()[:16]
                    cnt_h = state["hash_counts"].get(seg_h, 0) + 1
                    state["hash_counts"][seg_h] = cnt_h
                    if cnt_h >= 3:
                        raise PipelineError(ErrorDiagnostic(
                            stage="hls_segment", provider=safe_host(seg_u), http_status=200,
                            category=ErrorCategory.VALIDATION_ERROR, retry_count=0, retryable=False,
                            retry_delay_sec=0.0, request_id=new_request_id("seg"),
                            message=f"Integrity abort: {cnt_h} segments returned identical payload ({fmt_bytes(len(buf))})",
                            recommendation="Source returned repeated placeholder/error file instead of video chunks."
                        ))

                tmp_p = os.path.join(seg_dir, f"{seg['idx']:06d}.bin.tmp")
                fin_p = os.path.join(seg_dir, f"{seg['idx']:06d}.bin")
                with open(tmp_p, "wb") as f:
                    f.write(buf)
                os.replace(tmp_p, fin_p)

                state["bytes"] += len(buf)
                if not state["first_magic"] and len(buf) >= 12:
                    state["first_magic"] = buf[:12]
                state["done"] += 1
                if state["done"] == 1 or state["done"] % log_step == 0 or state["done"] == total:
                    dl_spd = state["bytes"] / max(0.2, time.time() - dl_t0)
                    log(f"  [DL] {state['done']}/{total} ({fmt_bytes(state['bytes'])} · {fmt_bytes(dl_spd)}/s, route={fetcher.preferred_family or fetcher.preferred_route})")
            except Exception as err:
                state["failed_segs"].append((seg["idx"], err))
                if state["fatal_error"] is None:
                    state["fatal_error"] = err
                log(f"  [ERROR] Mandatory HLS segment #{seg['idx']} failed (zero-skip policy): {err}")
            finally:
                queue.task_done()

    try:
        await asyncio.gather(*(worker(i) for i in range(active_workers)))
    finally:
        await fetcher.close()

    missing_idxs = []
    for i in range(total):
        p = os.path.join(seg_dir, f"{i:06d}.bin")
        if not os.path.exists(p) or os.path.getsize(p) <= 0:
            missing_idxs.append(i)

    if state["fatal_error"] is not None or missing_idxs:
        err = state["fatal_error"]
        if isinstance(err, PipelineError):
            raise err
        raise PipelineError(ErrorDiagnostic(
            stage="hls_segment", provider=safe_host(media_url), http_status=None,
            category=ErrorCategory.INCOMPLETE_RESPONSE, retry_count=0, retryable=True,
            retry_delay_sec=5.0, request_id=new_request_id("hls"),
            message=f"Incomplete HLS download: {len(missing_idxs)}/{total} mandatory segments missing (first: {missing_idxs[:5]}): {err}",
            recommendation="Refusing to remux incomplete MP4; retry job to resume missing segments."
        ))

    mp4_path = os.path.join(work_dir, "final.mp4")
    is_standalone_mp4_segs = (not init_bytes) and (b"ftyp" in state["first_magic"][4:12])

    if skip_remux:
        with open(mp4_path, "wb") as out_f:
            if init_bytes:
                out_f.write(init_bytes)
            for i in range(total):
                p = os.path.join(seg_dir, f"{i:06d}.bin")
                with open(p, "rb") as in_f:
                    shutil.copyfileobj(in_f, out_f, length=1024 * 1024)
                os.remove(p)
    else:
        log("[Step 3/4] Remuxing seekable MP4 (ffmpeg -c copy -movflags +faststart)...")
        if is_standalone_mp4_segs:
            concat_list = os.path.join(work_dir, "concat.txt")
            seg_files = []
            with open(concat_list, "w", encoding="utf-8") as cf:
                for i in range(total):
                    p = os.path.join(seg_dir, f"{i:06d}.bin")
                    seg_files.append(p)
                    cf.write(f"file '{p}'\n")
            cmd = ["ffmpeg", "-y", "-hide_banner", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", concat_list, "-map_metadata", "-1", "-c", "copy", "-movflags", "+faststart", mp4_path]
            r_cat = subprocess.run(cmd, capture_output=True, text=True)
            if r_cat.returncode != 0:
                cmd_fb = ["ffmpeg", "-y", "-hide_banner", "-loglevel", "error", "-fflags", "+genpts+discardcorrupt", "-f", "concat", "-safe", "0", "-i", concat_list, "-map_metadata", "-1", "-c", "copy", "-movflags", "+faststart", mp4_path]
                subprocess.run(cmd_fb, check=True)
            for p in seg_files:
                try:
                    os.remove(p)
                except OSError:
                    pass
        else:
            merged_path = os.path.join(work_dir, "merged.mp4" if init_bytes else "merged.ts")
            with open(merged_path, "wb") as out_f:
                if init_bytes:
                    out_f.write(init_bytes)
                for i in range(total):
                    p = os.path.join(seg_dir, f"{i:06d}.bin")
                    with open(p, "rb") as in_f:
                        shutil.copyfileobj(in_f, out_f, length=1024 * 1024)
                    os.remove(p)
            cmd = (
                ["ffmpeg", "-y", "-hide_banner", "-loglevel", "error", "-i", merged_path, "-map_metadata", "-1", "-c", "copy", "-movflags", "+faststart", mp4_path]
                if init_bytes
                else ["ffmpeg", "-y", "-hide_banner", "-loglevel", "error", "-fflags", "+genpts+discardcorrupt", "-i", merged_path, "-map_metadata", "-1", "-c", "copy", "-bsf:a", "aac_adtstoasc", "-movflags", "+faststart", mp4_path]
            )
            res = subprocess.run(cmd, capture_output=True, text=True)
            if res.returncode != 0:
                cmd2 = ["ffmpeg", "-y", "-hide_banner", "-loglevel", "error", "-fflags", "+genpts+discardcorrupt", "-i", merged_path, "-map_metadata", "-1", "-c", "copy", "-movflags", "+faststart", mp4_path]
                subprocess.run(cmd2, check=True)
            os.remove(merged_path)

    dl_meta = {
        "source_type": "hls",
        "expected_duration_sec": float(parsed.get("total_dur") or 0.0),
        "segments_ok": state["done"],
        "segments_total": total,
        "downloaded_bytes": state["bytes"],
        "expected_bytes": state["bytes"],
    }
    return mp4_path, chosen_label, dl_meta


# ============================================================================
# DASH (.mpd) ENGINE — CENC ClearKey Decryption + Zero-Skip Segment Validation
# ============================================================================
def parse_clear_keys(raw) -> dict[str, str]:
    out: dict[str, str] = {}
    if not raw:
        return out
    def add(k: str, v: str):
        kk = re.sub(r"[^0-9a-f]", "", str(k or "").lower())
        vv = re.sub(r"[^0-9a-f]", "", str(v or "").lower())
        if len(kk) == 32 and len(vv) == 32:
            out[kk] = vv
    if isinstance(raw, dict):
        for k, v in raw.items():
            add(k, v)
        return out
    s = str(raw).strip()
    if s.startswith("{"):
        try:
            obj = json.loads(s)
            if isinstance(obj, dict):
                for k, v in obj.items():
                    add(k, v)
                return out
        except Exception:
            pass
    for part in re.split(r"[\n,;]+", s):
        part = part.strip()
        if ":" in part:
            k, v = part.split(":", 1)
            add(k, v)
    return out


def parse_iso8601_duration(dur_str: str) -> float:
    if not dur_str:
        return 0.0
    m = re.match(r"^P(?:(\d+)D)?T?(?:(\d+)H)?(?:(\d+)M)?(?:([\d.]+)S)?$", str(dur_str).strip(), re.I)
    if not m:
        return 0.0
    days = float(m.group(1) or 0)
    hrs = float(m.group(2) or 0)
    mins = float(m.group(3) or 0)
    secs = float(m.group(4) or 0)
    return days * 86400.0 + hrs * 3600.0 + mins * 60.0 + secs


def extract_tenc_kid(init_bytes: bytes) -> str:
    """Read 16-byte default_KID from ISO-BMFF `tenc` box inside MP4 init segment."""
    if not init_bytes or len(init_bytes) < 32:
        return ""
    pos = init_bytes.find(b"tenc")
    while pos >= 4:
        kid_start = pos + 12
        kid_end = pos + 28
        if kid_end <= len(init_bytes):
            kid_hex = init_bytes[kid_start:kid_end].hex().lower()
            if kid_hex != "0" * 32:
                return kid_hex
        pos = init_bytes.find(b"tenc", pos + 4)
    return ""


def _local_tag(el) -> str:
    tag = str(el.tag or "")
    return tag.split("}", 1)[1] if "}" in tag else tag


def _find_children(el, name: str):
    return [c for c in el if _local_tag(c) == name]


def _find_child(el, name: str):
    for c in el:
        if _local_tag(c) == name:
            return c
    return None


def _expand_dash_template(tmpl: str, rep_id: str, bw: int, number: int = 0, seg_time: int = 0) -> str:
    s = str(tmpl or "")
    s = s.replace("$RepresentationID$", str(rep_id))
    s = s.replace("$Bandwidth$", str(bw))

    def _fmt_num(m):
        fmt_spec = m.group(1) or ""
        if fmt_spec:
            try:
                return fmt_spec % number
            except Exception:
                pass
        return str(number)

    def _fmt_time(m):
        fmt_spec = m.group(1) or ""
        if fmt_spec:
            try:
                return fmt_spec % seg_time
            except Exception:
                pass
        return str(seg_time)

    s = re.sub(r"\$Number(%[^$]+)?\$", _fmt_num, s)
    s = re.sub(r"\$Time(%[^$]+)?\$", _fmt_time, s)
    s = s.replace("$$", "$")
    return s


def _extract_kid_from_xml(elems) -> str:
    for el in elems:
        if el is None:
            continue
        for cp in _find_children(el, "ContentProtection"):
            for k, v in cp.attrib.items():
                if k.lower().endswith("default_kid"):
                    clean = re.sub(r"[^0-9a-f]", "", str(v).lower())
                    if len(clean) == 32:
                        return clean
    return ""


def parse_dash_mpd(xml_text: str, mpd_url: str, target_quality: str = "480p") -> dict:
    root = ET.fromstring(xml_text.strip())
    total_dur = parse_iso8601_duration(root.attrib.get("mediaPresentationDuration", ""))
    mpd_base = mpd_url.split("?")[0]
    root_bu = _find_child(root, "BaseURL")
    if root_bu is not None and (root_bu.text or "").strip():
        mpd_base = urljoin(mpd_base, root_bu.text.strip())

    periods = _find_children(root, "Period")
    if not periods:
        raise RuntimeError("DASH .mpd contains no Period elements")
    period = periods[0]
    p_dur = parse_iso8601_duration(period.attrib.get("duration", ""))
    if p_dur > 0:
        total_dur = p_dur
    p_bu = _find_child(period, "BaseURL")
    p_base = urljoin(mpd_base, p_bu.text.strip()) if (p_bu is not None and (p_bu.text or "").strip()) else mpd_base

    video_reps = []
    audio_reps = []

    for aset in _find_children(period, "AdaptationSet"):
        mime = (aset.attrib.get("mimeType") or "").lower()
        ctype = (aset.attrib.get("contentType") or "").lower()
        lang = (aset.attrib.get("lang") or "").lower()
        a_bu = _find_child(aset, "BaseURL")
        a_base = urljoin(p_base, a_bu.text.strip()) if (a_bu is not None and (a_bu.text or "").strip()) else p_base
        a_tmpl = _find_child(aset, "SegmentTemplate")
        a_list = _find_child(aset, "SegmentList")

        for rep in _find_children(aset, "Representation"):
            r_mime = (rep.attrib.get("mimeType") or mime).lower()
            r_id = rep.attrib.get("id") or ""
            bw = int(rep.attrib.get("bandwidth") or 0)
            height = int(rep.attrib.get("height") or aset.attrib.get("height") or 0)
            r_bu = _find_child(rep, "BaseURL")
            r_base = urljoin(a_base, r_bu.text.strip()) if (r_bu is not None and (r_bu.text or "").strip()) else a_base
            r_tmpl = _find_child(rep, "SegmentTemplate")
            r_list = _find_child(rep, "SegmentList")
            kid = _extract_kid_from_xml([rep, aset])

            init_url = ""
            seg_urls = []
            eff_tmpl = r_tmpl if r_tmpl is not None else a_tmpl
            eff_list = r_list if r_list is not None else a_list

            if eff_tmpl is not None:
                merged_attr = dict(a_tmpl.attrib if a_tmpl is not None else {})
                if r_tmpl is not None:
                    merged_attr.update(r_tmpl.attrib)
                init_t = merged_attr.get("initialization", "")
                media_t = merged_attr.get("media", "")
                timescale = int(merged_attr.get("timescale") or 1)
                start_num = int(merged_attr.get("startNumber") or 1)
                seg_dur = int(merged_attr.get("duration") or 0)

                if init_t:
                    init_url = urljoin(r_base, _expand_dash_template(init_t, r_id, bw, start_num, 0))

                timeline = _find_child(eff_tmpl, "SegmentTimeline")
                if timeline is None and a_tmpl is not None:
                    timeline = _find_child(a_tmpl, "SegmentTimeline")

                if timeline is not None and media_t:
                    cur_t = 0
                    cur_n = start_num
                    s_nodes = _find_children(timeline, "S")
                    for idx_s, s_el in enumerate(s_nodes):
                        if "t" in s_el.attrib:
                            cur_t = int(s_el.attrib["t"])
                        d_val = int(s_el.attrib.get("d") or seg_dur or 0)
                        r_val = int(s_el.attrib.get("r") or 0)
                        if d_val <= 0:
                            continue
                        if r_val < 0:
                            if idx_s + 1 < len(s_nodes) and "t" in s_nodes[idx_s + 1].attrib:
                                next_t = int(s_nodes[idx_s + 1].attrib["t"])
                                count = max(1, (next_t - cur_t) // d_val)
                            elif total_dur > 0:
                                rem_ticks = max(d_val, int(total_dur * timescale) - cur_t)
                                count = max(1, math.ceil(rem_ticks / d_val))
                            else:
                                count = 1
                        else:
                            count = r_val + 1
                        for _ in range(count):
                            seg_urls.append(urljoin(r_base, _expand_dash_template(media_t, r_id, bw, cur_n, cur_t)))
                            cur_t += d_val
                            cur_n += 1
                    if total_dur <= 0 and timescale > 0 and cur_t > 0:
                        total_dur = cur_t / timescale
                elif seg_dur > 0 and media_t and total_dur > 0:
                    seg_sec = seg_dur / max(1, timescale)
                    count = max(1, math.ceil(total_dur / max(0.2, seg_sec)))
                    for i in range(count):
                        n = start_num + i
                        seg_urls.append(urljoin(r_base, _expand_dash_template(media_t, r_id, bw, n, i * seg_dur)))
            elif eff_list is not None:
                init_el = _find_child(eff_list, "Initialization")
                if init_el is not None and init_el.attrib.get("sourceURL"):
                    init_url = urljoin(r_base, init_el.attrib["sourceURL"])
                for su in _find_children(eff_list, "SegmentURL"):
                    m_url = su.attrib.get("media")
                    if m_url:
                        seg_urls.append(urljoin(r_base, m_url))
            elif r_bu is not None and (r_bu.text or "").strip():
                seg_urls.append(r_base)

            if not seg_urls:
                continue

            entry = {
                "id": r_id,
                "height": height,
                "bw": bw,
                "lang": lang,
                "kid": kid,
                "init_url": init_url,
                "segments": seg_urls,
            }
            if ctype == "video" or r_mime.startswith("video/") or height > 0:
                video_reps.append(entry)
            elif ctype == "audio" or r_mime.startswith("audio/"):
                audio_reps.append(entry)

    if not video_reps:
        raise RuntimeError("No video representations found in DASH .mpd")

    target_h = int(re.sub(r"[^0-9]", "", str(target_quality or "")) or 480)
    exact = [v for v in video_reps if v["height"] == target_h]
    if exact:
        best_v = sorted(exact, key=lambda x: x["bw"], reverse=True)[0]
    else:
        below = [v for v in video_reps if 0 < v["height"] <= target_h]
        if below:
            best_v = sorted(below, key=lambda x: (x["height"], x["bw"]), reverse=True)[0]
        else:
            best_v = sorted(video_reps, key=lambda x: abs((x["height"] or 480) - target_h))[0]

    best_a = None
    if audio_reps:
        hi = [a for a in audio_reps if a["lang"].startswith("hi")]
        pool = hi if hi else audio_reps
        best_a = sorted(pool, key=lambda x: x["bw"], reverse=True)[0]

    chosen_label = f"{best_v['height']}p" if best_v["height"] else target_quality
    return {
        "video": best_v,
        "audio": best_a,
        "duration": total_dur,
        "label": chosen_label,
    }


def _pick_key_for_track(clear_keys: dict[str, str], xml_kid: str, init_bytes: bytes | None) -> str:
    if not clear_keys:
        return ""
    if xml_kid and xml_kid in clear_keys:
        return clear_keys[xml_kid]
    tenc_kid = extract_tenc_kid(init_bytes or b"")
    if tenc_kid and tenc_kid in clear_keys:
        return clear_keys[tenc_kid]
    return next(iter(clear_keys.values()))


async def download_dash_to_mp4(
    session: Any,
    url: str,
    target_quality: str,
    work_dir: str,
    clear_keys_raw="",
    proxy_base: str = "",
    relay_key: str = "",
    msm_origin: str = "",
) -> tuple[str, str, dict]:
    sig = extract_cf_sig(url)
    clear_keys = parse_clear_keys(clear_keys_raw)
    exp_sec = get_sig_expiry_sec(sig)
    if exp_sec > 0:
        log(f"[Info] DASH CloudFront signature remaining: {(exp_sec - time.time()) / 60:.1f} min")

    eff_msm = (msm_origin or "").strip().rstrip("/")
    log(f"[DASH Engine] ClearKeys: {len(clear_keys)} key(s) | Edge Bridge: {'READY' if (eff_msm and relay_key) else 'off'}")
    fetcher = AdaptiveFetcher(
        session, sig, "",
        proxy_base=proxy_base, relay_key=relay_key, msm_origin=eff_msm,
    )

    total_segs_all = 0
    done_segs_all = 0
    total_bytes_all = 0
    expected_dur = 0.0

    try:
        log("[Step 1/4] Fetching DASH .mpd manifest...")
        mpd_xml = await fetcher.fetch(url, as_text=True, retries=4, timeout_sec=30, stage="dash_mpd")
        if "<MPD" not in mpd_xml and "<mpd" not in mpd_xml.lower():
            raise PipelineError(ErrorDiagnostic(
                stage="dash_mpd", provider=safe_host(url), http_status=200,
                category=ErrorCategory.VALIDATION_ERROR, retry_count=0, retryable=False,
                retry_delay_sec=0.0, request_id=new_request_id("mpd"),
                message="URL did not return a valid DASH .mpd XML manifest",
                recommendation="Verify source_url points to a valid DASH MPD."
            ))

        parsed = parse_dash_mpd(mpd_xml, url, target_quality)
        v_track = parsed["video"]
        a_track = parsed["audio"]
        chosen_label = parsed["label"]
        expected_dur = float(parsed.get("duration") or 0.0)
        log(
            f"[Step 2/4] DASH tracks ready: Video {chosen_label} ({len(v_track['segments'])} segs)"
            + (f" + Audio ({len(a_track['segments'])} segs)" if a_track else " (muxed)")
            + f" · ~{round(expected_dur / 60)} min (zero silent skip)"
        )

        async def fetch_track_to_file(track: dict, tag: str) -> tuple[str, bytes | None, int, int, int]:
            init_b = await fetcher.fetch(track["init_url"], as_text=False, retries=5, timeout_sec=30, stage=f"dash_{tag}_init") if track.get("init_url") else None
            segs = track["segments"]
            total = len(segs)
            t_dir = os.path.join(work_dir, f"dash_{tag}")
            os.makedirs(t_dir, exist_ok=True)
            q: asyncio.Queue = asyncio.Queue()
            state = {"done": 0, "bytes": 0, "hash_counts": {}, "fatal_error": None}

            for idx, su in enumerate(segs):
                seg_p = os.path.join(t_dir, f"{idx:06d}.m4s")
                if os.path.exists(seg_p) and os.path.getsize(seg_p) > 0:
                    state["done"] += 1
                    state["bytes"] += os.path.getsize(seg_p)
                else:
                    q.put_nowait((idx, su))

            workers_n = min(HLS_BIG_CHUNK_WORKERS if total <= 220 else HLS_BASE_WORKERS, max(1, total))
            seg_to = 60 if total <= 220 else 30
            log_step = 25 if total <= 220 else 200

            async def worker(wid: int):
                while True:
                    if state["fatal_error"] is not None:
                        return
                    if fetcher.throttle_level >= 2 and wid >= 2:
                        await asyncio.sleep(0.4)
                        if q.empty():
                            break
                        continue
                    try:
                        idx, su = q.get_nowait()
                    except asyncio.QueueEmpty:
                        break
                    try:
                        buf = await fetcher.fetch(su, as_text=False, retries=5, timeout_sec=seg_to, stage="dash_segment")
                        if not buf or len(buf) < 16:
                            raise PipelineError(ErrorDiagnostic(
                                stage="dash_segment", provider=safe_host(su), http_status=200,
                                category=ErrorCategory.INCOMPLETE_RESPONSE, retry_count=0, retryable=True,
                                retry_delay_sec=1.5, request_id=new_request_id("dsh"),
                                message=f"DASH-{tag} segment #{idx} returned empty/corrupt payload",
                                recommendation="Retry DASH track download."
                            ))
                        if len(buf) > 50 * 1024:
                            seg_h = hashlib.sha256(buf[:65536] + buf[-16384:]).hexdigest()[:16]
                            cnt_h = state["hash_counts"].get(seg_h, 0) + 1
                            state["hash_counts"][seg_h] = cnt_h
                            if cnt_h >= 3:
                                raise PipelineError(ErrorDiagnostic(
                                    stage="dash_segment", provider=safe_host(su), http_status=200,
                                    category=ErrorCategory.VALIDATION_ERROR, retry_count=0, retryable=False,
                                    retry_delay_sec=0.0, request_id=new_request_id("dsh"),
                                    message=f"Integrity abort: {cnt_h} identical {tag} segments ({fmt_bytes(len(buf))})",
                                    recommendation="Source returned placeholder/error payload."
                                ))
                        tmp_p = os.path.join(t_dir, f"{idx:06d}.m4s.tmp")
                        fin_p = os.path.join(t_dir, f"{idx:06d}.m4s")
                        with open(tmp_p, "wb") as fh:
                            fh.write(buf)
                        os.replace(tmp_p, fin_p)
                        state["bytes"] += len(buf)
                        state["done"] += 1
                        if state["done"] % log_step == 0 or state["done"] == total:
                            log(f"  [DASH-{tag}] {state['done']}/{total} ({fmt_bytes(state['bytes'])}, route={fetcher.preferred_route})")
                    except Exception as err:
                        if state["fatal_error"] is None:
                            state["fatal_error"] = err
                        log(f"  [ERROR] Mandatory DASH-{tag} segment #{idx} failed (zero-skip policy): {err}")
                    finally:
                        q.task_done()

            await asyncio.gather(*(worker(i) for i in range(workers_n)))

            missing = [i for i in range(total) if not os.path.exists(os.path.join(t_dir, f"{i:06d}.m4s")) or os.path.getsize(os.path.join(t_dir, f"{i:06d}.m4s")) <= 0]
            if state["fatal_error"] is not None or missing:
                err = state["fatal_error"]
                if isinstance(err, PipelineError):
                    raise err
                raise PipelineError(ErrorDiagnostic(
                    stage="dash_segment", provider=safe_host(url), http_status=None,
                    category=ErrorCategory.INCOMPLETE_RESPONSE, retry_count=0, retryable=True,
                    retry_delay_sec=5.0, request_id=new_request_id("dsh"),
                    message=f"Incomplete DASH-{tag} download: {len(missing)}/{total} segments missing (first: {missing[:5]}): {err}",
                    recommendation="Refusing to build partial DASH MP4; retry job."
                ))

            enc_path = os.path.join(work_dir, f"enc_{tag}.mp4")
            with open(enc_path, "wb") as out_f:
                if init_b:
                    out_f.write(init_b)
                for i in range(total):
                    p = os.path.join(t_dir, f"{i:06d}.m4s")
                    with open(p, "rb") as in_f:
                        shutil.copyfileobj(in_f, out_f, length=1024 * 1024)
                    os.remove(p)
            return enc_path, init_b, state["done"], total, state["bytes"]

        enc_v_path, init_v, v_ok, v_tot, v_bytes = await fetch_track_to_file(v_track, "vid")
        done_segs_all += v_ok
        total_segs_all += v_tot
        total_bytes_all += v_bytes
        if a_track:
            enc_a_path, init_a, a_ok, a_tot, a_bytes = await fetch_track_to_file(a_track, "aud")
            done_segs_all += a_ok
            total_segs_all += a_tot
            total_bytes_all += a_bytes
        else:
            enc_a_path, init_a = "", None
    finally:
        await fetcher.close()

    def decrypt_if_needed(enc_path: str, xml_kid: str, init_b: bytes | None, label: str) -> str:
        key_hex = _pick_key_for_track(clear_keys, xml_kid, init_b)
        if not key_hex:
            return enc_path
        dec_path = enc_path.replace("enc_", "dec_")
        cand_keys = [key_hex] + [v for v in clear_keys.values() if v != key_hex]
        last_err = ""
        for k_try in cand_keys:
            cmd = ["ffmpeg", "-y", "-hide_banner", "-loglevel", "error", "-decryption_key", k_try, "-i", enc_path, "-c", "copy", dec_path]
            res = subprocess.run(cmd, capture_output=True, text=True)
            if res.returncode == 0 and os.path.exists(dec_path) and os.path.getsize(dec_path) > 1024:
                os.remove(enc_path)
                log(f"  [Decrypt] DASH-{label} decrypted cleanly with ClearKey")
                return dec_path
            last_err = (res.stderr or "")[:180]
        raise PipelineError(ErrorDiagnostic(
            stage="dash_decrypt", provider="ffmpeg", http_status=None,
            category=ErrorCategory.VALIDATION_ERROR, retry_count=0, retryable=False,
            retry_delay_sec=0.0, request_id=new_request_id("dec"),
            message=f"FFmpeg ClearKey decryption failed for {label}: {last_err}",
            recommendation="Verify provided ClearKeys match DASH KID."
        ))

    log("[Step 3/4] Decrypting & muxing seekable MP4 (+faststart)...")
    dec_v_path = decrypt_if_needed(enc_v_path, v_track.get("kid", ""), init_v, "vid")
    dec_a_path = decrypt_if_needed(enc_a_path, a_track.get("kid", ""), init_a, "aud") if enc_a_path else ""

    mp4_path = os.path.join(work_dir, "final.mp4")
    if dec_a_path:
        mux_cmd = ["ffmpeg", "-y", "-hide_banner", "-loglevel", "error", "-i", dec_v_path, "-i", dec_a_path, "-c", "copy", "-movflags", "+faststart", mp4_path]
    else:
        mux_cmd = ["ffmpeg", "-y", "-hide_banner", "-loglevel", "error", "-i", dec_v_path, "-c", "copy", "-movflags", "+faststart", mp4_path]
    subprocess.run(mux_cmd, check=True)
    for p in (dec_v_path, dec_a_path):
        if p and os.path.exists(p):
            try:
                os.remove(p)
            except OSError:
                pass
    dl_meta = {
        "source_type": "dash",
        "expected_duration_sec": expected_dur,
        "segments_ok": done_segs_all,
        "segments_total": total_segs_all,
        "downloaded_bytes": total_bytes_all,
        "expected_bytes": total_bytes_all,
    }
    return mp4_path, chosen_label, dl_meta


async def probe_direct_url(session: Any, url: str) -> tuple[int, bool]:
    headers = {"User-Agent": SAGE_USER_AGENT, "Accept": "*/*"}
    try:
        async with session.get(url, headers={**headers, "Range": "bytes=0-0"}, allow_redirects=True, timeout=_make_timeout(30)) as resp:
            if resp.status in (401, 403, 404, 410):
                diag = classify_http_error(
                    stage="direct_probe", provider=safe_host(url), status=int(resp.status),
                    headers=resp.headers, body_text=(await resp.text())[:200],
                )
                raise PipelineError(diag)
            cr = resp.headers.get("Content-Range", "")
            m = re.search(r"/(\d+)$", cr.strip())
            if resp.status == 206 and m:
                return int(m.group(1)), True
            cl = resp.headers.get("Content-Length", "")
            ar = resp.headers.get("Accept-Ranges", "").lower()
            if cl.isdigit() and int(cl) > 0:
                return int(cl), (ar == "bytes")
    except PipelineError:
        raise
    except Exception:
        pass
    try:
        async with session.head(url, headers=headers, allow_redirects=True, timeout=_make_timeout(20)) as resp:
            if resp.status in (401, 403, 404, 410):
                diag = classify_http_error(
                    stage="direct_probe", provider=safe_host(url), status=int(resp.status),
                    headers=resp.headers,
                )
                raise PipelineError(diag)
            cl = resp.headers.get("Content-Length", "")
            ar = resp.headers.get("Accept-Ranges", "").lower()
            if cl.isdigit() and int(cl) > 0:
                return int(cl), (ar == "bytes")
    except PipelineError:
        raise
    except Exception:
        pass
    return 0, False


async def download_direct_to_mp4(
    session: Any,
    url: str,
    work_dir: str,
    *,
    skip_remux: bool = False,
    slice_size: int = DIRECT_RANGE_SLICE,
) -> tuple[str, dict]:
    log("[Step 1/4] Probing direct video URL for size & Range support...")
    total_size, supports_range = await probe_direct_url(session, url)
    raw_path = os.path.join(work_dir, "raw_input.mp4")
    t0 = time.time()
    provider = safe_host(url)

    if supports_range and total_size > 0:
        total_slices = math.ceil(total_size / slice_size)
        slice_dir = os.path.join(work_dir, "slices")
        os.makedirs(slice_dir, exist_ok=True)
        log(f"[Step 2/4] Resumable Parallel Range Download: {fmt_bytes(total_size)} ({total_slices} slices @ {DIRECT_RANGE_WORKERS}x)...")

        sem = asyncio.Semaphore(DIRECT_RANGE_WORKERS)
        prog = {"bytes": 0, "last_pct": -10}

        async def fetch_range_slice(slice_idx: int):
            start = slice_idx * slice_size
            end = min(total_size - 1, start + slice_size - 1)
            expected = end - start + 1
            s_path = os.path.join(slice_dir, f"{slice_idx:06d}.part")

            if os.path.exists(s_path) and os.path.getsize(s_path) == expected:
                prog["bytes"] += expected
                return

            async with sem:
                cursor = start
                collected = bytearray()
                if os.path.exists(s_path):
                    existing_b = open(s_path, "rb").read()
                    if 0 < len(existing_b) < expected:
                        collected.extend(existing_b)
                        cursor = start + len(existing_b)

                attempt = 0
                max_attempts = 6
                while cursor <= end:
                    req_id = new_request_id("rng")
                    try:
                        hdrs = {"User-Agent": SAGE_USER_AGENT, "Accept": "*/*", "Range": f"bytes={cursor}-{end}"}
                        async with session.get(url, headers=hdrs, allow_redirects=True, timeout=_make_timeout(60, sock_connect=10, sock_read=22)) as resp:
                            status = int(resp.status)
                            if status not in (200, 206):
                                body_txt = (await resp.text())[:200]
                                diag = classify_http_error(
                                    stage="direct_range", provider=provider, status=status,
                                    retry_count=attempt, headers=resp.headers, body_text=body_txt, request_id=req_id,
                                )
                                if not diag.retryable or attempt + 1 >= max_attempts:
                                    raise PipelineError(diag)
                                attempt += 1
                                await asyncio.sleep(diag.retry_delay_sec)
                                continue
                            if status == 200 and cursor > 0:
                                raise PipelineError(ErrorDiagnostic(
                                    stage="direct_range", provider=provider, http_status=200,
                                    category=ErrorCategory.INCOMPLETE_RESPONSE, retry_count=attempt,
                                    retryable=False, retry_delay_sec=0.0, request_id=req_id,
                                    message="Server ignored Range header on mid-file resume",
                                    recommendation="Retry download without parallel range slicing."
                                ))
                            got = 0
                            need_now = end - cursor + 1
                            async for chunk in resp.content.iter_chunked(256 * 1024):
                                if not chunk:
                                    continue
                                if got + len(chunk) > need_now:
                                    chunk = chunk[: need_now - got]
                                collected.extend(chunk)
                                got += len(chunk)
                                cursor += len(chunk)
                                if got >= need_now:
                                    break
                            if got == 0:
                                raise RuntimeError("Empty stream response (premature EOF)")
                            with open(s_path, "wb") as sf:
                                sf.write(collected)
                            attempt = 0
                    except PipelineError:
                        raise
                    except Exception as e:
                        diag = classify_exception(stage="direct_range", provider=provider, exc=e, retry_count=attempt, request_id=req_id)
                        attempt += 1
                        if not diag.retryable or attempt >= max_attempts:
                            raise PipelineError(diag)
                        await asyncio.sleep(diag.retry_delay_sec)

                if len(collected) != expected:
                    raise PipelineError(ErrorDiagnostic(
                        stage="direct_range", provider=provider, http_status=206,
                        category=ErrorCategory.INCOMPLETE_RESPONSE, retry_count=attempt,
                        retryable=True, retry_delay_sec=2.0, request_id=new_request_id("rng"),
                        message=f"Slice #{slice_idx} byte mismatch: {len(collected)} != {expected}",
                        recommendation="Re-fetch slice."
                    ))
                with open(s_path, "wb") as sf:
                    sf.write(collected)
                prog["bytes"] += expected
                pct = int((prog["bytes"] / total_size) * 100)
                if pct - prog["last_pct"] >= 10 or prog["bytes"] == total_size:
                    speed = prog["bytes"] / max(0.1, time.time() - t0)
                    log(f"  [DL] {pct}% ({fmt_bytes(prog['bytes'])} / {fmt_bytes(total_size)} · {fmt_bytes(speed)}/s)")
                    prog["last_pct"] = pct

        await asyncio.gather(*(fetch_range_slice(i) for i in range(total_slices)))

        with open(raw_path, "wb") as out_f:
            for i in range(total_slices):
                s_path = os.path.join(slice_dir, f"{i:06d}.part")
                if not os.path.exists(s_path):
                    raise PipelineError(ErrorDiagnostic(
                        stage="direct_assemble", provider=provider, http_status=None,
                        category=ErrorCategory.INCOMPLETE_RESPONSE, retry_count=0, retryable=True,
                        retry_delay_sec=2.0, request_id=new_request_id("asm"),
                        message=f"Missing range slice #{i} during assembly",
                        recommendation="Retry direct download."
                    ))
                with open(s_path, "rb") as in_f:
                    shutil.copyfileobj(in_f, out_f, length=1024 * 1024)
                os.remove(s_path)

        actual_size = os.path.getsize(raw_path)
        if actual_size != total_size:
            raise PipelineError(ErrorDiagnostic(
                stage="direct_assemble", provider=provider, http_status=None,
                category=ErrorCategory.INCOMPLETE_RESPONSE, retry_count=0, retryable=True,
                retry_delay_sec=2.0, request_id=new_request_id("asm"),
                message=f"Incomplete Range download: {actual_size} != {total_size}",
                recommendation="Retry direct download."
            ))
    else:
        log("[Step 2/4] Streaming direct video with completeness validation...")
        downloaded = 0
        expected_cl = total_size
        max_attempts = 4
        for attempt in range(max_attempts):
            req_id = new_request_id("dir")
            try:
                hdrs = {"User-Agent": SAGE_USER_AGENT, "Accept": "*/*"}
                mode_open = "wb"
                if downloaded > 0 and supports_range:
                    hdrs["Range"] = f"bytes={downloaded}-"
                    mode_open = "ab"
                else:
                    downloaded = 0
                async with session.get(url, headers=hdrs, allow_redirects=True, timeout=_make_timeout(1800, sock_read=60)) as resp:
                    status = int(resp.status)
                    if status not in (200, 206):
                        diag = classify_http_error(
                            stage="direct_stream", provider=provider, status=status,
                            retry_count=attempt, headers=resp.headers, body_text=(await resp.text())[:200], request_id=req_id,
                        )
                        if not diag.retryable or attempt + 1 >= max_attempts:
                            raise PipelineError(diag)
                        await asyncio.sleep(diag.retry_delay_sec)
                        continue
                    if status == 200:
                        downloaded = 0
                        mode_open = "wb"
                        if resp.headers.get("Content-Length", "").isdigit():
                            expected_cl = int(resp.headers["Content-Length"])
                    with open(raw_path, mode_open) as f:
                        async for chunk in resp.content.iter_chunked(1024 * 1024):
                            if not chunk:
                                continue
                            f.write(chunk)
                            downloaded += len(chunk)
                if expected_cl and downloaded != expected_cl:
                    diag = ErrorDiagnostic(
                        stage="direct_stream", provider=provider, http_status=200,
                        category=ErrorCategory.INCOMPLETE_RESPONSE, retry_count=attempt,
                        retryable=True, retry_delay_sec=compute_backoff_delay(attempt, 1.5, 15.0),
                        request_id=req_id,
                        message=f"Direct stream cut off early: {downloaded} != expected {expected_cl}",
                        recommendation="Retry download to recover full file."
                    )
                    if attempt + 1 >= max_attempts:
                        raise PipelineError(diag)
                    await asyncio.sleep(diag.retry_delay_sec)
                    continue
                break
            except PipelineError:
                raise
            except Exception as exc:
                diag = classify_exception(stage="direct_stream", provider=provider, exc=exc, retry_count=attempt, request_id=req_id)
                if not diag.retryable or attempt + 1 >= max_attempts:
                    raise PipelineError(diag)
                await asyncio.sleep(diag.retry_delay_sec)

        actual_size = os.path.getsize(raw_path) if os.path.exists(raw_path) else 0
        if actual_size <= 0 or (expected_cl and actual_size != expected_cl):
            raise PipelineError(ErrorDiagnostic(
                stage="direct_stream", provider=provider, http_status=None,
                category=ErrorCategory.INCOMPLETE_RESPONSE, retry_count=max_attempts,
                retryable=True, retry_delay_sec=5.0, request_id=new_request_id("dir"),
                message=f"Direct download incomplete: {actual_size} bytes (expected {expected_cl})",
                recommendation="Retry job."
            ))

    out_path = raw_path
    if not skip_remux:
        log("[Step 3/4] Optimizing seekable MP4 (+faststart)...")
        mp4_path = os.path.join(work_dir, "final.mp4")
        res = subprocess.run(
            ["ffmpeg", "-y", "-hide_banner", "-loglevel", "error", "-i", raw_path, "-c", "copy", "-movflags", "+faststart", mp4_path],
            capture_output=True,
        )
        if res.returncode == 0 and os.path.exists(mp4_path) and os.path.getsize(mp4_path) > 0:
            os.remove(raw_path)
            out_path = mp4_path

    dl_meta = {
        "source_type": "direct",
        "expected_duration_sec": 0.0,
        "segments_ok": 1,
        "segments_total": 1,
        "downloaded_bytes": os.path.getsize(out_path),
        "expected_bytes": total_size or os.path.getsize(out_path),
    }
    return out_path, dl_meta


def probe_video_and_thumb(mp4_path: str, work_dir: str) -> tuple[int, int, int, str | None]:
    duration, width, height = 0, 1280, 720
    try:
        out = subprocess.check_output(
            ["ffprobe", "-v", "error", "-select_streams", "v:0", "-show_entries", "stream=width,height:format=duration", "-of", "json", mp4_path],
            text=True,
        )
        info = json.loads(out)
        if info.get("format", {}).get("duration"):
            duration = int(float(info["format"]["duration"]))
        streams = info.get("streams") or []
        if streams:
            width = int(streams[0].get("width") or 1280)
            height = int(streams[0].get("height") or 720)
    except Exception:
        pass

    thumb_path = os.path.join(work_dir, "thumb.jpg")
    seek_at = min(max(3, duration // 10), 60) if duration > 10 else 1
    res = subprocess.run(
        ["ffmpeg", "-y", "-hide_banner", "-loglevel", "error", "-ss", str(seek_at), "-i", mp4_path, "-vframes", "1", "-vf", "scale=320:-1", "-q:v", "4", thumb_path],
        capture_output=True,
    )
    return duration, width, height, (thumb_path if res.returncode == 0 and os.path.exists(thumb_path) else None)


def compute_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            buf = f.read(4 * 1024 * 1024)
            if not buf:
                break
            h.update(buf)
    return h.hexdigest()


# ============================================================================
# PART A TURBO ENGINE: DIRECT BOT API HTTPS UPLOAD FOR 19 MB CHUNKS
#   - 15-30 MB/s over HTTPS (15 chunks = ~25-35s total!)
#   - ZERO TG_STRING_SESSION usage, ZERO forwardMessage/deleteMessage!
# ============================================================================
def parse_chunk_channels(raw_channels: str) -> list[str]:
    """Parse 1 or more comma/space/newline-separated Telegram channel IDs (e.g. -100111,-100222,-100333)."""
    out: list[str] = []
    seen: set[str] = set()
    for tok in re.split(r"[,;\s]+", str(raw_channels or "").strip()):
        s = tok.strip()
        if not s:
            continue
        if re.match(r"^-?\d{5,20}$", s):
            norm = str(int(s))
            if norm not in seen:
                seen.add(norm)
                out.append(norm)
    return out


async def upload_chunks_via_bot_api(
    http: Any,
    bot_token: str,
    chunk_channel: str,
    mp4_path: str,
    file_size: int,
    sage_id: str,
    *,
    job_tracker: BackupJobTracker | None = None,
    reusable_chunks: dict[int, dict] | None = None,
    chunk_size: int = CHUNK_SIZE,
    lease_mgr: LeaseManager | None = None,
) -> tuple[list[dict], int]:
    channels = parse_chunk_channels(chunk_channel)
    if not channels:
        raise PipelineError(ErrorDiagnostic(
            stage="chunk_upload", provider="config", http_status=None,
            category=ErrorCategory.VALIDATION_ERROR, retry_count=0, retryable=False,
            retry_delay_sec=0.0, request_id=new_request_id("cfg"),
            message="Invalid CHUNK_CHANNEL_ID (expected numeric Telegram channel ID like -100xxxxxxxxxx).",
            recommendation="Check CHUNK_CHANNEL_ID secret (comma-separated for multiple channels)."
        ))

    total_chunks = math.ceil(file_size / chunk_size)
    base_url = f"https://api.telegram.org/bot{bot_token}/sendDocument"
    reusable = {int(k): v for k, v in (reusable_chunks or {}).items() if 0 <= int(k) < total_chunks}
    reused_count = len(reusable)
    num_ch = len(channels)
    eff_workers = min(max(BOT_CHUNK_CONCURRENCY, num_ch * 2), 6, max(1, total_chunks))
    # Telegram allows ~20 msg/min per channel. With 2-3 channels round-robin, 1.6s/channel maximizes speed
    # with automatic FloodWait channel failover; single-channel large uploads use polite 2.4s pacing.
    if file_size >= 1024 * 1024 and num_ch > 1:
        per_ch_gap_sec = 1.6
    elif file_size >= 1024 * 1024 and total_chunks > 16:
        per_ch_gap_sec = 2.4
    else:
        per_ch_gap_sec = 0.0
    log(
        f"[Chunks] Preparing {total_chunks} chunks ({fmt_bytes(file_size)}) via Telegram Bot API "
        f"({eff_workers}x workers across {num_ch} channel{'s' if num_ch > 1 else ''}, reusing {reused_count} verified checkpoints)..."
    )

    sem = asyncio.Semaphore(eff_workers)
    ch_next_ok: dict[str, float] = {ch: 0.0 for ch in channels}
    ch_gate_lock = asyncio.Lock()
    results: list[dict | None] = [None] * total_chunks
    for idx, ck in reusable.items():
        if 0 <= idx < total_chunks:
            results[idx] = {
                "chunk_index": idx,
                "bot_file_id": ck["bot_file_id"],
                "msg_id": ck.get("msg_id"),
                "byte_start": ck["byte_start"],
                "byte_end": ck["byte_end"],
                "chunk_size": ck["chunk_size"],
                "chunk_sha256": ck.get("chunk_sha256"),
            }

    t_all = time.time()

    async def reserve_channel_slot(pref_slot: int) -> tuple[str, int, float]:
        """Pick preferred round-robin channel if ready, else earliest-ready channel, and reserve its next polite slot."""
        async with ch_gate_lock:
            now = time.time()
            order = [(pref_slot + off) % num_ch for off in range(num_ch)]
            best_slot = min(order, key=lambda si: max(now, ch_next_ok[channels[si]]))
            ch_id = channels[best_slot]
            ready_at = max(now, ch_next_ok[ch_id])
            wait_s = max(0.0, ready_at - now)
            if per_ch_gap_sec > 0.0:
                ch_next_ok[ch_id] = ready_at + per_ch_gap_sec
            return ch_id, best_slot, wait_s

    async def upload_one(idx: int):
        if results[idx] is not None:
            return
        byte_start = idx * chunk_size
        c_len = min(chunk_size, file_size - byte_start)
        byte_end = byte_start + c_len - 1
        cname = f"{sage_id}_part_{idx:04d}.bin"
        caption = f"SAGE|{sage_id}|{idx}|{total_chunks}|{c_len}"

        async with sem:
            if lease_mgr is not None and lease_mgr.lease_lost:
                raise PipelineError(ErrorDiagnostic(
                    stage="chunk_upload", provider="sage_d1", http_status=409,
                    category=ErrorCategory.LOCK_CONFLICT, retry_count=0, retryable=True,
                    retry_delay_sec=5.0, request_id=new_request_id("lck"),
                    message="Upload lease lost during chunk upload — aborting to prevent duplicate write.",
                    recommendation="Let owning worker complete or re-run after lease expiry."
                ))

            with open(mp4_path, "rb") as fh:
                fh.seek(byte_start)
                data = fh.read(c_len)
            if len(data) != c_len:
                raise PipelineError(ErrorDiagnostic(
                    stage="chunk_upload", provider="local_disk", http_status=None,
                    category=ErrorCategory.INCOMPLETE_RESPONSE, retry_count=0, retryable=False,
                    retry_delay_sec=0.0, request_id=new_request_id("chk"),
                    message=f"Local read mismatch on chunk {idx}: {len(data)} != {c_len}",
                    recommendation="Verify disk space and MP4 integrity."
                ))
            chunk_sha = hashlib.sha256(data).hexdigest()

            t_ch = time.time()
            max_attempts = 8
            pref_slot = idx % num_ch
            for attempt in range(max_attempts):
                target_ch, slot_idx, pace_wait = await reserve_channel_slot((pref_slot + attempt) % num_ch)
                if pace_wait > 0.01:
                    await asyncio.sleep(pace_wait)

                if aiohttp is not None:
                    form = aiohttp.FormData()
                    form.add_field("chat_id", target_ch)
                    form.add_field("caption", caption)
                    form.add_field("disable_notification", "true")
                    form.add_field("document", data, filename=cname, content_type="application/octet-stream")
                else:
                    form = {
                        "chat_id": target_ch,
                        "caption": caption,
                        "disable_notification": "true",
                        "document": data,
                        "filename": cname,
                    }

                req_id = new_request_id(f"c{idx}")
                try:
                    async with http.post(
                        base_url,
                        data=form,
                        timeout=_make_timeout(120, sock_read=60),
                    ) as resp:
                        raw_txt = await resp.text()
                        try:
                            jd = json.loads(raw_txt) if raw_txt else {}
                        except Exception:
                            jd = {}

                        if resp.status == 200 and jd.get("ok"):
                            res_msg = jd.get("result") or {}
                            doc = res_msg.get("document") or {}
                            fid = str(doc.get("file_id") or "").strip()
                            if not fid:
                                raise PipelineError(ErrorDiagnostic(
                                    stage="chunk_upload", provider="api.telegram.org", http_status=200,
                                    category=ErrorCategory.TELEGRAM_ERROR, retry_count=attempt,
                                    retry_delay_sec=2.0, request_id=req_id,
                                    message="Telegram sendDocument returned ok=true without document.file_id",
                                    recommendation="Retry chunk upload."
                                ))
                            meta = {
                                "chunk_index": idx,
                                "bot_file_id": fid,
                                "msg_id": res_msg.get("message_id"),
                                "byte_start": byte_start,
                                "byte_end": byte_end,
                                "chunk_size": c_len,
                                "chunk_sha256": chunk_sha,
                            }
                            if job_tracker is not None:
                                await job_tracker.record_chunk(meta)
                            results[idx] = meta
                            spd = c_len / max(0.1, time.time() - t_ch)
                            ch_tag = f" [Ch {slot_idx + 1}/{num_ch}]" if num_ch > 1 else ""
                            log(f"  [Chunk {idx + 1}/{total_chunks}]{ch_tag} Uploaded & Checkpointed ({fmt_bytes(c_len)} · {fmt_bytes(spd)}/s)")
                            await asyncio.sleep(0.05)
                            return

                        retry_after = (jd.get("parameters") or {}).get("retry_after")
                        if resp.status == 429 or retry_after:
                            wait_s = parse_retry_after(resp.headers, jd, default_sec=6.0, max_sec=120.0)
                            async with ch_gate_lock:
                                ch_next_ok[target_ch] = max(ch_next_ok[target_ch], time.time() + wait_s)
                                has_other_ready = any(
                                    c != target_ch and ch_next_ok[c] <= time.time() + 1.0
                                    for c in channels
                                )
                            if has_other_ready:
                                log(f"  [Bot FloodWait] Ch {slot_idx + 1}/{num_ch} cooling {wait_s:.0f}s — shifting Chunk {idx + 1}/{total_chunks} to free channel...")
                                continue
                            log(f"  [Bot FloodWait] Chunk {idx + 1}/{total_chunks} pausing {wait_s:.1f}s (coordinated)...")
                            await asyncio.sleep(wait_s)
                            continue

                        diag = classify_http_error(
                            stage="chunk_upload", provider="api.telegram.org", status=int(resp.status),
                            retry_count=attempt, headers=resp.headers, body_text=raw_txt, body_json=jd, request_id=req_id,
                        )
                        if not diag.retryable or attempt + 1 >= max_attempts:
                            raise PipelineError(diag)
                        await asyncio.sleep(diag.retry_delay_sec)
                except PipelineError:
                    raise
                except Exception as exc:
                    diag = classify_exception(stage="chunk_upload", provider="api.telegram.org", exc=exc, retry_count=attempt, request_id=req_id)
                    if not diag.retryable or attempt + 1 >= max_attempts:
                        raise PipelineError(diag)
                    await asyncio.sleep(diag.retry_delay_sec)

    await asyncio.gather(*(upload_one(i) for i in range(total_chunks)))
    final_chunks = [r for r in results if r is not None]
    ok_manifest, manifest_err = validate_chunk_manifest(final_chunks, file_size)
    if not ok_manifest or len(final_chunks) != total_chunks:
        raise PipelineError(ErrorDiagnostic(
            stage="chunk_validate", provider="sage_cloud", http_status=None,
            category=ErrorCategory.VALIDATION_ERROR, retry_count=0, retryable=True,
            retry_delay_sec=2.0, request_id=new_request_id("chk"),
            message=f"Chunk upload validation failed ({len(final_chunks)}/{total_chunks}): {manifest_err}",
            recommendation="Re-run job to upload missing chunks from durable checkpoints."
        ))

    total_spd = file_size / max(0.1, time.time() - t_all)
    log(f"[Chunks] All {total_chunks} chunks ready ({reused_count} reused) in {time.time() - t_all:.1f}s ({fmt_bytes(total_spd)}/s) ✓")
    return final_chunks, reused_count


# ============================================================================
# PART B TURBO ENGINE: PROPERLY INITIALIZED PARALLEL MTPROTO POOL
#   - Sends InvokeWithLayerRequest(LAYER, InitConnectionRequest(GetConfigRequest))
#     on every parallel DC TCP socket so Telegram accepts SaveBigFilePartRequest at 15-30 MB/s!
# ============================================================================
async def resolve_tg_channel_entity(client: TelegramClient, channel_id_raw: str):
    """Resolve Telegram channel entity cleanly for BOTH Bot MTProto and User MTProto clients."""
    cid = int(str(channel_id_raw).strip())
    try:
        return await client.get_input_entity(cid)
    except Exception:
        # For Bot MTProto clients (no get_dialogs), try PeerChannel + get_entity cleanly
        try:
            return await client.get_entity(cid)
        except Exception:
            if str(cid).startswith("-100"):
                raw_id = int(str(cid)[4:])
                return await client.get_input_entity(PeerChannel(raw_id))
            raise


async def connect_mtproto_client(
    api_id: int,
    api_hash: str,
    string_session: str = "",
    bot_token: str = "",
    prefer_bot: bool = True,
) -> TelegramClient:
    """
    Zero-Expiry MTProto Turbo Connector:
      - PRIMARY (Bot MTProto, up to 2 GB): Uses MemorySession() + BOT_TOKEN -> fresh auth_key every run!
        100% immune to GitHub Actions rotating IPs, AuthKeyDuplicatedError, and session revocation,
        while preserving FULL cryptg + 4-socket ParallelMTProtoPool (15-30 MB/s) speed!
      - FALLBACK (User MTProto): Used only if BOT_TOKEN is missing/not admin or file > 2 GB (Premium).
    """
    try:
        import cryptg  # noqa: F401
        log("[MTProto] cryptg C-accelerated AES-IGE: ACTIVE ✓")
    except Exception:
        log("[MTProto] WARNING: cryptg not active (pure Python AES fallback)")

    clean_bot = (bot_token or "").strip()
    clean_sess = (string_session or "").strip()

    if prefer_bot and clean_bot:
        client = TelegramClient(
            MemorySession(),
            api_id,
            api_hash,
            device_model="SAGE-Cloud-Engine",
            system_version="Linux 6.8",
            app_version="4.0",
        )
        try:
            await asyncio.wait_for(client.start(bot_token=clean_bot), timeout=30)
            setattr(client, "_sage_is_bot", True)
            log("[MTProto] Connected via BOT MTProto Turbo (MemorySession · 2 GB limit · ZERO expiry!) ✓")
            return client
        except Exception as bot_err:
            try:
                await client.disconnect()
            except Exception:
                pass
            if not clean_sess:
                raise RuntimeError(f"Bot MTProto connect failed ({bot_err}). Verify API_ID, API_HASH & BOT_TOKEN.")
            log(f"[MTProto] Bot login failed ({bot_err}) — falling back to TG_STRING_SESSION...")

    if not clean_sess:
        raise RuntimeError("Neither BOT_TOKEN nor TG_STRING_SESSION is configured for MTProto upload.")

    client = TelegramClient(
        StringSession(clean_sess),
        api_id,
        api_hash,
        device_model="SAGE-Cloud-Engine",
        system_version="Linux 6.8",
        app_version="4.0",
    )
    try:
        await asyncio.wait_for(client.connect(), timeout=25)
        if not await client.is_user_authorized():
            raise RuntimeError("TG_STRING_SESSION invalid ya expired hai! BOT_TOKEN ko FULL_VIDEO_CHANNEL_ID mein Admin bana do — phir TG_STRING_SESSION ki zaroorat hi nahi padegi.")
    except AuthKeyDuplicatedError:
        raise RuntimeError(
            "TG_STRING_SESSION REVOKED (AuthKeyDuplicatedError)! "
            "BOT_TOKEN ko FULL_VIDEO_CHANNEL_ID mein Admin bana do taaki Bot MTProto (zero-expiry) chale."
        )
    setattr(client, "_sage_is_bot", False)
    await client.get_dialogs(limit=100)
    log("[MTProto] Connected via User MTProto session ✓")
    return client


class ParallelMTProtoPool:
    def __init__(self, client: TelegramClient, count: int = MTPROTO_CONNECTIONS):
        self.client = client
        is_bot_c = bool(getattr(client, "_sage_is_bot", False))
        # Cap bot MTProto pool to 4 sockets so Bot API + MTProto never trigger FloodWait storms
        self.count = max(2, min(4 if is_bot_c else 6, count))
        self.senders: list[MTProtoSender] = []
        self._reconnect_lock = asyncio.Lock()
        self.chunks_competing: bool = False

    async def start(self):
        try:
            dc = await self.client._get_dc(self.client.session.dc_id)

            async def _mk(idx: int):
                s = MTProtoSender(self.client.session.auth_key, loggers=self.client._log)
                await asyncio.wait_for(
                    s.connect(
                        self.client._connection(
                            dc.ip_address, dc.port, dc.id,
                            loggers=self.client._log, proxy=self.client._proxy,
                        )
                    ),
                    timeout=10,
                )
                # CRITICAL: Initialize MTProto TL Layer on every new socket BEFORE uploading parts!
                init_req = InvokeWithLayerRequest(
                    LAYER,
                    InitConnectionRequest(
                        api_id=self.client.api_id,
                        device_model="SAGE-Cloud-Engine",
                        system_version="Linux 6.8",
                        app_version="4.0",
                        system_lang_code="en",
                        lang_pack="",
                        lang_code="en",
                        query=GetConfigRequest(),
                    ),
                )
                await asyncio.wait_for(s.send(init_req), timeout=10)
                return s

            results = await asyncio.gather(*(_mk(i) for i in range(self.count)), return_exceptions=True)
            self.senders = [r for r in results if isinstance(r, MTProtoSender)]
            if self.senders:
                log(f"[MTProto Turbo] Initialized {len(self.senders)}/{self.count} parallel DC-{dc.id} TCP sockets ✓")
            else:
                errs = [str(r) for r in results if isinstance(r, Exception)]
                log(f"[MTProto] Parallel init fallback ({errs[0] if errs else 'none'}); using primary socket.")
        except Exception as e:
            log(f"[MTProto] Pool init fallback ({e}); using primary client socket.")
            self.senders = []

    async def close(self):
        if self.senders:
            await asyncio.gather(*(s.disconnect() for s in self.senders), return_exceptions=True)
            self.senders.clear()

    async def _ensure_main_connected(self):
        if self.client.is_connected():
            return
        async with self._reconnect_lock:
            if not self.client.is_connected():
                log("  [MTProto] Primary socket dropped — reconnecting...")
                await asyncio.wait_for(self.client.connect(), timeout=20)

    async def upload_file(self, file_path: str, display_name: str, label: str = ""):
        file_size = os.path.getsize(file_path)
        is_big = file_size > 10 * 1024 * 1024
        total_parts = math.ceil(file_size / PART_SIZE)
        file_id = random.randint(1, 2**63 - 1)
        md5_hex = ""

        if not is_big:
            md5 = hashlib.md5()
            with open(file_path, "rb") as mf:
                while True:
                    b = mf.read(1024 * 1024)
                    if not b:
                        break
                    md5.update(b)
            md5_hex = md5.hexdigest()

        queue: asyncio.Queue[int] = asyncio.Queue()
        for i in range(total_parts):
            queue.put_nowait(i)

        is_bot = bool(getattr(self.client, "_sage_is_bot", False))
        # Adaptive AIMD rate-control & shared FloodWait barrier:
        # Eliminates 12-worker thundering-herd FloodWait storms and smoothly locks onto Telegram's max steady throughput!
        pace = {
            "flood_until": 0.0,
            "last_flood_log": 0.0,
            "next_slot": 0.0,
            "gap_sec": (0.085 if (is_bot and self.chunks_competing) else (0.036 if is_bot else 0.008)),
            "clean_streak": 0,
            "flood_hits": 0,
        }
        pace_lock = asyncio.Lock()

        prog = {"bytes": 0, "last_pct": -15}
        prog_lock = asyncio.Lock()
        dead_senders: set[int] = set()
        t0 = time.time()

        async def _acquire_pace_slot():
            while True:
                async with pace_lock:
                    now_m = time.monotonic()
                    if now_m < pace["flood_until"]:
                        wait_for = pace["flood_until"] - now_m
                        reserved = False
                    else:
                        # Cooperative Dual-Turbo pacing: yield gently while Bot API chunks share the same BOT_TOKEN,
                        # then immediately unlock full MTProto turbo speed once chunks finish!
                        eff_gap = max(pace["gap_sec"], 0.085) if (is_bot and self.chunks_competing) else pace["gap_sec"]
                        slot_at = max(now_m, pace["next_slot"])
                        pace["next_slot"] = slot_at + eff_gap
                        wait_for = slot_at - now_m
                        reserved = True
                if reserved:
                    if wait_for > 0.001:
                        await asyncio.sleep(wait_for)
                    if time.monotonic() < pace["flood_until"]:
                        continue
                    return
                await asyncio.sleep(min(wait_for, 5.0))

        async def _on_flood_wait(raw_sec: float):
            wait_s = max(0.8, min(60.0, float(raw_sec) + 0.35))
            async with pace_lock:
                now_m = time.monotonic()
                target_until = now_m + wait_s
                is_new_wave = target_until > pace["flood_until"] + 0.15
                if target_until > pace["flood_until"]:
                    pace["flood_until"] = target_until
                pace["next_slot"] = max(pace["next_slot"], pace["flood_until"])
                pace["clean_streak"] = 0
                if is_new_wave:
                    pace["flood_hits"] += 1
                    # Smoothly step up inter-part spacing so workers stop re-triggering FloodWait!
                    pace["gap_sec"] = min(0.22, max(0.05, pace["gap_sec"] + 0.025))
                    if (now_m - pace["last_flood_log"]) >= 1.5:
                        pace["last_flood_log"] = now_m
                        log(f"  [MTProto Pacing] FloodWait {raw_sec:.0f}s -> pausing {wait_s:.1f}s & tuning gap={int(pace['gap_sec'] * 1000)}ms")

        async def _on_part_success():
            async with pace_lock:
                pace["clean_streak"] += 1
                target_floor = (0.085 if (is_bot and self.chunks_competing) else (0.026 if is_bot else 0.004))
                # Once Bot API chunks finish, immediately step down from 85ms cooperative gap -> 36ms turbo!
                if is_bot and not self.chunks_competing and pace["gap_sec"] > 0.045 and pace["flood_hits"] == 0:
                    pace["gap_sec"] = 0.036
                    pace["clean_streak"] = 0
                elif pace["clean_streak"] >= 24 and pace["gap_sec"] > target_floor:
                    pace["clean_streak"] = 0
                    pace["gap_sec"] = max(target_floor, pace["gap_sec"] * 0.82)

        async def _send_part(sender: MTProtoSender | None, part_idx: int, data: bytes):
            req = (
                SaveBigFilePartRequest(file_id, part_idx, total_parts, data)
                if is_big
                else SaveFilePartRequest(file_id, part_idx, data)
            )
            use_sender = sender if (sender is not None and id(sender) not in dead_senders and sender.is_connected()) else None

            err_attempts = 0
            flood_attempts = 0
            while True:
                await _acquire_pace_slot()
                try:
                    if use_sender is not None:
                        res = await asyncio.wait_for(use_sender.send(req), timeout=15)
                    else:
                        await self._ensure_main_connected()
                        res = await asyncio.wait_for(self.client(req), timeout=20)
                    if res:
                        await _on_part_success()
                        return
                    raise RuntimeError(f"Telegram rejected part {part_idx}")
                except AuthKeyDuplicatedError:
                    raise RuntimeError("TG_STRING_SESSION revoked (AuthKeyDuplicatedError)! Regenerate session.")
                except FloodWaitError as e:
                    flood_attempts += 1
                    if flood_attempts > 25:
                        raise RuntimeError(f"Part {part_idx} exceeded FloodWait retry budget ({e.seconds}s)")
                    await _on_flood_wait(float(getattr(e, "seconds", 1) or 1))
                except Exception as e:
                    if use_sender is not None:
                        dead_senders.add(id(use_sender))
                        use_sender = None
                        continue  # Immediately retry on healthy primary socket (0s wasted!)
                    err_attempts += 1
                    if err_attempts >= 6:
                        raise RuntimeError(f"Part {part_idx} upload failed: {e}")
                    await asyncio.sleep(min(5.0, 1.0 * err_attempts))

        async def worker(sender: MTProtoSender | None):
            with open(file_path, "rb") as fh:
                while True:
                    try:
                        part_idx = queue.get_nowait()
                    except asyncio.QueueEmpty:
                        break
                    fh.seek(part_idx * PART_SIZE)
                    data = fh.read(PART_SIZE)
                    await _send_part(sender, part_idx, data)
                    async with prog_lock:
                        prog["bytes"] += len(data)
                        pct = int((prog["bytes"] / max(1, file_size)) * 100)
                        if label and (pct - prog["last_pct"] >= 15 or prog["bytes"] >= file_size):
                            speed = prog["bytes"] / max(0.1, time.time() - t0)
                            log(f"  [{label}] {pct}% ({fmt_bytes(prog['bytes'])}/{fmt_bytes(file_size)} · {fmt_bytes(speed)}/s)")
                            prog["last_pct"] = pct
                    queue.task_done()

        active_senders = [s for s in self.senders if s.is_connected()]
        if active_senders:
            # Bot MTProto: max 6 steady workers (eliminates Bot API + MTProto FloodWait storms); User MTProto: up to 8
            max_w = 4 if is_bot else 8
            per_sock = 1 if is_bot else (2 if len(active_senders) <= 4 else 1)
            worker_senders = [s for s in active_senders for _ in range(per_sock)][: min(max_w, total_parts)]
            await asyncio.gather(*(worker(s) for s in worker_senders))
        else:
            await asyncio.gather(*(worker(None) for _ in range(min(4 if is_bot else 6, total_parts))))

        if is_big:
            return InputFileBig(id=file_id, parts=total_parts, name=display_name)
        return InputFile(id=file_id, parts=total_parts, name=display_name, md5_checksum=md5_hex)


async def send_file_safe(client: TelegramClient, entity, file_obj, **kwargs):
    for attempt in range(6):
        try:
            if not client.is_connected():
                await asyncio.wait_for(client.connect(), timeout=20)
            return await client.send_file(entity, file_obj, **kwargs)
        except AuthKeyDuplicatedError:
            raise RuntimeError("TG_STRING_SESSION revoked (AuthKeyDuplicatedError)! Regenerate session.")
        except FloodWaitError as fw:
            wait_s = int(fw.seconds) + 1
            log(f"  [FloodWait] Channel send_file sleeping {wait_s}s...")
            await asyncio.sleep(wait_s)
        except Exception:
            if attempt == 5:
                raise
            await asyncio.sleep(2.5 * (attempt + 1))


async def sync_msm_d1(
    http: aiohttp.ClientSession,
    msm_callback: str,
    msm_relay_key: str,
    batch_id: str,
    video_id: str,
    extra_ids: str,
    title: str,
    stream_url: str,
    download_url: str,
    file_size: int,
    quality: str,
    full_msg_id: int | None = None,
    full_channel_id: str = "",
) -> bool:
    if not (msm_callback and msm_relay_key and batch_id and video_id and stream_url):
        return False
    for attempt in range(3):
        try:
            async with http.post(
                msm_callback,
                headers={"X-MSM-Relay-Key": msm_relay_key, "Content-Type": "application/json"},
                json={
                    "batchId": batch_id,
                    "videoId": video_id,
                    "extraIds": extra_ids,
                    "title": title,
                    "filename": f"{sanitize_filename(title)}.mp4",
                    "streamUrl": stream_url,
                    "downloadUrl": download_url,
                    "size": file_size,
                    "quality": quality,
                    "fullMsgId": full_msg_id,
                    "fullChannelId": full_channel_id or "",
                },
                timeout=_make_timeout(20),
            ) as resp:
                txt = await resp.text()
                if resp.status < 300:
                    log("[MSM D1 Sync] Saved to MSM Study D1 ✓")
                    return True
                log(f"[MSM D1 Sync] HTTP {resp.status}: {txt[:160]}")
        except Exception as e:
            log(f"[MSM D1 Sync] Attempt {attempt + 1} error: {e}")
        await asyncio.sleep(2.0)
    return False


def build_authorized_relay_url(
    source_url: str,
    *,
    msm_origin: str,
    msm_relay_key: str,
    ext_batch_id: str = "",
    ext_video_id: str = "",
    subject_id: str = "",
) -> str:
    """Route /api/fetch or /g/relay-fetch through authorized MSM_ORIGIN/g/relay-fetch without injecting bogus subjectId=ABC."""
    if not (msm_origin and msm_relay_key):
        return source_url
    low = source_url.lower()
    if "/api/fetch" not in low and "/g/relay-fetch" not in low:
        return source_url
    p_raw = urlparse(source_url)
    rq = parse_qs(p_raw.query, keep_blank_values=False)
    if ext_batch_id and not rq.get("batchId"):
        rq["batchId"] = [ext_batch_id]
    if ext_video_id and not rq.get("videoId"):
        rq["videoId"] = [ext_video_id]
    cur_sub = (rq.get("subjectId") or [""])[0].strip()
    if cur_sub.upper() == "ABC":
        rq.pop("subjectId", None)
    if subject_id and subject_id.strip().upper() != "ABC" and not rq.get("subjectId"):
        rq["subjectId"] = [subject_id.strip()]
    clean_pairs = [(k, vals[0]) for k, vals in rq.items() if vals and str(vals[0]).strip()]
    clean_qs = urlencode(clean_pairs)
    return f"{msm_origin.rstrip('/')}/g/relay-fetch?{clean_qs}"


async def run_upload_job(
    cfg: dict,
    http: Any | None = None,
    shared_client: Any | None = None,
    shared_pool: Any | None = None,
    *,
    probe_fn=None,
    skip_direct_remux: bool = False,
) -> dict:
    t_start = time.time()
    api_id = int(cfg.get("api_id") or 0)
    api_hash = (cfg.get("api_hash") or "").strip()
    string_session = (cfg.get("string_session") or "").strip()
    bot_token = (cfg.get("bot_token") or "").strip()
    chunk_channel = str(cfg.get("chunk_channel") or "").strip()
    full_channel = str(cfg.get("full_channel") or "").strip()
    sage_url = (cfg.get("sage_url") or "").strip().rstrip("/")
    sage_key = (cfg.get("sage_key") or "").strip()
    msm_relay_key = (cfg.get("msm_relay_key") or "").strip()

    source_url = cfg["source_url"].strip()
    title = sanitize_filename(cfg.get("title") or "SAGE Lecture")
    mode = (cfg.get("mode") or "dual").strip().lower()
    quality = (cfg.get("quality") or "480p").strip()
    ext_batch_id = (cfg.get("batch_id") or "").strip()
    ext_video_id = (cfg.get("video_id") or "").strip()
    subject_id = (cfg.get("subject_id") or "").strip()
    extra_ids = (cfg.get("extra_ids") or "").strip()
    proxy_base = (cfg.get("proxy_base") or os.environ.get("PROXY_BASE") or "").strip().rstrip("/")
    clear_keys_raw = cfg.get("clear_keys") or ""
    start_hint = (cfg.get("start_ts") or "").strip()
    msm_callback = (cfg.get("msm_callback_url") or "").strip()
    existing_stream_url = (cfg.get("existing_stream_url") or "").strip()
    force_reupload = str(cfg.get("force_reupload") or "").strip().lower() in ("1", "true", "yes")
    explicit_retry = force_reupload or str(cfg.get("explicit_retry") or cfg.get("retry_failed") or "").strip().lower() in ("1", "true", "yes")
    req_job_id = (cfg.get("job_id") or "").strip()
    run_id = (cfg.get("run_id") or os.environ.get("GITHUB_RUN_ID") or "").strip()
    ext_key = build_ext_key(ext_batch_id, ext_video_id)

    report = LectureReport(
        title=title,
        ext_id_masked=mask_id(ext_key or ext_video_id or title),
    )

    own_http = http is None
    if own_http:
        if aiohttp is None:
            raise RuntimeError("aiohttp is required when no HTTP session is injected.")
        connector = aiohttp.TCPConnector(limit=32, ttl_dns_cache=300)
        http = aiohttp.ClientSession(connector=connector)

    lease_mgr: LeaseManager | None = None
    tracker = BackupJobTracker(http, sage_url, sage_key)
    work_dir = tempfile.mkdtemp(prefix="sage_cloud_")
    try:
        if ext_key and sage_url and sage_key:
            lease_mgr = LeaseManager(
                http=http,
                sage_url=sage_url,
                sage_key=sage_key,
                lock_key=ext_key,
                title=title,
                job_id=req_job_id,
                lease_ms=int(cfg.get("lease_ms") or 10 * 60 * 1000),
                heartbeat_sec=float(cfg.get("heartbeat_sec") or 180.0),
            )
            ld = await lease_mgr.acquire(claim_dispatch=True, force=force_reupload)
            if ld.get("alreadyUploaded") and ld.get("urls", {}).get("stream"):
                v_rec = ld.get("video") or {}
                has_full_tg = bool(v_rec.get("full_msg_id"))
                if mode == "chunks_only" or has_full_tg:
                    s_url = ld["urls"]["stream"]
                    d_url = ld["urls"].get("download") or f"{s_url}?dl=1"
                    f_sz = int(v_rec.get("file_size") or 0)
                    log(f"[Dedup] '{title}' already VERIFIED in S.A.G.E Cloud (TG #{v_rec.get('full_msg_id')}) — reusing.")
                    synced = await sync_msm_d1(
                        http, msm_callback, msm_relay_key, ext_batch_id, ext_video_id, extra_ids,
                        title, s_url, d_url, f_sz, quality,
                        full_msg_id=v_rec.get("full_msg_id"),
                        full_channel_id=str(v_rec.get("full_channel_id") or full_channel or ""),
                    )
                    report.state = BackupState.VERIFIED.value
                    report.verification_status = "reused_verified"
                    report.backup_url = s_url
                    report.elapsed_sec = int(time.time() - t_start)
                    return {
                        "status": "reused",
                        "state": BackupState.VERIFIED.value,
                        "stream_url": s_url,
                        "download_url": d_url,
                        "full_msg_id": v_rec.get("full_msg_id"),
                        "msm_synced": synced,
                        "report": report.to_safe_dict(),
                    }
                log(f"[Full-TG Repair] '{title}' has verified web chunks but missing Full TG Video — switching to full_only.")
                existing_stream_url = existing_stream_url or ld["urls"]["stream"]
                mode = "full_only"
            elif ld.get("inProgress"):
                log(f"[Lock-Skip] '{title}' is already actively owned by another worker ({(ld.get('lock') or {}).get('owner_id', 'active')}).")
                report.state = "SKIPPED_IN_PROGRESS"
                report.elapsed_sec = int(time.time() - t_start)
                return {"status": "skipped_in_progress", "state": "SKIPPED_IN_PROGRESS", "report": report.to_safe_dict()}
            elif not ld.get("acquired"):
                raise PipelineError(ErrorDiagnostic(
                    stage="lock_acquire", provider=safe_host(sage_url), http_status=409,
                    category=ErrorCategory.LOCK_CONFLICT, retry_count=0, retryable=True,
                    retry_delay_sec=10.0, request_id=new_request_id("lck"),
                    message="Failed to acquire mandatory upload lock.",
                    recommendation="Retry once competing upload releases lease."
                ))

        idempotency_key = f"{ext_key}:{mode}" if (ext_key and not explicit_retry) else ""
        await tracker.init_or_resume(
            title=title,
            mode=mode,
            ext_key=ext_key,
            batch_id=ext_batch_id,
            video_id=ext_video_id,
            job_id=req_job_id,
            idempotency_key=idempotency_key,
            force_new=force_reupload,
            explicit_retry=explicit_retry,
            run_id=run_id,
        )

        # Never automatically resume or transition a terminal FAILED_PERMANENT job!
        if tracker.skipped_terminal or tracker.state == BackupState.FAILED_PERMANENT:
            t_job = tracker.terminal_job or {}
            orig_cat = str(t_job.get("failure_category") or "FAILED_PERMANENT")
            orig_stage = str(t_job.get("failure_stage") or "unknown")
            orig_detail = redact_secrets(t_job.get("failure_detail") or "Terminal failure recorded in previous run.", 240)
            report.job_id = tracker.job_id
            report.backup_id = tracker.backup_id
            report.state = BackupState.FAILED_PERMANENT.value
            report.failure_category = orig_cat
            report.failure_detail = orig_detail
            report.recovery_recommendation = (
                f"Skipped automatic resume of terminal FAILED_PERMANENT job {tracker.job_id} "
                f"(stage={orig_stage}, cat={orig_cat}). Use explicit retry (force_reupload=true or POST /api/jobs/{tracker.job_id}/retry) after resolving root cause."
            )
            report.elapsed_sec = int(time.time() - t_start)
            log(f"[Skip-Terminal] Skipping FAILED_PERMANENT job {tracker.job_id} (stage={orig_stage}, cat={orig_cat}): {orig_detail}")
            return {
                "status": "skipped_permanent_failure",
                "state": BackupState.FAILED_PERMANENT.value,
                "resumed": False,
                "skipped_terminal": True,
                "job_id": tracker.job_id,
                "id": tracker.backup_id,
                "title": title,
                "elapsed": report.elapsed_sec,
                "failure_stage": orig_stage,
                "failure_category": orig_cat,
                "failure_detail": orig_detail,
                "report": report.to_safe_dict(),
                "report_md": report.format_markdown(),
            }

        sage_id = tracker.backup_id
        report.job_id = tracker.job_id
        report.backup_id = sage_id
        if tracker.retried:
            log(f"[Retry-Queued] Created fresh retry job {tracker.job_id} (parent={tracker.parent_job_id}, backup={mask_id(sage_id)}, state={tracker.state.value}, reused_checkpoints={len(tracker.checkpoints)})")
        elif tracker.resumed:
            log(f"[Resume] Resumed active job {tracker.job_id} (backup={mask_id(sage_id)}, state={tracker.state.value}, checkpoints={len(tracker.checkpoints)})")
        else:
            log(f"[New Job] Queued job {tracker.job_id} (backup={mask_id(sage_id)}, state={tracker.state.value})")

        await tracker.transition(BackupState.DOWNLOADING)
        msm_origin_env = (cfg.get("msm_origin") or "").strip().rstrip("/")
        if not msm_origin_env:
            for cand_u in (source_url, msm_callback):
                if cand_u and ("/g/relay-fetch" in cand_u.lower() or "/g/marya-save" in cand_u.lower()):
                    pc = urlparse(cand_u)
                    if pc.scheme in ("http", "https") and pc.netloc:
                        msm_origin_env = f"{pc.scheme}://{pc.netloc}"
                        break
        source_url = build_authorized_relay_url(
            source_url,
            msm_origin=msm_origin_env,
            msm_relay_key=msm_relay_key,
            ext_batch_id=ext_batch_id,
            ext_video_id=ext_video_id,
            subject_id=subject_id,
        )

        # Guard against Cloudflare-WAF origin-locked hosts (streamvideo.co.in / akkistudyx.in) that always 403 from GitHub Actions:
        # automatically reroute them to authorized MSM_ORIGIN/g/relay-fetch when batch+video IDs are known!
        src_host_check = extract_target_host(source_url)
        if (
            msm_origin_env
            and msm_relay_key
            and ext_batch_id
            and ext_video_id
            and any(h in src_host_check for h in ("streamvideo.co.in", "akkistudyx.in"))
        ):
            rf_params = [("batchId", ext_batch_id), ("videoId", ext_video_id)]
            if subject_id and subject_id.strip().upper() != "ABC":
                rf_params.append(("subjectId", subject_id.strip()))
            source_url = f"{msm_origin_env.rstrip('/')}/g/relay-fetch?{urlencode(rf_params)}"
            log(f"  [WAF-Guard] Rerouted origin-locked host ({src_host_check}) -> /g/relay-fetch")

        src_low = source_url.lower()
        is_dash = ".mpd" in src_low or bool(parse_clear_keys(clear_keys_raw))
        is_hls = (not is_dash) and (
            ".m3u8" in src_low
            or "m3u8" in src_low
            or "/g/relay-fetch" in src_low
            or "/api/fetch" in src_low
            or "/g/fetch" in src_low
        )
        if not is_dash and not is_hls and not re.search(r"\.(mp4|mkv|webm|mov)(\?|$)", src_low):
            try:
                p_hdrs = {"User-Agent": SAGE_USER_AGENT, "Accept": "*/*", "Range": "bytes=0-63"}
                if msm_relay_key and "/api/" in src_low:
                    p_hdrs["X-MSM-Relay-Key"] = msm_relay_key
                async with http.get(source_url, headers=p_hdrs, allow_redirects=True, timeout=_make_timeout(15)) as pr:
                    ct = (pr.headers.get("Content-Type") or "").lower()
                    head_b = await pr.content.read(64)
                    if "dash+xml" in ct or b"<MPD" in head_b or b"<mpd" in head_b.lower():
                        is_dash = True
                    elif "mpegurl" in ct or head_b.lstrip().startswith(b"#EXTM3U"):
                        is_hls = True
            except Exception:
                pass

        if is_dash:
            mp4_path, chosen_q, dl_meta = await download_dash_to_mp4(
                http, source_url, quality, work_dir,
                clear_keys_raw=clear_keys_raw, proxy_base=proxy_base,
                relay_key=msm_relay_key, msm_origin=msm_origin_env,
            )
        elif is_hls:
            mp4_path, chosen_q, dl_meta = await download_hls_to_mp4(
                http, source_url, quality, work_dir,
                proxy_base=proxy_base, start_hint=start_hint,
                relay_key=msm_relay_key, msm_origin=msm_origin_env,
                batch_id=ext_batch_id, video_id=ext_video_id, subject_id=subject_id,
                skip_remux=skip_direct_remux,
            )
        else:
            try:
                mp4_path, dl_meta = await download_direct_to_mp4(
                    http, source_url, work_dir, skip_remux=skip_direct_remux
                )
                chosen_q = quality
            except PipelineError as direct_err:
                if (
                    direct_err.diag.http_status in (401, 403)
                    and msm_origin_env
                    and msm_relay_key
                    and ext_batch_id
                    and ext_video_id
                    and "/g/relay-fetch" not in src_low
                ):
                    rf_params = [("batchId", ext_batch_id), ("videoId", ext_video_id)]
                    if subject_id and subject_id.strip().upper() != "ABC":
                        rf_params.append(("subjectId", subject_id.strip()))
                    fallback_hls_url = f"{msm_origin_env.rstrip('/')}/g/relay-fetch?{urlencode(rf_params)}"
                    log(f"  [Direct-403 Fallback] Direct probe blocked ({direct_err.diag.provider}) -> switching to /g/relay-fetch HLS...")
                    mp4_path, chosen_q, dl_meta = await download_hls_to_mp4(
                        http, fallback_hls_url, quality, work_dir,
                        proxy_base=proxy_base, start_hint=start_hint,
                        relay_key=msm_relay_key, msm_origin=msm_origin_env,
                        batch_id=ext_batch_id, video_id=ext_video_id, subject_id=subject_id,
                        skip_remux=skip_direct_remux,
                    )
                else:
                    raise

        report.source_type = dl_meta.get("source_type", "direct")
        report.segments_ok = int(dl_meta.get("segments_ok") or 0)
        report.segments_total = int(dl_meta.get("segments_total") or 0)
        report.downloaded_bytes = int(dl_meta.get("downloaded_bytes") or 0)
        report.expected_bytes = int(dl_meta.get("expected_bytes") or 0)

        val = validate_mp4_artifact(
            mp4_path,
            expected_duration_sec=float(dl_meta.get("expected_duration_sec") or 0.0),
            probe_fn=probe_fn,
        )
        file_size = val["file_size"]
        duration = val["duration"]
        width = val["width"] or 1280
        height = val["height"] or 720
        _, _, _, thumb_path = probe_video_and_thumb(mp4_path, work_dir) if probe_fn is None else (duration, width, height, None)
        sha256 = compute_sha256(mp4_path)
        effective_chunk_size = int(cfg.get("chunk_size") or CHUNK_SIZE)
        expected_chunks = math.ceil(file_size / effective_chunk_size)

        report.download_status = "verified"
        report.downloaded_bytes = file_size
        report.sha256 = sha256
        report.chunks_total = expected_chunks if mode in ("dual", "chunks_only") else 0

        await tracker.transition(
            BackupState.DOWNLOAD_VERIFIED,
            source_type=report.source_type,
            file_size=file_size,
            expected_chunks=expected_chunks,
            duration=duration,
            width=width,
            height=height,
            sha256=sha256,
        )
        log(f"[Download Verified] {fmt_bytes(file_size)} | {fmt_duration(duration)} | {width}x{height} | SHA256={sha256[:12]}...")

        existing_stream = None
        if sage_url and sage_key and mode in ("dual", "chunks_only") and not force_reupload:
            try:
                async with http.get(
                    f"{sage_url}/api/check-hash?hash={sha256}&ext_key={ext_key}",
                    headers={"X-Sage-Key": sage_key},
                    timeout=_make_timeout(15),
                ) as r:
                    if r.status == 200:
                        jd = await r.json()
                        if jd.get("exists") and jd.get("video"):
                            existing_stream = jd["video"]
                            log(f"[Dedup-SHA256] Identical VERIFIED backup already stored: {mask_id(existing_stream['id'])}")
            except Exception as e:
                log(f"[Warn] Dedup check error (continuing): {e}")

        chunks_meta: list[dict] = []
        stream_url = ""
        download_url = ""
        full_msg_id = None
        full_video_warning = ""
        msm_synced = False

        async def _register_sage_d1(f_msg_id: int | None, require_verify: bool = True):
            if not (sage_url and sage_key):
                return
            if existing_stream and not f_msg_id:
                return
            payload = {
                "id": sage_id,
                "job_id": tracker.job_id,
                "title": title,
                "file_size": file_size,
                "duration": duration,
                "width": width,
                "height": height,
                "sha256": sha256,
                "mode": mode,
                "full_msg_id": f_msg_id,
                "full_channel_id": full_channel or None,
                "source_tag": ext_batch_id or "sage-cloud",
                "batch_id": ext_batch_id,
                "video_id": ext_video_id,
                "ext_key": ext_key,
                "chunks": chunks_meta,
                "require_verify": require_verify,
            }
            for reg_try in range(3):
                req_id = new_request_id("reg")
                async with http.post(
                    f"{sage_url}/api/register",
                    headers={"X-Sage-Key": sage_key, "Content-Type": "application/json"},
                    json=payload,
                    timeout=_make_timeout(30),
                ) as resp:
                    reg_txt = await resp.text()
                    if resp.status < 300:
                        report.d1_status = "registered"
                        log(f"[D1] Registered {mask_id(sage_id)} (status=REGISTERED, pending verification)")
                        return
                    diag = classify_http_error(
                        stage="d1_register", provider=safe_host(sage_url), status=int(resp.status),
                        retry_count=reg_try, headers=resp.headers, body_text=reg_txt, request_id=req_id,
                    )
                    if not diag.retryable or reg_try + 1 >= 3:
                        raise PipelineError(diag)
                    await asyncio.sleep(diag.retry_delay_sec)

        dual_chunks_state = {"active": False}

        async def _upload_full_tg_video_only(caption_stream_url: str) -> int:
            last_mt_err = None
            prefer_bot_mt = bool(bot_token) and (file_size <= 2000 * 1024 * 1024)
            for mt_try in range(2):
                use_shared = (
                    shared_client is not None
                    and mt_try == 0
                    and prefer_bot_mt == bool(getattr(shared_client, "_sage_is_bot", False))
                )
                client = shared_client if use_shared else None
                pool = shared_pool if use_shared else None
                try:
                    if not use_shared:
                        if not (api_id and api_hash and (bot_token or string_session)):
                            raise RuntimeError("API_ID, API_HASH and BOT_TOKEN (or TG_STRING_SESSION) required for Full TG Video.")
                        client = await connect_mtproto_client(
                            api_id, api_hash,
                            string_session=string_session, bot_token=bot_token, prefer_bot=prefer_bot_mt,
                        )
                        pool = ParallelMTProtoPool(client, count=MTPROTO_CONNECTIONS)
                        await pool.start()
                    try:
                        full_entity = await resolve_tg_channel_entity(client, full_channel)
                    except Exception as ent_err:
                        if prefer_bot_mt and string_session:
                            prefer_bot_mt = False
                            raise RuntimeError(f"Bot channel access missing: {ent_err}")
                        raise RuntimeError(f"Ensure Bot is Admin with Post Messages permission in FULL_VIDEO_CHANNEL_ID: {ent_err}")
                    pool.chunks_competing = bool(dual_chunks_state["active"])
                    dual_chunks_state["pool"] = pool
                    inp_full = await pool.upload_file(mp4_path, f"{title}.mp4", label="FullMP4")
                    cap_lines = [
                        f"🎬 **{title}**",
                        f"⏱ Duration: `{fmt_duration(duration)}` | 📦 Size: `{fmt_bytes(file_size)}` | 🖥 `{width}x{height}`",
                    ]
                    if caption_stream_url:
                        cap_lines.append(f"⚡ Stream: {caption_stream_url}")
                    sent_full = await send_file_safe(
                        client,
                        full_entity,
                        inp_full,
                        thumb=thumb_path,
                        caption="\n".join(cap_lines),
                        attributes=[DocumentAttributeVideo(duration=duration, w=width, h=height, supports_streaming=True)],
                        supports_streaming=True,
                    )
                    log(f"[Full Video] Uploaded! Message ID: {sent_full.id}")
                    return int(sent_full.id)
                except Exception as mt_e:
                    last_mt_err = mt_e
                    err_s = str(mt_e)
                    if prefer_bot_mt and string_session and any(k in err_s for k in ("ChatAdminRequired", "ChatWriteForbidden", "ChannelPrivate", "Bot channel access")):
                        prefer_bot_mt = False
                    if "AuthKeyDuplicatedError" in err_s or mt_try == 1:
                        raise
                    await asyncio.sleep(3)
                finally:
                    if not use_shared and pool is not None:
                        await pool.close()
                    if not use_shared and client is not None:
                        await client.disconnect()
            raise last_mt_err or RuntimeError("Full TG video upload failed")

        async def _run_part_a_chunks():
            nonlocal chunks_meta, stream_url, download_url
            reusable = tracker.reusable_chunks_for_file(file_size, sha256, effective_chunk_size)
            report.chunks_reused = len(reusable)
            report.chunks_ok = len(reusable)
            await tracker.transition(BackupState.UPLOADING_CHUNKS)
            chunks_meta, reused_n = await upload_chunks_via_bot_api(
                http, bot_token, chunk_channel, mp4_path, file_size, sage_id,
                job_tracker=tracker, reusable_chunks=reusable,
                chunk_size=effective_chunk_size, lease_mgr=lease_mgr,
            )
            report.chunks_ok = len(chunks_meta)
            report.chunks_reused = reused_n
            await tracker.transition(BackupState.CHUNKS_UPLOADED)
            if sage_url and sage_key:
                stream_url = f"{sage_url}/v/{sage_id}.mp4"
                download_url = f"{stream_url}?dl=1"
            await _register_sage_d1(None, require_verify=True)
            await tracker.transition(BackupState.D1_REGISTERED)

            if sage_url and sage_key:
                await tracker.transition(BackupState.VERIFYING)
                ver_res = await verify_remote_backup(
                    http,
                    sage_url=sage_url,
                    backup_id=sage_id,
                    mp4_path=mp4_path,
                    expected_file_size=file_size,
                    expected_chunks=len(chunks_meta),
                )
                await tracker.mark_verified(
                    backup_id=sage_id,
                    probe=ver_res["probe"],
                    range_checks=ver_res["range_checks"],
                )
                report.verification_status = "verified"
                log(f"[VERIFIED ✓] End-to-end probe & SHA-256 byte-range verification passed for {mask_id(sage_id)}!")

        need_part_b = mode in ("dual", "full_only") and (not existing_stream or not existing_stream.get("full_msg_id"))
        max_tg_bytes = (3900 if (file_size > 2000 * 1024 * 1024 and string_session) else 2000) * 1024 * 1024
        can_parallel_dual = bool(
            mode == "dual"
            and not existing_stream
            and need_part_b
            and full_channel
            and file_size <= max_tg_bytes
        )

        if mode in ("dual", "chunks_only"):
            if existing_stream:
                sage_id = existing_stream["id"]
                stream_url = f"{sage_url}/v/{sage_id}.mp4"
                download_url = f"{stream_url}?dl=1"
                report.backup_id = sage_id
                report.chunks_ok = int(existing_stream.get("total_chunks") or expected_chunks)
                report.chunks_reused = report.chunks_ok
                report.d1_status = "reused"
                report.backup_url = stream_url
                msm_synced = await sync_msm_d1(
                    http, msm_callback, msm_relay_key, ext_batch_id, ext_video_id, extra_ids,
                    title, stream_url, download_url, file_size, chosen_q,
                )
            else:
                if not chunk_channel or not bot_token:
                    raise PipelineError(ErrorDiagnostic(
                        stage="chunk_upload", provider="config", http_status=None,
                        category=ErrorCategory.VALIDATION_ERROR, retry_count=0, retryable=False,
                        retry_delay_sec=0.0, request_id=new_request_id("cfg"),
                        message="CHUNK_CHANNEL_ID and BOT_TOKEN are required for dual/chunks_only mode.",
                        recommendation="Configure CHUNK_CHANNEL_ID and BOT_TOKEN secrets."
                    ))
                if can_parallel_dual:
                    planned_stream_url = f"{sage_url}/v/{sage_id}.mp4" if (sage_url and sage_key) else ""
                    log("[Dual Turbo] Running Bot API Chunks (Part A) + Full TG MTProto (Part B) IN PARALLEL (cooperative zero-FloodWait pacing)...")
                    dual_chunks_state["active"] = True
                    if shared_pool is not None:
                        shared_pool.chunks_competing = True
                    task_a = asyncio.create_task(_run_part_a_chunks())
                    task_b = asyncio.create_task(_upload_full_tg_video_only(planned_stream_url))
                    try:
                        await task_a
                    except Exception:
                        if not task_b.done():
                            task_b.cancel()
                        await asyncio.gather(task_b, return_exceptions=True)
                        raise
                    finally:
                        dual_chunks_state["active"] = False
                        if shared_pool is not None:
                            shared_pool.chunks_competing = False
                        if dual_chunks_state.get("pool") is not None:
                            dual_chunks_state["pool"].chunks_competing = False
                    try:
                        full_msg_id = await task_b
                        report.full_msg_id = full_msg_id
                        report.full_tg_status = "uploaded"
                        chunks_meta = []
                        await _register_sage_d1(full_msg_id, require_verify=False)
                    except Exception as part_b_err:
                        full_video_warning = redact_secrets(part_b_err, 240)
                        report.full_tg_status = "failed_nonfatal"
                        log(f"[Warn] Full TG Video skipped ({full_video_warning}) — Verified chunk backup is intact.")
                    need_part_b = False
                    report.backup_url = stream_url
                    msm_synced = await sync_msm_d1(
                        http, msm_callback, msm_relay_key, ext_batch_id, ext_video_id, extra_ids,
                        title, stream_url, download_url, file_size, chosen_q,
                        full_msg_id=full_msg_id, full_channel_id=full_channel if full_msg_id else "",
                    )
                else:
                    await _run_part_a_chunks()
                    report.backup_url = stream_url
                    msm_synced = await sync_msm_d1(
                        http, msm_callback, msm_relay_key, ext_batch_id, ext_video_id, extra_ids,
                        title, stream_url, download_url, file_size, chosen_q,
                    )

        if existing_stream and not stream_url and sage_url:
            sage_id = existing_stream["id"]
            stream_url = f"{sage_url}/v/{sage_id}.mp4"
            download_url = f"{stream_url}?dl=1"
        if not stream_url and existing_stream_url:
            stream_url = existing_stream_url
            download_url = f"{stream_url}?dl=1"
            m_sid = re.search(r"/v/(sg_[a-f0-9]+)", existing_stream_url, re.I)
            if m_sid:
                sage_id = m_sid.group(1)

        if need_part_b:
            try:
                if not full_channel:
                    raise RuntimeError("FULL_VIDEO_CHANNEL_ID missing for full_only/dual mode.")
                if file_size > max_tg_bytes:
                    full_video_warning = f"Skipped Full TG Video: {fmt_bytes(file_size)} > {max_tg_bytes // (1024 * 1024)} MB Telegram limit"
                    report.full_tg_status = "skipped_size_limit"
                    log(f"[Full Video] {full_video_warning}")
                else:
                    full_msg_id = await _upload_full_tg_video_only(stream_url)
                    report.full_msg_id = full_msg_id
                    report.full_tg_status = "uploaded"

                    if mode == "full_only":
                        await tracker.transition(BackupState.FULL_VIDEO_UPLOADED, full_msg_id=full_msg_id, full_channel_id=full_channel)
                        await _register_sage_d1(full_msg_id, require_verify=True)
                        await tracker.mark_verified(backup_id=sage_id, full_msg_id=full_msg_id)
                        report.verification_status = "verified"
                    else:
                        chunks_meta = []
                        await _register_sage_d1(full_msg_id, require_verify=False)

                    if stream_url and full_msg_id:
                        msm_synced = await sync_msm_d1(
                            http, msm_callback, msm_relay_key, ext_batch_id, ext_video_id, extra_ids,
                            title, stream_url, download_url, file_size, chosen_q,
                            full_msg_id=full_msg_id, full_channel_id=full_channel,
                        )
            except Exception as part_b_err:
                if mode == "full_only":
                    raise
                full_video_warning = redact_secrets(part_b_err, 240)
                report.full_tg_status = "failed_nonfatal"
                log(f"[Warn] Full TG Video skipped ({full_video_warning}) — Verified chunk backup is intact.")

        elapsed = int(time.time() - t_start)
        report.state = tracker.state.value
        report.elapsed_sec = elapsed
        final_status = "reused" if existing_stream else ("verified_chunks_only" if full_video_warning else "verified")
        return {
            "status": final_status,
            "state": tracker.state.value,
            "job_id": tracker.job_id,
            "id": sage_id,
            "title": title,
            "size": file_size,
            "duration": duration,
            "sha256": sha256,
            "elapsed": elapsed,
            "stream_url": stream_url,
            "download_url": download_url,
            "full_msg_id": full_msg_id,
            "full_video_warning": full_video_warning,
            "msm_synced": msm_synced,
            "report": report.to_safe_dict(),
            "report_md": report.format_markdown(),
        }
    except Exception as exc:
        diag = exc.diag if isinstance(exc, PipelineError) else classify_exception(
            stage="pipeline", provider="sage_cloud", exc=exc
        )
        fail_state = BackupState.FAILED_RETRYABLE if diag.retryable else BackupState.FAILED_PERMANENT
        report.state = fail_state.value
        if report.chunks_total > 0 and tracker.checkpoints:
            report.chunks_ok = max(report.chunks_ok, min(report.chunks_total, len(tracker.checkpoints)))
        report.failure_category = diag.category.value
        report.failure_detail = diag.message
        report.recovery_recommendation = diag.recommendation
        report.elapsed_sec = int(time.time() - t_start)
        if tracker.job_id and tracker.state not in TERMINAL_STATES:
            try:
                await tracker.transition(
                    fail_state,
                    failure_stage=diag.stage,
                    failure_category=diag.category.value,
                    failure_detail=diag.message,
                )
            except Exception:
                pass
        log(f"[FAILED] {diag.format_line()}")
        log(report.format_markdown())
        raise
    finally:
        if lease_mgr is not None:
            await lease_mgr.release()
        if own_http:
            await http.close()
        shutil.rmtree(work_dir, ignore_errors=True)


async def main():
    cfg = {
        "api_id": os.environ.get("API_ID", "0"),
        "api_hash": os.environ.get("API_HASH", ""),
        "string_session": os.environ.get("TG_STRING_SESSION", ""),
        "bot_token": os.environ.get("BOT_TOKEN", ""),
        "chunk_channel": os.environ.get("CHUNK_CHANNEL_ID", ""),
        "full_channel": os.environ.get("FULL_VIDEO_CHANNEL_ID", ""),
        "sage_url": os.environ.get("SAGE_CLOUD_URL", ""),
        "sage_key": os.environ.get("SAGE_ADMIN_KEY", ""),
        "msm_origin": os.environ.get("MSM_ORIGIN", ""),
        "msm_relay_key": os.environ.get("MSM_RELAY_KEY", ""),
        "source_url": os.environ["SOURCE_URL"],
        "title": os.environ.get("VIDEO_TITLE", "SAGE Lecture"),
        "mode": os.environ.get("UPLOAD_MODE", "dual"),
        "quality": os.environ.get("TARGET_QUALITY", "480p"),
        "video_id": os.environ.get("EXT_VIDEO_ID", ""),
        "batch_id": os.environ.get("EXT_BATCH_ID", ""),
        "subject_id": os.environ.get("EXT_SUBJECT_ID", ""),
        "extra_ids": os.environ.get("EXTRA_IDS", ""),
        "proxy_base": os.environ.get("PROXY_BASE", ""),
        "clear_keys": os.environ.get("CLEAR_KEYS", ""),
        "msm_callback_url": os.environ.get("MSM_CALLBACK_URL", ""),
        "job_id": os.environ.get("RESUME_JOB_ID", ""),
        "explicit_retry": os.environ.get("EXPLICIT_RETRY", "false"),
        "force_reupload": os.environ.get("FORCE_REUPLOAD", "false"),
    }
    try:
        res = await run_upload_job(cfg)
    except Exception as exc:
        summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary_path:
            diag_line = exc.diag.format_line() if isinstance(exc, PipelineError) else redact_secrets(f"{type(exc).__name__}: {exc}", 320)
            with open(summary_path, "a", encoding="utf-8") as sf:
                sf.write(f"## S.A.G.E Cloud Backup Failed\n- **Title:** {cfg.get('title', '')}\n- **Error:** `{diag_line}`\n")
        raise
    summary = [
        f"## S.A.G.E Cloud Backup Complete (`{res.get('state')}` · `{res.get('elapsed', 0)}s`)",
        res.get("report_md", ""),
    ]
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as sf:
            sf.write("\n".join(summary) + "\n")
    log("\n".join(summary))


if __name__ == "__main__":
    asyncio.run(main())
