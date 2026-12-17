#!/usr/bin/env python3
"""
S.A.G.E Cloud — MTProto Turbo Engine v4.0
- 100% Cloud Execution on GitHub Actions (0 MB mobile data used)
- 3-Layer Zero-Duplicate Protection (ext_key D1 check + atomic D1 upload_locks + SHA-256 content dedup)
- Adaptive HLS (.m3u8) Downloader: Live DVR ?start= Window Expander + 403 WAF Shield (with recovery) + Proxy Failover + AES-128 + fMP4
- Resumable Parallel Range Direct Downloader (4 MB slices x 6 workers -> zero 15 MB CF cutoffs)
- Verified cryptg C-AES + Properly Initialized Multi-Socket MTProto Pool (InvokeWithLayer + InitConnection + GetConfig)
- Direct Bot API sendDocument for 19 MB Chunks (with User-MTProto fallback) overlapped in parallel with Full MP4 MTProto upload
- Cross-Workflow D1 Session Lease (__mtproto_session__) preventing AUTH_KEY_DUPLICATED across concurrent runs
"""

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
import tempfile
import time
from urllib.parse import parse_qs, urlencode, urljoin, urlparse, urlunparse

import aiohttp
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from telethon import TelegramClient
from telethon.crypto import aes as telethon_aes
from telethon.errors import AuthKeyDuplicatedError, AuthKeyUnregisteredError, FloodWaitError
from telethon.network import MTProtoSender
from telethon.sessions import StringSession
from telethon.tl.alltlobjects import LAYER
from telethon.tl.functions import InitConnectionRequest, InvokeWithLayerRequest, PingRequest
from telethon.tl.functions.help import GetConfigRequest
from telethon.tl.functions.upload import SaveBigFilePartRequest, SaveFilePartRequest
from telethon.tl.types import DocumentAttributeVideo, InputFile, InputFileBig

CHUNK_SIZE = 19 * 1024 * 1024         # 19 MB (strictly under Bot API 20 MB getFile limit)
PART_SIZE = 512 * 1024                # 512 KB (max optimal MTProto part size)
MTPROTO_CONNECTIONS = max(2, min(8, int(os.environ.get("MTPROTO_CONNECTIONS", "6") or "6")))
MTPROTO_INFLIGHT_PER_SOCKET = max(1, min(6, int(os.environ.get("MTPROTO_INFLIGHT_PER_SOCKET", "4") or "4")))
BOT_UPLOAD_CONCURRENCY = max(1, min(3, int(os.environ.get("BOT_UPLOAD_CONCURRENCY", "2") or "2")))
DIRECT_RANGE_SLICE = 4 * 1024 * 1024  # 4 MB Range slices
DIRECT_RANGE_WORKERS = 6              # Parallel HTTP Range workers
HLS_BASE_WORKERS = 8                  # Adaptive: 8 -> 4 -> 2 on 403/429, auto-recovers on success
SESSION_LEASE_KEY = "__mtproto_session__"
SESSION_LEASE_TTL_MS = 25 * 60 * 1000
SESSION_LEASE_WAIT_SEC = 600

UA_POOL = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0",
]

_CRYPTO_LOGGED = False


def install_fast_event_loop():
    try:
        import uvloop
        uvloop.install()
    except Exception:
        pass


def log(msg: str):
    print(msg, flush=True)


def log_crypto_backend():
    global _CRYPTO_LOGGED
    if _CRYPTO_LOGGED:
        return
    _CRYPTO_LOGGED = True
    has_cryptg = getattr(telethon_aes, "cryptg", None) is not None
    if has_cryptg:
        log("[Crypto] Telethon AES-IGE backend: cryptg (C-accelerated) ✓")
    else:
        log("[Crypto][WARN] Telethon fell back to pure-Python pyaes! Upload speed will be CPU-capped (~250 KB/s). Install cryptg!")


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


def make_runner_owner() -> str:
    run_id = os.environ.get("GITHUB_RUN_ID", "").strip()
    suffix = secrets.token_hex(3)
    return f"gh-{run_id}-{suffix}" if run_id else f"runner-{suffix}"


async def run_cmd_async(cmd: list[str], check: bool = False) -> tuple[int, str, str]:
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    out_b, err_b = await proc.communicate()
    out_s = (out_b or b"").decode("utf-8", errors="replace")
    err_s = (err_b or b"").decode("utf-8", errors="replace")
    rc = int(proc.returncode or 0)
    if check and rc != 0:
        raise RuntimeError(f"Command failed ({rc}): {' '.join(cmd[:4])} — {err_s[:240]}")
    return rc, out_s, err_s


def extract_cf_sig(raw_url: str) -> dict:
    p = urlparse(raw_url)
    qs = parse_qs(p.query, keep_blank_values=False)
    return {k: qs[k][0] for k in ("Policy", "Signature", "Key-Pair-Id", "Expires") if k in qs and qs[k]}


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


def apply_cf_sig(raw_url: str, sig: dict, start_unix: str = "") -> str:
    p = urlparse(raw_url)
    qs = parse_qs(p.query, keep_blank_values=True)
    if sig and ("cloudfront.net" in p.netloc.lower() or "Signature=" in raw_url or "Policy=" in raw_url):
        for k, v in sig.items():
            if k not in qs:
                qs[k] = [v]
    if start_unix and p.path.lower().endswith(".m3u8") and "start" not in qs:
        qs["start"] = [start_unix]
    new_q = urlencode([(k, vals[0]) for k, vals in qs.items()])
    return urlunparse((p.scheme, p.netloc, p.path, p.params, new_q, p.fragment))


def resolve_rel_url(base_url: str, rel: str) -> str:
    clean = rel.strip()
    if re.search(r"get-hls-key", clean, re.I):
        p = urlparse(base_url.split("?")[0])
        idx = p.path.lower().find("/hls/")
        if idx >= 0:
            return f"{p.scheme}://{p.netloc}{p.path[:idx]}/hls/enc.key"
        parts = [x for x in p.path.split("/") if x]
        if len(parts) >= 2:
            return f"{p.scheme}://{p.netloc}/{parts[0]}/hls/enc.key"
    if re.match(r"^https?://", clean, re.I):
        return clean
    return urljoin(base_url.split("?")[0], clean)


class AdaptiveFetcher:
    """Multi-route HLS fetcher with 403/429 WAF cooldown, concurrency throttling (8 -> 4 -> 2), and automatic recovery."""

    def __init__(self, session: aiohttp.ClientSession, sig: dict, start_unix: str, proxy_base: str = ""):
        self.session = session
        self.sig = sig
        self.start_unix = start_unix
        self.proxy_base = (proxy_base or "").strip().rstrip("/")
        self.preferred_route = "direct-pw"
        self.throttle_level = 0
        self.consecutive_ok = 0
        self.pause_until = 0.0

    def _routes(self):
        all_r = [
            {"name": "direct-pw", "referer": "https://www.pw.live/", "origin": "https://www.pw.live", "proxy": ""},
            {"name": "direct-clean", "referer": "", "origin": "", "proxy": ""},
        ]
        if self.proxy_base:
            all_r.append({"name": "proxy", "referer": "", "origin": "", "proxy": self.proxy_base})
        pref = [r for r in all_r if r["name"] == self.preferred_route]
        rest = [r for r in all_r if r["name"] != self.preferred_route]
        return pref + rest

    async def _wait_cooldown(self):
        while time.time() < self.pause_until:
            await asyncio.sleep(min(self.pause_until - time.time(), 1.0))

    def _trigger_cooldown(self, sec: float, reason: str):
        target = time.time() + sec
        if target > self.pause_until:
            self.pause_until = target
            log(f"  [WAF Shield] {reason} — pausing {sec:.1f}s & rotating route...")

    def _record_success(self):
        if self.throttle_level > 0:
            self.consecutive_ok += 1
            if self.consecutive_ok >= 40:
                self.throttle_level = max(0, self.throttle_level - 1)
                self.consecutive_ok = 0
                log(f"  [WAF Shield] Stable streak — relaxing throttle to lvl={self.throttle_level}")

    async def fetch(self, raw_url: str, as_text: bool = False, retries: int = 8, timeout_sec: int = 30):
        signed = apply_cf_sig(raw_url, self.sig, self.start_unix)
        last_err = None
        for attempt in range(retries):
            await self._wait_cooldown()
            if self.throttle_level >= 2:
                await asyncio.sleep(0.22)
            elif self.throttle_level == 1:
                await asyncio.sleep(0.08)

            ua = UA_POOL[attempt % len(UA_POOL)]
            hit_403 = False

            for r in self._routes():
                req_url = (
                    f"{r['proxy']}/{re.sub(r'^https?://', '', signed, flags=re.I)}"
                    if r["proxy"]
                    else signed
                )
                headers = {"User-Agent": ua, "Accept": "*/*"}
                if r["referer"]:
                    headers["Referer"] = r["referer"]
                    headers["Origin"] = r["origin"]
                try:
                    async with self.session.get(
                        req_url,
                        headers=headers,
                        allow_redirects=True,
                        timeout=aiohttp.ClientTimeout(total=timeout_sec),
                    ) as res:
                        if res.status in (200, 206):
                            self.preferred_route = r["name"]
                            self._record_success()
                            return await res.text() if as_text else await res.read()
                        if res.status in (403, 429):
                            hit_403 = True
                        last_err = RuntimeError(f"HTTP {res.status} ({r['name']})")
                        if res.status in (403, 429):
                            continue
                        if res.status in (404, 410) and (r["proxy"] or not self.proxy_base):
                            break
                except Exception as e:
                    last_err = e

            exp_sec = get_sig_expiry_sec(self.sig)
            if hit_403 and exp_sec > 0 and time.time() > exp_sec:
                raise RuntimeError(f"CloudFront signature expired mid-download ({last_err})")

            if attempt < retries - 1:
                if hit_403:
                    self.consecutive_ok = 0
                    self.throttle_level = min(2, self.throttle_level + 1)
                    wait_s = min(3.5 * (1.6 ** attempt), 24.0)
                    self._trigger_cooldown(wait_s, f"HTTP 403/429 (try {attempt + 1}/{retries}, lvl={self.throttle_level})")
                    await asyncio.sleep(wait_s)
                else:
                    await asyncio.sleep(min(0.8 * (attempt + 1), 4.5))

        raise last_err or RuntimeError(f"Failed fetch: {raw_url[:80]}")


def parse_master_m3u8(text: str, base_url: str, target_quality: str) -> tuple[str, str]:
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    variants = []
    for i, ln in enumerate(lines):
        if ln.startswith("#EXT-X-STREAM-INF:"):
            res_m = re.search(r"RESOLUTION=\d+x(\d+)", ln, re.I)
            bw_m = re.search(r"BANDWIDTH=(\d+)", ln, re.I)
            height = int(res_m.group(1)) if res_m else 0
            bw = int(bw_m.group(1)) if bw_m else 0
            for j in range(i + 1, len(lines)):
                if not lines[j].startswith("#"):
                    variants.append({
                        "height": height,
                        "bw": bw,
                        "label": f"{height}p" if height else f"{bw // 1000}k",
                        "url": resolve_rel_url(base_url, lines[j]),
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


def parse_media_m3u8(text: str, base_url: str) -> dict:
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    segs = []
    media_seq = 0
    cur_key = None
    init_map = ""
    total_dur = 0.0
    i = 0
    while i < len(lines):
        ln = lines[i]
        if ln.startswith("#EXT-X-MEDIA-SEQUENCE:"):
            media_seq = int(ln.split(":", 1)[1].strip() or "0")
        elif ln.startswith("#EXT-X-MAP:"):
            m = re.search(r'URI="([^"]+)"', ln, re.I)
            if m:
                init_map = resolve_rel_url(base_url, m.group(1))
        elif ln.startswith("#EXT-X-KEY:"):
            mm = re.search(r"METHOD=([^,\s]+)", ln, re.I)
            method = mm.group(1).upper() if mm else "NONE"
            if method == "NONE":
                cur_key = None
            elif method == "AES-128":
                um = re.search(r'URI="([^"]+)"', ln, re.I)
                im = re.search(r"IV=0x([0-9a-fA-F]+)", ln, re.I)
                cur_key = {
                    "uri": resolve_rel_url(base_url, um.group(1)) if um else "",
                    "iv_hex": im.group(1).zfill(32) if im else "",
                }
        elif ln.startswith("#EXTINF:"):
            try:
                total_dur += float(ln[8:].split(",")[0] or "0")
            except ValueError:
                pass
            for j in range(i + 1, len(lines)):
                if not lines[j].startswith("#"):
                    segs.append({
                        "idx": len(segs),
                        "seq": media_seq + len(segs),
                        "url": resolve_rel_url(base_url, lines[j]),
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


def _merge_hls_segments_sync(seg_dir: str, merged_path: str, total: int, init_bytes: bytes | None):
    with open(merged_path, "wb") as out_f:
        if init_bytes:
            out_f.write(init_bytes)
        for i in range(total):
            p = os.path.join(seg_dir, f"{i:06d}.bin")
            if os.path.exists(p):
                with open(p, "rb") as in_f:
                    shutil.copyfileobj(in_f, out_f, length=1024 * 1024)
                os.remove(p)


async def download_hls_to_mp4(
    session: aiohttp.ClientSession,
    url: str,
    target_quality: str,
    work_dir: str,
    proxy_base: str = "",
    start_hint: str = "",
) -> tuple[str, str]:
    sig = extract_cf_sig(url)
    start_unix = start_hint or extract_start_param(url)
    exp_sec = get_sig_expiry_sec(sig)
    if exp_sec > 0:
        log(f"[Info] CloudFront signature remaining: {(exp_sec - time.time()) / 60:.1f} min")

    fetcher = AdaptiveFetcher(session, sig, start_unix, proxy_base=proxy_base)
    log("[Step 1/4] Fetching HLS playlist...")
    media_url = url
    media_text = await fetcher.fetch(media_url, as_text=True, retries=6)
    if not media_text.lstrip().startswith("#EXTM3U"):
        raise RuntimeError("URL did not return a valid #EXTM3U playlist")

    chosen_label = target_quality
    if "#EXT-X-STREAM-INF:" in media_text:
        media_url, chosen_label = parse_master_m3u8(media_text, media_url, target_quality)
        if not fetcher.sig:
            fetcher.sig = extract_cf_sig(media_url)
        media_text = await fetcher.fetch(media_url, as_text=True, retries=6)

    parsed = parse_media_m3u8(media_text, media_url)

    # Full-Class Live DVR Window Expander (ensures full 2-hour class is captured, never just tail!)
    if (not parsed["has_endlist"] and len(parsed["segments"]) < 60) or len(parsed["segments"]) <= 20:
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
                txt = await fetcher.fetch(p_url, as_text=True, retries=2)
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
        raise RuntimeError("HLS playlist mein koi segments nahi mile.")

    log(f"[Step 2/4] Downloading {total} segments (~{round(parsed['total_dur'] / 60)} min) @ {HLS_BASE_WORKERS}x adaptive...")
    key_cache: dict[str, bytes] = {}
    key_lock = asyncio.Lock()

    async def get_aes_key(uri: str) -> bytes:
        async with key_lock:
            if uri not in key_cache:
                key_cache[uri] = await fetcher.fetch(uri, as_text=False, retries=6)
            return key_cache[uri]

    init_bytes = await fetcher.fetch(parsed["init_map"], as_text=False, retries=6) if parsed["init_map"] else None

    seg_dir = os.path.join(work_dir, "segs")
    os.makedirs(seg_dir, exist_ok=True)
    queue: asyncio.Queue = asyncio.Queue()
    for s in segs:
        queue.put_nowait(s)

    state = {"done": 0, "skipped": 0, "consec_fail": 0, "bytes": 0}
    max_skips = min(15, max(5, int(total * 0.01)))

    async def worker(wid: int):
        while True:
            if fetcher.throttle_level >= 2 and wid >= 2:
                await asyncio.sleep(0.5)
                if queue.empty():
                    break
                continue
            if fetcher.throttle_level == 1 and wid >= 4:
                await asyncio.sleep(0.3)
                if queue.empty():
                    break
                continue
            try:
                seg = queue.get_nowait()
            except asyncio.QueueEmpty:
                break

            try:
                buf = await fetcher.fetch(seg["url"], as_text=False, retries=8)
                if seg["key"] and seg["key"]["uri"]:
                    kb = await get_aes_key(seg["key"]["uri"])
                    buf = decrypt_aes128(buf, kb, seg["key"]["iv_hex"], seg["seq"])
                state["consec_fail"] = 0
                state["bytes"] += len(buf)
                with open(os.path.join(seg_dir, f"{seg['idx']:06d}.bin"), "wb") as f:
                    f.write(buf)
                state["done"] += 1
                if state["done"] % 200 == 0 or (state["done"] + state["skipped"]) == total:
                    log(f"  [DL] {state['done']}/{total} ({fmt_bytes(state['bytes'])}, route={fetcher.preferred_route})")
            except Exception as err:
                state["consec_fail"] += 1
                state["skipped"] += 1
                log(f"  [Warn] Segment #{seg['idx']} failed: {err}")
                if state["consec_fail"] >= 8 or state["skipped"] > max_skips:
                    raise RuntimeError(f"HLS aborted at #{seg['idx']} ({state['done']}/{total} ok, {state['skipped']} failed): {err}")
            finally:
                queue.task_done()

    await asyncio.gather(*(worker(i) for i in range(min(HLS_BASE_WORKERS, total))))

    merged_path = os.path.join(work_dir, "merged.mp4" if init_bytes else "merged.ts")
    await asyncio.to_thread(_merge_hls_segments_sync, seg_dir, merged_path, total, init_bytes)

    mp4_path = os.path.join(work_dir, "final.mp4")
    log("[Step 3/4] Remuxing seekable MP4 (ffmpeg -c copy -movflags +faststart)...")
    cmd = (
        ["ffmpeg", "-y", "-hide_banner", "-loglevel", "error", "-i", merged_path, "-c", "copy", "-movflags", "+faststart", mp4_path]
        if init_bytes
        else ["ffmpeg", "-y", "-hide_banner", "-loglevel", "error", "-fflags", "+genpts+discardcorrupt", "-i", merged_path, "-c", "copy", "-bsf:a", "aac_adtstoasc", "-movflags", "+faststart", mp4_path]
    )
    rc, _, _ = await run_cmd_async(cmd, check=False)
    if rc != 0:
        cmd2 = ["ffmpeg", "-y", "-hide_banner", "-loglevel", "error", "-fflags", "+genpts+discardcorrupt", "-i", merged_path, "-c", "copy", "-movflags", "+faststart", mp4_path]
        await run_cmd_async(cmd2, check=True)
    os.remove(merged_path)
    return mp4_path, chosen_label


async def probe_direct_url(session: aiohttp.ClientSession, url: str) -> tuple[int, bool]:
    headers = {"User-Agent": random.choice(UA_POOL), "Accept": "*/*"}
    try:
        async with session.get(url, headers={**headers, "Range": "bytes=0-0"}, allow_redirects=True, timeout=aiohttp.ClientTimeout(total=30)) as resp:
            cr = resp.headers.get("Content-Range", "")
            m = re.search(r"/(\d+)$", cr.strip())
            if resp.status == 206 and m:
                return int(m.group(1)), True
            cl = resp.headers.get("Content-Length", "")
            ar = resp.headers.get("Accept-Ranges", "").lower()
            if cl.isdigit() and int(cl) > 0:
                return int(cl), (ar == "bytes")
    except Exception:
        pass
    try:
        async with session.head(url, headers=headers, allow_redirects=True, timeout=aiohttp.ClientTimeout(total=20)) as resp:
            cl = resp.headers.get("Content-Length", "")
            ar = resp.headers.get("Accept-Ranges", "").lower()
            if cl.isdigit() and int(cl) > 0:
                return int(cl), (ar == "bytes")
    except Exception:
        pass
    return 0, False


async def download_direct_to_mp4(session: aiohttp.ClientSession, url: str, work_dir: str) -> str:
    log("[Step 1/4] Probing direct video URL for size & Range support...")
    total_size, supports_range = await probe_direct_url(session, url)
    raw_path = os.path.join(work_dir, "raw_input.mp4")
    t0 = time.time()

    if supports_range and total_size > 0:
        total_slices = math.ceil(total_size / DIRECT_RANGE_SLICE)
        log(f"[Step 2/4] Parallel Range Download: {fmt_bytes(total_size)} ({total_slices} x 4 MB slices @ {DIRECT_RANGE_WORKERS}x)...")
        with open(raw_path, "wb") as f:
            f.truncate(total_size)

        sem = asyncio.Semaphore(DIRECT_RANGE_WORKERS)
        write_lock = asyncio.Lock()
        prog = {"bytes": 0, "last_pct": -10}

        async def fetch_range_slice(slice_idx: int):
            start = slice_idx * DIRECT_RANGE_SLICE
            end = min(total_size - 1, start + DIRECT_RANGE_SLICE - 1)
            expected = end - start + 1
            async with sem:
                cursor = start
                collected = bytearray()
                attempt = 0
                while cursor <= end:
                    try:
                        hdrs = {"User-Agent": random.choice(UA_POOL), "Accept": "*/*", "Range": f"bytes={cursor}-{end}"}
                        async with session.get(url, headers=hdrs, allow_redirects=True, timeout=aiohttp.ClientTimeout(total=90, sock_read=45)) as resp:
                            if resp.status not in (200, 206):
                                raise RuntimeError(f"HTTP {resp.status}")
                            if resp.status == 200 and cursor > 0:
                                raise RuntimeError("Server ignored Range header")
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
                                raise RuntimeError("Empty stream response")
                            attempt = 0
                    except Exception as e:
                        attempt += 1
                        if attempt >= 7:
                            raise RuntimeError(f"Range slice #{slice_idx} failed: {e}")
                        await asyncio.sleep(min(12.0, 1.5 * attempt))

                if len(collected) != expected:
                    raise RuntimeError(f"Slice #{slice_idx} mismatch: {len(collected)} != {expected}")
                async with write_lock:
                    with open(raw_path, "r+b") as wf:
                        wf.seek(start)
                        wf.write(collected)
                    prog["bytes"] += expected
                    pct = int((prog["bytes"] / total_size) * 100)
                    if pct - prog["last_pct"] >= 10 or prog["bytes"] == total_size:
                        speed = prog["bytes"] / max(0.1, time.time() - t0)
                        log(f"  [DL] {pct}% ({fmt_bytes(prog['bytes'])} / {fmt_bytes(total_size)} · {fmt_bytes(speed)}/s)")
                        prog["last_pct"] = pct

        await asyncio.gather(*(fetch_range_slice(i) for i in range(total_slices)))
        if os.path.getsize(raw_path) != total_size:
            raise RuntimeError("Incomplete Range download")
    else:
        log("[Step 2/4] Streaming direct video...")
        downloaded = 0
        expected_cl = total_size
        async with session.get(url, headers={"User-Agent": random.choice(UA_POOL)}, timeout=aiohttp.ClientTimeout(total=1800)) as resp:
            resp.raise_for_status()
            if not expected_cl and resp.headers.get("Content-Length", "").isdigit():
                expected_cl = int(resp.headers["Content-Length"])
            with open(raw_path, "wb") as f:
                async for chunk in resp.content.iter_chunked(1024 * 1024):
                    f.write(chunk)
                    downloaded += len(chunk)
        if expected_cl and downloaded < expected_cl:
            raise RuntimeError(f"Direct stream cut off early: {fmt_bytes(downloaded)} < {fmt_bytes(expected_cl)}")

    log("[Step 3/4] Optimizing seekable MP4 (+faststart)...")
    mp4_path = os.path.join(work_dir, "final.mp4")
    rc, _, _ = await run_cmd_async(
        ["ffmpeg", "-y", "-hide_banner", "-loglevel", "error", "-i", raw_path, "-c", "copy", "-movflags", "+faststart", mp4_path],
        check=False,
    )
    if rc == 0 and os.path.exists(mp4_path) and os.path.getsize(mp4_path) > 0:
        os.remove(raw_path)
        return mp4_path
    return raw_path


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


def _compute_md5_slice(path: str, offset: int, length: int) -> str:
    md5 = hashlib.md5()
    remaining = length
    with open(path, "rb") as mf:
        mf.seek(offset)
        while remaining > 0:
            b = mf.read(min(1024 * 1024, remaining))
            if not b:
                break
            md5.update(b)
            remaining -= len(b)
    return md5.hexdigest()


class _SenderSlot:
    __slots__ = ("idx", "sender", "last_used", "dead", "lock")

    def __init__(self, idx: int, sender: MTProtoSender | None = None):
        self.idx = idx
        self.sender = sender
        self.last_used = time.time()
        self.dead = sender is None
        self.lock = asyncio.Lock()


class ParallelMTProtoPool:
    """
    Properly initialized multi-socket MTProto upload pool.
    - Every TCP socket completes InvokeWithLayer(LAYER, InitConnection(..., GetConfig())) before uploading.
    - Syncs server salt cleanly on connect (zero CONNECTION_NOT_INITED / BadServerSalt retry storms).
    - Supports direct (offset, length) slicing (zero temp chunk disk writes).
    - Tracks socket health, recovers idle/dropped sockets, and coordinates global FloodWait pauses.
    """

    def __init__(
        self,
        client: TelegramClient,
        count: int = MTPROTO_CONNECTIONS,
        inflight_per_socket: int = MTPROTO_INFLIGHT_PER_SOCKET,
    ):
        self.client = client
        self.count = max(2, min(8, count))
        self.inflight_per_socket = max(1, min(6, inflight_per_socket))
        self.slots: list[_SenderSlot] = []
        self._dc = None
        self._flood_until = 0.0
        self._last_err_log = 0.0
        self._start_lock = asyncio.Lock()

    @property
    def senders(self) -> list[MTProtoSender]:
        return [sl.sender for sl in self.slots if not sl.dead and sl.sender is not None]

    async def _rpc(self, sender: MTProtoSender, req, timeout: float = 45.0):
        fut = await asyncio.wait_for(sender.send(req), timeout=timeout)
        if asyncio.isfuture(fut):
            return await asyncio.wait_for(fut, timeout=timeout)
        return fut

    async def _create_initialized_sender(self) -> MTProtoSender:
        if self._dc is None:
            self._dc = await self.client._get_dc(self.client.session.dc_id)
        dc = self._dc
        sender = MTProtoSender(
            self.client.session.auth_key,
            loggers=self.client._log,
            retries=2,
            auto_reconnect=False,
        )
        conn = self.client._connection(
            dc.ip_address,
            dc.port,
            dc.id,
            loggers=self.client._log,
            proxy=self.client._proxy,
        )
        try:
            await asyncio.wait_for(sender.connect(conn), timeout=20.0)
            init_req = InvokeWithLayerRequest(
                LAYER,
                InitConnectionRequest(
                    api_id=self.client.api_id,
                    device_model="SAGE-Cloud Linux",
                    system_version="Ubuntu",
                    app_version="4.0",
                    system_lang_code="en",
                    lang_pack="",
                    lang_code="en",
                    query=GetConfigRequest(),
                ),
            )
            await self._rpc(sender, init_req, timeout=20.0)
            return sender
        except Exception:
            try:
                await sender.disconnect()
            except Exception:
                pass
            raise

    async def start(self):
        async with self._start_lock:
            if self.slots:
                await self._refresh_slots_locked()
                return
            try:
                self._dc = await self.client._get_dc(self.client.session.dc_id)
                results = await asyncio.gather(
                    *(self._create_initialized_sender() for _ in range(self.count)),
                    return_exceptions=True,
                )
                self.slots = []
                errs = []
                for idx, r in enumerate(results):
                    if isinstance(r, MTProtoSender):
                        self.slots.append(_SenderSlot(idx, r))
                    else:
                        errs.append(str(r))
                if self.slots:
                    log(
                        f"[MTProto Turbo] Initialized {len(self.slots)}/{self.count} DC-{self._dc.id} "
                        f"({self._dc.ip_address}) sockets (layer {LAYER}, {self.inflight_per_socket}x pipelining) ✓"
                    )
                else:
                    log(f"[MTProto][WARN] All {self.count} pool sockets failed init ({errs[:2]}); using primary client socket.")
            except Exception as e:
                log(f"[MTProto][WARN] Pool init fallback ({e}); using primary client socket.")
                self.slots = []

    async def _refresh_slots_locked(self):
        now = time.time()

        async def _check_slot(sl: _SenderSlot):
            async with sl.lock:
                if not sl.dead and sl.sender is not None and sl.sender.is_connected():
                    if now - sl.last_used < 60.0:
                        return
                    try:
                        await self._rpc(sl.sender, PingRequest(ping_id=secrets.randbits(63)), timeout=10.0)
                        sl.last_used = time.time()
                        return
                    except Exception:
                        pass
                # Reconnect & re-initialize stale/dead socket
                if sl.sender is not None:
                    try:
                        await sl.sender.disconnect()
                    except Exception:
                        pass
                try:
                    sl.sender = await self._create_initialized_sender()
                    sl.dead = False
                    sl.last_used = time.time()
                except Exception as e:
                    sl.sender = None
                    sl.dead = True
                    self._log_throttled(f"  [MTProto] Socket #{sl.idx} refresh failed: {e}")

        await asyncio.gather(*(_check_slot(sl) for sl in self.slots), return_exceptions=True)

    async def ensure_ready(self):
        if not self.slots:
            await self.start()
        else:
            async with self._start_lock:
                await self._refresh_slots_locked()

    async def _recover_slot(self, slot: _SenderSlot, failed_sender: MTProtoSender | None) -> MTProtoSender | None:
        async with slot.lock:
            if slot.sender is not failed_sender and slot.sender is not None and not slot.dead and slot.sender.is_connected():
                return slot.sender
            if failed_sender is not None:
                try:
                    await failed_sender.disconnect()
                except Exception:
                    pass
            try:
                new_s = await self._create_initialized_sender()
                slot.sender = new_s
                slot.dead = False
                slot.last_used = time.time()
                return new_s
            except Exception as e:
                slot.sender = None
                slot.dead = True
                self._log_throttled(f"  [MTProto] Socket #{slot.idx} reconnect failed: {e}")
                return None

    def _log_throttled(self, msg: str):
        now = time.time()
        if now - self._last_err_log >= 5.0:
            self._last_err_log = now
            log(msg)

    async def _wait_flood(self):
        while True:
            rem = self._flood_until - time.time()
            if rem <= 0:
                return
            await asyncio.sleep(min(rem, 2.0))

    async def close(self):
        if self.slots:
            await asyncio.gather(
                *(sl.sender.disconnect() for sl in self.slots if sl.sender is not None),
                return_exceptions=True,
            )
            self.slots.clear()

    async def upload_file(
        self,
        file_path: str,
        display_name: str,
        label: str = "",
        offset: int = 0,
        length: int | None = None,
    ):
        await self.ensure_ready()

        total_file_size = os.path.getsize(file_path)
        base_offset = max(0, int(offset))
        file_size = (total_file_size - base_offset) if length is None else min(int(length), total_file_size - base_offset)
        if file_size <= 0:
            raise RuntimeError(f"Invalid upload slice size ({file_size}) for {display_name}")

        is_big = file_size > 10 * 1024 * 1024
        total_parts = math.ceil(file_size / PART_SIZE)
        file_id = secrets.randbits(63) or 1
        md5_hex = ""

        if not is_big:
            md5_hex = await asyncio.to_thread(_compute_md5_slice, file_path, base_offset, file_size)

        queue: asyncio.Queue[int] = asyncio.Queue()
        for i in range(total_parts):
            queue.put_nowait(i)

        prog = {"bytes": 0, "last_pct": -15}
        prog_lock = asyncio.Lock()
        t0 = time.time()

        def _pick_healthy_slot(exclude: _SenderSlot | None = None) -> _SenderSlot | None:
            healthy = [sl for sl in self.slots if not sl.dead and sl.sender is not None and sl is not exclude]
            return random.choice(healthy) if healthy else None

        async def _send_part(slot: _SenderSlot | None, part_idx: int, data: bytes) -> _SenderSlot | None:
            req = (
                SaveBigFilePartRequest(file_id, part_idx, total_parts, data)
                if is_big
                else SaveFilePartRequest(file_id, part_idx, data)
            )
            cur_slot = slot
            for attempt in range(7):
                await self._wait_flood()
                sender = cur_slot.sender if (cur_slot is not None and not cur_slot.dead) else None
                try:
                    if sender is not None:
                        res = await self._rpc(sender, req, timeout=45.0)
                        cur_slot.last_used = time.time()
                    else:
                        res = await asyncio.wait_for(self.client(req), timeout=45.0)
                    if res:
                        return cur_slot
                    raise RuntimeError(f"Telegram rejected part {part_idx}")
                except (AuthKeyDuplicatedError, AuthKeyUnregisteredError):
                    raise
                except FloodWaitError as fw:
                    wait_s = int(fw.seconds) + 2
                    target = time.time() + wait_s
                    if target > self._flood_until:
                        self._flood_until = target
                        log(f"  [FloodWait] MTProto upload pausing all workers for {wait_s}s...")
                    await self._wait_flood()
                except Exception as e:
                    self._log_throttled(f"  [MTProto] Part #{part_idx} attempt {attempt + 1} err ({type(e).__name__}: {e})")
                    if cur_slot is not None:
                        if attempt == 0:
                            recovered = await self._recover_slot(cur_slot, sender)
                            if recovered is None:
                                cur_slot = _pick_healthy_slot(exclude=cur_slot)
                        else:
                            cur_slot = _pick_healthy_slot(exclude=cur_slot)
                    if attempt == 6:
                        raise RuntimeError(f"Part {part_idx} upload failed after 7 attempts: {e}")
                    await asyncio.sleep(min(4.0, 0.7 * (attempt + 1)))
            return cur_slot

        async def worker(initial_slot: _SenderSlot | None):
            cur_slot = initial_slot
            with open(file_path, "rb") as fh:
                while True:
                    try:
                        part_idx = queue.get_nowait()
                    except asyncio.QueueEmpty:
                        break
                    part_offset = base_offset + part_idx * PART_SIZE
                    read_len = min(PART_SIZE, base_offset + file_size - part_offset)
                    fh.seek(part_offset)
                    data = fh.read(read_len)
                    cur_slot = await _send_part(cur_slot, part_idx, data)
                    async with prog_lock:
                        prog["bytes"] += len(data)
                        pct = int((prog["bytes"] / max(1, file_size)) * 100)
                        if label and (pct - prog["last_pct"] >= 15 or prog["bytes"] >= file_size):
                            speed = prog["bytes"] / max(0.1, time.time() - t0)
                            log(f"  [{label}] {pct}% ({fmt_bytes(prog['bytes'])}/{fmt_bytes(file_size)} · {fmt_bytes(speed)}/s)")
                            prog["last_pct"] = pct
                    queue.task_done()

        active_slots = [sl for sl in self.slots if not sl.dead and sl.sender is not None]
        if active_slots:
            n_workers = min(len(active_slots) * self.inflight_per_socket, total_parts)
            # Round-robin across sockets so even small files saturate every healthy socket
            worker_slots = [active_slots[i % len(active_slots)] for i in range(n_workers)]
            await asyncio.gather(*(worker(sl) for sl in worker_slots))
        else:
            await asyncio.gather(*(worker(None) for _ in range(min(6, total_parts))))

        if is_big:
            return InputFileBig(id=file_id, parts=total_parts, name=display_name)
        return InputFile(id=file_id, parts=total_parts, name=display_name, md5_checksum=md5_hex)


async def resolve_entity_cached(
    client: TelegramClient,
    channel_id: str,
    entity_cache: dict[str, object],
    dialogs_loaded: list[bool],
):
    key = str(channel_id).strip()
    if key in entity_cache:
        return entity_cache[key]
    cid = int(key)
    try:
        ent = await client.get_input_entity(cid)
        entity_cache[key] = ent
        return ent
    except ValueError:
        if not dialogs_loaded[0]:
            log("[MTProto] Warming channel access_hash cache via get_dialogs(100)...")
            await client.get_dialogs(limit=100)
            dialogs_loaded[0] = True
        ent = await client.get_input_entity(cid)
        entity_cache[key] = ent
        return ent


class MTProtoSessionManager:
    """
    Lazy, cross-workflow safe MTProto session holder.
    - Acquires D1 __mtproto_session__ lease before connecting TG_STRING_SESSION (prevents AUTH_KEY_DUPLICATED).
    - Connects TelegramClient & ParallelMTProtoPool ONLY when upload is ready (prevents idle socket rot during HLS download).
    - Reuses entity cache & refreshes idle sockets across consecutive lectures in auto_archiver.py.
    """

    def __init__(
        self,
        api_id: int,
        api_hash: str,
        string_session: str,
        http: aiohttp.ClientSession,
        sage_url: str = "",
        sage_key: str = "",
        connections: int = MTPROTO_CONNECTIONS,
    ):
        self.api_id = api_id
        self.api_hash = api_hash
        self.string_session = string_session
        self.http = http
        self.sage_url = (sage_url or "").strip().rstrip("/")
        self.sage_key = (sage_key or "").strip()
        self.connections = connections
        self.owner = make_runner_owner()

        self.client: TelegramClient | None = None
        self.pool: ParallelMTProtoPool | None = None
        self.entity_cache: dict[str, object] = {}
        self.dialogs_loaded: list[bool] = [False]
        self._lease_held = False
        self._lock = asyncio.Lock()

    async def _acquire_or_renew_lease(self):
        if not (self.sage_url and self.sage_key):
            return
        deadline = time.time() + SESSION_LEASE_WAIT_SEC
        logged_wait = False
        while True:
            try:
                async with self.http.post(
                    f"{self.sage_url}/api/lock/acquire",
                    headers={"X-Sage-Key": self.sage_key, "Content-Type": "application/json"},
                    json={
                        "lock_key": SESSION_LEASE_KEY,
                        "title": "MTProto Session Lease",
                        "owner": self.owner,
                        "ttl_ms": SESSION_LEASE_TTL_MS,
                    },
                    timeout=aiohttp.ClientTimeout(total=15),
                ) as r:
                    ld = await r.json(content_type=None)
                    if ld.get("acquired"):
                        self._lease_held = True
                        return
                    if ld.get("inProgress"):
                        if time.time() >= deadline:
                            log("[Session Lease][WARN] Timed out waiting for another runner; proceeding cautiously.")
                            return
                        if not logged_wait:
                            holder = (ld.get("lock") or {}).get("actor", "another worker")
                            log(f"[Session Lease] TG_STRING_SESSION in use by {holder} — waiting to prevent AUTH_KEY_DUPLICATED...")
                            logged_wait = True
                        await asyncio.sleep(10.0)
                        continue
                    return
            except Exception as e:
                log(f"[Session Lease][WARN] Lease check skipped ({e}); continuing...")
                return

    async def _release_lease(self):
        if not (self._lease_held and self.sage_url and self.sage_key):
            return
        self._lease_held = False
        try:
            await self.http.post(
                f"{self.sage_url}/api/lock/release",
                headers={"X-Sage-Key": self.sage_key, "Content-Type": "application/json"},
                json={"lock_key": SESSION_LEASE_KEY, "owner": self.owner},
                timeout=aiohttp.ClientTimeout(total=10),
            )
        except Exception:
            pass

    async def ensure_connected(self) -> tuple[TelegramClient, ParallelMTProtoPool]:
        async with self._lock:
            log_crypto_backend()
            await self._acquire_or_renew_lease()
            if self.client is None:
                log("[Step 4/4] Connecting MTProto Turbo Client...")
                client = TelegramClient(StringSession(self.string_session), self.api_id, self.api_hash)
                await client.connect()
                if not await client.is_user_authorized():
                    await client.disconnect()
                    raise RuntimeError("TG_STRING_SESSION invalid ya expired hai!")
                self.client = client
                self.pool = ParallelMTProtoPool(client, count=self.connections)
                await self.pool.start()
            else:
                if not self.client.is_connected():
                    await self.client.connect()
                await self.pool.ensure_ready()
            return self.client, self.pool

    async def get_entity(self, channel_id: str):
        client, _ = await self.ensure_connected()
        return await resolve_entity_cached(client, channel_id, self.entity_cache, self.dialogs_loaded)

    async def close(self):
        try:
            if self.pool is not None:
                await self.pool.close()
                self.pool = None
            if self.client is not None:
                await self.client.disconnect()
                self.client = None
        finally:
            await self._release_lease()


async def send_file_safe(client: TelegramClient, entity, file_obj, **kwargs):
    for attempt in range(6):
        try:
            return await client.send_file(entity, file_obj, **kwargs)
        except FloodWaitError as fw:
            wait_s = int(fw.seconds) + 2
            log(f"  [FloodWait] Channel send_file sleeping {wait_s}s...")
            await asyncio.sleep(wait_s)
        except Exception:
            if attempt == 5:
                raise
            await asyncio.sleep(2.5 * (attempt + 1))


async def resolve_bot_file_id(session: aiohttp.ClientSession, bot_token: str, channel_id: str, msg_id: int) -> str:
    base = f"https://api.telegram.org/bot{bot_token}"
    for attempt in range(7):
        async with session.post(
            f"{base}/forwardMessage",
            json={"chat_id": int(channel_id), "from_chat_id": int(channel_id), "message_id": msg_id, "disable_notification": True},
            timeout=aiohttp.ClientTimeout(total=20),
        ) as resp:
            data = await resp.json(content_type=None)
            if data.get("ok"):
                res = data["result"]
                fwd_id = res["message_id"]
                doc = res.get("document") or res.get("video")
                try:
                    await session.post(f"{base}/deleteMessage", json={"chat_id": int(channel_id), "message_id": fwd_id})
                except Exception:
                    pass
                if doc and doc.get("file_id"):
                    return doc["file_id"]
                raise RuntimeError("Forwarded message had no document.file_id")
            retry_after = (data.get("parameters") or {}).get("retry_after")
            if retry_after:
                wait_s = int(retry_after) + 2
                log(f"  [Bot FloodWait] Sleeping {wait_s}s...")
                await asyncio.sleep(wait_s)
                continue
            if attempt == 6:
                raise RuntimeError(f"Bot forwardMessage failed: {data}")
            await asyncio.sleep(1.5 * (attempt + 1))
    raise RuntimeError("Could not resolve Bot file_id")


class BotChannelUploader:
    """
    Uploads <=19 MB chunks directly to CHUNK_CHANNEL_ID via Telegram Bot API sendDocument.
    - Returns native bot_file_id + msg_id in 1 request (eliminates forwardMessage + deleteMessage + temp chunk files).
    - Uses adaptive channel rate pacing (burst-friendly for <=15 chunks, ~20 msg/min smooth pacing for long HD videos).
    - Automatically falls back to User-MTProto + resolve_bot_file_id if Bot API rejects or stalls on any chunk.
    """

    def __init__(self, http: aiohttp.ClientSession, bot_token: str, channel_id: str):
        self.http = http
        self.bot_token = bot_token
        self.channel_id = str(int(channel_id))
        self.base_url = f"https://api.telegram.org/bot{bot_token}"
        self.pause_until = 0.0
        self.last_dispatch = 0.0
        self.sent_count = 0
        self.min_interval = 0.75
        self.bot_disabled = False
        self._pace_lock = asyncio.Lock()

    async def _pace(self):
        async with self._pace_lock:
            now = time.time()
            # Keep initial ~12-chunk burst brisk; smoothly pace beyond 12 to respect Telegram's 20 msg/min channel budget
            target_gap = self.min_interval if self.sent_count < 12 else max(self.min_interval, 2.6)
            wait_until = max(self.pause_until, self.last_dispatch + target_gap)
            if wait_until > now:
                await asyncio.sleep(wait_until - now)
            self.last_dispatch = time.time()
            self.sent_count += 1

    async def _wait_pause(self):
        while True:
            rem = self.pause_until - time.time()
            if rem <= 0:
                return
            await asyncio.sleep(min(rem, 2.0))

    async def send_chunk(self, data: bytes, filename: str, caption: str) -> tuple[str, int]:
        if self.bot_disabled:
            raise RuntimeError("Bot direct upload disabled for this job")

        last_err = None
        for attempt in range(5):
            await self._pace() if attempt == 0 else await self._wait_pause()
            form = aiohttp.FormData()
            form.add_field("chat_id", self.channel_id)
            form.add_field("disable_notification", "true")
            form.add_field("caption", caption)
            form.add_field("document", data, filename=filename, content_type="application/octet-stream")

            try:
                async with self.http.post(
                    f"{self.base_url}/sendDocument",
                    data=form,
                    timeout=aiohttp.ClientTimeout(total=180, sock_connect=20, sock_read=120),
                ) as resp:
                    payload = await resp.json(content_type=None)
                    if resp.status == 200 and payload.get("ok"):
                        res = payload["result"]
                        doc = res.get("document") or res.get("video") or res.get("audio")
                        if doc and doc.get("file_id"):
                            return doc["file_id"], int(res["message_id"])
                        raise RuntimeError("Bot sendDocument response missing document.file_id")

                    retry_after = (payload.get("parameters") or {}).get("retry_after")
                    if resp.status == 429 or retry_after:
                        wait_s = int(retry_after or 10) + 1.5
                        self.pause_until = max(self.pause_until, time.time() + wait_s)
                        self.min_interval = min(3.5, max(self.min_interval + 0.5, 2.8))
                        log(f"  [Bot API 429] Channel rate limit — pausing {wait_s:.1f}s (pacing={self.min_interval:.1f}s)...")
                        await self._wait_pause()
                        continue

                    desc = payload.get("description") or str(payload)[:160]
                    if resp.status in (401, 403, 413):
                        self.bot_disabled = True
                        raise RuntimeError(f"Bot API permanent HTTP {resp.status}: {desc}")
                    last_err = RuntimeError(f"Bot API HTTP {resp.status}: {desc}")
            except Exception as e:
                if self.bot_disabled:
                    raise
                last_err = e

            if attempt < 4:
                await asyncio.sleep(min(6.0, 1.5 * (attempt + 1)))

        raise last_err or RuntimeError("Bot sendDocument failed")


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
                },
                timeout=aiohttp.ClientTimeout(total=20),
            ) as resp:
                txt = await resp.text()
                if resp.status < 300:
                    log(f"[MSM D1 Sync] Saved ✓ ({batch_id}:{video_id})")
                    return True
                log(f"[MSM D1 Sync] HTTP {resp.status}: {txt[:160]}")
        except Exception as e:
            log(f"[MSM D1 Sync] Attempt {attempt + 1} error: {e}")
        await asyncio.sleep(2.0)
    return False


async def run_upload_job(
    cfg: dict,
    http: aiohttp.ClientSession | None = None,
    shared_client: TelegramClient | None = None,
    shared_pool: ParallelMTProtoPool | None = None,
    session_mgr: MTProtoSessionManager | None = None,
) -> dict:
    t_start = time.time()
    api_id = int(cfg["api_id"])
    api_hash = cfg["api_hash"].strip()
    string_session = cfg["string_session"].strip()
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
    extra_ids = (cfg.get("extra_ids") or "").strip()
    proxy_base = (cfg.get("proxy_base") or "").strip()
    start_hint = (cfg.get("start_ts") or "").strip()
    msm_callback = (cfg.get("msm_callback_url") or "").strip()
    ext_key = build_ext_key(ext_batch_id, ext_video_id)
    job_owner = make_runner_owner()

    own_http = http is None
    if own_http:
        connector = aiohttp.TCPConnector(limit=32, ttl_dns_cache=300)
        http = aiohttp.ClientSession(connector=connector)

    lock_acquired = False
    work_dir = tempfile.mkdtemp(prefix="sage_cloud_")
    own_mgr: MTProtoSessionManager | None = None
    legacy_entity_cache: dict[str, object] = {}
    legacy_dialogs_loaded: list[bool] = [False]

    try:
        # --- LAYER 1 & 2 ZERO-DUPLICATE GUARD BEFORE DOWNLOADING A SINGLE BYTE ---
        if ext_key and sage_url and sage_key:
            try:
                async with http.post(
                    f"{sage_url}/api/lock/acquire",
                    headers={"X-Sage-Key": sage_key, "Content-Type": "application/json"},
                    json={"lock_key": ext_key, "title": title, "claim_dispatch": True, "owner": job_owner},
                    timeout=aiohttp.ClientTimeout(total=15),
                ) as lr:
                    ld = await lr.json(content_type=None)
                    if ld.get("alreadyUploaded") and ld.get("urls", {}).get("stream"):
                        s_url = ld["urls"]["stream"]
                        d_url = ld["urls"].get("download") or f"{s_url}?dl=1"
                        f_sz = int((ld.get("video") or {}).get("file_size") or 0)
                        log(f"[Dedup-ZeroReupload] '{title}' ({ext_key}) already in S.A.G.E Cloud! Reusing {s_url}")
                        synced = await sync_msm_d1(http, msm_callback, msm_relay_key, ext_batch_id, ext_video_id, extra_ids, title, s_url, d_url, f_sz, quality)
                        return {"status": "reused", "stream_url": s_url, "download_url": d_url, "msm_synced": synced}
                    if ld.get("inProgress"):
                        log(f"[Lock-Skip] '{title}' ({ext_key}) is already uploading in another worker. Skipping duplicate!")
                        return {"status": "skipped_in_progress"}
                    if ld.get("acquired"):
                        lock_acquired = True
            except Exception as e:
                log(f"[Warn] Lock check skipped ({e}); continuing safely...")

        # --- DOWNLOAD & BUILD SEEKABLE MP4 ---
        is_hls = ".m3u8" in source_url.lower() or "m3u8" in source_url.lower()
        if is_hls:
            mp4_path, chosen_q = await download_hls_to_mp4(http, source_url, quality, work_dir, proxy_base=proxy_base, start_hint=start_hint)
        else:
            mp4_path = await download_direct_to_mp4(http, source_url, work_dir)
            chosen_q = quality

        file_size = os.path.getsize(mp4_path)
        (duration, width, height, thumb_path), sha256 = await asyncio.gather(
            asyncio.to_thread(probe_video_and_thumb, mp4_path, work_dir),
            asyncio.to_thread(compute_sha256, mp4_path),
        )
        sage_id = f"sg_{secrets.token_hex(6)}"
        log(f"[Info] Ready MP4: {fmt_bytes(file_size)} | {fmt_duration(duration)} | {width}x{height} | SHA256: {sha256[:12]}...")

        # --- LAYER 3 SHA-256 CONTENT DEDUP ---
        existing_stream = None
        if sage_url and sage_key and mode in ("dual", "chunks_only"):
            try:
                qs = urlencode({"hash": sha256, "ext_key": ext_key})
                async with http.get(
                    f"{sage_url}/api/check-hash?{qs}",
                    headers={"X-Sage-Key": sage_key},
                    timeout=aiohttp.ClientTimeout(total=15),
                ) as r:
                    if r.status == 200:
                        jd = await r.json(content_type=None)
                        if jd.get("exists") and jd.get("video"):
                            existing_stream = jd["video"]
                            log(f"[Dedup-SHA256] Identical file already stored: {existing_stream['id']} (0-byte reuse!)")
            except Exception as e:
                log(f"[Warn] Dedup check skipped: {e}")

        # --- LAZY MTPROTO HELPER (only opens sockets right before upload!) ---
        async def get_mtproto() -> tuple[TelegramClient, ParallelMTProtoPool]:
            nonlocal own_mgr
            if shared_client is not None:
                log_crypto_backend()
                p = shared_pool
                if p is None:
                    p = ParallelMTProtoPool(shared_client, count=MTPROTO_CONNECTIONS)
                await p.ensure_ready()
                return shared_client, p
            mgr = session_mgr
            if mgr is None:
                if own_mgr is None:
                    own_mgr = MTProtoSessionManager(
                        api_id=api_id,
                        api_hash=api_hash,
                        string_session=string_session,
                        http=http,
                        sage_url=sage_url,
                        sage_key=sage_key,
                        connections=MTPROTO_CONNECTIONS,
                    )
                mgr = own_mgr
            return await mgr.ensure_connected()

        async def get_channel_entity(channel_id: str):
            if shared_client is not None:
                return await resolve_entity_cached(shared_client, channel_id, legacy_entity_cache, legacy_dialogs_loaded)
            mgr = session_mgr or own_mgr
            if mgr is None:
                await get_mtproto()
                mgr = session_mgr or own_mgr
            return await mgr.get_entity(channel_id)

        chunks_meta: list[dict] = []
        stream_url = ""
        download_url = ""
        full_msg_id = None

        if existing_stream:
            sage_id = existing_stream["id"]
            stream_url = f"{sage_url}/v/{sage_id}.mp4"
            download_url = f"{stream_url}?dl=1"
        else:
            want_chunks = mode in ("dual", "chunks_only")
            want_full = mode in ("dual", "full_only")

            if want_chunks and (not chunk_channel or not bot_token):
                raise RuntimeError("CHUNK_CHANNEL_ID aur BOT_TOKEN required hain chunks mode ke liye.")
            if want_full and not full_channel:
                raise RuntimeError("FULL_VIDEO_CHANNEL_ID missing hai full_only/dual mode ke liye.")

            if want_chunks and sage_url and sage_key:
                stream_url = f"{sage_url}/v/{sage_id}.mp4"
                download_url = f"{stream_url}?dl=1"

            # --- PART A TASK: 19 MB CHUNKS (Direct Bot API sendDocument + automatic User-MTProto fallback) ---
            async def run_part_a_chunks() -> list[dict]:
                total_chunks = math.ceil(file_size / CHUNK_SIZE)
                bot_uploader = BotChannelUploader(http, bot_token, chunk_channel)
                sem = asyncio.Semaphore(BOT_UPLOAD_CONCURRENCY)
                fallback_lock = asyncio.Lock()
                t_a = time.time()
                log(
                    f"[Chunks] Uploading {total_chunks} x 19 MB chunks via Direct Bot API "
                    f"({BOT_UPLOAD_CONCURRENCY}x concurrent, zero temp files, MTProto fallback ready)..."
                )

                def _read_slice(start_off: int, length: int) -> bytes:
                    with open(mp4_path, "rb") as sf:
                        sf.seek(start_off)
                        return sf.read(length)

                async def _upload_one_chunk(idx: int) -> dict:
                    byte_start = idx * CHUNK_SIZE
                    c_len = min(CHUNK_SIZE, file_size - byte_start)
                    byte_end = byte_start + c_len - 1
                    cname = f"{sage_id}_part_{idx:04d}.bin"
                    caption = f"SAGE|{sage_id}|{idx}|{total_chunks}|{c_len}"

                    async with sem:
                        t_ch = time.time()
                        try:
                            data = await asyncio.to_thread(_read_slice, byte_start, c_len)
                            bot_fid, msg_id = await bot_uploader.send_chunk(data, cname, caption)
                            del data
                            spd = c_len / max(0.1, time.time() - t_ch)
                            log(f"  [Chunk {idx + 1}/{total_chunks}] Bot API OK ({fmt_bytes(c_len)} · {fmt_bytes(spd)}/s)")
                        except Exception as bot_err:
                            log(f"  [Chunk {idx + 1}/{total_chunks}] Bot API fallback ({bot_err}) -> User MTProto...")
                            async with fallback_lock:
                                client, pool = await get_mtproto()
                                chunk_entity = await get_channel_entity(chunk_channel)
                                inp = await pool.upload_file(mp4_path, cname, offset=byte_start, length=c_len)
                                sent = await send_file_safe(
                                    client,
                                    chunk_entity,
                                    inp,
                                    force_document=True,
                                    silent=True,
                                    caption=caption,
                                )
                                bot_fid = await resolve_bot_file_id(http, bot_token, chunk_channel, sent.id)
                                msg_id = sent.id
                            spd = c_len / max(0.1, time.time() - t_ch)
                            log(f"  [Chunk {idx + 1}/{total_chunks}] MTProto Fallback OK ({fmt_bytes(c_len)} · {fmt_bytes(spd)}/s)")

                        return {
                            "chunk_index": idx,
                            "bot_file_id": bot_fid,
                            "msg_id": msg_id,
                            "byte_start": byte_start,
                            "byte_end": byte_end,
                            "chunk_size": c_len,
                        }

                results = await asyncio.gather(*(_upload_one_chunk(i) for i in range(total_chunks)))
                results.sort(key=lambda c: c["chunk_index"])
                agg_spd = file_size / max(0.1, time.time() - t_a)
                log(f"[Chunks] All {total_chunks} chunks uploaded in {time.time() - t_a:.1f}s ({fmt_bytes(agg_spd)}/s avg) ✓")
                return results

            # --- PART B TASK: FULL SEEKABLE MP4 UPLOAD VIA INITIALIZED MTPROTO POOL ---
            async def run_part_b_upload():
                if file_size > 2000 * 1024 * 1024:
                    log(f"[Full Video] Skipped: {fmt_bytes(file_size)} > 2 GB Telegram limit")
                    return None
                client, pool = await get_mtproto()
                full_entity = await get_channel_entity(full_channel)
                log(
                    f"[Full Video] Uploading complete {fmt_bytes(file_size)} MP4 via Parallel MTProto "
                    f"({len(pool.senders) or 1} initialized sockets x {pool.inflight_per_socket}x)..."
                )
                t_b = time.time()
                inp_full = await pool.upload_file(mp4_path, f"{title}.mp4", label="FullMP4")
                b_spd = file_size / max(0.1, time.time() - t_b)
                log(f"[Full Video] Raw MTProto upload done in {time.time() - t_b:.1f}s ({fmt_bytes(b_spd)}/s avg) ✓")
                return client, full_entity, inp_full

            # Execute Part A & Part B concurrently in dual mode (independent Bot HTTP vs User MTProto pipes!)
            part_b_ready = None
            if want_chunks and want_full:
                chunks_meta, part_b_ready = await asyncio.gather(run_part_a_chunks(), run_part_b_upload())
            elif want_chunks:
                chunks_meta = await run_part_a_chunks()
            elif want_full:
                part_b_ready = await run_part_b_upload()

            # Commit Part B message only AFTER Part A succeeds (zero orphan messages on failure)
            if part_b_ready is not None:
                client, full_entity, inp_full = part_b_ready
                cap_lines = [
                    f"🎬 **{title}**",
                    f"⏱ Duration: `{fmt_duration(duration)}` | 📦 Size: `{fmt_bytes(file_size)}` | 🖥 `{width}x{height}`",
                ]
                if stream_url:
                    cap_lines.append(f"⚡ Stream: {stream_url}")
                sent_full = await send_file_safe(
                    client,
                    full_entity,
                    inp_full,
                    thumb=thumb_path,
                    caption="\n".join(cap_lines),
                    attributes=[DocumentAttributeVideo(duration=duration, w=width, h=height, supports_streaming=True)],
                    supports_streaming=True,
                )
                full_msg_id = sent_full.id
                log(f"[Full Video] Published! Message ID: {full_msg_id}")

        # --- REGISTER IN S.A.G.E CLOUD D1 ---
        if sage_url and sage_key and not existing_stream:
            payload = {
                "id": sage_id,
                "title": title,
                "file_size": file_size,
                "duration": duration,
                "width": width,
                "height": height,
                "sha256": sha256,
                "mode": mode,
                "full_msg_id": full_msg_id,
                "full_channel_id": full_channel or None,
                "source_tag": ext_batch_id or "sage-cloud",
                "batch_id": ext_batch_id,
                "video_id": ext_video_id,
                "ext_key": ext_key,
                "chunks": chunks_meta,
            }
            async with http.post(
                f"{sage_url}/api/register",
                headers={"X-Sage-Key": sage_key, "Content-Type": "application/json"},
                json=payload,
                timeout=aiohttp.ClientTimeout(total=30),
            ) as resp:
                reg_txt = await resp.text()
                if resp.status >= 400:
                    raise RuntimeError(f"S.A.G.E Cloud D1 register failed ({resp.status}): {reg_txt}")
                log(f"[D1] Registered in S.A.G.E Cloud: {sage_id}")

        # --- OPTIONAL MSM STUDY D1 EXTREME BACKUP SYNC ---
        msm_synced = await sync_msm_d1(
            http, msm_callback, msm_relay_key, ext_batch_id, ext_video_id, extra_ids,
            title, stream_url, download_url, file_size, chosen_q
        )

        elapsed = int(time.time() - t_start)
        return {
            "status": "reused" if existing_stream else "uploaded",
            "id": sage_id,
            "title": title,
            "size": file_size,
            "duration": duration,
            "elapsed": elapsed,
            "stream_url": stream_url,
            "download_url": download_url,
            "full_msg_id": full_msg_id,
            "msm_synced": msm_synced,
        }
    finally:
        if own_mgr is not None:
            await own_mgr.close()
        if lock_acquired and ext_key and sage_url and sage_key:
            try:
                await http.post(
                    f"{sage_url}/api/lock/release",
                    headers={"X-Sage-Key": sage_key, "Content-Type": "application/json"},
                    json={"lock_key": ext_key, "owner": job_owner},
                    timeout=aiohttp.ClientTimeout(total=10),
                )
            except Exception:
                pass
        if own_http:
            await http.close()
        shutil.rmtree(work_dir, ignore_errors=True)


async def main():
    cfg = {
        "api_id": os.environ["API_ID"],
        "api_hash": os.environ["API_HASH"],
        "string_session": os.environ["TG_STRING_SESSION"],
        "bot_token": os.environ.get("BOT_TOKEN", ""),
        "chunk_channel": os.environ.get("CHUNK_CHANNEL_ID", ""),
        "full_channel": os.environ.get("FULL_VIDEO_CHANNEL_ID", ""),
        "sage_url": os.environ.get("SAGE_CLOUD_URL", ""),
        "sage_key": os.environ.get("SAGE_ADMIN_KEY", ""),
        "msm_relay_key": os.environ.get("MSM_RELAY_KEY", ""),
        "source_url": os.environ["SOURCE_URL"],
        "title": os.environ.get("VIDEO_TITLE", "SAGE Lecture"),
        "mode": os.environ.get("UPLOAD_MODE", "dual"),
        "quality": os.environ.get("TARGET_QUALITY", "480p"),
        "video_id": os.environ.get("EXT_VIDEO_ID", ""),
        "batch_id": os.environ.get("EXT_BATCH_ID", ""),
        "extra_ids": os.environ.get("EXTRA_IDS", ""),
        "proxy_base": os.environ.get("PROXY_BASE", ""),
        "msm_callback_url": os.environ.get("MSM_CALLBACK_URL", ""),
    }
    res = await run_upload_job(cfg)
    summary = [
        f"## ⚡ S.A.G.E Cloud Upload Complete (`{res.get('status')}` · `{res.get('elapsed', 0)}s`)",
        f"- **Title:** {cfg['title']}",
    ]
    if res.get("size"):
        summary.append(f"- **Size & Duration:** `{fmt_bytes(res['size'])}` · `{fmt_duration(res.get('duration', 0))}`")
    if res.get("stream_url"):
        summary.append(f"- **Stream URL:** `{res['stream_url']}`")
    if res.get("full_msg_id"):
        summary.append(f"- **Full Telegram Video:** Message ID `{res['full_msg_id']}`")
    if cfg["video_id"]:
        summary.append(f"- **MSM Study D1 Sync:** {'✅ Saved' if res.get('msm_synced') else '⚠️ Skipped'}")

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as sf:
            sf.write("\n".join(summary) + "\n")
    log("\n".join(summary))


if __name__ == "__main__":
    install_fast_event_loop()
    asyncio.run(main())
