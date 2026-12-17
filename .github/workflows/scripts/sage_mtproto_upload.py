#!/usr/bin/env python3
import asyncio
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
from urllib.parse import urljoin, urlparse

import aiohttp
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from telethon import TelegramClient
from telethon.errors import FloodWaitError
from telethon.sessions import StringSession
from telethon.tl.functions.upload import SaveBigFilePartRequest, SaveFilePartRequest
from telethon.tl.types import DocumentAttributeVideo, InputFile, InputFileBig

CHUNK_SIZE = 19 * 1024 * 1024  # 19 MB (strictly under Bot API 20 MB getFile limit)
PART_SIZE = 512 * 1024         # 512 KB (max optimal MTProto upload part)
MTPROTO_WORKERS = 8            # Parallel MTProto part pipelines

UA_POOL = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15",
]


def log(msg: str):
    print(msg, flush=True)


def sanitize_filename(name: str) -> str:
    clean = re.sub(r'[\\/:*?"<>|\r\n]+', " ", name).strip()
    clean = re.sub(r"\s+", " ", clean)
    return (clean[:110] or "sage_video")


def fmt_bytes(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.2f} {unit}" if unit != "B" else f"{n} B"
        n /= 1024.0
    return f"{n} B"


def fmt_duration(sec: int) -> str:
    h, rem = divmod(max(0, int(sec)), 3600)
    m, s = divmod(rem, 60)
    return f"{h:02d}:{m:02d}:{s:02d}" if h else f"{m:02d}:{s:02d}"


def build_headers(route: str = "pw") -> dict:
    h = {"User-Agent": random.choice(UA_POOL), "Accept": "*/*"}
    if route == "pw":
        h["Origin"] = "https://www.pw.live"
        h["Referer"] = "https://www.pw.live/"
    return h


def inherit_query(parent_url: str, child_url: str) -> str:
    p = urlparse(parent_url)
    c = urlparse(child_url)
    if p.query and not c.query and any(k in p.query for k in ("Signature=", "Policy=", "Key-Pair-Id=", "token=")):
        sep = "&" if "?" in child_url else "?"
        return f"{child_url}{sep}{p.query}"
    return child_url


async def fetch_bytes(session: aiohttp.ClientSession, url: str, retries: int = 6) -> bytes:
    routes = ["pw", "clean"]
    last_err = None
    for attempt in range(retries):
        route = routes[attempt % len(routes)]
        try:
            async with session.get(url, headers=build_headers(route), timeout=aiohttp.ClientTimeout(total=40)) as resp:
                if resp.status == 200:
                    return await resp.read()
                if resp.status in (403, 429, 502, 503, 504):
                    last_err = f"HTTP {resp.status} ({route})"
                    wait_s = min(20, 2.0 * (attempt + 1))
                    await asyncio.sleep(wait_s)
                    continue
                raise RuntimeError(f"HTTP {resp.status} for {url[:80]}")
        except Exception as e:
            last_err = str(e)
            await asyncio.sleep(min(15, 1.5 * (attempt + 1)))
    raise RuntimeError(f"Failed fetch after {retries} retries: {last_err}")


def parse_master_m3u8(text: str, base_url: str, target_quality: str) -> str:
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    variants = []
    for i, ln in enumerate(lines):
        if ln.startswith("#EXT-X-STREAM-INF:") and i + 1 < len(lines):
            next_ln = lines[i + 1]
            if next_ln.startswith("#"):
                continue
            res_m = re.search(r"RESOLUTION=\d+x(\d+)", ln)
            bw_m = re.search(r"BANDWIDTH=(\d+)", ln)
            height = int(res_m.group(1)) if res_m else 0
            bw = int(bw_m.group(1)) if bw_m else 0
            full_u = inherit_query(base_url, urljoin(base_url, next_ln))
            variants.append((height, bw, full_u))
    if not variants:
        return base_url

    q_num = re.search(r"(\d+)", target_quality or "")
    if q_num:
        want = int(q_num.group(1))
        variants.sort(key=lambda v: (abs(v[0] - want) if v[0] else 99999, -v[1]))
    else:
        variants.sort(key=lambda v: (v[0], v[1]), reverse=True)
    chosen = variants[0]
    log(f"[HLS] Selected variant: {chosen[0]}p ({chosen[1] // 1000} kbps)")
    return chosen[2]


async def download_hls_to_mp4(session: aiohttp.ClientSession, url: str, target_quality: str, work_dir: str) -> str:
    log("[Step 1/4] Fetching HLS playlist...")
    raw = (await fetch_bytes(session, url)).decode("utf-8", errors="ignore")
    media_url = url
    if "#EXT-X-STREAM-INF" in raw:
        media_url = parse_master_m3u8(raw, url, target_quality)
        raw = (await fetch_bytes(session, media_url)).decode("utf-8", errors="ignore")

    lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
    seq = 0
    seq_m = re.search(r"#EXT-X-MEDIA-SEQUENCE:(\d+)", raw)
    if seq_m:
        seq = int(seq_m.group(1))

    segments = []
    cur_key = None
    cur_iv = None
    cur_idx = seq

    for ln in lines:
        if ln.startswith("#EXT-X-KEY:"):
            method_m = re.search(r"METHOD=([^,\s]+)", ln)
            method = method_m.group(1) if method_m else "NONE"
            if method == "NONE":
                cur_key = None
                cur_iv = None
            elif method == "AES-128":
                uri_m = re.search(r'URI="([^"]+)"', ln)
                iv_m = re.search(r"IV=0x([0-9a-fA-F]+)", ln)
                cur_key = inherit_query(media_url, urljoin(media_url, uri_m.group(1))) if uri_m else None
                cur_iv = bytes.fromhex(iv_m.group(1).zfill(32)) if iv_m else None
        elif not ln.startswith("#"):
            seg_url = inherit_query(media_url, urljoin(media_url, ln))
            segments.append((cur_idx, seg_url, cur_key, cur_iv))
            cur_idx += 1

    if not segments:
        raise RuntimeError("HLS playlist mein koi segments nahi mile.")

    total = len(segments)
    log(f"[Step 2/4] Downloading {total} segments with adaptive concurrency (8x -> 4x -> 2x)...")

    key_cache: dict[str, bytes] = {}
    key_locks: dict[str, asyncio.Lock] = {}

    async def get_aes_key(k_url: str) -> bytes:
        if k_url in key_cache:
            return key_cache[k_url]
        lock = key_locks.setdefault(k_url, asyncio.Lock())
        async with lock:
            if k_url not in key_cache:
                key_cache[k_url] = await fetch_bytes(session, k_url, retries=6)
            return key_cache[k_url]

    seg_dir = os.path.join(work_dir, "segs")
    os.makedirs(seg_dir, exist_ok=True)

    state = {"active_limit": 8, "done": 0, "bytes": 0, "skipped": 0, "cooldown_until": 0.0}
    sem = asyncio.Semaphore(8)

    async def worker(pos: int, item):
        seg_seq, s_url, k_url, iv_bytes = item
        out_path = os.path.join(seg_dir, f"{pos:06d}.ts")
        async with sem:
            now = time.time()
            if state["cooldown_until"] > now:
                await asyncio.sleep(state["cooldown_until"] - now)
            try:
                data = await fetch_bytes(session, s_url, retries=6)
                if k_url:
                    key_b = await get_aes_key(k_url)
                    iv = iv_bytes if iv_bytes else seg_seq.to_bytes(16, "big")
                    decryptor = Cipher(algorithms.AES(key_b), modes.CBC(iv)).decryptor()
                    data = decryptor.update(data) + decryptor.finalize()
                    pad = data[-1] if data else 0
                    if 1 <= pad <= 16 and data[-pad:] == bytes([pad]) * pad:
                        data = data[:-pad]
                with open(out_path, "wb") as f:
                    f.write(data)
                state["bytes"] += len(data)
            except Exception as e:
                state["skipped"] += 1
                state["cooldown_until"] = time.time() + 4.0
                if state["skipped"] > max(12, int(total * 0.03)):
                    raise RuntimeError(f"Too many segment failures ({state['skipped']}): {e}")
                log(f"[Warn] Skipped segment {pos}/{total}: {e}")
            finally:
                state["done"] += 1
                if state["done"] % 200 == 0 or state["done"] == total:
                    log(f"  [DL] {state['done']}/{total} ({fmt_bytes(state['bytes'])})")

    # Process in waves so adaptive throttling works cleanly
    idx = 0
    while idx < total:
        batch_size = 40 if state["skipped"] == 0 else 16
        wave = segments[idx: idx + batch_size]
        await asyncio.gather(*(worker(idx + i, seg) for i, seg in enumerate(wave)))
        idx += len(wave)

    ts_concat = os.path.join(work_dir, "merged.ts")
    with open(ts_concat, "wb") as out_f:
        for i in range(total):
            p = os.path.join(seg_dir, f"{i:06d}.ts")
            if os.path.exists(p):
                with open(p, "rb") as in_f:
                    shutil.copyfileobj(in_f, out_f, length=1024 * 1024)
                os.remove(p)

    mp4_path = os.path.join(work_dir, "final.mp4")
    log("[Step 3/4] Remuxing seekable MP4 (ffmpeg -c copy -movflags +faststart)...")
    cmd = [
        "ffmpeg", "-y", "-hide_banner", "-loglevel", "error",
        "-i", ts_concat,
        "-c", "copy", "-bsf:a", "aac_adtstoasc", "-movflags", "+faststart",
        mp4_path,
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        # Fallback without bitstream filter
        cmd2 = [
            "ffmpeg", "-y", "-hide_banner", "-loglevel", "error",
            "-i", ts_concat, "-c", "copy", "-movflags", "+faststart", mp4_path,
        ]
        subprocess.run(cmd2, check=True)
    os.remove(ts_concat)
    return mp4_path


async def download_direct_to_mp4(session: aiohttp.ClientSession, url: str, work_dir: str) -> str:
    log("[Step 1/4] Downloading direct video URL...")
    raw_path = os.path.join(work_dir, "raw_input.mp4")
    downloaded = 0
    last_log = 0
    async with session.get(url, headers=build_headers("clean"), timeout=aiohttp.ClientTimeout(total=1800)) as resp:
        resp.raise_for_status()
        with open(raw_path, "wb") as f:
            async for chunk in resp.content.iter_chunked(1024 * 1024):
                f.write(chunk)
                downloaded += len(chunk)
                if downloaded - last_log >= 50 * 1024 * 1024:
                    log(f"  [DL] {fmt_bytes(downloaded)}")
                    last_log = downloaded

    log(f"[Step 2/4] Downloaded {fmt_bytes(downloaded)}. Optimizing faststart MP4...")
    mp4_path = os.path.join(work_dir, "final.mp4")
    res = subprocess.run(
        ["ffmpeg", "-y", "-hide_banner", "-loglevel", "error", "-i", raw_path, "-c", "copy", "-movflags", "+faststart", mp4_path],
        capture_output=True,
    )
    if res.returncode == 0 and os.path.exists(mp4_path) and os.path.getsize(mp4_path) > 0:
        os.remove(raw_path)
        return mp4_path
    return raw_path


def probe_video_and_thumb(mp4_path: str, work_dir: str) -> tuple[int, int, int, str | None]:
    duration, width, height = 0, 1280, 720
    try:
        out = subprocess.check_output(
            [
                "ffprobe", "-v", "error", "-select_streams", "v:0",
                "-show_entries", "stream=width,height:format=duration",
                "-of", "json", mp4_path,
            ],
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
        [
            "ffmpeg", "-y", "-hide_banner", "-loglevel", "error",
            "-ss", str(seek_at), "-i", mp4_path,
            "-vframes", "1", "-vf", "scale=320:-1", "-q:v", "4", thumb_path,
        ],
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


async def fast_mtproto_upload_file(client: TelegramClient, file_path: str, display_name: str, label: str = ""):
    file_size = os.path.getsize(file_path)
    is_big = file_size > 10 * 1024 * 1024
    total_parts = math.ceil(file_size / PART_SIZE)
    file_id = random.randint(1, 2**63 - 1)

    sem = asyncio.Semaphore(MTPROTO_WORKERS)
    uploaded_bytes = 0
    t0 = time.time()
    last_pct = -10

    async def upload_part(part_idx: int, part_bytes: bytes):
        nonlocal uploaded_bytes, last_pct
        async with sem:
            for attempt in range(6):
                try:
                    if is_big:
                        await client(SaveBigFilePartRequest(file_id, part_idx, total_parts, part_bytes))
                    else:
                        await client(SaveFilePartRequest(file_id, part_idx, part_bytes))
                    uploaded_bytes += len(part_bytes)
                    pct = int((uploaded_bytes / max(1, file_size)) * 100)
                    if label and pct - last_pct >= 20:
                        speed = uploaded_bytes / max(0.1, time.time() - t0)
                        log(f"  [{label}] {pct}% ({fmt_bytes(uploaded_bytes)}/{fmt_bytes(file_size)} · {fmt_bytes(int(speed))}/s)")
                        last_pct = pct
                    return
                except FloodWaitError as e:
                    log(f"  [FloodWait] Sleeping {e.seconds + 1}s...")
                    await asyncio.sleep(e.seconds + 1)
                except Exception as e:
                    if attempt == 5:
                        raise
                    await asyncio.sleep(1.5 * (attempt + 1))

    # Stream parts in bounded windows to keep RAM flat
    tasks = []
    with open(file_path, "rb") as f:
        for part_idx in range(total_parts):
            data = f.read(PART_SIZE)
            tasks.append(asyncio.create_task(upload_part(part_idx, data)))
            if len(tasks) >= MTPROTO_WORKERS * 3:
                await asyncio.gather(*tasks)
                tasks.clear()
        if tasks:
            await asyncio.gather(*tasks)

    if is_big:
        return InputFileBig(id=file_id, parts=total_parts, name=display_name)
    return InputFile(id=file_id, parts=total_parts, name=display_name, md5_checksum="")


async def resolve_bot_file_id(session: aiohttp.ClientSession, bot_token: str, channel_id: str, msg_id: int) -> str:
    """Zero-reupload bridge: Bot forwards MTProto message to same channel to obtain Bot-scoped file_id, then deletes the temp forward."""
    base = f"https://api.telegram.org/bot{bot_token}"
    for attempt in range(6):
        async with session.post(
            f"{base}/forwardMessage",
            json={"chat_id": int(channel_id), "from_chat_id": int(channel_id), "message_id": msg_id, "disable_notification": True},
            timeout=aiohttp.ClientTimeout(total=20),
        ) as resp:
            data = await resp.json()
            if data.get("ok"):
                res = data["result"]
                fwd_id = res["message_id"]
                doc = res.get("document") or res.get("video")
                # Cleanup temp forward immediately
                try:
                    await session.post(f"{base}/deleteMessage", json={"chat_id": int(channel_id), "message_id": fwd_id})
                except Exception:
                    pass
                if doc and doc.get("file_id"):
                    return doc["file_id"]
                raise RuntimeError("Forwarded message had no document.file_id")
            retry_after = data.get("parameters", {}).get("retry_after")
            if retry_after:
                await asyncio.sleep(int(retry_after) + 1)
                continue
            if attempt == 5:
                raise RuntimeError(f"Bot forwardMessage failed: {data}")
            await asyncio.sleep(1.5 * (attempt + 1))
    raise RuntimeError("Could not resolve Bot file_id")


async def main():
    t_start = time.time()
    api_id = int(os.environ["API_ID"])
    api_hash = os.environ["API_HASH"].strip()
    string_session = os.environ["TG_STRING_SESSION"].strip()
    bot_token = os.environ.get("BOT_TOKEN", "").strip()
    chunk_channel = os.environ.get("CHUNK_CHANNEL_ID", "").strip()
    full_channel = os.environ.get("FULL_VIDEO_CHANNEL_ID", "").strip()
    sage_url = os.environ.get("SAGE_CLOUD_URL", "").strip().rstrip("/")
    sage_key = os.environ.get("SAGE_ADMIN_KEY", "").strip()
    msm_relay_key = os.environ.get("MSM_RELAY_KEY", "").strip()

    source_url = os.environ["SOURCE_URL"].strip()
    title = sanitize_filename(os.environ.get("VIDEO_TITLE", "SAGE Lecture"))
    mode = (os.environ.get("UPLOAD_MODE", "dual") or "dual").strip().lower()
    quality = (os.environ.get("TARGET_QUALITY", "480p") or "480p").strip()
    ext_video_id = os.environ.get("EXT_VIDEO_ID", "").strip()
    ext_batch_id = os.environ.get("EXT_BATCH_ID", "").strip()
    msm_callback = os.environ.get("MSM_CALLBACK_URL", "").strip()

    work_dir = tempfile.mkdtemp(prefix="sage_cloud_")
    try:
        async with aiohttp.ClientSession() as http:
            is_hls = ".m3u8" in source_url.lower() or "m3u8" in source_url.lower()
            if is_hls:
                mp4_path = await download_hls_to_mp4(http, source_url, quality, work_dir)
            else:
                mp4_path = await download_direct_to_mp4(http, source_url, work_dir)

            file_size = os.path.getsize(mp4_path)
            duration, width, height, thumb_path = probe_video_and_thumb(mp4_path, work_dir)
            sha256 = compute_sha256(mp4_path)
            sage_id = f"sg_{secrets.token_hex(6)}"
            log(f"[Info] Ready MP4: {fmt_bytes(file_size)} | {fmt_duration(duration)} | {width}x{height} | SHA256: {sha256[:12]}...")

            # Dedup check against S.A.G.E Cloud D1
            existing_stream = None
            if sage_url and sage_key and mode in ("dual", "chunks_only"):
                try:
                    async with http.get(
                        f"{sage_url}/api/check-hash?hash={sha256}",
                        headers={"X-Sage-Key": sage_key},
                        timeout=aiohttp.ClientTimeout(total=15),
                    ) as r:
                        if r.status == 200:
                            jd = await r.json()
                            if jd.get("exists") and jd.get("video"):
                                existing_stream = jd["video"]
                                log(f"[Dedup] Exact file already in S.A.G.E Cloud: {existing_stream['id']}")
                except Exception as e:
                    log(f"[Warn] Dedup check skipped: {e}")

            log("[Step 4/4] Connecting MTProto Turbo Client...")
            client = TelegramClient(StringSession(string_session), api_id, api_hash)
            await client.connect()
            if not await client.is_user_authorized():
                raise RuntimeError("TG_STRING_SESSION invalid ya expired hai!")

            # Warm entity cache for private channels on fresh GitHub runner
            await client.get_dialogs(limit=200)

            chunks_meta = []
            stream_url = ""
            download_url = ""
            full_msg_id = None

            # --- PART A: 19 MB CHUNKS FOR CLOUDFLARE STREAMING ---
            if mode in ("dual", "chunks_only"):
                if existing_stream:
                    sage_id = existing_stream["id"]
                    stream_url = f"{sage_url}/v/{sage_id}.mp4"
                    download_url = f"{stream_url}?dl=1"
                else:
                    if not chunk_channel or not bot_token:
                        raise RuntimeError("CHUNK_CHANNEL_ID aur BOT_TOKEN required hain chunks mode ke liye.")
                    chunk_entity = await client.get_input_entity(int(chunk_channel))
                    total_chunks = math.ceil(file_size / CHUNK_SIZE)
                    log(f"[Chunks] Uploading {total_chunks} x 19 MB chunks via MTProto ({MTPROTO_WORKERS}x workers)...")

                    with open(mp4_path, "rb") as src_f:
                        for idx in range(total_chunks):
                            byte_start = idx * CHUNK_SIZE
                            data = src_f.read(CHUNK_SIZE)
                            c_len = len(data)
                            byte_end = byte_start + c_len - 1
                            part_file = os.path.join(work_dir, f"chunk_{idx:04d}.bin")
                            with open(part_file, "wb") as pf:
                                pf.write(data)

                            cname = f"{sage_id}_part_{idx:04d}.bin"
                            inp = await fast_mtproto_upload_file(client, part_file, cname)
                            sent = await client.send_file(
                                chunk_entity,
                                inp,
                                force_document=True,
                                caption=f"SAGE|{sage_id}|{idx}|{total_chunks}|{c_len}",
                            )
                            os.remove(part_file)

                            # Get official Bot API file_id (0 re-upload)
                            bot_fid = await resolve_bot_file_id(http, bot_token, chunk_channel, sent.id)
                            chunks_meta.append({
                                "chunk_index": idx,
                                "bot_file_id": bot_fid,
                                "msg_id": sent.id,
                                "byte_start": byte_start,
                                "byte_end": byte_end,
                                "chunk_size": c_len,
                            })
                            log(f"  [Chunk {idx + 1}/{total_chunks}] MTProto OK + Bot file_id synced ({fmt_bytes(c_len)})")

                    if sage_url and sage_key:
                        stream_url = f"{sage_url}/v/{sage_id}.mp4"
                        download_url = f"{stream_url}?dl=1"

            # --- PART B: FULL 2-HOUR SEEKABLE VIDEO TO TELEGRAM CHANNEL ---
            if mode in ("dual", "full_only"):
                if not full_channel:
                    raise RuntimeError("FULL_VIDEO_CHANNEL_ID missing hai full_only/dual mode ke liye.")
                full_entity = await client.get_input_entity(int(full_channel))
                log(f"[Full Video] Uploading complete {fmt_bytes(file_size)} MP4 via MTProto ({MTPROTO_WORKERS}x workers)...")
                inp_full = await fast_mtproto_upload_file(client, mp4_path, f"{title}.mp4", label="FullMP4")
                cap_lines = [
                    f"🎬 **{title}**",
                    f"⏱ Duration: `{fmt_duration(duration)}` | 📦 Size: `{fmt_bytes(file_size)}` | 🖥 `{width}x{height}`",
                ]
                if stream_url:
                    cap_lines.append(f"⚡ Stream: {stream_url}")
                sent_full = await client.send_file(
                    full_entity,
                    inp_full,
                    thumb=thumb_path,
                    caption="\n".join(cap_lines),
                    attributes=[DocumentAttributeVideo(duration=duration, w=width, h=height, supports_streaming=True)],
                    supports_streaming=True,
                )
                full_msg_id = sent_full.id
                log(f"[Full Video] Uploaded! Message ID: {full_msg_id}")

            await client.disconnect()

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
            msm_synced = False
            if msm_callback and msm_relay_key and ext_video_id and stream_url:
                async with http.post(
                    msm_callback,
                    headers={"X-MSM-Relay-Key": msm_relay_key, "Content-Type": "application/json"},
                    json={
                        "videoId": ext_video_id,
                        "batchId": ext_batch_id,
                        "title": title,
                        "streamUrl": stream_url,
                        "downloadUrl": download_url,
                        "size": file_size,
                        "quality": quality,
                    },
                    timeout=aiohttp.ClientTimeout(total=20),
                ) as resp:
                    msm_synced = resp.status < 300
                    log(f"[MSM D1 Sync] {'Saved ✓' if msm_synced else f'Failed ({resp.status})'}")

            elapsed = int(time.time() - t_start)
            summary = [
                f"## ⚡ S.A.G.E Cloud Upload Complete (`{elapsed}s`)",
                f"- **Title:** {title}",
                f"- **Mode:** `{mode}` | **Size:** `{fmt_bytes(file_size)}` | **Duration:** `{fmt_duration(duration)}`",
            ]
            if stream_url:
                summary.append(f"- **Stream URL:** `{stream_url}`")
                summary.append(f"- **Download URL:** `{download_url}`")
            if full_msg_id:
                summary.append(f"- **Full Telegram Video:** Message ID `{full_msg_id}`")
            if ext_video_id:
                summary.append(f"- **MSM Study D1 Sync:** {'✅ Saved' if msm_synced else '⚠️ Skipped'}")

            summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
            if summary_path:
                with open(summary_path, "a", encoding="utf-8") as sf:
                    sf.write("\n".join(summary) + "\n")
            log("\n".join(summary))

    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    asyncio.run(main())
