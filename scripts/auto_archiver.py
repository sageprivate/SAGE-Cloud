#!/usr/bin/env python3
"""
S.A.G.E Cloud — Automatic Scheduled Lecture Archiver + Live DVR Lock (v1.3)
- Scans 1 batch per HTTP call to MSM Study GET /g/archiver-scan (eliminates 45s multi-batch TimeoutError!)
- 90s per-batch timeout + 1 auto-retry + per-batch fault isolation (1 slow batch never breaks others)
- Live classes -> auto DVR Capture Lock in MSM Study D1
- Ended classes -> sequential archive (3x Bot HTTPS for 19 MB chunks + Initialized MTProto for Full 2-Hr TG video)
- Resilient Dual Mode: even if TG_STRING_SESSION ever expires, Bot chunks & MSM Study D1 backups STILL succeed!
- Public-Repo Safe Logs: never prints raw domain URLs, batch IDs, or video links in public Actions logs.
"""

import asyncio
import os
import re
import time
from urllib.parse import urlencode

import aiohttp

from sage_mtproto_upload import (
    MTPROTO_CONNECTIONS,
    ParallelMTProtoPool,
    connect_mtproto_client,
    fmt_bytes,
    fmt_duration,
    log,
    run_upload_job,
)


def parse_batch_ids(raw: str) -> list[str]:
    parts = re.split(r"[\s,;]+", str(raw or "").strip())
    seen = []
    for p in parts:
        c = p.strip()
        if len(c) >= 6 and c not in seen:
            seen.append(c)
    return seen


async def scan_single_batch(
    http: aiohttp.ClientSession,
    msm_origin: str,
    msm_relay_key: str,
    batch_id: str,
    max_need: int,
    idx: int,
    total_batches: int,
) -> dict | None:
    qs = urlencode({"batches": batch_id, "max": str(max(1, max_need))})
    scan_url = f"{msm_origin}/g/archiver-scan?{qs}"

    for attempt in range(1, 3):
        t_b = time.time()
        try:
            async with http.get(
                scan_url,
                headers={"X-MSM-Relay-Key": msm_relay_key, "Accept": "application/json"},
                timeout=aiohttp.ClientTimeout(total=90, sock_connect=15, sock_read=85),
            ) as resp:
                if resp.status >= 500 and attempt == 1:
                    log(f"  [Scan {idx}/{total_batches}] Transient HTTP {resp.status} ({time.time() - t_b:.1f}s) — retrying once...")
                    await asyncio.sleep(3)
                    continue
                if resp.status >= 400:
                    log(f"  [Scan {idx}/{total_batches}] Skipped (HTTP {resp.status} in {time.time() - t_b:.1f}s)")
                    return None
                data = await resp.json(content_type=None)
                if isinstance(data, dict):
                    log(
                        f"  [Scan {idx}/{total_batches}] OK in {time.time() - t_b:.1f}s | "
                        f"Live: {len(data.get('liveLocked') or [])} | "
                        f"Backed: {int(data.get('alreadyBackedUp') or 0)} | "
                        f"Pending: {len(data.get('pending') or [])}"
                    )
                    return data
                return None
        except (asyncio.TimeoutError, aiohttp.ClientError) as err:
            err_lbl = type(err).__name__
            if attempt == 1:
                log(f"  [Scan {idx}/{total_batches}] {err_lbl} after {time.time() - t_b:.1f}s — retrying once...")
                await asyncio.sleep(3)
                continue
            log(f"  [Scan {idx}/{total_batches}] Failed after retry ({err_lbl} in {time.time() - t_b:.1f}s) — continuing safely.")
            return None
    return None


async def main():
    t0 = time.time()
    msm_origin = os.environ.get("MSM_ORIGIN", "").strip().rstrip("/")
    msm_relay_key = os.environ.get("MSM_RELAY_KEY", "").strip()
    batch_ids = parse_batch_ids(os.environ.get("AUTO_BATCH_IDS", ""))
    max_per_run = max(1, min(6, int(os.environ.get("MAX_PER_RUN", "4") or "4")))
    mode = (os.environ.get("UPLOAD_MODE", "dual") or "dual").strip().lower()
    quality = (os.environ.get("TARGET_QUALITY", "480p") or "480p").strip()

    sage_url = os.environ.get("SAGE_CLOUD_URL", "").strip().rstrip("/")
    sage_key = os.environ.get("SAGE_ADMIN_KEY", "").strip()
    api_id = int(os.environ.get("API_ID", "0") or "0")
    api_hash = os.environ.get("API_HASH", "").strip()
    string_session = os.environ.get("TG_STRING_SESSION", "").strip()
    bot_token = os.environ.get("BOT_TOKEN", "").strip()
    chunk_channel = os.environ.get("CHUNK_CHANNEL_ID", "").strip()
    full_channel = os.environ.get("FULL_VIDEO_CHANNEL_ID", "").strip()

    if not msm_origin or not msm_relay_key:
        raise RuntimeError("Missing MSM_ORIGIN or MSM_RELAY_KEY in GitHub Secrets.")
    if not batch_ids:
        log("[Auto-Archiver] AUTO_BATCH_IDS secret is empty. Add comma-separated batch IDs to enable auto-archiving.")
        return

    log(f"[Auto-Archiver] Scanning {len(batch_ids)} configured batch(es) sequentially (max {max_per_run}/run, mode={mode}, quality={quality})...")

    connector = aiohttp.TCPConnector(limit=32, ttl_dns_cache=300)
    async with aiohttp.ClientSession(connector=connector) as http:
        live_locked = []
        already_backed = 0
        pending = []
        seen_pending_keys = set()
        proxy_base = os.environ.get("PROXY_BASE", "").strip().rstrip("/")
        scanned_ok = 0

        for b_idx, b_id in enumerate(batch_ids, 1):
            remaining_slots = max(1, max_per_run - len(pending))
            scan = await scan_single_batch(
                http,
                msm_origin,
                msm_relay_key,
                b_id,
                remaining_slots,
                b_idx,
                len(batch_ids),
            )
            if not scan:
                continue
            scanned_ok += 1
            if not proxy_base:
                proxy_base = (scan.get("proxyBase") or "").strip()
            already_backed += int(scan.get("alreadyBackedUp") or 0)
            for lv in (scan.get("liveLocked") or []):
                live_locked.append(lv)
            for item in (scan.get("pending") or []):
                if len(pending) >= max_per_run:
                    break
                pk = f"{item.get('batchId') or ''}:{item.get('videoId') or ''}"
                if pk in seen_pending_keys:
                    continue
                seen_pending_keys.add(pk)
                pending.append(item)

        log(
            f"[Scan Summary] Batches OK: {scanned_ok}/{len(batch_ids)} | "
            f"Live DVR-Locked: {len(live_locked)} | Already in D1: {already_backed} | Pending Archive: {len(pending)}"
        )
        for lv in live_locked:
            log(f"  [LIVE LOCKED ✓] {lv.get('title')}")

        if not pending:
            log(f"[Auto-Archiver] Nothing to upload right now. Exiting cleanly in {time.time() - t0:.1f}s!")
            return

        effective_mode = mode
        client = None
        pool = None
        if mode in ("dual", "full_only"):
            mt_last_err = None
            for mt_att in range(2):
                try:
                    if not (api_id and api_hash and string_session):
                        raise RuntimeError("TG_STRING_SESSION not set")
                    client = await connect_mtproto_client(api_id, api_hash, string_session)
                    pool = ParallelMTProtoPool(client, count=MTPROTO_CONNECTIONS)
                    await pool.start()
                    mt_last_err = None
                    break
                except Exception as mt_err:
                    mt_last_err = mt_err
                    if "AuthKeyDuplicatedError" in str(mt_err) or mt_att == 1:
                        break
                    log(f"[Warn] MTProto init attempt 1 failed ({mt_err}) — retrying in 5s...")
                    await asyncio.sleep(5)
            if mt_last_err is not None:
                if mode == "full_only":
                    raise mt_last_err
                log(f"[Warn] MTProto unavailable ({mt_last_err}) — continuing in chunks_only (next cron run will auto-repair missing Full TG Video!)")
                effective_mode = "chunks_only"
                client = None
                pool = None

        results = []
        try:
            batch_slice = pending[:max_per_run]
            for i, item in enumerate(batch_slice):
                title = item.get("title") or "Recorded Lecture"
                b_id = str(item.get("batchId") or "").strip()
                v_id = str(item.get("videoId") or "").strip()
                extra_ids = ",".join(str(x) for x in (item.get("extraIds") or []) if x)
                src_url = str(item.get("streamUrl") or "").strip()
                clear_keys = str(item.get("clearKeys") or "").strip()
                start_ts = str(item.get("startTimeUnix") or "").strip()

                if not src_url:
                    results.append({"title": title, "status": "no_url"})
                    continue

                item_mode = str(item.get("modeOverride") or "").strip().lower() or effective_mode
                existing_s_url = str(item.get("existingStreamUrl") or "").strip()
                if item_mode == "full_only" and client is None:
                    log(f"[Skip-Wait] '{title}' needs Full 2-Hr TG Video repair, waiting for MTProto session.")
                    results.append({"title": title, "status": "waiting_mtproto"})
                    continue

                log(f"\n================ [{i + 1}/{len(batch_slice)}] {title} ({item_mode}) ================")
                try:
                    res = await run_upload_job(
                        {
                            "api_id": api_id,
                            "api_hash": api_hash,
                            "string_session": string_session,
                            "bot_token": bot_token,
                            "chunk_channel": chunk_channel,
                            "full_channel": full_channel,
                            "sage_url": sage_url,
                            "sage_key": sage_key,
                            "msm_origin": msm_origin,
                            "msm_relay_key": msm_relay_key,
                            "source_url": src_url,
                            "title": title,
                            "mode": item_mode,
                            "quality": quality,
                            "batch_id": b_id,
                            "video_id": v_id,
                            "extra_ids": extra_ids,
                            "proxy_base": item.get("proxyBase") or proxy_base,
                            "clear_keys": clear_keys,
                            "start_ts": start_ts,
                            "existing_stream_url": existing_s_url,
                            "force_reupload": "true" if item_mode == "full_only" else "false",
                            "msm_callback_url": f"{msm_origin}/g/marya-save",
                        },
                        http=http,
                        shared_client=client,
                        shared_pool=pool,
                    )
                    results.append({"title": title, **res})
                except Exception as err:
                    log(f"[ERROR] Failed archiving '{title}': {err}")
                    results.append({"title": title, "status": "failed", "error": str(err)[:160]})

                if i + 1 < len(batch_slice):
                    log("[Cooldown] Sleeping 25s before next lecture (safe anti-FloodWait)...")
                    await asyncio.sleep(25)
        finally:
            if pool is not None:
                await pool.close()
            if client is not None:
                await client.disconnect()

        elapsed = int(time.time() - t0)
        md = [
            f"## 🤖 S.A.G.E Cloud Auto-Archiver Report (`{elapsed}s`)",
            f"- **Batches Scanned:** `{scanned_ok}/{len(batch_ids)}`",
            f"- **Live Classes DVR-Locked:** `{len(live_locked)}`",
            f"- **Already Backed Up in MSM D1:** `{already_backed}`",
            f"- **Processed This Cycle:** `{len(results)}` (`{effective_mode}`)",
            "",
            "| Lecture | Status | Size / Duration | MSM D1 |",
            "| :--- | :--- | :--- | :--- |",
        ]
        for r in results:
            sz = f"{fmt_bytes(r['size'])} · {fmt_duration(r.get('duration', 0))}" if r.get("size") else (r.get("error") or "—")
            d1_s = "✅ Saved" if r.get("msm_synced") else "—"
            md.append(f"| {r.get('title', '')[:60]} | `{r.get('status')}` | {sz} | {d1_s} |")

        summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary_path:
            with open(summary_path, "a", encoding="utf-8") as sf:
                sf.write("\n".join(md) + "\n")
        log("\n".join(md))


if __name__ == "__main__":
    asyncio.run(main())
