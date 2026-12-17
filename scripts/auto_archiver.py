#!/usr/bin/env python3
"""
S.A.G.E Cloud — Automatic Scheduled Lecture Archiver + Live DVR Lock (v2.0)
1. Calls MSM Study GET /g/archiver-scan?batches=... (with X-MSM-Relay-Key)
   - Live classes: MSM Study automatically captures & locks their fresh DVR signed URL in D1!
   - Ended classes (not in permanent_video_vault): returned as ready-to-archive candidates!
2. Sequentially archives up to MAX_PER_RUN ended lectures (default 3) using ONE lazy shared MTProtoSessionManager
   - Opens MTProto pool only when upload starts (zero idle socket rot during HLS download & FFmpeg remux!)
   - Holds D1 __mtproto_session__ lease across the cycle to prevent AUTH_KEY_DUPLICATED with manual runs
   - Auto-pings & refreshes any idle sockets between lectures + caches resolved channel entities
   - 3-Layer Zero-Duplicate Protection ensures no class is EVER uploaded twice!
   - Auto-syncs permanent S.A.G.E Cloud URL back into MSM Study D1!
"""

import asyncio
import os
import re
import time
from urllib.parse import urlencode

import aiohttp

from sage_mtproto_upload import (
    MTPROTO_CONNECTIONS,
    MTProtoSessionManager,
    fmt_bytes,
    fmt_duration,
    install_fast_event_loop,
    log,
    run_upload_job,
)


def parse_batch_ids(raw: str) -> list[str]:
    parts = re.split(r"[\s,;]+", str(raw or "").strip())
    return [p.strip() for p in parts if len(p.strip()) >= 6]


async def main():
    t0 = time.time()
    msm_origin = os.environ.get("MSM_ORIGIN", "").strip().rstrip("/")
    msm_relay_key = os.environ.get("MSM_RELAY_KEY", "").strip()
    batch_ids = parse_batch_ids(os.environ.get("AUTO_BATCH_IDS", ""))
    max_per_run = max(1, min(6, int(os.environ.get("MAX_PER_RUN", "3") or "3")))
    mode = (os.environ.get("UPLOAD_MODE", "dual") or "dual").strip().lower()
    quality = (os.environ.get("TARGET_QUALITY", "480p") or "480p").strip()
    inter_cooldown = max(5, min(60, int(os.environ.get("INTER_LECTURE_COOLDOWN", "15") or "15")))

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

    log(f"[Auto-Archiver] Scanning {len(batch_ids)} batch(es) on {msm_origin} (max {max_per_run}/run, mode={mode}, quality={quality})...")

    connector = aiohttp.TCPConnector(limit=32, ttl_dns_cache=300)
    async with aiohttp.ClientSession(connector=connector) as http:
        qs = urlencode({"batches": ",".join(batch_ids), "max": str(max_per_run)})
        scan_url = f"{msm_origin}/g/archiver-scan?{qs}"

        async with http.get(
            scan_url,
            headers={"X-MSM-Relay-Key": msm_relay_key, "Accept": "application/json"},
            timeout=aiohttp.ClientTimeout(total=45),
        ) as resp:
            raw_txt = await resp.text()
            if resp.status >= 400:
                raise RuntimeError(f"MSM Study /g/archiver-scan failed (HTTP {resp.status}): {raw_txt[:220]}")
            scan = await resp.json(content_type=None)

        live_locked = scan.get("liveLocked") or []
        already_backed = int(scan.get("alreadyBackedUp") or 0)
        pending = scan.get("pending") or []
        proxy_base = (scan.get("proxyBase") or "").strip()

        log(f"[Scan Result] Live DVR-Locked: {len(live_locked)} | Already in D1: {already_backed} | Pending Archive: {len(pending)}")
        for lv in live_locked:
            log(f"  [LIVE LOCKED ✓] {lv.get('title')} ({lv.get('batchId')}:{lv.get('videoId')})")

        if not pending:
            log(f"[Auto-Archiver] Nothing to upload right now. Exiting cleanly in {time.time() - t0:.1f}s!")
            return

        # Lazy shared MTProto manager: connects only when upload starts (zero idle socket rot during downloads!)
        session_mgr = MTProtoSessionManager(
            api_id=api_id,
            api_hash=api_hash,
            string_session=string_session,
            http=http,
            sage_url=sage_url,
            sage_key=sage_key,
            connections=MTPROTO_CONNECTIONS,
        )

        results = []
        try:
            batch_slice = pending[:max_per_run]
            for i, item in enumerate(batch_slice):
                title = item.get("title") or "Recorded Lecture"
                b_id = str(item.get("batchId") or "").strip()
                v_id = str(item.get("videoId") or "").strip()
                extra_ids = ",".join(str(x) for x in (item.get("extraIds") or []) if x)
                src_url = str(item.get("streamUrl") or "").strip()
                start_ts = str(item.get("startTimeUnix") or "").strip()

                if not src_url:
                    results.append({"title": title, "status": "no_url"})
                    continue

                log(f"\n================ [{i + 1}/{len(batch_slice)}] {title} ================")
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
                            "msm_relay_key": msm_relay_key,
                            "source_url": src_url,
                            "title": title,
                            "mode": mode,
                            "quality": quality,
                            "batch_id": b_id,
                            "video_id": v_id,
                            "extra_ids": extra_ids,
                            "proxy_base": item.get("proxyBase") or proxy_base,
                            "start_ts": start_ts,
                            "msm_callback_url": f"{msm_origin}/g/marya-save",
                        },
                        http=http,
                        session_mgr=session_mgr,
                    )
                    results.append({"title": title, **res})
                except Exception as err:
                    log(f"[ERROR] Failed archiving '{title}': {err}")
                    results.append({"title": title, "status": "failed", "error": str(err)[:180]})

                # Anti-FloodWait cooldown between consecutive lectures (skip sleep if reused/skipped!)
                last_status = (results[-1].get("status") or "") if results else ""
                if i + 1 < len(batch_slice) and last_status == "uploaded":
                    log(f"[Cooldown] Sleeping {inter_cooldown}s before next lecture (anti-FloodWait)...")
                    await asyncio.sleep(inter_cooldown)
        finally:
            await session_mgr.close()

        elapsed = int(time.time() - t0)
        md = [
            f"## 🤖 S.A.G.E Cloud Auto-Archiver Report (`{elapsed}s`)",
            f"- **Live Classes DVR-Locked:** `{len(live_locked)}`",
            f"- **Already Backed Up in MSM D1:** `{already_backed}`",
            f"- **Processed This Cycle:** `{len(results)}`",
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
    install_fast_event_loop()
    asyncio.run(main())
