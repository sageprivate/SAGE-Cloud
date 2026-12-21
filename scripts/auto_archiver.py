#!/usr/bin/env python3
"""
S.A.G.E Cloud — Automatic Scheduled Lecture Archiver v3.0 (Independently Recoverable Matrix + Resumable Checkpoints)
- Supports three modes:
  1. --plan-only: Scans all batches + D1 resumable incomplete jobs, writes matrix JSON plan for independent GitHub jobs
  2. --single-item-json <json>: Archives a single independent lecture with durable checkpoints & verification
  3. Default sequential mode: Fair Round-Robin across all batches with soft time-budget stop & per-lecture fault isolation
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import sys
import time
from typing import Any
from urllib.parse import urlencode

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

try:
    import aiohttp
except ImportError:
    aiohttp = None  # type: ignore

from sage_mtproto_upload import (  # noqa: E402
    MTPROTO_CONNECTIONS,
    ParallelMTProtoPool,
    connect_mtproto_client,
    fmt_bytes,
    fmt_duration,
    log,
    run_upload_job,
)
from sage_reliability import (  # noqa: E402
    classify_http_error,
    redact_secrets,
    safe_host,
)

SOFT_TIME_BUDGET_SEC = int(os.environ.get("SOFT_TIME_BUDGET_SEC", "2400") or "2400")


def parse_batch_ids(raw: str) -> list[str]:
    parts = re.split(r"[\s,;]+", str(raw or "").strip())
    seen = []
    for p in parts:
        c = p.strip()
        if len(c) >= 6 and c not in seen:
            seen.append(c)
    return seen


def _timeout(total: float, sock_connect: float | None = None, sock_read: float | None = None):
    if aiohttp is not None:
        return aiohttp.ClientTimeout(total=total, sock_connect=sock_connect, sock_read=sock_read)
    return total


async def scan_single_batch(
    http: Any,
    msm_origin: str,
    msm_relay_key: str,
    batch_id: str,
    max_need: int,
    idx: int,
    total_batches: int,
) -> dict | None:
    qs = urlencode({"batches": batch_id, "max": str(max(2, max_need))})
    scan_url = f"{msm_origin}/g/archiver-scan?{qs}"

    for attempt in range(1, 3):
        t_b = time.time()
        try:
            async with http.get(
                scan_url,
                headers={"X-MSM-Relay-Key": msm_relay_key, "Accept": "application/json"},
                timeout=_timeout(95, sock_connect=15, sock_read=90),
            ) as resp:
                if resp.status >= 400:
                    txt = (await resp.text())[:200]
                    diag = classify_http_error(
                        stage="archiver_scan", provider=safe_host(scan_url),
                        status=int(resp.status), retry_count=attempt - 1,
                        headers=resp.headers, body_text=txt,
                    )
                    if diag.retryable and attempt == 1:
                        log(f"  [Scan {idx}/{total_batches}] {diag.format_line()} — retrying once...")
                        await asyncio.sleep(min(diag.retry_delay_sec, 10.0))
                        continue
                    log(f"  [Scan {idx}/{total_batches}] Skipped ({diag.category.value} HTTP {resp.status} in {time.time() - t_b:.1f}s)")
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
        except Exception as err:
            err_lbl = type(err).__name__
            if attempt == 1:
                log(f"  [Scan {idx}/{total_batches}] {err_lbl} after {time.time() - t_b:.1f}s — retrying once...")
                await asyncio.sleep(3)
                continue
            log(f"  [Scan {idx}/{total_batches}] Failed after retry ({err_lbl} in {time.time() - t_b:.1f}s) — continuing safely.")
            return None
    return None


async def fetch_resumable_jobs(http: Any, sage_url: str, sage_key: str) -> dict[str, dict]:
    if not (sage_url and sage_key):
        return {}
    try:
        async with http.get(
            f"{sage_url}/api/jobs?resumable=1&limit=40",
            headers={"X-Sage-Key": sage_key},
            timeout=_timeout(15),
        ) as resp:
            if resp.status != 200:
                return {}
            data = await resp.json(content_type=None)
            out: dict[str, dict] = {}
            for j in (data.get("jobs") or []):
                st = str(j.get("state") or "").strip().upper()
                if st in ("FAILED_PERMANENT", "VERIFIED"):
                    continue
                ek = str(j.get("ext_key") or "").strip()
                if ek and ek not in out:
                    out[ek] = j
            return out
    except Exception:
        return {}


def interleave_round_robin(queues: list[list[dict]], cap: int, priority_ext_keys: set[str] | None = None) -> list[dict]:
    picked: list[dict] = []
    seen_keys: set[str] = set()
    prio = priority_ext_keys or set()

    if prio:
        for q in queues:
            for item in q:
                pk = f"{item.get('batchId') or ''}:{item.get('videoId') or ''}"
                if pk in prio and pk not in seen_keys:
                    seen_keys.add(pk)
                    picked.append(item)
                    if len(picked) >= cap:
                        return picked

    pointers = [0] * len(queues)
    while len(picked) < cap:
        progressed = False
        for qi, q in enumerate(queues):
            while pointers[qi] < len(q):
                item = q[pointers[qi]]
                pointers[qi] += 1
                pk = f"{item.get('batchId') or ''}:{item.get('videoId') or ''}"
                if pk in seen_keys:
                    continue
                seen_keys.add(pk)
                picked.append(item)
                progressed = True
                break
            if len(picked) >= cap:
                break
        if not progressed:
            break
    return picked


def _build_job_cfg(item: dict, *, env_cfg: dict, default_proxy: str = "") -> dict:
    title = item.get("title") or "Recorded Lecture"
    b_id = str(item.get("batchId") or "").strip()
    s_id = str(item.get("subjectId") or "").strip()
    v_id = str(item.get("videoId") or "").strip()
    extra_ids = ",".join(str(x) for x in (item.get("extraIds") or []) if x) if isinstance(item.get("extraIds"), list) else str(item.get("extraIds") or "")
    item_mode = str(item.get("modeOverride") or "").strip().lower() or env_cfg["mode"]
    return {
        "api_id": env_cfg["api_id"],
        "api_hash": env_cfg["api_hash"],
        "string_session": env_cfg["string_session"],
        "bot_token": env_cfg["bot_token"],
        "chunk_channel": env_cfg["chunk_channel"],
        "full_channel": env_cfg["full_channel"],
        "sage_url": env_cfg["sage_url"],
        "sage_key": env_cfg["sage_key"],
        "msm_origin": env_cfg["msm_origin"],
        "msm_relay_key": env_cfg["msm_relay_key"],
        "source_url": str(item.get("streamUrl") or "").strip(),
        "title": title,
        "mode": item_mode,
        "quality": env_cfg["quality"],
        "batch_id": b_id,
        "subject_id": s_id,
        "video_id": v_id,
        "extra_ids": extra_ids,
        "proxy_base": item.get("proxyBase") or default_proxy,
        "clear_keys": str(item.get("clearKeys") or "").strip(),
        "start_ts": str(item.get("startTimeUnix") or "").strip(),
        "existing_stream_url": str(item.get("existingStreamUrl") or "").strip(),
        "job_id": str(item.get("resumeJobId") or "").strip(),
        "force_reupload": "true" if item_mode == "full_only" else "false",
        "msm_callback_url": f"{env_cfg['msm_origin']}/g/marya-save",
    }


def _write_gh_output(name: str, value: str):
    out_path = os.environ.get("GITHUB_OUTPUT")
    if not out_path:
        return
    with open(out_path, "a", encoding="utf-8") as fh:
        fh.write(f"{name}={value}\n")


async def run_single_item(item: dict, env_cfg: dict) -> dict:
    if aiohttp is None:
        raise RuntimeError("aiohttp is required to run auto_archiver.")
    connector = aiohttp.TCPConnector(limit=32, ttl_dns_cache=300)
    async with aiohttp.ClientSession(connector=connector) as http:
        cfg = _build_job_cfg(item, env_cfg=env_cfg, default_proxy=env_cfg["proxy_base"])
        res = await run_upload_job(cfg, http=http)
        summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary_path and res.get("report_md"):
            with open(summary_path, "a", encoding="utf-8") as sf:
                sf.write(res["report_md"] + "\n\n")
        return res


async def main():
    parser = argparse.ArgumentParser(description="S.A.G.E Cloud Auto-Archiver v3.0")
    parser.add_argument("--plan-only", action="store_true", help="Scan batches and output JSON matrix plan to GITHUB_OUTPUT")
    parser.add_argument("--single-item-json", default="", help="Archive a single planned lecture item JSON")
    args = parser.parse_args()

    t0 = time.time()
    env_cfg = {
        "msm_origin": os.environ.get("MSM_ORIGIN", "").strip().rstrip("/"),
        "msm_relay_key": os.environ.get("MSM_RELAY_KEY", "").strip(),
        "max_per_run": max(1, min(12, int(os.environ.get("MAX_PER_RUN", "6") or "6"))),
        "mode": (os.environ.get("UPLOAD_MODE", "dual") or "dual").strip().lower(),
        "quality": (os.environ.get("TARGET_QUALITY", "480p") or "480p").strip(),
        "sage_url": os.environ.get("SAGE_CLOUD_URL", "").strip().rstrip("/"),
        "sage_key": os.environ.get("SAGE_ADMIN_KEY", "").strip(),
        "api_id": int(os.environ.get("API_ID", "0") or "0"),
        "api_hash": os.environ.get("API_HASH", "").strip(),
        "string_session": os.environ.get("TG_STRING_SESSION", "").strip(),
        "bot_token": os.environ.get("BOT_TOKEN", "").strip(),
        "chunk_channel": os.environ.get("CHUNK_CHANNEL_ID", "").strip(),
        "full_channel": os.environ.get("FULL_VIDEO_CHANNEL_ID", "").strip(),
        "proxy_base": os.environ.get("PROXY_BASE", "").strip().rstrip("/"),
    }

    if args.single_item_json:
        item = json.loads(args.single_item_json)
        res = await run_single_item(item, env_cfg)
        log(f"[Single-Lecture Done] {item.get('title')} -> state={res.get('state')} status={res.get('status')}")
        return

    batch_ids = parse_batch_ids(os.environ.get("AUTO_BATCH_IDS", ""))
    if not env_cfg["msm_origin"] or not env_cfg["msm_relay_key"]:
        raise RuntimeError("Missing MSM_ORIGIN or MSM_RELAY_KEY in GitHub Secrets.")
    if not batch_ids:
        log("[Auto-Archiver] AUTO_BATCH_IDS secret is empty. Nothing to scan.")
        if args.plan_only:
            _write_gh_output("has_items", "false")
            _write_gh_output("items_json", "[]")
        return

    log(f"[Auto-Archiver v3.0] Scanning {len(batch_ids)} batch(es) (max {env_cfg['max_per_run']}/run, mode={env_cfg['mode']}, quality={env_cfg['quality']})...")

    connector = aiohttp.TCPConnector(limit=32, ttl_dns_cache=300)
    async with aiohttp.ClientSession(connector=connector) as http:
        resumable_map = await fetch_resumable_jobs(http, env_cfg["sage_url"], env_cfg["sage_key"])
        if resumable_map:
            log(f"[Resume Planner] Found {len(resumable_map)} incomplete D1 backup job(s) eligible for resume.")

        live_locked = []
        already_backed = 0
        per_batch_pending: list[list[dict]] = []
        per_batch_stats = []
        proxy_base = env_cfg["proxy_base"]
        scanned_ok = 0

        per_batch_scan_cap = max(6, env_cfg["max_per_run"])
        for b_idx, b_id in enumerate(batch_ids, 1):
            scan = await scan_single_batch(
                http,
                env_cfg["msm_origin"],
                env_cfg["msm_relay_key"],
                b_id,
                per_batch_scan_cap,
                b_idx,
                len(batch_ids),
            )
            if not scan:
                per_batch_pending.append([])
                per_batch_stats.append({"idx": b_idx, "ok": False, "live": 0, "backed": 0, "pending": 0})
                continue
            scanned_ok += 1
            if not proxy_base:
                proxy_base = (scan.get("proxyBase") or "").strip()
            b_live = scan.get("liveLocked") or []
            b_backed = int(scan.get("alreadyBackedUp") or 0)
            b_pend = scan.get("pending") or []
            already_backed += b_backed
            live_locked.extend(b_live)
            per_batch_pending.append(b_pend)
            per_batch_stats.append({"idx": b_idx, "ok": True, "live": len(b_live), "backed": b_backed, "pending": len(b_pend)})

        pending = interleave_round_robin(per_batch_pending, env_cfg["max_per_run"], priority_ext_keys=set(resumable_map.keys()))
        total_found_pending = sum(len(q) for q in per_batch_pending)

        planned_items = []
        for idx_i, item in enumerate(pending):
            if not str(item.get("streamUrl") or "").strip():
                continue
            ek = f"{item.get('batchId') or ''}:{item.get('videoId') or ''}"
            rj = resumable_map.get(ek)
            slim = {
                "slot": idx_i + 1,
                "title": (item.get("title") or "Recorded Lecture")[:110],
                "batchId": str(item.get("batchId") or "").strip(),
                "subjectId": str(item.get("subjectId") or "").strip(),
                "videoId": str(item.get("videoId") or "").strip(),
                "extraIds": item.get("extraIds") or [],
                "streamUrl": str(item.get("streamUrl") or "").strip(),
                "clearKeys": str(item.get("clearKeys") or "").strip(),
                "startTimeUnix": str(item.get("startTimeUnix") or "").strip(),
                "modeOverride": str(item.get("modeOverride") or "").strip().lower(),
                "existingStreamUrl": str(item.get("existingStreamUrl") or "").strip(),
                "proxyBase": item.get("proxyBase") or proxy_base,
                "resumeJobId": str(rj.get("job_id") or "") if rj else "",
            }
            planned_items.append(slim)

        log(
            f"[Scan Summary] Batches OK: {scanned_ok}/{len(batch_ids)} | "
            f"Live DVR-Locked: {len(live_locked)} | Already in D1: {already_backed} | "
            f"Pending Found: {total_found_pending} -> Planned: {len(planned_items)}"
        )

        if args.plan_only:
            _write_gh_output("has_items", "true" if planned_items else "false")
            _write_gh_output("items_json", json.dumps(planned_items, separators=(",", ":")))
            summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
            if summary_path:
                with open(summary_path, "a", encoding="utf-8") as sf:
                    sf.write(
                        f"## S.A.G.E Auto-Archiver Scan Plan\n"
                        f"- Batches OK: `{scanned_ok}/{len(batch_ids)}` | Live DVR-Locked: `{len(live_locked)}` | "
                        f"Already Backed Up: `{already_backed}` | Planned Independent Matrix Jobs: `{len(planned_items)}`\n"
                    )
            return

        if not planned_items:
            log(f"[Auto-Archiver] Nothing to upload right now. Exiting cleanly in {time.time() - t0:.1f}s!")
            return

        effective_mode = env_cfg["mode"]
        client = None
        pool = None
        if effective_mode in ("dual", "full_only"):
            for mt_att in range(2):
                try:
                    if not (env_cfg["api_id"] and env_cfg["api_hash"] and (env_cfg["bot_token"] or env_cfg["string_session"])):
                        raise RuntimeError("Missing API_ID/API_HASH/BOT_TOKEN for MTProto")
                    client = await connect_mtproto_client(
                        env_cfg["api_id"],
                        env_cfg["api_hash"],
                        string_session=env_cfg["string_session"],
                        bot_token=env_cfg["bot_token"],
                        prefer_bot=bool(env_cfg["bot_token"]),
                    )
                    pool = ParallelMTProtoPool(client, count=MTPROTO_CONNECTIONS)
                    await pool.start()
                    break
                except Exception as mt_err:
                    if "AuthKeyDuplicatedError" in str(mt_err) or mt_att == 1:
                        if effective_mode == "full_only":
                            raise
                        log(f"[Warn] MTProto unavailable ({mt_err}) — continuing in chunks_only.")
                        effective_mode = "chunks_only"
                        client = None
                        pool = None
                        break
                    await asyncio.sleep(4)

        results = []
        try:
            for i, item in enumerate(planned_items):
                if (time.time() - t0) >= SOFT_TIME_BUDGET_SEC:
                    log(f"[Time Budget] Soft limit ({SOFT_TIME_BUDGET_SEC}s) reached — deferring remaining {len(planned_items) - i} lecture(s) cleanly to next cron run.")
                    break
                cfg = _build_job_cfg(item, env_cfg={**env_cfg, "mode": effective_mode}, default_proxy=proxy_base)
                log(f"\n================ [{i + 1}/{len(planned_items)}] {cfg['title']} ({cfg['mode']}) ================")
                try:
                    res = await run_upload_job(cfg, http=http, shared_client=client, shared_pool=pool)
                    results.append({"title": cfg["title"], **res})
                except Exception as err:
                    log(f"[ERROR] Failed archiving '{cfg['title']}': {err}")
                    results.append({
                        "title": cfg["title"],
                        "status": "failed",
                        "state": "FAILED_RETRYABLE",
                        "error": redact_secrets(err, 180),
                    })
                if i + 1 < len(planned_items):
                    await asyncio.sleep(6)
        finally:
            if pool is not None:
                await pool.close()
            if client is not None:
                await client.disconnect()

        elapsed = int(time.time() - t0)
        md = [
            f"## S.A.G.E Cloud Auto-Archiver v3.0 Report (`{elapsed}s`)",
            f"- **Batches Scanned:** `{scanned_ok}/{len(batch_ids)}` | **Live Locked:** `{len(live_locked)}` | **Processed:** `{len(results)}`",
            "",
            "| Lecture | State | Size / Duration | Verification | MSM D1 |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ]
        for r in results:
            sz = f"{fmt_bytes(r['size'])} · {fmt_duration(r.get('duration', 0))}" if r.get("size") else (r.get("error") or "—")
            ver = (r.get("report") or {}).get("verification_status", r.get("status", "—"))
            d1_s = "Saved" if r.get("msm_synced") else "—"
            md.append(f"| {r.get('title', '')[:60]} | `{r.get('state', r.get('status'))}` | {sz} | `{ver}` | {d1_s} |")

        summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary_path:
            with open(summary_path, "a", encoding="utf-8") as sf:
                sf.write("\n".join(md) + "\n")
        log("\n".join(md))


if __name__ == "__main__":
    asyncio.run(main())
