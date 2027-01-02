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


def merge_proxy_pools(*raws: str) -> str:
    seen: set[str] = set()
    out: list[str] = []
    for raw in raws:
        for part in re.split(r"[,;\s]+", str(raw or "").strip()):
            u = part.strip().rstrip("/")
            if u and re.match(r"^https?://", u, re.I) and u not in seen:
                seen.add(u)
                out.append(u)
    return ",".join(out)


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
                    src_tag = str(data.get("scheduleSource") or "").strip()
                    raw_cnt = data.get("rawScheduleCount")
                    src_sfx = f" | src={src_tag}({raw_cnt})" if src_tag else ""
                    log(
                        f"  [Scan {idx}/{total_batches}] OK in {time.time() - t_b:.1f}s | "
                        f"Live: {len(data.get('liveLocked') or [])} | "
                        f"Backed: {int(data.get('alreadyBackedUp') or 0)} | "
                        f"Pending: {len(data.get('pending') or [])}{src_sfx}"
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


async def fetch_job_planner_state(
    http: Any,
    sage_url: str,
    sage_key: str,
    *,
    unblocked_out: set[str] | None = None,
) -> tuple[dict[str, dict], set[str]]:
    """Fetch genuinely resumable jobs AND terminal FAILED_PERMANENT keys (populating optional unblocked_out for false-permanent retries)."""
    if not (sage_url and sage_key):
        return {}, set()
    resumable: dict[str, dict] = {}
    perm_failed: set[str] = set()
    try:
        async with http.get(
            f"{sage_url}/api/jobs?resumable=1&limit=60",
            headers={"X-Sage-Key": sage_key},
            timeout=_timeout(15),
        ) as resp:
            if resp.status == 200:
                data = await resp.json(content_type=None)
                for j in (data.get("jobs") or []):
                    st = str(j.get("state") or "").strip().upper()
                    if st in ("FAILED_PERMANENT", "VERIFIED"):
                        continue
                    ek = str(j.get("ext_key") or "").strip()
                    if ek and ek not in resumable:
                        resumable[ek] = j
    except Exception:
        pass
    try:
        async with http.get(
            f"{sage_url}/api/jobs?state=FAILED_PERMANENT&limit=100",
            headers={"X-Sage-Key": sage_key},
            timeout=_timeout(15),
        ) as resp:
            if resp.status == 200:
                data = await resp.json(content_type=None)
                for j in (data.get("jobs") or []):
                    ek = str(j.get("ext_key") or "").strip()
                    detail_low = str(j.get("failure_detail") or j.get("last_error") or "").lower()
                    # Auto-unblock lectures falsely marked FAILED_PERMANENT by older relay/proxy outages (Vercel 402, Render Invalid Origin, WAF 403)
                    if (
                        "upstream /api/fetch" in detail_low
                        or "temporarily unavailable" in detail_low
                        or "direct-clean:403" in detail_low
                        or "streamvideo.co.in" in detail_low
                        or "akkistudyx.in" in detail_low
                        or "direct_probe" in detail_low
                        or "deployment_disabled" in detail_low
                        or "payment required" in detail_low
                        or "invalid origin" in detail_low
                        or "seg-proxy-orig:403" in detail_low
                        or "seg-proxy-orig:402" in detail_low
                        or "seg-proxy:403" in detail_low
                        or "msm-edge-bridge-orig:403" in detail_low
                    ):
                        if ek and ek not in resumable and unblocked_out is not None:
                            unblocked_out.add(ek)
                        continue
                    # Only skip lectures whose latest state is genuine terminal FAILED_PERMANENT (not currently resumable/retried)
                    if ek and ek not in resumable:
                        perm_failed.add(ek)
    except Exception:
        pass
    return resumable, perm_failed


async def fetch_resumable_jobs(http: Any, sage_url: str, sage_key: str) -> dict[str, dict]:
    resumable, _ = await fetch_job_planner_state(http, sage_url, sage_key)
    return resumable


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
        "proxy_base": merge_proxy_pools(default_proxy, str(item.get("proxyBase") or "")),
        "clear_keys": str(item.get("clearKeys") or "").strip(),
        "start_ts": str(item.get("startTimeUnix") or "").strip(),
        "existing_stream_url": str(item.get("existingStreamUrl") or "").strip(),
        "job_id": str(item.get("resumeJobId") or "").strip(),
        "force_reupload": "true" if (item_mode == "full_only" or bool(item.get("forceReupload"))) else "false",
        "msm_callback_url": f"{env_cfg['msm_origin']}/g/marya-save",
    }


def _write_gh_output(name: str, value: str):
    out_path = os.environ.get("GITHUB_OUTPUT")
    if not out_path:
        return
    val = str(value)
    with open(out_path, "a", encoding="utf-8") as fh:
        if "\n" in val or "\r" in val or len(val) > 200:
            delim = f"__SAGE_EOF_{int(time.time() * 1000)}__"
            fh.write(f"{name}<<{delim}\n{val}\n{delim}\n")
        else:
            fh.write(f"{name}={val}\n")


async def run_single_item(item: dict, env_cfg: dict) -> dict:
    if aiohttp is None:
        raise RuntimeError("aiohttp is required to run auto_archiver.")
    connector = aiohttp.TCPConnector(limit=32, ttl_dns_cache=300)
    async with aiohttp.ClientSession(connector=connector) as http:
        cfg = _build_job_cfg(item, env_cfg=env_cfg, default_proxy=env_cfg["proxy_base"])
        try:
            res = await run_upload_job(cfg, http=http)
        except Exception as exc:
            summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
            if summary_path:
                with open(summary_path, "a", encoding="utf-8") as sf:
                    sf.write(f"### Lecture Backup Failed: {cfg['title']}\n- **Error:** `{redact_secrets(exc, 300)}`\n\n")
            raise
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
        unblocked_force_keys: set[str] = set()
        resumable_map, perm_failed_keys = await fetch_job_planner_state(http, env_cfg["sage_url"], env_cfg["sage_key"], unblocked_out=unblocked_force_keys)
        if unblocked_force_keys:
            log(f"[Auto-Unblock] Allowing fresh retry for {len(unblocked_force_keys)} previously blocked lecture(s) (old relay-fetch/dl-proxy error).")
        if resumable_map:
            log(f"[Resume Planner] Found {len(resumable_map)} incomplete D1 backup job(s) eligible for resume.")
        if perm_failed_keys:
            log(f"[Planner] Excluding {len(perm_failed_keys)} terminal FAILED_PERMANENT lecture(s) from automatic cron (explicit retry still works from Admin/Dispatch).")

        live_locked = []
        already_backed = 0
        per_batch_pending: list[list[dict]] = []
        per_batch_stats = []
        proxy_base = env_cfg["proxy_base"]
        scanned_ok = 0

        per_batch_scan_cap = max(6, env_cfg["max_per_run"])
        scan_results = await asyncio.gather(
            *[
                scan_single_batch(
                    http,
                    env_cfg["msm_origin"],
                    env_cfg["msm_relay_key"],
                    b_id,
                    per_batch_scan_cap,
                    b_idx,
                    len(batch_ids),
                )
                for b_idx, b_id in enumerate(batch_ids, 1)
            ]
        )
        for b_idx, scan in enumerate(scan_results, 1):
            if not scan:
                per_batch_pending.append([])
                per_batch_stats.append({"idx": b_idx, "ok": False, "live": 0, "backed": 0, "pending": 0})
                continue
            scanned_ok += 1
            if not proxy_base:
                proxy_base = (scan.get("proxyBase") or "").strip()
            b_live = scan.get("liveLocked") or []
            for lv in b_live:
                log(f"    [Live DVR Locked ✓] {lv.get('title') or lv.get('videoId')}")
            b_backed = int(scan.get("alreadyBackedUp") or 0)
            raw_pend = scan.get("pending") or []
            b_pend = []
            for p_item in raw_pend:
                pk = f"{p_item.get('batchId') or ''}:{p_item.get('videoId') or ''}"
                if pk in perm_failed_keys:
                    continue
                b_pend.append(p_item)
            # Prioritize direct CloudFront / Live-DVR URLs first before expiring token window closes!
            b_pend.sort(key=lambda x: 0 if ("cloudfront.net" in str(x.get("streamUrl") or "").lower() or x.get("isDirectCloudfront")) else 1)
            already_backed += b_backed
            live_locked.extend(b_live)
            per_batch_pending.append(b_pend)
            per_batch_stats.append({"idx": b_idx, "ok": True, "live": len(b_live), "backed": b_backed, "pending": len(b_pend)})

        pending = interleave_round_robin(per_batch_pending, env_cfg["max_per_run"], priority_ext_keys=set(resumable_map.keys()))
        total_found_pending = sum(len(q) for q in per_batch_pending)

        # Fallback: If incomplete D1 jobs exist for our configured batches (e.g. yesterday's interrupted lectures),
        # fill remaining slots up to max_per_run so cron NEVER exits idle while resumable jobs sit stuck!
        if len(pending) < env_cfg["max_per_run"] and resumable_map:
            batch_set = set(batch_ids)
            already_queued = {f"{x.get('batchId') or ''}:{x.get('videoId') or ''}" for x in pending}
            resumed_added = 0
            for ek, rj in resumable_map.items():
                if len(pending) >= env_cfg["max_per_run"]:
                    break
                if ek in already_queued or ek in perm_failed_keys or ":" not in ek:
                    continue
                rb_id, rv_id = [p.strip() for p in ek.split(":", 1)]
                if not rb_id or not rv_id or (batch_set and rb_id not in batch_set):
                    continue
                rf_qs = urlencode({"batchId": rb_id, "videoId": rv_id})
                pending.append({
                    "batchId": rb_id,
                    "subjectId": "",
                    "videoId": rv_id,
                    "extraIds": [],
                    "title": str(rj.get("title") or f"Resumed Lecture {rv_id[:8]}").strip(),
                    "streamUrl": f"{env_cfg['msm_origin']}/g/relay-fetch?{rf_qs}",
                    "clearKeys": "",
                    "startTimeUnix": "",
                    "modeOverride": str(rj.get("mode") or "").strip().lower(),
                    "existingStreamUrl": "",
                    "proxyBase": proxy_base,
                    "resumeJobId": str(rj.get("job_id") or ""),
                })
                already_queued.add(ek)
                resumed_added += 1
            if resumed_added:
                log(f"[Resume Queue] Added {resumed_added} incomplete D1 job(s) from configured batches to cron queue.")

        planned_items = []
        for idx_i, item in enumerate(pending):
            if not str(item.get("streamUrl") or "").strip():
                continue
            ek = f"{item.get('batchId') or ''}:{item.get('videoId') or ''}"
            rj = resumable_map.get(ek)
            slim = {
                "slot": idx_i + 1,
                "title": re.sub(r"[\r\n]+", " ", str(item.get("title") or "Recorded Lecture")).strip()[:110],
                "batchId": str(item.get("batchId") or "").strip(),
                "subjectId": str(item.get("subjectId") or "").strip(),
                "videoId": str(item.get("videoId") or "").strip(),
                "extraIds": item.get("extraIds") or [],
                "streamUrl": str(item.get("streamUrl") or "").strip(),
                "clearKeys": str(item.get("clearKeys") or "").strip(),
                "startTimeUnix": str(item.get("startTimeUnix") or "").strip(),
                "modeOverride": str(item.get("modeOverride") or "").strip().lower(),
                "existingStreamUrl": str(item.get("existingStreamUrl") or "").strip(),
                "proxyBase": merge_proxy_pools(proxy_base, str(item.get("proxyBase") or "")),
                "resumeJobId": str(rj.get("job_id") or "") if rj else "",
                "forceReupload": ek in unblocked_force_keys,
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
                        f"Already Backed Up: `{already_backed}` | Terminal Skipped: `{len(perm_failed_keys)}` | Planned Independent Matrix Jobs: `{len(planned_items)}`\n"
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
                    await asyncio.sleep(4)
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
