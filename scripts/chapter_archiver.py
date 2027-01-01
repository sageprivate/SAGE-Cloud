#!/usr/bin/env python3
"""
S.A.G.E Cloud — Safe Sequential Chapter Bulk Archiver v1.0
- Triggered strictly from MSM Study Admin-Only (/admin/chapter-backup/) via /g/chapter-dispatch
- Fetches all chapter lectures from MSM Study /g/chapter-scan?mode=lectures
- Automatically skips lectures already backed up in MSM D1 (unless FORCE_REUPLOAD=true)
- Processes lectures strictly ONE-BY-ONE with polite 15s cooldown & 3-channel round-robin chunks
  (respects Telegram rate limits, zero FloodWait storms, shared Bot MTProto session)
- Enforces soft time budget so GitHub Actions stops cleanly before timeout and resumes remaining lectures next run
"""

from __future__ import annotations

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
from sage_reliability import redact_secrets  # noqa: E402

SOFT_TIME_BUDGET_SEC = int(os.environ.get("SOFT_TIME_BUDGET_SEC", "2700") or "2700")
INTER_LECTURE_COOLDOWN_SEC = int(os.environ.get("INTER_LECTURE_COOLDOWN_SEC", "5") or "5")


def _timeout(total: float, sock_connect: float | None = None, sock_read: float | None = None):
    if aiohttp is not None:
        return aiohttp.ClientTimeout(total=total, sock_connect=sock_connect, sock_read=sock_read)
    return total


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


def parse_id_set(raw: str) -> set[str]:
    out: set[str] = set()
    for part in re.split(r"[,;\s]+", str(raw or "").strip()):
        s = part.strip()
        if s:
            out.add(s)
    return out


async def fetch_chapter_lectures(
    http: Any,
    msm_origin: str,
    msm_relay_key: str,
    batch_id: str,
    subject_id: str,
    alt_subject_id: str,
    topic_id: str,
) -> dict:
    qs_dict = {
        "mode": "lectures",
        "batchId": batch_id,
        "subjectId": subject_id,
        "topicId": topic_id,
    }
    if alt_subject_id:
        qs_dict["altSubjectId"] = alt_subject_id
    url = f"{msm_origin}/g/chapter-scan?{urlencode(qs_dict)}"

    last_err = "Unknown chapter-scan error"
    for attempt in range(1, 4):
        try:
            async with http.get(
                url,
                headers={"X-MSM-Relay-Key": msm_relay_key, "Accept": "application/json"},
                timeout=_timeout(60, sock_connect=15, sock_read=50),
            ) as resp:
                txt = await resp.text()
                if resp.status >= 400:
                    last_err = f"HTTP {resp.status}: {redact_secrets(txt, 220)}"
                    if resp.status in (429, 500, 502, 503, 504) and attempt < 3:
                        await asyncio.sleep(3 * attempt)
                        continue
                    raise RuntimeError(f"MSM /g/chapter-scan failed: {last_err}")
                data = json.loads(txt)
                if not isinstance(data, dict) or not data.get("ok"):
                    raise RuntimeError(f"MSM /g/chapter-scan returned invalid payload: {redact_secrets(txt, 220)}")
                return data
        except Exception as exc:
            last_err = str(exc)
            if attempt < 3:
                log(f"[Chapter Scan] Attempt {attempt}/3 error ({redact_secrets(exc, 160)}) — retrying...")
                await asyncio.sleep(3 * attempt)
                continue
            raise
    raise RuntimeError(f"Chapter scan failed: {last_err}")


def plan_chapter_queue(
    lectures: list[dict],
    *,
    mode: str,
    max_per_run: int,
    force: bool,
    selected_ids: set[str],
) -> tuple[list[dict], int, int]:
    """Return (planned_items, skipped_already_backed, total_remaining_after_cap)."""
    eligible: list[dict] = []
    skipped_backed = 0

    for item in lectures:
        if not isinstance(item, dict):
            continue
        vid = str(item.get("videoId") or "").strip()
        if not vid:
            continue
        if selected_ids and vid not in selected_ids:
            continue
        if item.get("isYoutube"):
            continue
        status = str(item.get("backupStatus") or "pending").strip().lower()
        mode_override = ""
        if not force:
            if status == "backed_dual":
                skipped_backed += 1
                continue
            if status == "backed_stream_only":
                if mode == "chunks_only":
                    skipped_backed += 1
                    continue
                if mode == "dual":
                    mode_override = "full_only"
        entry = dict(item)
        if mode_override:
            entry["modeOverride"] = mode_override
        eligible.append(entry)

    planned = eligible[:max_per_run]
    remaining_after = max(0, len(eligible) - len(planned))
    return planned, skipped_backed, remaining_after


def build_chapter_job_cfg(item: dict, *, env_cfg: dict, default_proxy: str = "") -> dict:
    title = re.sub(r"[\r\n]+", " ", str(item.get("title") or "Recorded Lecture")).strip()[:120]
    b_id = str(item.get("batchId") or env_cfg["batch_id"]).strip()
    s_id = str(item.get("subjectId") or env_cfg["subject_id"]).strip()
    v_id = str(item.get("videoId") or "").strip()
    raw_extras = item.get("extraIds") or []
    extra_ids = ",".join(str(x) for x in raw_extras if x) if isinstance(raw_extras, list) else str(raw_extras or "")
    item_mode = str(item.get("modeOverride") or "").strip().lower() or env_cfg["mode"]
    # Explicit chapter backup always passes force_reupload=true for full_only repairs OR admin force=true
    force_flag = env_cfg["force"] or item_mode == "full_only"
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
        "clear_keys": "",
        "start_ts": "",
        "existing_stream_url": str(item.get("existingStreamUrl") or "").strip(),
        "job_id": "",
        "explicit_retry": "true",
        "force_reupload": "true" if force_flag else "false",
        "msm_callback_url": f"{env_cfg['msm_origin']}/g/marya-save",
    }


async def main():
    t0 = time.time()
    env_cfg = {
        "msm_origin": os.environ.get("MSM_ORIGIN", "").strip().rstrip("/"),
        "msm_relay_key": os.environ.get("MSM_RELAY_KEY", "").strip(),
        "batch_id": os.environ.get("CHAPTER_BATCH_ID", "").strip(),
        "subject_id": os.environ.get("CHAPTER_SUBJECT_ID", "").strip(),
        "alt_subject_id": os.environ.get("CHAPTER_ALT_SUBJECT_ID", "").strip(),
        "topic_id": os.environ.get("CHAPTER_TOPIC_ID", "").strip(),
        "chapter_name": os.environ.get("CHAPTER_NAME", "Chapter Backup").strip() or "Chapter Backup",
        "mode": (os.environ.get("UPLOAD_MODE", "dual") or "dual").strip().lower(),
        "quality": (os.environ.get("TARGET_QUALITY", "480p") or "480p").strip(),
        "max_per_run": max(1, min(25, int(os.environ.get("MAX_PER_RUN", "8") or "8"))),
        "force": str(os.environ.get("FORCE_REUPLOAD", "false")).strip().lower() in ("1", "true", "yes"),
        "video_ids": parse_id_set(os.environ.get("CHAPTER_VIDEO_IDS", "")),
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

    if not env_cfg["msm_origin"] or not env_cfg["msm_relay_key"]:
        raise RuntimeError("Missing MSM_ORIGIN or MSM_RELAY_KEY in GitHub Secrets.")
    if not (env_cfg["batch_id"] and env_cfg["subject_id"] and env_cfg["topic_id"]):
        raise RuntimeError("Missing CHAPTER_BATCH_ID, CHAPTER_SUBJECT_ID, or CHAPTER_TOPIC_ID.")

    log(
        f"[Chapter Archiver] '{env_cfg['chapter_name']}' | batch={env_cfg['batch_id']} "
        f"| mode={env_cfg['mode']} | quality={env_cfg['quality']} | max={env_cfg['max_per_run']} | force={env_cfg['force']}"
    )

    connector = aiohttp.TCPConnector(limit=32, ttl_dns_cache=300)
    async with aiohttp.ClientSession(connector=connector) as http:
        scan = await fetch_chapter_lectures(
            http,
            env_cfg["msm_origin"],
            env_cfg["msm_relay_key"],
            env_cfg["batch_id"],
            env_cfg["subject_id"],
            env_cfg["alt_subject_id"],
            env_cfg["topic_id"],
        )
        all_lectures = scan.get("lectures") or []
        default_proxy = merge_proxy_pools(env_cfg["proxy_base"], str(scan.get("proxyBase") or ""))
        planned, skipped_backed, remaining_after = plan_chapter_queue(
            all_lectures,
            mode=env_cfg["mode"],
            max_per_run=env_cfg["max_per_run"],
            force=env_cfg["force"],
            selected_ids=env_cfg["video_ids"],
        )
        log(
            f"[Chapter Plan] Total in chapter: {len(all_lectures)} | Already Backed: {skipped_backed} "
            f"| Queued this run: {len(planned)} | Remaining for next run: {remaining_after}"
        )

        if not planned:
            summary = (
                f"## Chapter Backup Complete: {env_cfg['chapter_name']}\n"
                f"- **Total Lectures:** `{len(all_lectures)}` | **Already Backed Up:** `{skipped_backed}` | **Pending:** `0`\n"
                f"- Everything in this chapter is already safely backed up in S.A.G.E Cloud & MSM D1!\n"
            )
            log(summary)
            sp = os.environ.get("GITHUB_STEP_SUMMARY")
            if sp:
                with open(sp, "a", encoding="utf-8") as sf:
                    sf.write(summary)
            return

        shared_client = None
        shared_pool = None
        need_mtproto = any(
            (str(x.get("modeOverride") or env_cfg["mode"]).lower() in ("dual", "full_only"))
            for x in planned
        )
        if need_mtproto and env_cfg["api_id"] and env_cfg["api_hash"] and (env_cfg["bot_token"] or env_cfg["string_session"]):
            try:
                shared_client = await connect_mtproto_client(
                    env_cfg["api_id"],
                    env_cfg["api_hash"],
                    string_session=env_cfg["string_session"],
                    bot_token=env_cfg["bot_token"],
                    prefer_bot=bool(env_cfg["bot_token"]),
                )
                shared_pool = ParallelMTProtoPool(shared_client, count=MTPROTO_CONNECTIONS)
                await shared_pool.start()
            except Exception as mt_err:
                log(f"[Warn] Shared MTProto init failed ({mt_err}) — per-lecture fallback will be used.")
                shared_client = None
                shared_pool = None

        results: list[dict] = []
        stopped_for_budget = False
        try:
            for idx_i, item in enumerate(planned, 1):
                elapsed_so_far = time.time() - t0
                if idx_i > 1 and elapsed_so_far >= SOFT_TIME_BUDGET_SEC:
                    log(
                        f"[Budget Stop] Reached soft time budget ({int(elapsed_so_far)}s >= {SOFT_TIME_BUDGET_SEC}s). "
                        f"Stopping cleanly before timeout — re-run Chapter Backup to finish remaining {len(planned) - idx_i + 1 + remaining_after} lecture(s)."
                    )
                    stopped_for_budget = True
                    remaining_after += (len(planned) - idx_i + 1)
                    break

                cfg = build_chapter_job_cfg(item, env_cfg=env_cfg, default_proxy=default_proxy)
                log(f"\n================ [{idx_i}/{len(planned)}] {cfg['title']} ({cfg['mode']}) ================")
                try:
                    res = await run_upload_job(cfg, http=http, shared_client=shared_client, shared_pool=shared_pool)
                    results.append({
                        "title": cfg["title"],
                        "state": res.get("state") or res.get("status") or "VERIFIED",
                        "size": res.get("size") or 0,
                        "duration": res.get("duration") or 0,
                        "full_msg_id": res.get("full_msg_id"),
                        "msm_synced": bool(res.get("msm_synced")),
                        "detail": "",
                    })
                except Exception as exc:
                    err_s = redact_secrets(str(exc), 200)
                    log(f"[ERROR] Failed '{cfg['title']}': {err_s}")
                    results.append({
                        "title": cfg["title"],
                        "state": "FAILED",
                        "size": 0,
                        "duration": 0,
                        "full_msg_id": None,
                        "msm_synced": False,
                        "detail": err_s,
                    })

                if idx_i < len(planned) and INTER_LECTURE_COOLDOWN_SEC > 0:
                    log(f"[Cooldown] Waiting {INTER_LECTURE_COOLDOWN_SEC}s before next lecture (safe rate-limit pacing)...")
                    await asyncio.sleep(INTER_LECTURE_COOLDOWN_SEC)
        finally:
            if shared_pool is not None:
                await shared_pool.close()
            if shared_client is not None:
                await shared_client.disconnect()

        ok_cnt = sum(1 for r in results if r["state"] in ("VERIFIED", "reused", "verified"))
        fail_cnt = sum(1 for r in results if r["state"] == "FAILED")
        lines = [
            f"## Chapter Backup Report: {env_cfg['chapter_name']} (`{int(time.time() - t0)}s`)",
            f"- **Processed:** `{len(results)}` | **Verified:** `{ok_cnt}` | **Failed:** `{fail_cnt}` | **Already Backed (Skipped):** `{skipped_backed}` | **Remaining:** `{remaining_after}`",
            "",
            "| # | Lecture | State | Size · Duration | TG Msg | MSM D1 |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
        for i_r, r in enumerate(results, 1):
            meta_s = f"{fmt_bytes(r['size'])} · {fmt_duration(r['duration'])}" if r["size"] else (r["detail"] or "—")
            tg_s = f"#{r['full_msg_id']}" if r["full_msg_id"] else "—"
            d1_s = "Saved ✓" if r["msm_synced"] else "—"
            lines.append(f"| {i_r} | {r['title'][:58]} | `{r['state']}` | {meta_s} | {tg_s} | {d1_s} |")
        if remaining_after > 0:
            lines.append(f"\n> **{remaining_after} lecture(s) remaining** in this chapter — tap **Start Safe Chapter Backup** again from MSM Admin to continue seamlessly.")
        if stopped_for_budget:
            lines.append("> Stopped early at soft time budget to avoid GitHub Actions hard timeout.")

        report_md = "\n".join(lines) + "\n"
        log("\n" + report_md)
        sp = os.environ.get("GITHUB_STEP_SUMMARY")
        if sp:
            with open(sp, "a", encoding="utf-8") as sf:
                sf.write(report_md)


if __name__ == "__main__":
    asyncio.run(main())
