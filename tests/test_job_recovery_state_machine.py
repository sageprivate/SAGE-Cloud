#!/usr/bin/env python3
"""
S.A.G.E Cloud — Automated Tests for Failed Job Recovery & State Machine Consistency.
Covers all 9 required scenarios:
  1. FAILED_PERMANENT job excluded from automatic resume.
  2. Explicit retry creates a new job ID linked to parent_job_id.
  3. Original failure history remains completely unchanged.
  4. New retry job (RETRY_QUEUED) can enter DOWNLOADING and complete to VERIFIED.
  5. Interrupted DOWNLOADING job resumes cleanly without invalid transition.
  6. Duplicate retry does NOT create duplicate active jobs.
  7. Invalid transitions remain rejected consistently in both Python and D1 API.
  8. Existing verified checkpoints are reused without redundant Telegram chunk re-uploads.
  9. D1 state and Python state remain consistent (including failed transition rollback).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock as umock
from urllib.parse import parse_qs, urlparse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import sage_reliability as sr
import sage_mtproto_upload as smu


def make_fake_mp4(size: int = 12 * 1024) -> bytes:
    header = b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isomiso2"
    body = bytearray()
    seed = 0
    while len(body) < max(0, size - len(header)):
        body.extend(hashlib.sha256(f"rec_{seed}".encode()).digest())
        seed += 1
    return header + bytes(body[: max(0, size - len(header))])


def extract_form_fields(form_data) -> dict:
    """Extract fields and uploaded file payloads from either aiohttp.FormData or a plain dict."""
    if form_data is None:
        return {}
    if isinstance(form_data, dict):
        return dict(form_data)
    fields_list = getattr(form_data, "_fields", None)
    if fields_list is not None:
        out: dict = {}
        for entry in fields_list:
            if not isinstance(entry, tuple) or len(entry) < 3:
                continue
            type_options, _headers, value = entry[0], entry[1], entry[2]
            name = type_options.get("name") if hasattr(type_options, "get") else None
            if not name:
                continue
            if hasattr(value, "_value"):
                value = value._value
            elif hasattr(value, "read") and callable(value.read):
                pos = value.tell() if hasattr(value, "tell") else None
                raw_val = value.read()
                if pos is not None and hasattr(value, "seek"):
                    value.seek(pos)
                value = raw_val
            out[name] = value
            if hasattr(type_options, "get") and type_options.get("filename") is not None:
                out.setdefault("filename", type_options.get("filename"))
        return out
    raise TypeError(f"Unsupported form_data type in test mock: {type(form_data).__name__}")


class FakeContent:
    def __init__(self, data: bytes):
        self._data = data

    async def iter_chunked(self, n: int):
        for off in range(0, len(self._data), n):
            yield self._data[off : off + n]

    async def read(self, n: int = -1) -> bytes:
        return self._data if n < 0 else self._data[:n]


class FakeResp:
    def __init__(self, status: int = 200, body: bytes | str | dict = b"", headers: dict | None = None):
        self.status = status
        self.headers = dict(headers or {})
        if isinstance(body, dict):
            self._bytes = json.dumps(body).encode("utf-8")
            self.headers.setdefault("Content-Type", "application/json")
        elif isinstance(body, str):
            self._bytes = body.encode("utf-8")
        else:
            self._bytes = bytes(body)
        self.headers.setdefault("Content-Length", str(len(self._bytes)))
        self.content = FakeContent(self._bytes)

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False

    async def read(self) -> bytes:
        return self._bytes

    async def text(self) -> str:
        return self._bytes.decode("utf-8", errors="replace")

    async def json(self, content_type=None):
        return json.loads(self._bytes.decode("utf-8"))


class MockD1StateMachineBackend:
    """Faithful in-memory simulation of the updated functions/api/[[route]].js D1 state machine & retry endpoints."""

    def __init__(self):
        self.locks: dict[str, dict] = {}
        self.jobs: dict[str, dict] = {}
        self.checkpoints: dict[str, dict[int, dict]] = {}
        self.videos: dict[str, dict] = {}
        self.chunks: dict[str, list[dict]] = {}
        self.tg_files: dict[str, bytes] = {}
        self.tg_upload_calls: list[int] = []
        self.handlers: list = []
        self._seq = 0

    def add_handler(self, fn):
        self.handlers.append(fn)

    def _next_id(self, prefix: str) -> str:
        self._seq += 1
        return f"{prefix}_{self._seq:04d}"

    def _create_explicit_retry(self, orig: dict, body: dict) -> tuple[int, dict]:
        # Duplicate retry check
        for j in self.jobs.values():
            if j["state"] not in ("VERIFIED", "FAILED_PERMANENT"):
                if j.get("parent_job_id") == orig["job_id"] or (orig.get("ext_key") and j.get("ext_key") == orig.get("ext_key")):
                    cks = list(self.checkpoints.get(j["job_id"], {}).values())
                    return 200, {
                        "ok": True, "resumed": True, "retried": False,
                        "duplicate_retry_prevented": True, "parent_job_id": orig["job_id"],
                        "job": dict(j), "chunks": cks,
                    }

        prev_cks = [
            dict(c) for c in self.checkpoints.get(orig["job_id"], {}).values()
            if c.get("status") in ("UPLOADED", "VERIFIED") and c.get("bot_file_id")
        ]
        new_jid = self._next_id("job")
        has_reusable = len(prev_cks) > 0
        new_bid = orig["backup_id"] if (has_reusable and orig.get("backup_id")) else self._next_id("sg")
        new_job = {
            "job_id": new_jid,
            "parent_job_id": orig["job_id"],
            "backup_id": new_bid,
            "ext_key": orig.get("ext_key"),
            "idempotency_key": f"retry:{orig['job_id']}:{int(orig.get('retry_count', 0)) + 1}",
            "title": body.get("title") or orig.get("title") or "Lecture",
            "mode": body.get("mode") or orig.get("mode") or "chunks_only",
            "state": "RETRY_QUEUED",
            "file_size": orig.get("file_size", 0) if has_reusable else 0,
            "expected_chunks": orig.get("expected_chunks", 0) if has_reusable else 0,
            "sha256": orig.get("sha256") if has_reusable else None,
            "failure_stage": None,
            "failure_category": None,
            "failure_detail": None,
            "retry_count": int(orig.get("retry_count", 0)) + 1,
            "updated_at": int(time.time() * 1000),
        }
        self.jobs[new_jid] = new_job
        self.checkpoints[new_jid] = {}
        for ck in prev_cks:
            self.checkpoints[new_jid][int(ck["chunk_index"])] = dict(ck)
        return 201, {
            "ok": True, "resumed": False, "retried": True,
            "duplicate_retry_prevented": False, "parent_job_id": orig["job_id"],
            "job": dict(new_job), "chunks": list(self.checkpoints[new_jid].values()),
        }

    def get(self, url: str, headers=None, **kwargs):
        return self._dispatch("GET", url, headers or {}, None, None)

    def head(self, url: str, headers=None, **kwargs):
        return self._dispatch("HEAD", url, headers or {}, None, None)

    def post(self, url: str, headers=None, json=None, data=None, **kwargs):
        return self._dispatch("POST", url, headers or {}, json, data)

    def _dispatch(self, method: str, url: str, headers: dict, jb, fd):
        for h in self.handlers:
            r = h(method, url, headers, jb, fd)
            if r is not None:
                return r

        parsed = urlparse(url)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if "api.telegram.org" in parsed.netloc and path.endswith("/sendDocument"):
            fields = extract_form_fields(fd)
            cap = str(fields.get("caption", ""))
            c_idx = int(cap.split("|")[2]) if len(cap.split("|")) >= 3 else 0
            self.tg_upload_calls.append(c_idx)
            doc_val = fields.get("document", b"")
            if isinstance(doc_val, str):
                doc_val = doc_val.encode("utf-8")
            fid = f"tg_fid_{c_idx}_{len(self.tg_files)}"
            self.tg_files[fid] = bytes(doc_val)
            return FakeResp(200, {"ok": True, "result": {"message_id": 200 + c_idx, "document": {"file_id": fid}}})

        if path == "/api/lock/acquire":
            lk = jb["lock_key"]
            owner = jb["owner_id"]
            self.locks[lk] = {"lock_key": lk, "owner_id": owner, "expires_at": int(time.time() * 1000) + 600000}
            return FakeResp(200, {"ok": True, "acquired": True, "owner_id": owner})

        if path == "/api/lock/release":
            lk = jb["lock_key"]
            if self.locks.get(lk, {}).get("owner_id") == jb.get("owner_id"):
                del self.locks[lk]
            return FakeResp(200, {"ok": True, "released": True})

        if path == "/api/check-hash":
            return FakeResp(200, {"ok": True, "exists": False, "video": None})

        if path == "/api/jobs/init":
            req_jid = jb.get("job_id") or ""
            idem = jb.get("idempotency_key") or ""
            ek = jb.get("ext_key") or ""
            force_new = bool(jb.get("force_new"))
            explicit_retry = bool(jb.get("explicit_retry")) or force_new

            active_job = None
            terminal_job = None

            if req_jid and req_jid in self.jobs:
                j = self.jobs[req_jid]
                if j["state"] in ("VERIFIED", "FAILED_PERMANENT"):
                    terminal_job = j
                else:
                    active_job = j

            if not active_job and idem and not force_new:
                for j in self.jobs.values():
                    if j.get("idempotency_key") == idem:
                        if j["state"] in ("VERIFIED", "FAILED_PERMANENT"):
                            terminal_job = terminal_job or j
                        else:
                            active_job = j
                        break

            if not active_job and ek:
                cands = [j for j in self.jobs.values() if j.get("ext_key") == ek and j["state"] not in ("VERIFIED", "FAILED_PERMANENT")]
                if cands:
                    cands.sort(key=lambda x: x.get("updated_at", 0), reverse=True)
                    active_job = cands[0]

            if active_job:
                return FakeResp(200, {
                    "ok": True, "resumed": True, "job": dict(active_job),
                    "chunks": list(self.checkpoints.get(active_job["job_id"], {}).values()),
                })

            if not terminal_job and ek:
                cands = [j for j in self.jobs.values() if j.get("ext_key") == ek]
                if cands:
                    cands.sort(key=lambda x: x.get("updated_at", 0), reverse=True)
                    if cands[0]["state"] == "FAILED_PERMANENT":
                        terminal_job = cands[0]

            if terminal_job and terminal_job["state"] == "FAILED_PERMANENT":
                if not explicit_retry:
                    return FakeResp(200, {
                        "ok": True, "resumed": False, "skipped_terminal": True,
                        "terminal_job": dict(terminal_job), "job": dict(terminal_job), "chunks": [],
                    })
                _, payload = self._create_explicit_retry(terminal_job, jb)
                return FakeResp(200, payload)

            new_jid = req_jid if (req_jid and not terminal_job) else self._next_id("job")
            new_bid = self._next_id("sg")
            job = {
                "job_id": new_jid, "parent_job_id": None, "backup_id": new_bid, "ext_key": ek or None,
                "idempotency_key": idem or None, "title": jb.get("title", "Test"),
                "mode": jb.get("mode", "chunks_only"), "state": "QUEUED",
                "file_size": 0, "expected_chunks": 0, "sha256": None,
                "failure_stage": None, "failure_category": None, "failure_detail": None,
                "retry_count": 0, "updated_at": int(time.time() * 1000),
            }
            self.jobs[new_jid] = job
            self.checkpoints[new_jid] = {}
            return FakeResp(200, {"ok": True, "resumed": False, "job": dict(job), "chunks": []})

        m_retry = re.match(r"^/api/jobs/([^/]+)/retry$", path)
        if m_retry:
            orig = self.jobs.get(m_retry.group(1))
            if not orig:
                return FakeResp(404, {"ok": False, "error": "Job not found"})
            if orig["state"] == "VERIFIED":
                return FakeResp(409, {"ok": False, "error": "Cannot retry VERIFIED job"})
            if orig["state"] not in ("FAILED_PERMANENT", "FAILED_RETRYABLE"):
                return FakeResp(200, {"ok": True, "resumed": True, "duplicate_retry_prevented": True, "job": dict(orig)})
            st, payload = self._create_explicit_retry(orig, jb or {})
            return FakeResp(st, payload)

        m_state = re.match(r"^/api/jobs/([^/]+)/state$", path)
        if m_state:
            jid = m_state.group(1)
            j = self.jobs.get(jid)
            if not j:
                return FakeResp(404, {"ok": False, "error": "Job not found"})
            next_st = str(jb.get("state", "")).upper()
            if next_st == "VERIFIED":
                return FakeResp(400, {"ok": False, "error": "Use /verify"})
            from_enum = sr.BackupState(j["state"])
            to_enum = sr.BackupState(next_st)
            if not sr.is_valid_transition(from_enum, to_enum):
                return FakeResp(409, {
                    "ok": False,
                    "error": f"Invalid backup state transition: {j['state']} -> {next_st}",
                    "current_state": j["state"],
                    "requested_state": next_st,
                })
            prev_st = j["state"]
            j["state"] = next_st
            j["updated_at"] = int(time.time() * 1000)
            for k in ("file_size", "expected_chunks", "duration", "sha256"):
                if jb.get(k):
                    j[k] = jb[k]
            if next_st in ("FAILED_RETRYABLE", "FAILED_PERMANENT"):
                j["failure_stage"] = jb.get("failure_stage")
                j["failure_category"] = jb.get("failure_category")
                j["failure_detail"] = jb.get("failure_detail")
            return FakeResp(200, {"ok": True, "job_id": jid, "prev_state": prev_st, "state": next_st})

        m_ck = re.match(r"^/api/jobs/([^/]+)/chunk$", path)
        if m_ck:
            jid = m_ck.group(1)
            idx = int(jb["chunk_index"])
            self.checkpoints.setdefault(jid, {})[idx] = {
                "chunk_index": idx,
                "byte_start": jb["byte_start"],
                "byte_end": jb["byte_end"],
                "expected_size": jb["expected_size"],
                "chunk_sha256": jb.get("chunk_sha256"),
                "bot_file_id": jb["bot_file_id"],
                "msg_id": jb.get("msg_id"),
                "status": "UPLOADED",
            }
            if self.jobs[jid]["state"] in ("QUEUED", "RETRY_QUEUED", "DOWNLOADING", "DOWNLOAD_VERIFIED", "UPLOADING_CHUNKS"):
                self.jobs[jid]["state"] = "CHUNKS_PARTIALLY_UPLOADED"
            return FakeResp(200, {"ok": True, "chunk_index": idx})

        if path == "/api/register":
            bid = jb["id"]
            chks = jb.get("chunks") or []
            self.videos[bid] = {
                "id": bid, "title": jb["title"], "file_size": int(jb["file_size"]),
                "total_chunks": len(chks), "ext_key": jb.get("ext_key"), "status": "REGISTERED",
            }
            self.chunks[bid] = list(chks)
            if jb.get("job_id") in self.jobs:
                self.jobs[jb["job_id"]]["state"] = "D1_REGISTERED"
            return FakeResp(200, {"ok": True, "id": bid, "status": "REGISTERED"})

        m_ver = re.match(r"^/api/jobs/([^/]+)/verify$", path)
        if m_ver:
            jid = m_ver.group(1)
            bid = jb["backup_id"]
            self.videos[bid]["status"] = "VERIFIED"
            self.jobs[jid]["state"] = "VERIFIED"
            return FakeResp(200, {"ok": True, "verified": True, "backup_id": bid})

        m_vid = re.match(r"^/v/([^/]+)\.mp4$", path)
        if m_vid:
            bid = m_vid.group(1)
            v = self.videos[bid]
            chks = self.chunks[bid]
            if qs.get("probe") == ["1"]:
                return FakeResp(200, {
                    "ok": True, "videoId": bid, "fileSize": v["file_size"],
                    "sumChunkSizes": sum(c["chunk_size"] for c in chks),
                    "sizeMatchesChunks": True, "totalChunks": len(chks),
                    "contiguousChunks": True, "headValid": True, "tailCheckOk": True, "midCheckOk": True,
                })
            full_b = b"".join(self.tg_files[c["bot_file_id"]] for c in sorted(chks, key=lambda x: x["chunk_index"]))
            m = re.match(r"bytes=(\d+)-(\d*)", headers.get("Range", ""))
            s, e = (int(m.group(1)), int(m.group(2)) if m.group(2) else len(full_b) - 1) if m else (0, len(full_b) - 1)
            return FakeResp(206 if m else 200, full_b[s : e + 1])

        return FakeResp(404, {"ok": False, "error": f"Unhandled mock route: {method} {url}"})


class TestJobRecoveryStateMachine(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="sage_sm_test_")

        async def _fast_sleep(sec, *args, **kwargs):
            return None

        self._sleep_patcher = umock.patch("asyncio.sleep", side_effect=_fast_sleep)
        self._sleep_patcher.start()
        self.fake_probe = lambda p: {
            "streams": [{"codec_type": "video", "width": 1280, "height": 720, "codec_name": "h264"}],
            "format": {"duration": "60.0"},
        }

    def tearDown(self):
        self._sleep_patcher.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _seed_permanent_failed_job(self, mock: MockD1StateMachineBackend, *, raw: bytes | None = None, with_checkpoints: bool = False):
        jid = "job_ada70e7be0e8393d"
        bid = "sg_perm01"
        sha = hashlib.sha256(raw).hexdigest() if raw else None
        mock.jobs[jid] = {
            "job_id": jid,
            "parent_job_id": None,
            "backup_id": bid,
            "ext_key": "batch1:lec1",
            "idempotency_key": "batch1:lec1:chunks_only",
            "title": "Electrostatics L1",
            "mode": "chunks_only",
            "state": "FAILED_PERMANENT",
            "file_size": len(raw) if raw else 0,
            "expected_chunks": 3 if raw else 0,
            "sha256": sha,
            "failure_stage": "hls_variant",
            "failure_category": "MISSING_AUTH_KEY",
            "failure_detail": "HTTP 403 MissingKey: Missing Key-Pair-Id query parameter or cookie value",
            "retry_count": 0,
            "updated_at": int(time.time() * 1000) - 60000,
        }
        mock.checkpoints[jid] = {}
        if with_checkpoints and raw:
            # Pre-seed 2 verified uploaded chunks (chunks 0 and 1 of 3)
            for idx in (0, 1):
                part = raw[idx * 4096 : (idx + 1) * 4096]
                fid = f"existing_tg_fid_{idx}"
                mock.tg_files[fid] = part
                mock.checkpoints[jid][idx] = {
                    "chunk_index": idx,
                    "byte_start": idx * 4096,
                    "byte_end": (idx + 1) * 4096 - 1,
                    "expected_size": len(part),
                    "chunk_sha256": hashlib.sha256(part).hexdigest(),
                    "bot_file_id": fid,
                    "msg_id": 100 + idx,
                    "status": "UPLOADED",
                }
        return jid

    # 1. FAILED_PERMANENT job is excluded from automatic resume (NO ValueError crash!)
    def test_01_failed_permanent_excluded_from_automatic_resume(self):
        mock = MockD1StateMachineBackend()
        orig_jid = self._seed_permanent_failed_job(mock)

        cfg = {
            "source_url": "https://cdn.example/lec1.mp4",
            "title": "Electrostatics L1",
            "mode": "chunks_only",
            "batch_id": "batch1",
            "video_id": "lec1",
            "bot_token": "111:bot",
            "chunk_channel": "-1001",
            "sage_url": "https://sage.test",
            "sage_key": "k",
        }
        res = asyncio.run(smu.run_upload_job(cfg, http=mock, probe_fn=self.fake_probe, skip_direct_remux=True))
        self.assertEqual(res["status"], "skipped_permanent_failure")
        self.assertEqual(res["state"], "FAILED_PERMANENT")
        self.assertFalse(res["resumed"])
        self.assertTrue(res["skipped_terminal"])
        self.assertEqual(res["job_id"], orig_jid)
        self.assertEqual(res["failure_category"], "MISSING_AUTH_KEY")
        # Original job unchanged
        self.assertEqual(mock.jobs[orig_jid]["state"], "FAILED_PERMANENT")

    # 2, 3, 4. Explicit retry creates fresh job ID, preserves original failure history, and new job enters DOWNLOADING -> VERIFIED
    def test_02_03_04_explicit_retry_new_job_preserves_history_and_completes(self):
        mock = MockD1StateMachineBackend()
        raw = make_fake_mp4(12 * 1024)
        orig_jid = self._seed_permanent_failed_job(mock, raw=None, with_checkpoints=False)
        orig_snapshot = dict(mock.jobs[orig_jid])

        mock.add_handler(lambda m, u, h, jb, fd: FakeResp(200, raw, headers={"Content-Length": str(len(raw))}) if "cdn.example/lec1.mp4" in u else None)

        cfg = {
            "source_url": "https://cdn.example/lec1.mp4",
            "title": "Electrostatics L1",
            "mode": "chunks_only",
            "batch_id": "batch1",
            "video_id": "lec1",
            "bot_token": "111:bot",
            "chunk_channel": "-1001",
            "sage_url": "https://sage.test",
            "sage_key": "k",
            "chunk_size": 4096,
            "explicit_retry": True,
        }
        res = asyncio.run(smu.run_upload_job(cfg, http=mock, probe_fn=self.fake_probe, skip_direct_remux=True))

        # New job ID created & linked to original failed job
        new_jid = res["job_id"]
        self.assertNotEqual(new_jid, orig_jid)
        self.assertEqual(mock.jobs[new_jid]["parent_job_id"], orig_jid)
        self.assertEqual(res["state"], "VERIFIED")
        self.assertEqual(mock.jobs[new_jid]["state"], "VERIFIED")
        self.assertIsNone(mock.jobs[new_jid]["failure_detail"])

        # Original FAILED_PERMANENT job & its diagnostics remain 100% untouched!
        self.assertEqual(mock.jobs[orig_jid]["state"], "FAILED_PERMANENT")
        self.assertEqual(mock.jobs[orig_jid]["failure_stage"], orig_snapshot["failure_stage"])
        self.assertEqual(mock.jobs[orig_jid]["failure_category"], orig_snapshot["failure_category"])
        self.assertEqual(mock.jobs[orig_jid]["failure_detail"], orig_snapshot["failure_detail"])

    # 5. Interrupted DOWNLOADING job resumes cleanly without invalid state transition
    def test_05_interrupted_downloading_job_resumes_correctly(self):
        mock = MockD1StateMachineBackend()
        raw = make_fake_mp4(8 * 1024)
        mock.jobs["job_interrupted_dl"] = {
            "job_id": "job_interrupted_dl",
            "parent_job_id": None,
            "backup_id": "sg_dl01",
            "ext_key": "batch5:lec5",
            "idempotency_key": "batch5:lec5:chunks_only",
            "title": "Interrupted Download Lec",
            "mode": "chunks_only",
            "state": "DOWNLOADING",
            "file_size": 0,
            "expected_chunks": 0,
            "sha256": None,
            "failure_stage": None,
            "failure_category": None,
            "failure_detail": None,
            "retry_count": 0,
            "updated_at": int(time.time() * 1000) - 30000,
        }
        mock.checkpoints["job_interrupted_dl"] = {}
        mock.add_handler(lambda m, u, h, jb, fd: FakeResp(200, raw, headers={"Content-Length": str(len(raw))}) if "cdn.example/lec5.mp4" in u else None)

        cfg = {
            "source_url": "https://cdn.example/lec5.mp4",
            "title": "Interrupted Download Lec",
            "mode": "chunks_only",
            "batch_id": "batch5",
            "video_id": "lec5",
            "bot_token": "111:bot",
            "chunk_channel": "-1001",
            "sage_url": "https://sage.test",
            "sage_key": "k",
            "chunk_size": 4096,
        }
        res = asyncio.run(smu.run_upload_job(cfg, http=mock, probe_fn=self.fake_probe, skip_direct_remux=True))
        self.assertEqual(res["job_id"], "job_interrupted_dl")
        self.assertEqual(res["state"], "VERIFIED")
        self.assertEqual(mock.jobs["job_interrupted_dl"]["state"], "VERIFIED")

    # 6. Duplicate retry does NOT create duplicate active jobs
    def test_06_duplicate_retry_does_not_create_duplicate_active_jobs(self):
        mock = MockD1StateMachineBackend()
        orig_jid = self._seed_permanent_failed_job(mock)

        t1 = sr.BackupJobTracker(mock, "https://sage.test", "k")
        t2 = sr.BackupJobTracker(mock, "https://sage.test", "k")

        r1 = asyncio.run(t1.retry_failed_job(orig_jid))
        r2 = asyncio.run(t2.retry_failed_job(orig_jid))

        self.assertTrue(r1["retried"])
        self.assertEqual(t1.state, sr.BackupState.RETRY_QUEUED)
        self.assertTrue(r2.get("duplicate_retry_prevented"))
        self.assertEqual(t1.job_id, t2.job_id)

        active_jobs = [j for j in mock.jobs.values() if j["state"] not in ("VERIFIED", "FAILED_PERMANENT")]
        self.assertEqual(len(active_jobs), 1)

    # 7 & 9. Invalid transitions rejected consistently in BOTH Python and D1, keeping Python & D1 state consistent
    def test_07_09_invalid_transitions_rejected_and_states_stay_consistent(self):
        mock = MockD1StateMachineBackend()
        orig_jid = self._seed_permanent_failed_job(mock)

        tracker = sr.BackupJobTracker(mock, "https://sage.test", "k")
        asyncio.run(tracker.init_or_resume(title="T", mode="chunks_only", ext_key="batch1:lec1", job_id=orig_jid))
        self.assertEqual(tracker.state, sr.BackupState.FAILED_PERMANENT)

        # Python rejects FAILED_PERMANENT -> DOWNLOADING
        with self.assertRaises(ValueError):
            asyncio.run(tracker.transition(sr.BackupState.DOWNLOADING))
        self.assertEqual(tracker.state, sr.BackupState.FAILED_PERMANENT)
        self.assertEqual(mock.jobs[orig_jid]["state"], "FAILED_PERMANENT")

        # Direct D1 API call also rejects FAILED_PERMANENT -> DOWNLOADING with 409!
        async def direct_bad_d1_call():
            async with mock.post(f"https://sage.test/api/jobs/{orig_jid}/state", json={"state": "DOWNLOADING"}) as r:
                return r.status, await r.json()

        status_code, body = asyncio.run(direct_bad_d1_call())
        self.assertEqual(status_code, 409)
        self.assertIn("Invalid backup state transition", body["error"])
        self.assertEqual(mock.jobs[orig_jid]["state"], "FAILED_PERMANENT")

        # Invalid jump QUEUED -> D1_REGISTERED also rejected consistently
        t_new = sr.BackupJobTracker(mock, "https://sage.test", "k")
        asyncio.run(t_new.init_or_resume(title="Fresh", mode="chunks_only", ext_key="b9:v9"))
        with self.assertRaises(ValueError):
            asyncio.run(t_new.transition(sr.BackupState.D1_REGISTERED))
        self.assertEqual(t_new.state, sr.BackupState.QUEUED)
        self.assertEqual(mock.jobs[t_new.job_id]["state"], "QUEUED")

    # 8. Explicit retry reuses existing verified checkpoints without re-uploading completed chunks!
    def test_08_explicit_retry_reuses_verified_checkpoints(self):
        mock = MockD1StateMachineBackend()
        raw = make_fake_mp4(12 * 1024)  # 3 x 4 KB chunks
        orig_jid = self._seed_permanent_failed_job(mock, raw=raw, with_checkpoints=True)
        mock.add_handler(lambda m, u, h, jb, fd: FakeResp(200, raw, headers={"Content-Length": str(len(raw))}) if "cdn.example/lec1.mp4" in u else None)

        cfg = {
            "source_url": "https://cdn.example/lec1.mp4",
            "title": "Electrostatics L1",
            "mode": "chunks_only",
            "batch_id": "batch1",
            "video_id": "lec1",
            "bot_token": "111:bot",
            "chunk_channel": "-1001",
            "sage_url": "https://sage.test",
            "sage_key": "k",
            "chunk_size": 4096,
            "explicit_retry": True,
        }
        res = asyncio.run(smu.run_upload_job(cfg, http=mock, probe_fn=self.fake_probe, skip_direct_remux=True))

        # Chunks 0 and 1 were copied & verified against SHA-256 -> ONLY chunk 2 uploaded to Telegram!
        self.assertEqual(mock.tg_upload_calls, [2])
        self.assertEqual(res["state"], "VERIFIED")
        self.assertEqual(res["report"]["chunks"], "3/3 (reused=2)")
        self.assertIn("`3/3` (reused `2`)", res["report_md"])
        self.assertNotEqual(res["job_id"], orig_jid)
        self.assertEqual(mock.jobs[orig_jid]["state"], "FAILED_PERMANENT")

        # Also verify mid-upload failure report preserves reused=2 (never drops back to 0/3 reused 0)
        # and verify extract_form_fields handles aiohttp.FormData-style _fields tuples without .get()
        class _FormDataLike:
            def __init__(self):
                self._fields = [
                    ({"name": "chat_id"}, {}, "-1001"),
                    ({"name": "caption"}, {}, "SAGE|sg_x|2|3|4096"),
                    ({"name": "document", "filename": "sg_x_part_0002.bin"}, {"Content-Type": "application/octet-stream"}, b"ABCD"),
                ]

        parsed_fd = extract_form_fields(_FormDataLike())
        self.assertEqual(parsed_fd["caption"], "SAGE|sg_x|2|3|4096")
        self.assertEqual(parsed_fd["document"], b"ABCD")
        self.assertEqual(parsed_fd["filename"], "sg_x_part_0002.bin")

        mock_fail = MockD1StateMachineBackend()
        self._seed_permanent_failed_job(mock_fail, raw=raw, with_checkpoints=True)
        mock_fail.add_handler(lambda m, u, h, jb, fd: FakeResp(200, raw, headers={"Content-Length": str(len(raw))}) if "cdn.example/lec1.mp4" in u else None)
        mock_fail.add_handler(lambda m, u, h, jb, fd: FakeResp(503, {"ok": False, "description": "Telegram 503"}) if "/sendDocument" in u else None)
        captured_logs: list[str] = []
        with umock.patch.object(smu, "log", side_effect=lambda msg: captured_logs.append(str(msg))):
            with self.assertRaises(sr.PipelineError):
                asyncio.run(smu.run_upload_job(cfg, http=mock_fail, probe_fn=self.fake_probe, skip_direct_remux=True))
        joined_logs = "\n".join(captured_logs)
        self.assertIn("reusing 2 verified checkpoints", joined_logs)
        self.assertIn("`2/3` (reused `2`)", joined_logs)


if __name__ == "__main__":
    unittest.main(verbosity=2)
