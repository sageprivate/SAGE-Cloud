#!/usr/bin/env python3
"""
S.A.G.E Cloud — Fast Automated Reliability & Disaster Recovery Test Suite.
Runs with Python stdlib unittest + mocked HTTP/D1/Telegram responses (zero live credentials required).
Patches asyncio.sleep to record backoff/FloodWait delays without burning wall-clock time.
Covers all 15 mandatory scenarios + subjectId=ABC removal, secret redaction, and MP4 duration validation.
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


def make_fake_mp4_bytes(size: int = 24 * 1024) -> bytes:
    header = b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isomiso2"
    body = bytearray()
    seed = 0
    while len(body) < max(0, size - len(header)):
        chunk = hashlib.sha256(f"block_{seed}".encode()).digest()
        body.extend(chunk)
        seed += 1
    return header + bytes(body[: max(0, size - len(header))])


class FakeContent:
    def __init__(self, data: bytes, fail_after_bytes: int | None = None):
        self._data = data
        self._fail_after = fail_after_bytes

    async def iter_chunked(self, n: int):
        sent = 0
        for off in range(0, len(self._data), n):
            part = self._data[off : off + n]
            if self._fail_after is not None and sent + len(part) > self._fail_after:
                rem = max(0, self._fail_after - sent)
                if rem > 0:
                    yield part[:rem]
                raise ConnectionResetError("Simulated mid-stream connection reset")
            sent += len(part)
            yield part

    async def read(self, n: int = -1) -> bytes:
        return self._data if n < 0 else self._data[:n]


class FakeResponse:
    def __init__(self, status: int = 200, body: bytes | str | dict = b"", headers: dict | None = None, fail_after_bytes: int | None = None):
        self.status = status
        self.headers = dict(headers or {})
        if isinstance(body, dict):
            self._bytes = json.dumps(body).encode("utf-8")
            self.headers.setdefault("Content-Type", "application/json")
        elif isinstance(body, str):
            self._bytes = body.encode("utf-8")
        else:
            self._bytes = bytes(body)
        self.content = FakeContent(self._bytes, fail_after_bytes=fail_after_bytes)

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


class MockSageCloudBackend:
    """In-memory simulation of S.A.G.E Cloud D1 APIs, Locks, Checkpoints, Telegram Bot API & /v/[id].mp4."""

    def __init__(self):
        self.locks: dict[str, dict] = {}
        self.jobs: dict[str, dict] = {}
        self.checkpoints: dict[str, dict[int, dict]] = {}
        self.videos: dict[str, dict] = {}
        self.chunks: dict[str, list[dict]] = {}
        self.tg_files: dict[str, bytes] = {}
        self.tg_missing_file_ids: set[str] = set()
        self.tg_floodwait_remaining: int = 0
        self.fail_tg_on_chunk: dict[int, int] = {}
        self.fail_d1_register: bool = False
        self.fail_probe: bool = False
        self.corrupt_chunk_size_on_probe: bool = False
        self.tg_upload_calls: list[int] = []
        self.msm_synced_payloads: list[dict] = []
        self.route_handlers: list = []

    def add_handler(self, fn):
        self.route_handlers.append(fn)

    def _parse_range(self, hdr: str, total: int):
        m = re.match(r"bytes=(\d+)-(\d*)", hdr or "")
        if not m:
            return 0, total - 1
        s = int(m.group(1))
        e = int(m.group(2)) if m.group(2) else (total - 1)
        return s, min(e, total - 1)

    def get(self, url: str, headers=None, **kwargs):
        return self._dispatch("GET", url, headers=headers or {}, **kwargs)

    def head(self, url: str, headers=None, **kwargs):
        return self._dispatch("HEAD", url, headers=headers or {}, **kwargs)

    def post(self, url: str, headers=None, json=None, data=None, **kwargs):
        return self._dispatch("POST", url, headers=headers or {}, json_body=json, form_data=data, **kwargs)

    @staticmethod
    def _form_values(form_data):
        """Normalize aiohttp.FormData and simple dict payloads for mocked requests."""
        if isinstance(form_data, dict):
            return form_data
        values = {}
        fields = getattr(form_data, "_fields", None)
        if fields is not None:
            for type_options, _headers, value in fields:
                name = type_options.get("name")
                if name:
                    values[name] = value
        return values

    def _dispatch(self, method: str, url: str, headers: dict, json_body=None, form_data=None, **kwargs):
        form_values = self._form_values(form_data)
        for h in self.route_handlers:
            res = h(method, url, headers, json_body, form_data)
            if res is not None:
                return res

        parsed = urlparse(url)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if "api.telegram.org" in parsed.netloc and path.endswith("/sendDocument"):
            cap = str(form_values.get("caption", ""))
            parts = cap.split("|")
            c_idx = int(parts[2]) if len(parts) >= 3 else 0
            self.tg_upload_calls.append(c_idx)
            if self.tg_floodwait_remaining > 0:
                self.tg_floodwait_remaining -= 1
                return FakeResponse(429, {"ok": False, "error_code": 429, "parameters": {"retry_after": 4}})
            if self.fail_tg_on_chunk.get(c_idx, 0) > 0:
                self.fail_tg_on_chunk[c_idx] -= 1
                return FakeResponse(503, {"ok": False, "description": "Telegram transient failure"})
            fid = f"tg_fid_{c_idx}_{len(self.tg_files)}"
            self.tg_files[fid] = bytes(form_values.get("document", b""))
            return FakeResponse(200, {"ok": True, "result": {"message_id": 100 + c_idx, "document": {"file_id": fid}}})

        if path.endswith("/g/marya-save"):
            self.msm_synced_payloads.append(json_body or {})
            return FakeResponse(200, {"ok": True})

        if path == "/api/lock/acquire":
            now = int(time.time() * 1000)
            for k in list(self.locks.keys()):
                if self.locks[k]["expires_at"] <= now:
                    del self.locks[k]
            lk = json_body["lock_key"]
            owner = json_body["owner_id"]
            lease_ms = int(json_body.get("lease_ms") or 600000)
            if not json_body.get("force"):
                for v in self.videos.values():
                    if v.get("ext_key") == lk and v.get("status") == "VERIFIED" and v.get("total_chunks", 0) > 0:
                        return FakeResponse(200, {"ok": True, "acquired": False, "alreadyUploaded": True, "video": v, "urls": {"stream": f"https://sage.test/v/{v['id']}.mp4"}})
            cur = self.locks.get(lk)
            if cur and cur["expires_at"] > now and cur["owner_id"] != owner and not (json_body.get("claim_dispatch") and cur["actor"] == "dispatched"):
                return FakeResponse(200, {"ok": True, "acquired": False, "inProgress": True, "lock": cur})
            self.locks[lk] = {
                "lock_key": lk, "owner_id": owner, "actor": "running",
                "heartbeat_at": now, "expires_at": now + lease_ms,
            }
            return FakeResponse(200, {"ok": True, "acquired": True, "owner_id": owner, "expires_at": now + lease_ms})

        if path == "/api/lock/renew":
            now = int(time.time() * 1000)
            lk = json_body["lock_key"]
            owner = json_body["owner_id"]
            cur = self.locks.get(lk)
            if not cur or cur["owner_id"] != owner or cur["expires_at"] <= now:
                return FakeResponse(409, {"ok": False, "renewed": False, "error": "Lease lost"})
            cur["expires_at"] = now + int(json_body.get("lease_ms") or 600000)
            cur["heartbeat_at"] = now
            return FakeResponse(200, {"ok": True, "renewed": True, "expires_at": cur["expires_at"]})

        if path == "/api/lock/release":
            lk = json_body["lock_key"]
            owner = json_body.get("owner_id")
            cur = self.locks.get(lk)
            if cur and cur["owner_id"] == owner:
                del self.locks[lk]
                return FakeResponse(200, {"ok": True, "released": True})
            return FakeResponse(200, {"ok": True, "released": False})

        if path == "/api/jobs/init":
            req_jid = json_body.get("job_id") or ""
            ek = json_body.get("ext_key") or ""
            found = self.jobs.get(req_jid) if req_jid else None
            if not found and ek and not json_body.get("force_new"):
                for j in self.jobs.values():
                    if j.get("ext_key") == ek and j.get("state") not in ("VERIFIED", "FAILED_PERMANENT"):
                        found = j
                        break
            if found:
                cks = list(self.checkpoints.get(found["job_id"], {}).values())
                return FakeResponse(200, {"ok": True, "resumed": True, "job": found, "chunks": cks})
            jid = req_jid or f"job_{len(self.jobs) + 1}"
            bid = f"sg_{len(self.jobs) + 1:06x}"
            job = {
                "job_id": jid, "backup_id": bid, "ext_key": ek,
                "title": json_body.get("title", "Test"), "mode": json_body.get("mode", "chunks_only"),
                "state": "QUEUED", "sha256": None, "file_size": 0,
            }
            self.jobs[jid] = job
            self.checkpoints[jid] = {}
            return FakeResponse(200, {"ok": True, "resumed": False, "job": job, "chunks": []})

        m_st = re.match(r"^/api/jobs/([^/]+)/state$", path)
        if m_st:
            jid = m_st.group(1)
            j = self.jobs[jid]
            j["state"] = json_body["state"]
            for k in ("sha256", "file_size", "expected_chunks", "duration", "failure_stage", "failure_category", "failure_detail"):
                if json_body.get(k) is not None:
                    j[k] = json_body[k]
            return FakeResponse(200, {"ok": True, "job_id": jid, "state": j["state"]})

        m_ck = re.match(r"^/api/jobs/([^/]+)/chunk$", path)
        if m_ck:
            jid = m_ck.group(1)
            idx = int(json_body["chunk_index"])
            self.checkpoints.setdefault(jid, {})[idx] = {
                "chunk_index": idx,
                "byte_start": json_body["byte_start"],
                "byte_end": json_body["byte_end"],
                "expected_size": json_body["expected_size"],
                "bot_file_id": json_body["bot_file_id"],
                "msg_id": json_body.get("msg_id"),
                "chunk_sha256": json_body.get("chunk_sha256"),
                "status": "UPLOADED",
            }
            self.jobs[jid]["state"] = "CHUNKS_PARTIALLY_UPLOADED"
            return FakeResponse(200, {"ok": True, "chunk_index": idx})

        m_ver = re.match(r"^/api/jobs/([^/]+)/verify$", path)
        if m_ver:
            jid = m_ver.group(1)
            bid = json_body["backup_id"]
            v = self.videos.get(bid)
            chks = self.chunks.get(bid, [])
            ok_m, err_m = sr.validate_chunk_manifest(chks, v["file_size"]) if v else (False, "missing video")
            pr = json_body.get("probe") or {}
            if not ok_m or not pr.get("ok") or not pr.get("sizeMatchesChunks"):
                return FakeResponse(422, {"ok": False, "verified": False, "error": err_m})
            v["status"] = "VERIFIED"
            self.jobs[jid]["state"] = "VERIFIED"
            return FakeResponse(200, {"ok": True, "verified": True, "backup_id": bid})

        if path == "/api/check-hash":
            return FakeResponse(200, {"ok": True, "exists": False, "video": None})

        if path == "/api/register":
            if self.fail_d1_register:
                return FakeResponse(500, {"ok": False, "error": "D1 write error"})
            bid = json_body["id"]
            chks = json_body.get("chunks") or []
            if chks:
                ok_m, err_m = sr.validate_chunk_manifest(chks, int(json_body["file_size"]))
                if not ok_m:
                    return FakeResponse(422, {"ok": False, "error": err_m})
            self.videos[bid] = {
                "id": bid, "title": json_body["title"], "file_size": int(json_body["file_size"]),
                "total_chunks": len(chks), "ext_key": json_body.get("ext_key"),
                "status": "REGISTERED", "job_id": json_body.get("job_id"),
            }
            self.chunks[bid] = list(chks)
            if json_body.get("job_id") in self.jobs:
                self.jobs[json_body["job_id"]]["state"] = "D1_REGISTERED"
            return FakeResponse(200, {"ok": True, "id": bid, "status": "REGISTERED"})

        m_vid = re.match(r"^/v/([^/]+)\.mp4$", path)
        if m_vid:
            bid = m_vid.group(1)
            v = self.videos.get(bid)
            chks = self.chunks.get(bid, [])
            if not v or not chks:
                return FakeResponse(404, "Video not found")
            if qs.get("probe") == ["1"]:
                if self.fail_probe:
                    return FakeResponse(502, {"ok": False, "error": "Probe failed: Telegram delivery unavailable"})
                for c in chks:
                    if c["bot_file_id"] in self.tg_missing_file_ids or c["bot_file_id"] not in self.tg_files:
                        return FakeResponse(502, {"ok": False, "error": f"Telegram getFile failed: missing file_path for {c['bot_file_id']}"})
                sum_sz = sum(c["chunk_size"] for c in chks)
                if self.corrupt_chunk_size_on_probe:
                    sum_sz -= 10
                ok_m, err_m = sr.validate_chunk_manifest(chks, v["file_size"])
                all_ok = ok_m and sum_sz == v["file_size"]
                return FakeResponse(200 if all_ok else 422, {
                    "ok": all_ok,
                    "videoId": bid,
                    "fileSize": v["file_size"],
                    "sumChunkSizes": sum_sz,
                    "sizeMatchesChunks": sum_sz == v["file_size"],
                    "totalChunks": len(chks),
                    "contiguousChunks": ok_m,
                    "headValid": True,
                    "tailCheckOk": True,
                    "midCheckOk": True,
                })
            full_bytes = b"".join(self.tg_files[c["bot_file_id"]] for c in sorted(chks, key=lambda x: x["chunk_index"]))
            s, e = self._parse_range(headers.get("Range", ""), len(full_bytes))
            sliced = full_bytes[s : e + 1]
            return FakeResponse(206 if headers.get("Range") else 200, sliced, headers={"Content-Length": str(len(sliced))})

        return FakeResponse(404, {"ok": False, "error": f"Unhandled mock route: {method} {url}"})


class TestSageReliabilitySuite(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="sage_test_")
        self.recorded_sleeps: list[float] = []

        async def _fast_sleep(sec, *args, **kwargs):
            self.recorded_sleeps.append(float(sec))

        self._sleep_patcher = umock.patch("asyncio.sleep", side_effect=_fast_sleep)
        self._sleep_patcher.start()

    def tearDown(self):
        self._sleep_patcher.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    # 1. Successful direct MP4 download
    def test_01_direct_mp4_download_success(self):
        mp4_bytes = make_fake_mp4_bytes(16 * 1024)
        mock = MockSageCloudBackend()

        def handler(method, url, headers, jb, fd):
            if "cdn.example/video.mp4" not in url:
                return None
            rng = headers.get("Range", "")
            s, e = mock._parse_range(rng, len(mp4_bytes))
            if rng:
                part = mp4_bytes[s : e + 1]
                return FakeResponse(206, part, headers={
                    "Content-Range": f"bytes {s}-{e}/{len(mp4_bytes)}",
                    "Content-Length": str(len(part)),
                    "Accept-Ranges": "bytes",
                })
            return FakeResponse(200, mp4_bytes, headers={"Content-Length": str(len(mp4_bytes)), "Accept-Ranges": "bytes"})

        mock.add_handler(handler)
        out_path, meta = asyncio.run(
            smu.download_direct_to_mp4(mock, "https://cdn.example/video.mp4", self.tmp, skip_remux=True, slice_size=4096)
        )
        self.assertEqual(os.path.getsize(out_path), len(mp4_bytes))
        self.assertEqual(open(out_path, "rb").read(), mp4_bytes)
        self.assertEqual(meta["source_type"], "direct")

    # 2. Direct download interrupted midway (recovers cleanly via Range resume)
    def test_02_direct_download_interrupted_midway_recovers(self):
        mp4_bytes = make_fake_mp4_bytes(12 * 1024)
        mock = MockSageCloudBackend()
        fail_once = {"hit": False}

        def handler(method, url, headers, jb, fd):
            if "cdn.example/interrupted.mp4" not in url:
                return None
            rng = headers.get("Range", "")
            s, e = mock._parse_range(rng, len(mp4_bytes))
            part = mp4_bytes[s : e + 1]
            if s == 4096 and not fail_once["hit"]:
                fail_once["hit"] = True
                return FakeResponse(206, part, headers={"Content-Range": f"bytes {s}-{e}/{len(mp4_bytes)}"}, fail_after_bytes=1024)
            return FakeResponse(206, part, headers={
                "Content-Range": f"bytes {s}-{e}/{len(mp4_bytes)}",
                "Content-Length": str(len(part)),
                "Accept-Ranges": "bytes",
            })

        mock.add_handler(handler)
        out_path, _ = asyncio.run(
            smu.download_direct_to_mp4(mock, "https://cdn.example/interrupted.mp4", self.tmp, skip_remux=True, slice_size=4096)
        )
        self.assertTrue(fail_once["hit"])
        self.assertEqual(open(out_path, "rb").read(), mp4_bytes)

    # 3. HLS segment returning a temporary 5xx (retries & completes 100%)
    def test_03_hls_segment_temporary_5xx_recovers(self):
        mock = MockSageCloudBackend()
        seg0 = make_fake_mp4_bytes(2048)
        seg1 = b"\x00" * 64 + b"SEG1_DATA" * 200
        m3u8 = "#EXTM3U\n#EXT-X-VERSION:3\n#EXTINF:10.0,\nseg0.ts\n#EXTINF:10.0,\nseg1.ts\n#EXT-X-ENDLIST\n"
        seg1_attempts = {"n": 0}

        def handler(method, url, headers, jb, fd):
            if url.endswith("index.m3u8"):
                return FakeResponse(200, m3u8, headers={"Content-Length": str(len(m3u8))})
            if url.endswith("seg0.ts"):
                return FakeResponse(200, seg0, headers={"Content-Length": str(len(seg0))})
            if url.endswith("seg1.ts"):
                seg1_attempts["n"] += 1
                if seg1_attempts["n"] == 1:
                    return FakeResponse(503, "Upstream temporarily overloaded")
                return FakeResponse(200, seg1, headers={"Content-Length": str(len(seg1))})
            return None

        mock.add_handler(handler)
        out_path, _, dl_meta = asyncio.run(
            smu.download_hls_to_mp4(mock, "https://cdn.example/hls/index.m3u8", "480p", self.tmp, skip_remux=True)
        )
        self.assertEqual(seg1_attempts["n"], 2)
        self.assertEqual(dl_meta["segments_ok"], 2)
        self.assertEqual(dl_meta["segments_total"], 2)
        self.assertEqual(open(out_path, "rb").read(), seg0 + seg1)

    # 4. HLS URL expiration (refreshes via authorized /g/relay-fetch?nocach256": None, "file_size": 0,
            }
            self.jobs[jid] = job
            self.checkpoints[jid] = {}
            return FakeResponse(200, {"ok": True, "resumed": False, "job": job, "chunks": []})

        m_st = re.match(r"^/api/jobs/([^/]+)/state$", path)
        if m_st:
            jid = m_st.group(1)
            j = self.jobs[jid]
            j["state"] = json_body["state"]
            for k in ("sha256", "file_size", "expected_chunks", "duration", "failure_stage", "failure_category", "failure_detail"):
                if json_body.get(k) is not None:
                    j[k] = json_body[k]
            return FakeResponse(200, {"ok": True, "job_id": jid, "state": j["state"]})

        m_ck = re.match(r"^/api/jobs/([^/]+)/chunk$", path)
        if m_ck:
            jid = m_ck.group(1)
            idx = int(json_body["chunk_index"])
            self.checkpoints.setdefault(jid, {})[idx] = {
                "chunk_index": idx,
                "byte_start": json_body["byte_start"],
                "byte_end": json_body["byte_end"],
                "expected_size": json_body["expected_size"],
                "bot_file_id": json_body["bot_file_id"],
                "msg_id": json_body.get("msg_id"),
                "chunk_sha256": json_body.get("chunk_sha256"),
                "status": "UPLOADED",
            }
            self.jobs[jid]["state"] = "CHUNKS_PARTIALLY_UPLOADED"
            return FakeResponse(200, {"ok": True, "chunk_index": idx})

        m_ver = re.match(r"^/api/jobs/([^/]+)/verify$", path)
        if m_ver:
            jid = m_ver.group(1)
            bid = json_body["backup_id"]
            v = self.videos.get(bid)
            chks = self.chunks.get(bid, [])
            ok_m, err_m = sr.validate_chunk_manifest(chks, v["file_size"]) if v else (False, "missing video")
            pr = json_body.get("probe") or {}
            if not ok_m or not pr.get("ok") or not pr.get("sizeMatchesChunks"):
                return FakeResponse(422, {"ok": False, "verified": False, "error": err_m})
            v["status"] = "VERIFIED"
            self.jobs[jid]["state"] = "VERIFIED"
            return FakeResponse(200, {"ok": True, "verified": True, "backup_id": bid})

        if path == "/api/check-hash":
            return FakeResponse(200, {"ok": True, "exists": False, "video": None})

        if path == "/api/register":
            if self.fail_d1_register:
                return FakeResponse(500, {"ok": False, "error": "D1 write error"})
            bid = json_body["id"]
            chks = json_body.get("chunks") or []
            if chks:
                ok_m, err_m = sr.validate_chunk_manifest(chks, int(json_body["file_size"]))
                if not ok_m:
                    return FakeResponse(422, {"ok": False, "error": err_m})
            self.videos[bid] = {
                "id": bid, "title": json_body["title"], "file_size": int(json_body["file_size"]),
                "total_chunks": len(chks), "ext_key": json_body.get("ext_key"),
                "status": "REGISTERED", "job_id": json_body.get("job_id"),
            }
            self.chunks[bid] = list(chks)
            if json_body.get("job_id") in self.jobs:
                self.jobs[json_body["job_id"]]["state"] = "D1_REGISTERED"
            return FakeResponse(200, {"ok": True, "id": bid, "status": "REGISTERED"})

        m_vid = re.match(r"^/v/([^/]+)\.mp4$", path)
        if m_vid:
            bid = m_vid.group(1)
            v = self.videos.get(bid)
            chks = self.chunks.get(bid, [])
            if not v or not chks:
                return FakeResponse(404, "Video not found")
            if qs.get("probe") == ["1"]:
                if self.fail_probe:
                    return FakeResponse(502, {"ok": False, "error": "Probe failed: Telegram delivery unavailable"})
                for c in chks:
                    if c["bot_file_id"] in self.tg_missing_file_ids or c["bot_file_id"] not in self.tg_files:
                        return FakeResponse(502, {"ok": False, "error": f"Telegram getFile failed: missing file_path for {c['bot_file_id']}"})
                sum_sz = sum(c["chunk_size"] for c in chks)
                if self.corrupt_chunk_size_on_probe:
                    sum_sz -= 10
                ok_m, err_m = sr.validate_chunk_manifest(chks, v["file_size"])
                all_ok = ok_m and sum_sz == v["file_size"]
                return FakeResponse(200 if all_ok else 422, {
                    "ok": all_ok,
                    "videoId": bid,
                    "fileSize": v["file_size"],
                    "sumChunkSizes": sum_sz,
                    "sizeMatchesChunks": sum_sz == v["file_size"],
                    "totalChunks": len(chks),
                    "contiguousChunks": ok_m,
                    "headValid": True,
                    "tailCheckOk": True,
                    "midCheckOk": True,
                })
            full_bytes = b"".join(self.tg_files[c["bot_file_id"]] for c in sorted(chks, key=lambda x: x["chunk_index"]))
            s, e = self._parse_range(headers.get("Range", ""), len(full_bytes))
            sliced = full_bytes[s : e + 1]
            return FakeResponse(206 if headers.get("Range") else 200, sliced, headers={"Content-Length": str(len(sliced))})

        return FakeResponse(404, {"ok": False, "error": f"Unhandled mock route: {method} {url}"})


class TestSageReliabilitySuite(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="sage_test_")
        self.recorded_sleeps: list[float] = []

        async def _fast_sleep(sec, *args, **kwargs):
            self.recorded_sleeps.append(float(sec))

        self._sleep_patcher = umock.patch("asyncio.sleep", side_effect=_fast_sleep)
        self._sleep_patcher.start()

    def tearDown(self):
        self._sleep_patcher.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    # 1. Successful direct MP4 download
    def test_01_direct_mp4_download_success(self):
        mp4_bytes = make_fake_mp4_bytes(16 * 1024)
        mock = MockSageCloudBackend()

        def handler(method, url, headers, jb, fd):
            if "cdn.example/video.mp4" not in url:
                return None
            rng = headers.get("Range", "")
            s, e = mock._parse_range(rng, len(mp4_bytes))
            if rng:
                part = mp4_bytes[s : e + 1]
                return FakeResponse(206, part, headers={
                    "Content-Range": f"bytes {s}-{e}/{len(mp4_bytes)}",
                    "Content-Length": str(len(part)),
                    "Accept-Ranges": "bytes",
                })
            return FakeResponse(200, mp4_bytes, headers={"Content-Length": str(len(mp4_bytes)), "Accept-Ranges": "bytes"})

        mock.add_handler(handler)
        out_path, meta = asyncio.run(
            smu.download_direct_to_mp4(mock, "https://cdn.example/video.mp4", self.tmp, skip_remux=True, slice_size=4096)
        )
        self.assertEqual(os.path.getsize(out_path), len(mp4_bytes))
        self.assertEqual(open(out_path, "rb").read(), mp4_bytes)
        self.assertEqual(meta["source_type"], "direct")

    # 2. Direct download interrupted midway (recovers cleanly via Range resume)
    def test_02_direct_download_interrupted_midway_recovers(self):
        mp4_bytes = make_fake_mp4_bytes(12 * 1024)
        mock = MockSageCloudBackend()
        fail_once = {"hit": False}

        def handler(method, url, headers, jb, fd):
            if "cdn.example/interrupted.mp4" not in url:
                return None
            rng = headers.get("Range", "")
            s, e = mock._parse_range(rng, len(mp4_bytes))
            part = mp4_bytes[s : e + 1]
            if s == 4096 and not fail_once["hit"]:
                fail_once["hit"] = True
                return FakeResponse(206, part, headers={"Content-Range": f"bytes {s}-{e}/{len(mp4_bytes)}"}, fail_after_bytes=1024)
            return FakeResponse(206, part, headers={
                "Content-Range": f"bytes {s}-{e}/{len(mp4_bytes)}",
                "Content-Length": str(len(part)),
                "Accept-Ranges": "bytes",
            })

        mock.add_handler(handler)
        out_path, _ = asyncio.run(
            smu.download_direct_to_mp4(mock, "https://cdn.example/interrupted.mp4", self.tmp, skip_remux=True, slice_size=4096)
        )
        self.assertTrue(fail_once["hit"])
        self.assertEqual(open(out_path, "rb").read(), mp4_bytes)

    # 3. HLS segment returning a temporary 5xx (retries & completes 100%)
    def test_03_hls_segment_temporary_5xx_recovers(self):
        mock = MockSageCloudBackend()
        seg0 = make_fake_mp4_bytes(2048)
        seg1 = b"\x00" * 64 + b"SEG1_DATA" * 200
        m3u8 = "#EXTM3U\n#EXT-X-VERSION:3\n#EXTINF:10.0,\nseg0.ts\n#EXTINF:10.0,\nseg1.ts\n#EXT-X-ENDLIST\n"
        seg1_attempts = {"n": 0}

        def handler(method, url, headers, jb, fd):
            if url.endswith("index.m3u8"):
                return FakeResponse(200, m3u8, headers={"Content-Length": str(len(m3u8))})
            if url.endswith("seg0.ts"):
                return FakeResponse(200, seg0, headers={"Content-Length": str(len(seg0))})
            if url.endswith("seg1.ts"):
                seg1_attempts["n"] += 1
                if seg1_attempts["n"] == 1:
                    return FakeResponse(503, "Upstream temporarily overloaded")
                return FakeResponse(200, seg1, headers={"Content-Length": str(len(seg1))})
            return None

        mock.add_handler(handler)
        out_path, _, dl_meta = asyncio.run(
            smu.download_hls_to_mp4(mock, "https://cdn.example/hls/index.m3u8", "480p", self.tmp, skip_remux=True)
        )
        self.assertEqual(seg1_attempts["n"], 2)
        self.assertEqual(dl_meta["segments_ok"], 2)
        self.assertEqual(dl_meta["segments_total"], 2)
        self.assertEqual(open(out_path, "rb").read(), seg0 + seg1)

    # 4. HLS URL expiration (refreshes via authorized /g/relay-fetch?nocache=1)
    def test_04_hls_url_expiration_refreshes_cleanly(self):
        mock = MockSageCloudBackend()
        seg0 = make_fake_mp4_bytes(2048)
        old_m3u8 = "#EXTM3U\n#EXTINF:10.0,\nhttps://d1.cloudfront.net/v1/seg0.ts?Expires=1000&Signature=old&Key-Pair-Id=K1\n#EXT-X-ENDLIST\n"
        fresh_exp = int(time.time()) + 3600
        new_m3u8 = f"#EXTM3U\n#EXTINF:10.0,\nhttps://d1.cloudfront.net/v1/seg0.ts?Expires={fresh_exp}&Signature=fresh&Key-Pair-Id=K1\n#EXT-X-ENDLIST\n"
        refreshed = {"called": False}

        def handler(method, url, headers, jb, fd):
            if "/g/relay-fetch" in url and "nocache=1" in url:
                refreshed["called"] = True
                return FakeResponse(200, new_m3u8, headers={"Content-Length": str(len(new_m3u8))})
            if url.startswith("https://d1.cloudfront.net/v1/master.m3u8"):
                return FakeResponse(200, old_m3u8, headers={"Content-Length": str(len(old_m3u8))})
            if "Signature=old" in url:
                return FakeResponse(403, "AccessDenied: Signature expired")
            if "Signature=fresh" in url:
                return FakeResponse(200, seg0, headers={"Content-Length": str(len(seg0))})
            return None

        mock.add_handler(handler)
        out_path, _, dl_meta = asyncio.run(
            smu.download_hls_to_mp4(
                mock,
                "https://d1.cloudfront.net/v1/master.m3u8",
                "480p",
                self.tmp,
                relay_key="relay_secret",
                msm_origin="https://msm.example",
                batch_id="batch123",
                video_id="vid456",
                skip_remux=True,
            )
        )
        self.assertTrue(refreshed["called"])
        self.assertEqual(dl_meta["segments_ok"], 1)
        self.assertEqual(open(out_path, "rb").read(), seg0)

    # 5. Missing mandatory HLS segment MUST abort (zero silent skipping!)
    def test_05_missing_mandatory_hls_segment_aborts_zero_skip(self):
        mock = MockSageCloudBackend()
        seg0 = make_fake_mp4_bytes(2048)
        m3u8 = "#EXTM3U\n#EXTINF:10.0,\nseg0.ts\n#EXTINF:10.0,\nseg1.ts\n#EXT-X-ENDLIST\n"

        def handler(method, url, headers, jb, fd):
            if url.endswith("index.m3u8"):
                return FakeResponse(200, m3u8, headers={"Content-Length": str(len(m3u8))})
            if url.endswith("seg0.ts"):
                return FakeResponse(200, seg0, headers={"Content-Length": str(len(seg0))})
            if url.endswith("seg1.ts"):
                return FakeResponse(404, "Segment not found")
            return None

        mock.add_handler(handler)
        with self.assertRaises(sr.PipelineError):
            asyncio.run(smu.download_hls_to_mp4(mock, "https://cdn.example/hls/index.m3u8", "480p", self.tmp, skip_remux=True))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "final.mp4")))

    # 6. DASH segment download failure MUST abort (zero silent skipping!)
    def test_06_dash_segment_failure_aborts(self):
        mock = MockSageCloudBackend()
        mpd = """<?xml version="1.0"?>
        <MPD mediaPresentationDuration="PT20S">
          <Period>
            <AdaptationSet mimeType="video/mp4">
              <SegmentTemplate initialization="init.mp4" media="seg_$Number$.m4s" startNumber="1" duration="10" timescale="1"/>
              <Representation id="v480" bandwidth="800000" height="480"/>
            </AdaptationSet>
          </Period>
        </MPD>"""

        def handler(method, url, headers, jb, fd):
            if url.endswith("stream.mpd"):
                return FakeResponse(200, mpd, headers={"Content-Length": str(len(mpd))})
            if url.endswith("init.mp4"):
                return FakeResponse(200, b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isomiso2", headers={"Content-Length": "24"})
            if url.endswith("seg_1.m4s"):
                return FakeResponse(200, b"moof" * 100, headers={"Content-Length": "400"})
            if url.endswith("seg_2.m4s"):
                return FakeResponse(404, "Missing DASH segment")
            return None

        mock.add_handler(handler)
        with self.assertRaises(sr.PipelineError):
            asyncio.run(smu.download_dash_to_mp4(mock, "https://cdn.example/dash/stream.mpd", "480p", self.tmp))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "final.mp4")))

    # 7. Telegram 429 FloodWait (paces with retry_after & succeeds without losing chunk)
    def test_07_telegram_429_floodwait_paces_and_succeeds(self):
        mock = MockSageCloudBackend()
        mock.tg_floodwait_remaining = 2
        mp4_path = os.path.join(self.tmp, "vid.mp4")
        raw = make_fake_mp4_bytes(10 * 1024)
        open(mp4_path, "wb").write(raw)

        tracker = sr.BackupJobTracker(mock, "https://sage.test", "admin_k")
        asyncio.run(tracker.init_or_resume(title="T7", mode="chunks_only", ext_key="b:v7"))
        chunks, reused = asyncio.run(
            smu.upload_chunks_via_bot_api(
                mock, "123:tok", "-1001", mp4_path, len(raw), tracker.backup_id,
                job_tracker=tracker, chunk_size=4096
            )
        )
        self.assertEqual(len(chunks), 3)
        self.assertEqual(reused, 0)
        self.assertEqual(mock.tg_floodwait_remaining, 0)
        # Confirm retry_after (4 + 1 = 5.0s) was respected in pacing sleep
        self.assertTrue(any(s >= 5.0 for s in self.recorded_sleeps))

    # 8 & 9. Telegram chunk upload interrupted midway + GitHub Actions restart resumes without re-uploading completed chunks!
    def test_08_09_chunk_interrupted_and_restart_resumes_from_checkpoints(self):
        mock = MockSageCloudBackend()
        raw = make_fake_mp4_bytes(12 * 1024)

        def mp4_handler(method, url, headers, jb, fd):
            if "cdn.example/resume.mp4" in url:
                rng = headers.get("Range", "")
                s, e = mock._parse_range(rng, len(raw))
                part = raw[s : e + 1]
                return FakeResponse(206 if rng else 200, part, headers={
                    "Content-Range": f"bytes {s}-{e}/{len(raw)}",
                    "Content-Length": str(len(part)),
                    "Accept-Ranges": "bytes",
                })
            return None

        mock.add_handler(mp4_handler)
        mock.fail_tg_on_chunk[2] = 10

        fake_probe = lambda p: {"streams": [{"codec_type": "video", "width": 1280, "height": 720, "codec_name": "h264"}], "format": {"duration": "60.0"}}

        cfg = {
            "source_url": "https://cdn.example/resume.mp4",
            "title": "Physics Ch1",
            "mode": "chunks_only",
            "batch_id": "batchA",
            "video_id": "lec1",
            "bot_token": "111:bot_secret",
            "chunk_channel": "-100123",
            "sage_url": "https://sage.test",
            "sage_key": "sage_admin",
            "chunk_size": 4096,
            "heartbeat_sec": 60,
        }

        with self.assertRaises(sr.PipelineError):
            asyncio.run(smu.run_upload_job(cfg, http=mock, probe_fn=fake_probe, skip_direct_remux=True))

        jid = list(mock.jobs.keys())[0]
        self.assertEqual(mock.jobs[jid]["state"], sr.BackupState.FAILED_RETRYABLE.value)
        self.assertEqual(set(mock.checkpoints[jid].keys()), {0, 1})
        self.assertEqual(len(mock.videos), 0)

        mock.fail_tg_on_chunk[2] = 0
        mock.tg_upload_calls.clear()
        res = asyncio.run(smu.run_upload_job(cfg, http=mock, probe_fn=fake_probe, skip_direct_remux=True))

        self.assertEqual(mock.tg_upload_calls, [2])
        self.assertEqual(res["state"], sr.BackupState.VERIFIED.value)
        self.assertEqual(res["report"]["chunks"], "3/3 (reused=2)")
        self.assertEqual(mock.videos[res["id"]]["status"], "VERIFIED")

    # 10. D1 registration failure -> never marked VERIFIED
    def test_10_d1_registration_failure_prevents_verified(self):
        mock = MockSageCloudBackend()
        mock.fail_d1_register = True
        raw = make_fake_mp4_bytes(8 * 1024)
        mock.add_handler(lambda m, u, h, jb, fd: FakeResponse(200, raw, headers={"Content-Length": str(len(raw))}) if "cdn.example/d1fail.mp4" in u else None)
        fake_probe = lambda p: {"streams": [{"codec_type": "video", "width": 854, "height": 480}], "format": {"duration": "30.0"}}

        cfg = {
            "source_url": "https://cdn.example/d1fail.mp4",
            "title": "D1 Fail Lecture",
            "mode": "chunks_only",
            "batch_id": "b10",
            "video_id": "v10",
            "bot_token": "111:bot",
            "chunk_channel": "-1001",
            "sage_url": "https://sage.test",
            "sage_key": "k",
            "chunk_size": 4096,
        }
        with self.assertRaises(sr.PipelineError):
            asyncio.run(smu.run_upload_job(cfg, http=mock, probe_fn=fake_probe, skip_direct_remux=True))
        jid = list(mock.jobs.keys())[0]
        self.assertNotEqual(mock.jobs[jid]["state"], sr.BackupState.VERIFIED.value)
        self.assertEqual(len(mock.msm_synced_payloads), 0)

    # 11. Missing Telegram file path during verification -> fails verification
    def test_11_missing_telegram_file_path_fails_verification(self):
        mock = MockSageCloudBackend()
        raw = make_fake_mp4_bytes(8 * 1024)
        mp4_path = os.path.join(self.tmp, "v11.mp4")
        open(mp4_path, "wb").write(raw)

        mock.videos["sg_11"] = {"id": "sg_11", "title": "V11", "file_size": len(raw), "total_chunks": 2, "status": "REGISTERED"}
        mock.chunks["sg_11"] = [
            {"chunk_index": 0, "bot_file_id": "missing_fid_0", "byte_start": 0, "byte_end": 4095, "chunk_size": 4096},
            {"chunk_index": 1, "bot_file_id": "missing_fid_1", "byte_start": 4096, "byte_end": 8191, "chunk_size": 4096},
        ]
        mock.tg_missing_file_ids.add("missing_fid_0")

        with self.assertRaises(sr.PipelineError) as ctx:
            asyncio.run(sr.verify_remote_backup(
                mock, sage_url="https://sage.test", backup_id="sg_11",
                mp4_path=mp4_path, expected_file_size=len(raw), expected_chunks=2, retries=1
            ))
        self.assertEqual(ctx.exception.diag.category, sr.ErrorCategory.VERIFICATION_FAILED)
        self.assertEqual(mock.videos["sg_11"]["status"], "REGISTERED")

    # 12. Final playback probe failure -> backup stays unverified & MSM sync skipped
    def test_12_final_playback_probe_failure_blocks_verified_and_sync(self):
        mock = MockSageCloudBackend()
        mock.fail_probe = True
        raw = make_fake_mp4_bytes(8 * 1024)
        mock.add_handler(lambda m, u, h, jb, fd: FakeResponse(200, raw, headers={"Content-Length": str(len(raw))}) if "cdn.example/prbfail.mp4" in u else None)
        fake_probe = lambda p: {"streams": [{"codec_type": "video", "width": 854, "height": 480}], "format": {"duration": "30.0"}}

        cfg = {
            "source_url": "https://cdn.example/prbfail.mp4",
            "title": "Probe Fail",
            "mode": "chunks_only",
            "batch_id": "b12",
            "video_id": "v12",
            "bot_token": "111:bot",
            "chunk_channel": "-1001",
            "sage_url": "https://sage.test",
            "sage_key": "k",
            "msm_callback_url": "https://msm.test/g/marya-save",
            "msm_relay_key": "rk",
            "chunk_size": 4096,
        }
        with self.assertRaises(sr.PipelineError) as ctx:
            asyncio.run(smu.run_upload_job(cfg, http=mock, probe_fn=fake_probe, skip_direct_remux=True))
        self.assertEqual(ctx.exception.diag.category, sr.ErrorCategory.VERIFICATION_FAILED)
        self.assertEqual(len(mock.msm_synced_payloads), 0)
        for v in mock.videos.values():
            self.assertNotEqual(v["status"], "VERIFIED")

    # 13. Concurrent duplicate upload requests (only one acquires lease; second cannot steal or release it)
    def test_13_concurrent_duplicate_upload_requests(self):
        mock = MockSageCloudBackend()
        l1 = sr.LeaseManager(mock, "https://sage.test", "k", "b13:v13", "Lec 13", owner_id="worker_A", heartbeat_sec=60)
        l2 = sr.LeaseManager(mock, "https://sage.test", "k", "b13:v13", "Lec 13", owner_id="worker_B", heartbeat_sec=60)

        async def run():
            r1 = await l1.acquire()
            r2 = await l2.acquire()
            l2.acquired = True
            await l2.release()
            still_owned_by_a = mock.locks["b13:v13"]["owner_id"] == "worker_A"
            renewed = await l1.renew_once()
            await l1.release()
            return r1, r2, still_owned_by_a, renewed

        r1, r2, still_a, renewed = asyncio.run(run())
        self.assertTrue(r1["acquired"])
        self.assertFalse(r2["acquired"])
        self.assertTrue(r2["inProgress"])
        self.assertTrue(still_a)
        self.assertTrue(renewed)
        self.assertNotIn("b13:v13", mock.locks)

    # 14. Expired upload lock recovery
    def test_14_expired_upload_lock_recovery(self):
        mock = MockSageCloudBackend()
        mock.locks["b14:v14"] = {
            "lock_key": "b14:v14",
            "owner_id": "crashed_worker",
            "actor": "running",
            "heartbeat_at": int(time.time() * 1000) - 900000,
            "expires_at": int(time.time() * 1000) - 5000,
        }
        l_new = sr.LeaseManager(mock, "https://sage.test", "k", "b14:v14", "Lec 14", owner_id="fresh_worker", heartbeat_sec=60)

        async def run():
            res = await l_new.acquire()
            await l_new.release()
            return res

        res = asyncio.run(run())
        self.assertTrue(res["acquired"])
        self.assertEqual(res["owner_id"], "fresh_worker")

    # 15. Incorrect chunk-size metadata rejected before registration/verification
    def test_15_incorrect_chunk_size_metadata_rejected(self):
        bad_sum = [
            {"chunk_index": 0, "bot_file_id": "f0", "byte_start": 0, "byte_end": 4095, "chunk_size": 4096},
            {"chunk_index": 1, "bot_file_id": "f1", "byte_start": 4096, "byte_end": 8000, "chunk_size": 3905},
        ]
        ok, err = sr.validate_chunk_manifest(bad_sum, 8192)
        self.assertFalse(ok)
        self.assertIn("Total chunk size", err)

        gap_idx = [
            {"chunk_index": 0, "bot_file_id": "f0", "byte_start": 0, "byte_end": 4095, "chunk_size": 4096},
            {"chunk_index": 2, "bot_file_id": "f2", "byte_start": 4096, "byte_end": 8191, "chunk_size": 4096},
        ]
        ok2, err2 = sr.validate_chunk_manifest(gap_idx, 8192)
        self.assertFalse(ok2)
        self.assertIn("Non-contiguous", err2)

    # 16. subjectId=ABC never injected
    def test_16_subject_id_abc_never_injected(self):
        u1 = smu.build_authorized_relay_url(
            "https://upstream.example/api/fetch?batchId=b1&videoId=v1",
            msm_origin="https://msm.example",
            msm_relay_key="rk",
            ext_batch_id="b1",
            ext_video_id="v1",
            subject_id="",
        )
        self.assertNotIn("subjectId=ABC", u1)
        self.assertNotIn("subjectId=", u1)

        u2 = smu.build_authorized_relay_url(
            "https://upstream.example/api/fetch?batchId=b1&videoId=v1&subjectId=ABC",
            msm_origin="https://msm.example",
            msm_relay_key="rk",
            subject_id="real_sub_99",
        )
        self.assertIn("subjectId=real_sub_99", u2)
        self.assertNotIn("subjectId=ABC", u2)

    # 17. Secret redaction & MP4 duration truncation guard
    def test_17_secret_redaction_and_mp4_duration_tolerance(self):
        leaked = "Error https://api.telegram.org/bot123456:AAH_SecretToken_1234567890/getFile?Signature=xyz123&Policy=abc sgk_0123456789abcdef012345"
        clean = sr.redact_secrets(leaked)
        self.assertNotIn("AAH_SecretToken", clean)
        self.assertNotIn("xyz123", clean)
        self.assertNotIn("sgk_0123456789", clean)
        self.assertIn("bot[REDACTED]", clean)

        mp4_path = os.path.join(self.tmp, "short.mp4")
        open(mp4_path, "wb").write(make_fake_mp4_bytes(8192))
        short_probe = lambda p: {"streams": [{"codec_type": "video", "width": 1280, "height": 720}], "format": {"duration": "300.0"}}
        with self.assertRaises(sr.PipelineError) as ctx:
            sr.validate_mp4_artifact(mp4_path, expected_duration_sec=3600.0, probe_fn=short_probe)
        self.assertEqual(ctx.exception.diag.category, sr.ErrorCategory.INCOMPLETE_RESPONSE)


if __name__ == "__main__":
    unittest.main(verbosity=2)
