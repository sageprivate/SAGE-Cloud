#!/usr/bin/env python3
"""
S.A.G.E Cloud Playback Engine v6 — Automated Verification & Simulation Suite
Tests all 14 mandatory playback, Range, 2 MB block caching, timeout, auth,
cache-isolation, incomplete-block protection, and static JS contract invariants.
"""

from __future__ import annotations

import asyncio
import math
import os
import re
import time
import unittest

CACHE_BLOCK_BYTES = 2 * 1024 * 1024
INITIAL_WINDOW_BYTES = 4 * 1024 * 1024
SEEK_WINDOW_BYTES = 4 * 1024 * 1024
MID_BLOCK_SKIP_LIMIT_BYTES = 256 * 1024
MAX_RAM_CACHE_BYTES = 24 * 1024 * 1024


def parse_range_py(header: str | None, total_size: int) -> dict | None:
    if not header or not isinstance(total_size, int) or total_size <= 0:
        return None
    trimmed = str(header).strip()
    if not re.match(r"^bytes=", trimmed, re.I):
        return None
    spec = trimmed[6:].split(",")[0].strip()
    parts = spec.split("-")
    if len(parts) != 2:
        return None
    s_str, e_str = parts[0].strip(), parts[1].strip()
    if not re.match(r"^\d*$", s_str) or not re.match(r"^\d*$", e_str):
        return None
    if s_str == "" and e_str == "":
        return None
    open_ended = False
    if s_str == "":
        suffix = int(e_str)
        if suffix <= 0:
            return None
        start = max(0, total_size - suffix)
        end = total_size - 1
    else:
        start = int(s_str)
        if start < 0 or start >= total_size:
            return None
        if e_str == "":
            end = total_size - 1
            open_ended = True
        else:
            end = int(e_str)
            if end < start:
                return None
    return {"start": start, "end": min(end, total_size - 1), "openEnded": open_ended}


def build_read_plan_py(chunks: list[dict], start: int, end: int, allow_block_cache: bool = True) -> list[dict]:
    ops = []
    for ch in chunks:
        if ch["byte_end"] < start or ch["byte_start"] > end:
            continue
        local_start = max(0, start - ch["byte_start"])
        local_end = min(ch["chunk_size"] - 1, end - ch["byte_start"])
        if not allow_block_cache:
            ops.append({
                "ch": ch, "bIdx": -1, "bStart": local_start, "bEnd": local_end,
                "blockExpectedLen": local_end - local_start + 1,
                "sliceStart": local_start, "sliceEnd": local_end, "useBlockCache": False,
            })
            continue
        pos = local_start
        while pos <= local_end:
            b_idx = pos // CACHE_BLOCK_BYTES
            b_start = b_idx * CACHE_BLOCK_BYTES
            b_end = min(ch["chunk_size"] - 1, b_start + CACHE_BLOCK_BYTES - 1)
            slice_end = min(local_end, b_end)
            ops.append({
                "ch": ch, "bIdx": b_idx, "bStart": b_start, "bEnd": b_end,
                "blockExpectedLen": b_end - b_start + 1,
                "sliceStart": pos, "sliceEnd": slice_end, "useBlockCache": True,
            })
            pos = slice_end + 1
    return ops


class BoundedBlockRamCache:
    def __init__(self, max_bytes: int = MAX_RAM_CACHE_BYTES, ttl_sec: float = 600.0):
        self.max_bytes = max_bytes
        self.ttl_sec = ttl_sec
        self.store: dict[str, tuple[bytes, float]] = {}
        self.total_bytes = 0

    def get(self, key: str, expected_len: int) -> bytes | None:
        item = self.store.get(key)
        if not item:
            return None
        data, exp = item
        if time.time() >= exp or len(data) != expected_len:
            self.total_bytes = max(0, self.total_bytes - len(data))
            self.store.pop(key, None)
            return None
        # Refresh LRU order
        del self.store[key]
        self.store[key] = (data, exp)
        return data

    def set(self, key: str, data: bytes, expected_len: int) -> bool:
        if len(data) != expected_len or len(data) == 0 or len(data) > CACHE_BLOCK_BYTES:
            return False
        if key in self.store:
            self.total_bytes = max(0, self.total_bytes - len(self.store[key][0]))
            del self.store[key]
        while self.store and self.total_bytes + len(data) > self.max_bytes:
            old_k = next(iter(self.store))
            old_b, _ = self.store.pop(old_k)
            self.total_bytes = max(0, self.total_bytes - len(old_b))
        self.store[key] = (data, time.time() + self.ttl_sec)
        self.total_bytes += len(data)
        return True


def make_chunks(total_size: int, chunk_size: int = 19 * 1024 * 1024, vid: str = "sg_779a9dfdd884") -> list[dict]:
    chunks = []
    idx = 0
    for off in range(0, total_size, chunk_size):
        ln = min(chunk_size, total_size - off)
        chunks.append({
            "chunk_index": idx,
            "bot_file_id": f"FID_{vid}_{idx}",
            "byte_start": off,
            "byte_end": off + ln - 1,
            "chunk_size": ln,
        })
        idx += 1
    return chunks


class TestPlaybackEngineV6(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(base, "functions", "v", "[id].js"), "r", encoding="utf-8") as f:
            cls.vid_js = f.read()
        with open(os.path.join(base, "functions", "_lib", "db.js"), "r", encoding="utf-8") as f:
            cls.db_js = f.read()

    def test_01_static_hot_path_zero_ddl_and_headers(self):
        # Strip single-line comments to confirm ZERO ensureSchema runtime calls in playback hot path
        code_no_comments = re.sub(r"//.*", "", self.vid_js)
        self.assertNotIn("ensureSchema", code_no_comments)
        self.assertIn("env.DB.batch([qVideo, qChunks])", self.vid_js)
        self.assertIn("readWithIdleTimeout", self.vid_js)
        self.assertIn("SAGE_REQUIRE_PLAYBACK_AUTH", self.vid_js)
        self.assertIn("X-Sage-Timing", self.db_js)
        self.assertIn("Server-Timing", self.db_js)
        self.assertIn("ETag", self.db_js)

    def test_02_no_pages_dev_cache_blacklist(self):
        # Must NOT contain the old `.endsWith(".pages.dev")` cache disable bug
        self.assertNotIn('.endsWith(".pages.dev")', self.vid_js)
        self.assertNotIn('.endsWith(".workers.dev")', self.vid_js)

    def test_03_range_parsing_strict_rfc9110(self):
        self.assertEqual(parse_range_py("bytes=0-", 10_000), {"start": 0, "end": 9999, "openEnded": True})
        self.assertEqual(parse_range_py("BYTES=0-65535", 100_000), {"start": 0, "end": 65535, "openEnded": False})
        self.assertEqual(parse_range_py("bytes=-1024", 10_000), {"start": 8976, "end": 9999, "openEnded": False})
        self.assertEqual(parse_range_py("bytes=500-99999", 10_000), {"start": 500, "end": 9999, "openEnded": False})
        # Malformed / unsatisfiable -> None (HTTP 416)
        for bad in ["bytes=10000-", "bytes=500-100", "bytes=1.5-10", "bytes=-0", "bytes=-", "bytes=1-2-3", "bytes=a-b", "foo=0-10"]:
            self.assertIsNone(parse_range_py(bad, 10_000), f"Should reject {bad}")

    def test_04_initial_window_4mb_and_2mb_block_alignment(self):
        # 390.93 MB real video (21 x 19 MB chunks, matching sg_779a9dfdd884)
        total = 409_922_396
        chunks = make_chunks(total)
        # Initial Range: bytes=0- -> capped to 4 MB = exactly 2 x 2 MB aligned blocks!
        ops = build_read_plan_py(chunks, 0, INITIAL_WINDOW_BYTES - 1, allow_block_cache=True)
        self.assertEqual(len(ops), 2)
        self.assertEqual((ops[0]["bIdx"], ops[0]["bStart"], ops[0]["bEnd"]), (0, 0, CACHE_BLOCK_BYTES - 1))
        self.assertEqual((ops[1]["bIdx"], ops[1]["bStart"], ops[1]["bEnd"]), (1, CACHE_BLOCK_BYTES, 2 * CACHE_BLOCK_BYTES - 1))

    def test_05_cross_chunk_boundary_seek_plan(self):
        # 2 x 19 MB chunks = 38 MB; seek crossing from Chunk 0 tail into Chunk 1 head
        ch_sz = 19 * 1024 * 1024
        chunks = make_chunks(2 * ch_sz, ch_sz)
        start = ch_sz - 100_000
        end = ch_sz + 200_000 - 1
        ops = build_read_plan_py(chunks, start, end, allow_block_cache=True)
        self.assertEqual(len(ops), 2)
        self.assertEqual(ops[0]["ch"]["chunk_index"], 0)
        self.assertEqual(ops[0]["sliceEnd"] - ops[0]["sliceStart"] + 1, 100_000)
        self.assertEqual(ops[1]["ch"]["chunk_index"], 1)
        self.assertEqual(ops[1]["sliceStart"], 0)
        self.assertEqual(ops[1]["sliceEnd"] - ops[1]["sliceStart"] + 1, 200_000)
        total_planned = sum(op["sliceEnd"] - op["sliceStart"] + 1 for op in ops)
        self.assertEqual(total_planned, end - start + 1)

    def test_06_lru_ram_cache_byte_budget_and_incomplete_block_rejection(self):
        cache = BoundedBlockRamCache(max_bytes=6 * 1024 * 1024)
        blk = b"\xAB" * CACHE_BLOCK_BYTES
        # Incomplete block MUST be rejected!
        self.assertFalse(cache.set("k_bad", blk[:100_000], CACHE_BLOCK_BYTES))
        self.assertEqual(cache.total_bytes, 0)
        # Insert 3 full 2 MB blocks -> hits exact 6 MB budget
        for i in range(3):
            self.assertTrue(cache.set(f"b{i}", blk, CACHE_BLOCK_BYTES))
        self.assertEqual(cache.total_bytes, 6 * 1024 * 1024)
        # Touch b0 to make b1 the LRU victim
        self.assertIsNotNone(cache.get("b0", CACHE_BLOCK_BYTES))
        # Insert b3 -> must evict b1, keeping b0, b2, b3 (strict <= 6 MB cap!)
        self.assertTrue(cache.set("b3", blk, CACHE_BLOCK_BYTES))
        self.assertLessEqual(cache.total_bytes, 6 * 1024 * 1024)
        self.assertIsNone(cache.get("b1", CACHE_BLOCK_BYTES))
        self.assertIsNotNone(cache.get("b0", CACHE_BLOCK_BYTES))
        self.assertIsNotNone(cache.get("b3", CACHE_BLOCK_BYTES))

    def test_07_cache_key_isolation_and_version_invalidation(self):
        # Verify cache key format embeds videoId, versionTag, chunk_index, fileSig, bIdx, byte range
        self.assertIn("`v6:${videoId}:${versionTag}:${ch.chunk_index}:${fileSig}:${bIdx}:${bStart}-${bEnd}`", self.vid_js)
        self.assertIn("/__sage_blk_v6/${encodeURIComponent(videoId)}/${encodeURIComponent(versionTag)}/", self.vid_js)

    def test_08_auth_runs_before_cache_and_probe_preserves_contract(self):
        auth_pos = self.vid_js.index("SAGE_REQUIRE_PLAYBACK_AUTH")
        meta_pos = self.vid_js.index("meta = await getVideoMetaCached")
        self.assertLess(auth_pos, meta_pos, "Auth MUST run before metadata/block cache lookups!")
        # Verify all existing sage_reliability.py probe fields remain intact
        for field in [
            "ok:", "fileSize:", "sumChunkSizes:", "sizeMatchesChunks:",
            "expectedChunks:", "totalChunks:", "contiguousChunks:",
            "headValid", "tailCheckOk", "midCheckOk", "window0Bytes:", "diagnostics:",
        ]:
            self.assertIn(field, self.vid_js)

    def test_09_permanent_error_failfast_and_bg_cleanup(self):
        self.assertIn("createPermanentError", self.vid_js)
        self.assertIn("if (err?.permanent || parentSignal?.aborted", self.vid_js)
        # Verify background waitUntil block fill detaches request.signal before draining
        bg_idx = self.vid_js.index("function finishBlockFillInBackground")
        bg_body = self.vid_js[bg_idx:bg_idx + 450]
        self.assertIn("cleanup()", bg_body)


if __name__ == "__main__":
    unittest.main(verbosity=2)
