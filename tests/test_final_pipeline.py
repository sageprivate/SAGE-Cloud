#!/usr/bin/env python3
"""
S.A.G.E Cloud — Final Pipeline Hardening Regression Tests.
Covers:
  1. validate_response_completeness() skips Content-Length equality on Content-Encoding: gzip/br.
  2. try_refresh_stale_playlist() restores old_sig/old_host on identical/failed refresh & logs failure reason.
  3. AdaptiveFetcher logs via=<X-MSM-Dl-Route> and puts msm-edge-bridge ahead of external proxy on non-CF hosts.
  4. auto_archiver.fetch_job_planner_state() excludes terminal FAILED_PERMANENT lectures from automatic cron planning.
  5. run_upload_job() auto-derives msm_origin from msm_callback_url when MSM_ORIGIN env is blank.
  6. _write_gh_output() uses safe heredoc delimiter on long/multiline JSON values.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock as umock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import sage_reliability as sr
import sage_mtproto_upload as smu
import auto_archiver as aa


class FakeResp:
    def __init__(self, status=200, body=b"", headers=None, url=""):
        self.status = status
        if isinstance(body, dict):
            self._bytes = json.dumps(body).encode("utf-8")
        elif isinstance(body, str):
            self._bytes = body.encode("utf-8")
        else:
            self._bytes = bytes(body)
        self.headers = dict(headers or {})
        self.url = url

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    async def read(self):
        return self._bytes

    async def text(self):
        return self._bytes.decode("utf-8", errors="replace")

    async def json(self, content_type=None):
        return json.loads(self._bytes.decode("utf-8"))


class MockHttp:
    def __init__(self, fn):
        self.fn = fn
        self.calls = []

    def get(self, url, headers=None, **kwargs):
        self.calls.append(("GET", url, dict(headers or {}), None))
        return self.fn("GET", url, dict(headers or {}), None)

    def post(self, url, headers=None, json=None, data=None, **kwargs):
        self.calls.append(("POST", url, dict(headers or {}), json))
        return self.fn("POST", url, dict(headers or {}), json)


class TestFinalPipelineHardening(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="sage_final_test_")
        async def _fast_sleep(*a, **kw):
            return None
        self._sp = umock.patch("asyncio.sleep", side_effect=_fast_sleep)
        self._sp.start()

    def tearDown(self):
        self._sp.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_01_compressed_response_skips_false_content_length_error(self):
        # Raw decoded bytes (1000 B) > compressed Content-Length header (350 B)
        ok, err = sr.validate_response_completeness(b"x" * 1000, {"Content-Length": "350", "Content-Encoding": "gzip"}, 200)
        self.assertTrue(ok, err)
        # Uncompressed mismatch MUST still fail
        ok2, err2 = sr.validate_response_completeness(b"x" * 500, {"Content-Length": "1000"}, 200)
        self.assertFalse(ok2)
        self.assertIn("Incomplete response body", err2)

    def test_02_route_locked_logs_dl_proxy_via_and_non_cf_order(self):
        raw_seg = "https://f-cdn.b-s1-qbg.de5.net/chunk_01.ts"
        seg_b64 = base64.urlsafe_b64encode(raw_seg.encode()).decode().rstrip("=")
        seg_url = f"https://pw.studyparcham.in/api/fetch?seg={seg_b64}"

        def handler(method, url, headers, jb):
            if method == "POST" and url == "https://studyx1.pages.dev/g/dl-proxy":
                return FakeResp(200, b"\x47" * 512, headers={"X-MSM-Chunk-Ok": "1", "X-MSM-Dl-Route": "sp-relay"}, url=url)
            return FakeResp(403, "Unexpected")

        http = MockHttp(handler)
        fetcher = smu.AdaptiveFetcher(
            http, {}, "", proxy_base="https://ext-px.example",
            relay_key="rk", msm_origin="https://studyx1.pages.dev",
        )
        # Verify non-CF _routes_for_target puts msm-edge-bridge BEFORE authorized-proxy
        routes = fetcher._routes_for_target("f-cdn.b-s1-qbg.de5.net", False)
        names = [r["name"] for r in routes]
        self.assertLess(names.index("msm-edge-bridge"), names.index("authorized-proxy"))

        logs = []
        with umock.patch.object(smu, "log", side_effect=lambda m: logs.append(str(m))):
            data = asyncio.run(fetcher.fetch(seg_url, as_text=False, retries=2, stage="hls_segment"))
        self.assertEqual(len(data), 512)
        self.assertTrue(any("via=sp-relay" in ln for ln in logs), f"Expected via=sp-relay in {logs}")

    def test_03_auto_heal_logs_reason_and_restores_sig_on_identical_refresh(self):
        valid_sig = "Policy=POL1&Signature=SIG1&Key-Pair-Id=K1"
        seg_url = f"https://d1.cloudfront.net/lec/seg0.ts?{valid_sig}"
        m3u8 = f"#EXTM3U\n#EXTINF:10.0,\n{seg_url}\n#EXT-X-ENDLIST\n"

        def handler(method, url, headers, jb):
            if "index.m3u8" in url or "/g/relay-fetch" in url:
                return FakeResp(200, m3u8, url=url)
            return FakeResp(403, "Forbidden CDN")

        http = MockHttp(handler)
        logs = []
        with umock.patch.object(smu, "log", side_effect=lambda m: logs.append(str(m))):
            with self.assertRaises(sr.PipelineError) as ctx:
                asyncio.run(
                    smu.download_hls_to_mp4(
                        http, f"https://d1.cloudfront.net/lec/index.m3u8?{valid_sig}",
                        "480p", self.tmp, relay_key="rk", msm_origin="https://studyx1.pages.dev",
                        batch_id="b1", video_id="v1", skip_remux=True,
                    )
                )
        joined = "\n".join(logs)
        self.assertIn("Triggered by:", joined)
        self.assertIn("identical segment URLs/signature", joined)
        self.assertIn("403", ctx.exception.diag.message)

    def test_04_auto_archiver_excludes_terminal_failed_permanent_jobs(self):
        def handler(method, url, headers, jb):
            if "resumable=1" in url:
                return FakeResp(200, {"ok": True, "jobs": [
                    {"job_id": "j_res", "ext_key": "b1:v_res", "state": "CHUNKS_PARTIALLY_UPLOADED"},
                    {"job_id": "j_bad", "ext_key": "b1:v_perm", "state": "FAILED_PERMANENT"},
                ]})
            if "state=FAILED_PERMANENT" in url:
                return FakeResp(200, {"ok": True, "jobs": [
                    {"job_id": "j_perm", "ext_key": "b1:v_perm", "state": "FAILED_PERMANENT"},
                    {"job_id": "j_old_perm", "ext_key": "b1:v_res", "state": "FAILED_PERMANENT"},
                ]})
            return FakeResp(404, {})

        http = MockHttp(handler)
        resumable, perm = asyncio.run(aa.fetch_job_planner_state(http, "https://sage.test", "k"))
        self.assertIn("b1:v_res", resumable)
        self.assertNotIn("b1:v_perm", resumable)
        self.assertIn("b1:v_perm", perm)
        # Active retry/resumable key must NOT be excluded because of an older terminal job
        self.assertNotIn("b1:v_res", perm)

    def test_05_safe_gh_output_heredoc_and_decode_seg_padding(self):
        out_file = os.path.join(self.tmp, "gh_out.txt")
        long_json = json.dumps([{"title": "Electrostatics: Ch 1\nPart 2", "url": "https://x.test/" + "a" * 240}])
        with umock.patch.dict(os.environ, {"GITHUB_OUTPUT": out_file}):
            aa._write_gh_output("items_json", long_json)
        with open(out_file, "r", encoding="utf-8") as fh:
            content = fh.read()
        self.assertIn("items_json<<__SAGE_EOF_", content)
        self.assertIn(long_json, content)

        target = "https://f-cdn.b-s1-qbg.de5.net/seg_01.ts"
        b64 = base64.urlsafe_b64encode(target.encode()).decode()
        got_b64, got_url = smu.decode_fetch_seg_url(f"https://pw.studyparcham.in/api/fetch?seg={b64}")
        self.assertEqual(got_url, target)
        self.assertTrue(len(got_b64) >= 16)


    def test_06_run_upload_job_derives_msm_origin_from_callback(self):
        captured = {}
        orig_hls = smu.download_hls_to_mp4

        async def _spy_hls(session, url, quality, work_dir, **kw):
            captured["msm_origin"] = kw.get("msm_origin", "")
            raise sr.PipelineError(sr.ErrorDiagnostic(
                stage="hls_playlist", provider="spy", http_status=403,
                category=sr.ErrorCategory.FORBIDDEN_403, retry_count=0,
                retryable=False, retry_delay_sec=0.0, request_id="spy_1",
                message="spy abort",
            ))

        def handler(method, url, headers, jb):
            return FakeResp(404, {})

        http = MockHttp(handler)
        with umock.patch.object(smu, "download_hls_to_mp4", side_effect=_spy_hls):
            with self.assertRaises(sr.PipelineError):
                asyncio.run(smu.run_upload_job({
                    "source_url": "https://d1.cloudfront.net/lec/master.m3u8",
                    "title": "Origin Derive Test",
                    "mode": "chunks_only",
                    "msm_origin": "",
                    "msm_relay_key": "rk_1",
                    "msm_callback_url": "https://studyx1.pages.dev/g/marya-save",
                }, http=http))
        self.assertEqual(captured.get("msm_origin"), "https://studyx1.pages.dev")


if __name__ == "__main__":
    unittest.main(verbosity=2)
