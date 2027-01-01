#!/usr/bin/env python3
"""
S.A.G.E Cloud — Mocked Unit Tests for HLS CloudFront Signed URL & Cookie Propagation.
Covers all 8 required scenarios:
  1. Signed master playlist with relative variant URI.
  2. Signed master playlist with absolute child URI (same host).
  3. Child URI containing its own authentication parameters.
  4. Signed-cookie-based CloudFront authentication.
  5. Missing Key-Pair-Id (never fabricated; clean MISSING_AUTH_KEY error or authorized relay refresh).
  6. Expired signature (variant + segment refresh via authorized relay).
  7. Different-host child URI (no credential/cookie leakage across hosts).
  8. HLS segment & AES key authentication propagation (end-to-end download without duplicate params).
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock as umock
from urllib.parse import urlparse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import sage_reliability as sr
import sage_mtproto_upload as smu


def make_policy_b64(epoch_exp: int) -> str:
    doc = {"Statement": [{"Resource": "https://d1d34p8vz63oiq.cloudfront.net/*", "Condition": {"DateLessThan": {"AWS:EpochTime": epoch_exp}}}]}
    raw = base64.b64encode(json.dumps(doc, separators=(",", ":")).encode("utf-8")).decode("ascii")
    return raw.replace("+", "-").replace("=", "_").replace("/", "~")


def make_fake_seg(tag: bytes, size: int = 2048) -> bytes:
    header = b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isomiso2"
    fill = (tag + hashlib.sha256(tag).digest()) * ((size // 32) + 2)
    return header + fill[: max(0, size - len(header))]


class FakeHeaders(dict):
    """Supports both dict .get/.items and aiohttp-style .getall('Set-Cookie')."""

    def __init__(self, initial=None, set_cookies: list[str] | None = None):
        super().__init__(initial or {})
        self._set_cookies = list(set_cookies or [])

    def getall(self, key: str, default=None):
        if key.lower() == "set-cookie":
            return list(self._set_cookies)
        if key in self:
            return [self[key]]
        return [] if default is None else default


class FakeResp:
    def __init__(self, status: int = 200, body: bytes | str = b"", headers=None, url: str = "", set_cookies: list[str] | None = None):
        self.status = status
        self._bytes = body.encode("utf-8") if isinstance(body, str) else bytes(body)
        hdrs = dict(headers or {})
        hdrs.setdefault("Content-Length", str(len(self._bytes)))
        self.headers = FakeHeaders(hdrs, set_cookies=set_cookies)
        self.url = url

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False

    async def read(self) -> bytes:
        return self._bytes

    async def text(self) -> str:
        return self._bytes.decode("utf-8", errors="replace")


class RecordingHttpMock:
    def __init__(self, handler):
        self.handler = handler
        self.requests: list[dict] = []

    def get(self, url: str, headers=None, **kwargs):
        self.requests.append({"method": "GET", "url": url, "headers": dict(headers or {})})
        return self.handler("GET", url, dict(headers or {}), None)

    def post(self, url: str, headers=None, json=None, **kwargs):
        self.requests.append({"method": "POST", "url": url, "headers": dict(headers or {}), "json": json})
        return self.handler("POST", url, dict(headers or {}), json)


class TestHlsCloudFrontAuth(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="sage_cf_test_")

        async def _fast_sleep(sec, *args, **kwargs):
            return None

        self._sleep_patcher = umock.patch("asyncio.sleep", side_effect=_fast_sleep)
        self._sleep_patcher.start()
        self.future_exp = int(time.time()) + 3600
        self.valid_policy = make_policy_b64(self.future_exp)
        self.valid_sig_qs = f"Policy={self.valid_policy}&Signature=ParentSig~ABC_123%3D&Key-Pair-Id=APKAPARENTKEY"

    def tearDown(self):
        self._sleep_patcher.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    # 1. Signed master playlist with relative variant URI
    def test_01_signed_master_relative_variant_uri(self):
        master_url = f"https://d1d34p8vz63oiq.cloudfront.net/lec01/master.m3u8?{self.valid_sig_qs}"
        master_m3u8 = (
            "#EXTM3U\n"
            "#EXT-X-STREAM-INF:BANDWIDTH=900000,RESOLUTION=854x480\n"
            "hls/480/main.m3u8\n"
        )
        variant_m3u8 = "#EXTM3U\n#EXTINF:10.0,\nseg0.ts\n#EXT-X-ENDLIST\n"
        seg0 = make_fake_seg(b"t01_seg0")

        def handler(method, url, headers, jb):
            sig = smu.extract_cf_sig(url)
            if not (sig.get("Key-Pair-Id") == "APKAPARENTKEY" and sig.get("Signature") == "ParentSig~ABC_123%3D" and sig.get("Policy") == self.valid_policy):
                return FakeResp(403, "<Error><Code>MissingKey</Code><Message>Missing Key-Pair-Id query parameter or cookie value</Message></Error>")
            # Ensure zero duplicate Key-Pair-Id / Policy / Signature params
            self.assertEqual(url.count("Key-Pair-Id="), 1)
            self.assertEqual(url.count("Signature="), 1)
            self.assertEqual(url.count("Policy="), 1)
            if "/master.m3u8" in url:
                return FakeResp(200, master_m3u8, url=url)
            if "/lec01/hls/480/main.m3u8" in url:
                return FakeResp(200, variant_m3u8, url=url)
            if "/lec01/hls/480/seg0.ts" in url:
                return FakeResp(200, seg0, url=url)
            return FakeResp(404, "Not found")

        http = RecordingHttpMock(handler)
        out_path, label, dl_meta = asyncio.run(
            smu.download_hls_to_mp4(http, master_url, "480p", self.tmp, skip_remux=True)
        )
        self.assertEqual(label, "480p")
        self.assertEqual(dl_meta["segments_ok"], 1)
        with open(out_path, "rb") as fh:
            self.assertEqual(fh.read(), seg0)

    # 2. Signed master playlist with absolute same-host child URI (unsigned)
    def test_02_signed_master_absolute_same_host_child_uri(self):
        master_url = f"https://d1d34p8vz63oiq.cloudfront.net/lec02/master.m3u8?{self.valid_sig_qs}"
        master_m3u8 = (
            "#EXTM3U\n"
            "#EXT-X-STREAM-INF:BANDWIDTH=900000,RESOLUTION=854x480\n"
            "https://d1d34p8vz63oiq.cloudfront.net/lec02/hls/480/main.m3u8\n"
        )
        variant_m3u8 = (
            "#EXTM3U\n"
            "#EXTINF:10.0,\n"
            "https://d1d34p8vz63oiq.cloudfront.net/lec02/hls/480/seg0.ts\n"
            "#EXT-X-ENDLIST\n"
        )
        seg0 = make_fake_seg(b"t02_seg0")

        def handler(method, url, headers, jb):
            sig = smu.extract_cf_sig(url)
            if sig.get("Key-Pair-Id") != "APKAPARENTKEY" or sig.get("Policy") != self.valid_policy:
                return FakeResp(403, "MissingKey: Missing Key-Pair-Id query parameter or cookie value")
            self.assertEqual(url.count("Key-Pair-Id="), 1)
            if "/master.m3u8" in url:
                return FakeResp(200, master_m3u8, url=url)
            if "/hls/480/main.m3u8" in url:
                return FakeResp(200, variant_m3u8, url=url)
            if "/hls/480/seg0.ts" in url:
                return FakeResp(200, seg0, url=url)
            return FakeResp(404, "Not found")

        http = RecordingHttpMock(handler)
        out_path, _, dl_meta = asyncio.run(
            smu.download_hls_to_mp4(http, master_url, "480p", self.tmp, skip_remux=True)
        )
        self.assertEqual(dl_meta["segments_ok"], 1)
        with open(out_path, "rb") as fh:
            self.assertEqual(fh.read(), seg0)

    # 3. Child URI containing its own authentication parameters (must NOT be overwritten or mixed!)
    def test_03_child_uri_with_own_auth_preserved_intact(self):
        master_url = f"https://d1d34p8vz63oiq.cloudfront.net/lec03/master.m3u8?{self.valid_sig_qs}"
        child_auth = f"Expires={self.future_exp + 600}&Signature=ChildOwnSig999&Key-Pair-Id=APKACHILDKEY"
        master_m3u8 = (
            "#EXTM3U\n"
            "#EXT-X-STREAM-INF:BANDWIDTH=900000,RESOLUTION=854x480\n"
            f"https://d1d34p8vz63oiq.cloudfront.net/lec03/hls/480/main.m3u8?{child_auth}\n"
        )
        variant_m3u8 = "#EXTM3U\n#EXTINF:10.0,\nseg0.ts\n#EXT-X-ENDLIST\n"
        seg0 = make_fake_seg(b"t03_seg0")

        seen_variant_urls = []
        seen_seg_urls = []

        def handler(method, url, headers, jb):
            if "/master.m3u8" in url:
                return FakeResp(200, master_m3u8, url=url)
            if "/main.m3u8" in url:
                seen_variant_urls.append(url)
                # Child's own Expires+Signature+Key-Pair-Id MUST stay intact; parent's Policy MUST NOT be mixed in!
                self.assertIn("Key-Pair-Id=APKACHILDKEY", url)
                self.assertIn("Signature=ChildOwnSig999", url)
                self.assertNotIn("Policy=", url)
                self.assertNotIn("APKAPARENTKEY", url)
                return FakeResp(200, variant_m3u8, url=url)
            if "/seg0.ts" in url:
                seen_seg_urls.append(url)
                self.assertIn("Key-Pair-Id=APKACHILDKEY", url)
                self.assertIn("Signature=ChildOwnSig999", url)
                self.assertNotIn("Policy=", url)
                return FakeResp(200, seg0, url=url)
            return FakeResp(404, "Not found")

        http = RecordingHttpMock(handler)
        out_path, _, dl_meta = asyncio.run(
            smu.download_hls_to_mp4(http, master_url, "480p", self.tmp, skip_remux=True)
        )
        self.assertGreaterEqual(len(seen_variant_urls), 1)
        for u in seen_variant_urls:
            self.assertIn("Key-Pair-Id=APKACHILDKEY", u)
            self.assertNotIn("APKAPARENTKEY", u)
            self.assertNotIn("Policy=", u)
        self.assertEqual(len(seen_seg_urls), 1)
        with open(out_path, "rb") as fh:
            self.assertEqual(fh.read(), seg0)

    # 4. Signed-cookie-based CloudFront authentication (Set-Cookie captured & sent to matching host only)
    def test_04_signed_cookie_cloudfront_authentication(self):
        master_url = "https://d1d34p8vz63oiq.cloudfront.net/lec04/master.m3u8"
        master_m3u8 = (
            "#EXTM3U\n"
            "#EXT-X-STREAM-INF:BANDWIDTH=900000,RESOLUTION=854x480\n"
            "hls/480/main.m3u8\n"
        )
        variant_m3u8 = "#EXTM3U\n#EXTINF:10.0,\nseg0.ts\n#EXT-X-ENDLIST\n"
        seg0 = make_fake_seg(b"t04_seg0")
        cf_cookies = [
            f"CloudFront-Policy={self.valid_policy}; Domain=.cloudfront.net; Path=/; Secure; HttpOnly",
            "CloudFront-Signature=CookieSigSecretXYZ; Domain=.cloudfront.net; Path=/; Secure; HttpOnly",
            "CloudFront-Key-Pair-Id=APKACOOKIEKEY; Domain=.cloudfront.net; Path=/; Secure; HttpOnly",
        ]

        def handler(method, url, headers, jb):
            if "/master.m3u8" in url:
                return FakeResp(200, master_m3u8, url=url, set_cookies=cf_cookies)
            cookie_hdr = headers.get("Cookie", "")
            if "CloudFront-Key-Pair-Id=APKACOOKIEKEY" not in cookie_hdr or "CloudFront-Signature=CookieSigSecretXYZ" not in cookie_hdr:
                return FakeResp(403, "<Error><Code>MissingKey</Code><Message>Missing Key-Pair-Id query parameter or cookie value</Message></Error>")
            if "/hls/480/main.m3u8" in url:
                return FakeResp(200, variant_m3u8, url=url)
            if "/hls/480/seg0.ts" in url:
                return FakeResp(200, seg0, url=url)
            return FakeResp(404, "Not found")

        http = RecordingHttpMock(handler)
        out_path, _, dl_meta = asyncio.run(
            smu.download_hls_to_mp4(http, master_url, "480p", self.tmp, skip_remux=True)
        )
        self.assertEqual(dl_meta["segments_ok"], 1)
        with open(out_path, "rb") as fh:
            self.assertEqual(fh.read(), seg0)

        # Verify cookie secret redaction works cleanly
        sample_log = "Cookie: CloudFront-Key-Pair-Id=APKACOOKIEKEY; CloudFront-Signature=CookieSigSecretXYZ"
        redacted = sr.redact_secrets(sample_log)
        self.assertNotIn("APKACOOKIEKEY", redacted)
        self.assertNotIn("CookieSigSecretXYZ", redacted)

    # 5. Missing Key-Pair-Id (never fabricates credentials; raises clear MISSING_AUTH_KEY error when no relay refresh)
    def test_05_missing_key_pair_id_fails_cleanly_without_fabrication(self):
        master_url = "https://d1d34p8vz63oiq.cloudfront.net/lec05/master.m3u8"
        master_m3u8 = (
            "#EXTM3U\n"
            "#EXT-X-STREAM-INF:BANDWIDTH=900000,RESOLUTION=854x480\n"
            "https://d1d34p8vz63oiq.cloudfront.net/lec05/hls/480/main.m3u8\n"
        )

        def handler(method, url, headers, jb):
            if "/master.m3u8" in url:
                return FakeResp(200, master_m3u8, url=url)
            return FakeResp(
                403,
                "<Error><Code>MissingKey</Code><Message>Missing Key-Pair-Id query parameter or cookie value.</Message></Error>",
                url=url,
            )

        http = RecordingHttpMock(handler)
        with self.assertRaises(sr.PipelineError) as ctx:
            asyncio.run(smu.download_hls_to_mp4(http, master_url, "480p", self.tmp, skip_remux=True))

        self.assertEqual(ctx.exception.diag.http_status, 403)
        self.assertEqual(ctx.exception.diag.category, sr.ErrorCategory.MISSING_AUTH_KEY)
        # Ensure NO fabricated Key-Pair-Id was ever sent
        for req in http.requests:
            self.assertNotIn("Key-Pair-Id=", req["url"])

    # 6. Expired signature on variant playlist -> refreshes via authorized /g/relay-fetch?nocache=1 and succeeds!
    def test_06_expired_signature_refreshes_variant_via_authorized_relay(self):
        expired_policy = make_policy_b64(int(time.time()) - 300)
        old_master_url = f"https://d1d34p8vz63oiq.cloudfront.net/lec06/master.m3u8?Policy={expired_policy}&Signature=OldExpiredSig&Key-Pair-Id=APKAOLD"
        master_m3u8_old = "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=900000,RESOLUTION=854x480\nhls/480/main.m3u8\n"
        fresh_master_url = f"https://d1d34p8vz63oiq.cloudfront.net/lec06/master.m3u8?{self.valid_sig_qs}"
        master_m3u8_fresh = f"#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=900000,RESOLUTION=854x480\nhttps://d1d34p8vz63oiq.cloudfront.net/lec06/hls/480/main.m3u8?{self.valid_sig_qs}\n"
        variant_m3u8 = "#EXTM3U\n#EXTINF:10.0,\nseg0.ts\n#EXT-X-ENDLIST\n"
        seg0 = make_fake_seg(b"t06_seg0")
        relay_called = {"n": 0}

        def handler(method, url, headers, jb):
            if "/g/relay-fetch" in url and "nocache=1" in url:
                relay_called["n"] += 1
                self.assertEqual(headers.get("X-MSM-Relay-Key"), "auth_relay_key")
                return FakeResp(200, master_m3u8_fresh, url=fresh_master_url)
            if "Signature=OldExpiredSig" in url:
                return FakeResp(403, "<Error><Code>AccessDenied</Code><Message>Policy expired</Message></Error>")
            if "/hls/480/main.m3u8" in url and "Key-Pair-Id=APKAPARENTKEY" in url:
                return FakeResp(200, variant_m3u8, url=url)
            if "/hls/480/seg0.ts" in url and "Key-Pair-Id=APKAPARENTKEY" in url:
                return FakeResp(200, seg0, url=url)
            return FakeResp(403, "Unexpected unsigned request")

        http = RecordingHttpMock(handler)
        out_path, _, dl_meta = asyncio.run(
            smu.download_hls_to_mp4(
                http,
                old_master_url,
                "480p",
                self.tmp,
                relay_key="auth_relay_key",
                msm_origin="https://msm.example",
                batch_id="batch06",
                video_id="vid06",
                skip_remux=True,
            )
        )
        self.assertGreaterEqual(relay_called["n"], 1)
        self.assertEqual(dl_meta["segments_ok"], 1)
        with open(out_path, "rb") as fh:
            self.assertEqual(fh.read(), seg0)

    # 7. Different-host child URI must NEVER receive parent host's signature or cookies!
    def test_07_different_host_child_uri_does_not_leak_parent_auth(self):
        parent_url = f"https://d1d34p8vz63oiq.cloudfront.net/lec07/master.m3u8?{self.valid_sig_qs}"
        other_cf_host_url = "https://d2unrelated999.cloudfront.net/public/480/main.m3u8"
        other_cdn_url = "https://cdn.other-domain.example/public/480/main.m3u8"

        parent_sig = smu.extract_cf_sig(parent_url)
        parent_host = smu.extract_target_host(parent_url)

        res1 = smu.resolve_rel_url(parent_url, other_cf_host_url, parent_sig=parent_sig, parent_host=parent_host)
        res2 = smu.resolve_rel_url(parent_url, other_cdn_url, parent_sig=parent_sig, parent_host=parent_host)

        self.assertEqual(res1, other_cf_host_url)
        self.assertEqual(res2, other_cdn_url)
        self.assertNotIn("Key-Pair-Id", res1)
        self.assertNotIn("Signature", res1)
        self.assertNotIn("Key-Pair-Id", res2)

        # Also verify signed cookies scoped to d1d34p8vz63oiq.cloudfront.net are NOT sent to unrelated hosts!
        http = RecordingHttpMock(lambda m, u, h, j: FakeResp(200, "ok"))
        fetcher = smu.AdaptiveFetcher(http, parent_sig, "", sig_host=parent_host)
        fetcher.store_cookies_from_headers(
            FakeHeaders({}, set_cookies=["CloudFront-Key-Pair-Id=SECRETCOOKIE; Path=/; Secure"]),
            "d1d34p8vz63oiq.cloudfront.net",
        )
        self.assertIn("CloudFront-Key-Pair-Id=SECRETCOOKIE", fetcher.build_cookie_header("d1d34p8vz63oiq.cloudfront.net"))
        self.assertEqual(fetcher.build_cookie_header("d2unrelated999.cloudfront.net"), "")
        self.assertEqual(fetcher.build_cookie_header("cdn.other-domain.example"), "")

    # 8. Full HLS segment & AES-128 key authentication propagation (relative + absolute same-host segments)
    def test_08_hls_segment_and_key_auth_propagation(self):
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        master_url = f"https://d1d34p8vz63oiq.cloudfront.net/lec08/master.m3u8?{self.valid_sig_qs}"
        master_m3u8 = (
            "#EXTM3U\n"
            "#EXT-X-STREAM-INF:BANDWIDTH=900000,RESOLUTION=854x480\n"
            "hls/480/main.m3u8\n"
        )
        aes_key = b"0123456789abcdef"

        def encrypt_seg(plain: bytes, seq: int) -> bytes:
            pad_len = 16 - (len(plain) % 16)
            padded = plain + bytes([pad_len]) * pad_len
            iv = seq.to_bytes(16, "big")
            enc = Cipher(algorithms.AES(aes_key), modes.CBC(iv)).encryptor()
            return enc.update(padded) + enc.finalize()

        plain0 = make_fake_seg(b"t08_seg0")
        plain1 = make_fake_seg(b"t08_seg1")
        enc0 = encrypt_seg(plain0, 0)
        enc1 = encrypt_seg(plain1, 1)

        variant_m3u8 = (
            "#EXTM3U\n"
            "#EXT-X-MEDIA-SEQUENCE:0\n"
            '#EXT-X-KEY:METHOD=AES-128,URI="../enc.key"\n'
            "#EXTINF:10.0,\n"
            "seg0.ts\n"
            "#EXTINF:10.0,\n"
            "https://d1d34p8vz63oiq.cloudfront.net/lec08/hls/480/seg1.ts\n"
            "#EXT-X-ENDLIST\n"
        )

        def handler(method, url, headers, jb):
            sig = smu.extract_cf_sig(url)
            if sig.get("Key-Pair-Id") != "APKAPARENTKEY" or sig.get("Policy") != self.valid_policy:
                return FakeResp(403, "MissingKey: Missing Key-Pair-Id")
            self.assertEqual(url.count("Key-Pair-Id="), 1)
            if "/master.m3u8" in url:
                return FakeResp(200, master_m3u8, url=url)
            if "/hls/480/main.m3u8" in url:
                return FakeResp(200, variant_m3u8, url=url)
            if "/hls/enc.key" in url:
                return FakeResp(200, aes_key, url=url)
            if "/hls/480/seg0.ts" in url:
                return FakeResp(200, enc0, url=url)
            if "/hls/480/seg1.ts" in url:
                return FakeResp(200, enc1, url=url)
            return FakeResp(404, f"Not found: {url}")

        http = RecordingHttpMock(handler)
        out_path, _, dl_meta = asyncio.run(
            smu.download_hls_to_mp4(http, master_url, "480p", self.tmp, skip_remux=True)
        )
        self.assertEqual(dl_meta["segments_ok"], 2)
        self.assertEqual(dl_meta["segments_total"], 2)
        with open(out_path, "rb") as fh:
            self.assertEqual(fh.read(), plain0 + plain1)


    # 9. Redirected master URL (e.g., relay 302 -> signed CloudFront master.m3u8) propagates auth to relative variant & segments
    def test_09_redirected_master_url_propagates_cloudfront_auth(self):
        entry_url = "https://msm.example/g/relay-fetch?batchId=b09&videoId=v09"
        redirected_master = f"https://d1d34p8vz63oiq.cloudfront.net/lec09/master.m3u8?{self.valid_sig_qs}"
        master_m3u8 = (
            "#EXTM3U\n"
            "#EXT-X-STREAM-INF:BANDWIDTH=900000,RESOLUTION=854x480\n"
            "hls/480/main.m3u8\n"
        )
        variant_m3u8 = "#EXTM3U\n#EXTINF:10.0,\nseg0.ts\n#EXT-X-ENDLIST\n"
        seg0 = make_fake_seg(b"t09_seg0")

        def handler(method, url, headers, jb):
            if "/g/relay-fetch" in url:
                return FakeResp(200, master_m3u8, url=redirected_master)
            sig = smu.extract_cf_sig(url)
            if sig.get("Key-Pair-Id") != "APKAPARENTKEY" or sig.get("Policy") != self.valid_policy:
                return FakeResp(403, "MissingKey: Missing Key-Pair-Id query parameter or cookie value")
            if "/lec09/hls/480/main.m3u8" in url:
                return FakeResp(200, variant_m3u8, url=url)
            if "/lec09/hls/480/seg0.ts" in url:
                return FakeResp(200, seg0, url=url)
            return FakeResp(404, f"Not found: {url}")

        http = RecordingHttpMock(handler)
        out_path, _, dl_meta = asyncio.run(
            smu.download_hls_to_mp4(
                http, entry_url, "480p", self.tmp,
                relay_key="rk_09", msm_origin="https://msm.example",
                batch_id="b09", video_id="v09", skip_remux=True,
            )
        )
        self.assertEqual(dl_meta["segments_ok"], 1)
        with open(out_path, "rb") as fh:
            self.assertEqual(fh.read(), seg0)


    # 10. ?seg=<b64> encoded CDN segment falls back to authorized MSM /g/dl-proxy when direct & external proxy return 403 Host Not Allowed
    def test_10_seg_chunk_routes_via_msm_dl_proxy_when_direct_and_proxy_403(self):
        decoded_cdn = "https://f-cdn.b-s1-qbg.de5.net/chunk_0001.mp4"
        seg_b64 = base64.urlsafe_b64encode(decoded_cdn.encode("utf-8")).decode("ascii").rstrip("=")
        seg_url_in_m3u8 = f"https://pw.studyparcham.in/api/fetch?seg={seg_b64}"
        master_url = "https://studyx1.pages.dev/g/relay-fetch?batchId=b10&videoId=v10"
        m3u8 = f"#EXTM3U\n#EXTINF:240.0,\n{seg_url_in_m3u8}\n#EXT-X-ENDLIST\n"
        seg0 = make_fake_seg(b"t10_fcdn_seg0")
        dl_proxy_calls = []

        def handler(method, url, headers, jb):
            if method == "GET" and "/g/relay-fetch" in url and "batchId=b10" in url:
                return FakeResp(200, m3u8, url=url)
            if method == "GET" and "f-cdn.b-s1-qbg.de5.net" in url:
                if "ext-proxy.example" in url:
                    return FakeResp(403, "Host Not Allowed")
                return FakeResp(403, "Direct GitHub IP blocked")
            if method == "POST" and url == "https://studyx1.pages.dev/g/dl-proxy":
                self.assertEqual(headers.get("X-MSM-Relay-Key"), "rk_10")
                dl_proxy_calls.append(jb.get("url"))
                return FakeResp(200, seg0, headers={"X-MSM-Chunk-Ok": "1"}, url=url)
            return FakeResp(400, '{"ok":false,"error":"Unexpected route"}')

        http = RecordingHttpMock(handler)
        out_path, _, dl_meta = asyncio.run(
            smu.download_hls_to_mp4(
                http,
                master_url,
                "480p",
                self.tmp,
                proxy_base="https://ext-proxy.example",
                relay_key="rk_10",
                msm_origin="https://studyx1.pages.dev",
                batch_id="b10",
                video_id="v10",
                skip_remux=True,
            )
        )
        self.assertEqual(dl_proxy_calls, [seg_url_in_m3u8])
        self.assertEqual(dl_meta["segments_ok"], 1)
        with open(out_path, "rb") as fh:
            self.assertEqual(fh.read(), seg0)


    # 11. Falls back from msm-edge-bridge-orig to decoded msm-edge-bridge, skips blocked seg-proxy on repeat hosts,
    #     and aggregates ALL route errors instead of masking them with seg-proxy: Host Not Allowed.
    def test_11_seg_fallback_and_aggregated_route_diagnostics(self):
        decoded_cdn = "https://f-cdn.b-s1-qbg.de5.net/chunk_0002.mp4"
        seg_b64 = base64.urlsafe_b64encode(decoded_cdn.encode("utf-8")).decode("ascii").rstrip("=")
        seg_url_in_m3u8 = f"https://pw.studyparcham.in/api/fetch?seg={seg_b64}"
        master_url = "https://studyx1.pages.dev/g/relay-fetch?batchId=b11&videoId=v11"
        m3u8 = f"#EXTM3U\n#EXTINF:120.0,\n{seg_url_in_m3u8}\n#EXT-X-ENDLIST\n"
        seg0 = make_fake_seg(b"t11_fcdn_seg0")

        # Sub-case A: orig /g/dl-proxy returns 403, decoded /g/dl-proxy succeeds!
        dl_calls = []
        def handler_ok(method, url, headers, jb):
            if method == "GET" and "/g/relay-fetch" in url:
                return FakeResp(200, m3u8, url=url)
            if method == "POST" and url == "https://studyx1.pages.dev/g/dl-proxy":
                dl_calls.append(jb.get("url"))
                if jb.get("url") == seg_url_in_m3u8:
                    return FakeResp(403, '{"error":"sp-relay:403"}')
                return FakeResp(200, seg0, headers={"X-MSM-Chunk-Ok": "1"}, url=url)
            return FakeResp(403, "Unexpected")

        http_ok = RecordingHttpMock(handler_ok)
        out_path, _, _ = asyncio.run(
            smu.download_hls_to_mp4(
                http_ok, master_url, "480p", self.tmp,
                proxy_base="https://ext-proxy.example",
                relay_key="rk_11", msm_origin="https://studyx1.pages.dev",
                batch_id="b11", video_id="v11", skip_remux=True,
            )
        )
        self.assertEqual(dl_calls, [seg_url_in_m3u8, decoded_cdn])
        with open(out_path, "rb") as fh:
            self.assertEqual(fh.read(), seg0)

        # Sub-case B: ALL routes fail; seg-proxy returns Host Not Allowed; error MUST preserve /g/dl-proxy diagnostics
        #             AND block seg-proxy on subsequent call for the same host.
        proxy_hits = {"n": 0}
        def handler_all_fail(method, url, headers, jb):
            if method == "POST" and url == "https://studyx1.pages.dev/g/dl-proxy":
                return FakeResp(502, '{"error":"Chunk fetch failed (HTTP 403) [direct-clean:html]"}')
            if "ext-proxy.example" in url:
                proxy_hits["n"] += 1
                return FakeResp(403, "Host Not Allowed")
            return FakeResp(403, "Forbidden CDN")

        http_fail = RecordingHttpMock(handler_all_fail)
        fetcher = smu.AdaptiveFetcher(
            http_fail, {}, "", proxy_base="https://ext-proxy.example",
            relay_key="rk_11", msm_origin="https://studyx1.pages.dev",
        )
        with self.assertRaises(sr.PipelineError) as ctx:
            asyncio.run(fetcher.fetch(seg_url_in_m3u8, as_text=False, retries=1, stage="hls_segment"))
        msg = ctx.exception.diag.message
        self.assertIn("msm-edge-bridge-orig:502", msg)
        self.assertIn("msm-edge-bridge:502", msg)
        self.assertIn("seg-proxy:403", msg)
        self.assertIn("f-cdn.b-s1-qbg.de5.net", fetcher.blocked_proxy_hosts)
        self.assertEqual(proxy_hits["n"], 1)

        # Second call skips blocked ext-proxy completely!
        with self.assertRaises(sr.PipelineError):
            asyncio.run(fetcher.fetch(seg_url_in_m3u8, as_text=False, retries=1, stage="hls_segment"))
        self.assertEqual(proxy_hits["n"], 1)



    # 12. Probes frozen Vercel pool (/health), auto-excludes US edge-middleware & 402 relays from SP playlists,
    #     sends bom1-only X-MSM-Proxy-Pool, and races X-MSM-Origin + 34s sp-same-origin + video4 across all bom1 relays!
    def test_12_frozen_vercel_pool_probe_bom1_filter_and_parallel_waves(self):
        smu._PROBED_PROXY_META.clear()
        b_id = "69897f0a1122334455667788"
        s_id = "6aa518a11122334455667788"
        v_id = "6bb619b21122334455667788"
        master_url = f"https://spiderman.sage.run.place/g/relay-fetch?batchId={b_id}&subjectId={s_id}&videoId={v_id}"
        pool_urls = ",".join([
            "https://sage-root-edge-relay.vercel.app/",  # US edge-middleware -> auto-demoted!
            "https://paused402.vercel.app/",             # HTTP 402 -> auto-dropped!
            "https://sagex1relay.vercel.app/",
            "https://sagex2relay.vercel.app/",
            "https://sagex3relay.vercel.app/",
            "https://sagex4relay.vercel.app/",
            "https://sagex5relay.vercel.app/",
        ])
        good_m3u8 = "#EXTM3U\n#EXTINF:10.0,\nhttps://cdn.example.com/seg0.ts\n#EXT-X-ENDLIST\n"

        seen_pool_hdr = {"val": ""}
        seen_origin_hdrs = {}

        def handler_probe_and_wave1(method, url, headers, jb):
            if url.endswith("/health"):
                if "sage-root-edge-relay" in url:
                    return FakeResp(200, '{"ok":true,"runtime":"edge-middleware","region":"bom1"}', headers={"x-vercel-id": "iad1::abc-123"})
                if "paused402" in url:
                    return FakeResp(402, "Payment required DEPLOYMENT_DISABLED")
                return FakeResp(200, '{"ok":true,"runtime":"edge","region":"bom1"}', headers={"x-vercel-id": "bom1::xyz-456"})
            if "/g/relay-fetch" in url:
                seen_pool_hdr["val"] = headers.get("X-MSM-Proxy-Pool", "")
                return FakeResp(503, '{"error":"Upstream /api/fetch temporarily unavailable (HTTP 403 — [edge=US])"}')
            if "sage-root-edge-relay" in url or "paused402" in url:
                raise AssertionError(f"Non-bom1 or dead relay should NOT be hit for SP playlist: {url}")
            if "sagex1relay.vercel.app" in url:
                seen_origin_hdrs["sagex1"] = headers.get("X-MSM-Origin", "")
                raise TimeoutError("Simulated stall on sagex1")
            if "sagex2relay.vercel.app" in url:
                seen_origin_hdrs["sagex2"] = headers.get("X-MSM-Origin", "")
                return FakeResp(200, good_m3u8, url=url)
            return FakeResp(504, "timeout")

        http1 = RecordingHttpMock(handler_probe_and_wave1)
        fetcher1 = smu.AdaptiveFetcher(
            http1, {}, "",
            proxy_base=pool_urls,
            relay_host="spiderman.sage.run.place",
            relay_key="rk_test",
            msm_origin="https://spiderman.sage.run.place",
        )
        asyncio.run(fetcher1.probe_proxy_pool())
        self.assertIn("https://paused402.vercel.app", fetcher1.dead_proxies)
        self.assertIn("https://sage-root-edge-relay.vercel.app", fetcher1.non_bom1_proxies)
        self.assertNotIn("https://sagex1relay.vercel.app", fetcher1.non_bom1_proxies)

        out1 = asyncio.run(fetcher1.fetch(master_url, as_text=True, retries=1, timeout_sec=30, stage="hls_playlist"))
        self.assertTrue(out1.startswith("#EXTM3U"))
        # X-MSM-Proxy-Pool must contain ONLY true bom1 relays (NO sage-root-edge-relay, NO paused402)!
        self.assertIn("https://sagex1relay.vercel.app", seen_pool_hdr["val"])
        self.assertNotIn("sage-root-edge-relay", seen_pool_hdr["val"])
        self.assertNotIn("paused402", seen_pool_hdr["val"])
        # Slot 1 sent X-MSM-Origin fast-track; Slot 2 sent clean sp-mirror without X-MSM-Origin!
        self.assertEqual(seen_origin_hdrs.get("sagex1"), "https://pw.studyparcham.in")
        self.assertEqual(seen_origin_hdrs.get("sagex2"), "")
        # Stalled sagex1 was demoted!
        self.assertIn("https://sagex1relay.vercel.app", fetcher1._proxy_slow_until)

        # Sub-case B: Wave 1 (sagex1..3) all fail -> Wave 2 reaches sagex4/5!
        wave2_hits = []
        def handler_wave2(method, url, headers, jb):
            if "/g/relay-fetch" in url:
                return FakeResp(503, '{"error":"US 403"}')
            if any(f"sagex{i}relay" in url for i in (1, 2, 3)):
                return FakeResp(504, "timeout", headers={"X-Relay-Diag": "sp-clean:timeout"})
            if "sagex4relay" in url or "sagex5relay" in url:
                wave2_hits.append(url)
                return FakeResp(200, good_m3u8, url=url)
            return FakeResp(502, "Unexpected")

        http2 = RecordingHttpMock(handler_wave2)
        fetcher2 = smu.AdaptiveFetcher(
            http2, {}, "",
            proxy_base=pool_urls,
            relay_host="spiderman.sage.run.place",
            relay_key="rk_test",
            msm_origin="https://spiderman.sage.run.place",
        )
        out2 = asyncio.run(fetcher2.fetch(master_url, as_text=True, retries=1, timeout_sec=30, stage="hls_playlist"))
        self.assertTrue(out2.startswith("#EXTM3U"))
        self.assertTrue(len(wave2_hits) >= 1)

        # Sub-case C: Heavy video segments MUST prefer 100GB v3.0-max-quota relays FIRST (preserving 10GB bom1 relay quota)!
        seg_order = fetcher1._active_proxies(rotate=False, prefer_high_quota=True)
        self.assertEqual(seg_order[0][1], "https://sage-root-edge-relay.vercel.app")
        # Meanwhile playlists MUST prefer true bom1 relays FIRST!
        pl_order = fetcher1._active_proxies(rotate=False, bom1_only=True)
        self.assertEqual(pl_order[0][1], "https://sagex2relay.vercel.app")  # sagex1 was demoted after timeout!
        self.assertNotIn("https://sage-root-edge-relay.vercel.app", [u for _, u in pl_order])
        smu._PROBED_PROXY_META.clear()

if __name__ == "__main__":
    unittest.main(verbosity=2)
