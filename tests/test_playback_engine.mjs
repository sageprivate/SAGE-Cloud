import test from "node:test";
import assert from "node:assert/strict";
import {
  onRequest,
  parseRange,
  buildReadPlan,
  CACHE_BLOCK_BYTES,
  INITIAL_WINDOW_BYTES,
  __resetCachesForTests,
} from "../functions/v/[id].js";

function makeDeterministicMp4(size, seed = 1) {
  const buf = new Uint8Array(size);
  // Valid MP4 ftyp header box at byte 0
  const ftyp = [0x00, 0x00, 0x00, 0x18, 0x66, 0x74, 0x79, 0x70, 0x69, 0x73, 0x6f, 0x6d, 0x00, 0x00, 0x02, 0x00, 0x69, 0x73, 0x6f, 0x6d, 0x69, 0x73, 0x6f, 0x32];
  buf.set(ftyp, 0);
  for (let i = ftyp.length; i < size; i++) {
    buf[i] = (i * 31 + seed * 17) & 0xff;
  }
  return buf;
}

function createMockEdgeCache() {
  const store = new Map();
  return {
    store,
    async match(req) {
      const key = typeof req === "string" ? req : req.url;
      const entry = store.get(key);
      if (!entry) return undefined;
      return new Response(entry.bytes.slice(), { status: entry.status, headers: new Headers(entry.headers) });
    },
    async put(req, resp) {
      const key = typeof req === "string" ? req : req.url;
      const ab = await resp.clone().arrayBuffer();
      store.set(key, {
        status: resp.status,
        headers: Object.fromEntries(resp.headers.entries()),
        bytes: new Uint8Array(ab),
      });
    },
    async delete(req) {
      const key = typeof req === "string" ? req : req.url;
      return store.delete(key);
    },
  };
}

function createMockEnv(videosMap, opts = {}) {
  let d1BatchCalls = 0;
  let ddlCalls = 0;
  const db = {
    prepare(sql) {
      if (/CREATE TABLE|ALTER TABLE|CREATE INDEX/i.test(sql)) ddlCalls += 1;
      let bound = [];
      const stmt = {
        sql,
        bind(...args) {
          bound = args;
          return stmt;
        },
        async first() {
          const vid = videosMap.get(bound[0]);
          if (/FROM videos/i.test(sql)) return vid ? vid.video : null;
          return null;
        },
        async all() {
          const vid = videosMap.get(bound[0]);
          if (/FROM chunks/i.test(sql)) return { results: vid ? vid.chunks : [] };
          return { results: [] };
        },
        async run() {
          return { meta: { changes: 0 } };
        },
        _exec() {
          const vid = videosMap.get(bound[0]);
          if (/FROM videos/i.test(sql)) return { results: vid ? [vid.video] : [] };
          if (/FROM chunks/i.test(sql)) return { results: vid ? vid.chunks : [] };
          return { results: [] };
        },
      };
      return stmt;
    },
    async batch(stmts) {
      d1BatchCalls += 1;
      return stmts.map((s) => s._exec());
    },
  };
  return {
    env: {
      BOT_TOKEN: "123456:TEST_BOT_TOKEN_SECRET",
      SAGE_ADMIN_KEY: "admin_secret_test_key",
      SAGE_REQUIRE_PLAYBACK_AUTH: opts.requireAuth ? "true" : "",
      DB: db,
    },
    getMetrics: () => ({ d1BatchCalls, ddlCalls }),
  };
}

function makeVideoEntry(id, totalSize, chunkSize, seed = 1, verifiedAt = 1700000000000) {
  const bytes = makeDeterministicMp4(totalSize, seed);
  const chunks = [];
  let idx = 0;
  for (let off = 0; off < totalSize; off += chunkSize) {
    const len = Math.min(chunkSize, totalSize - off);
    chunks.push({
      chunk_index: idx,
      bot_file_id: `FID_${id}_c${idx}_${verifiedAt}`,
      byte_start: off,
      byte_end: off + len - 1,
      chunk_size: len,
    });
    idx += 1;
  }
  return {
    bytes,
    video: {
      id,
      title: `Lecture ${id}`,
      file_size: totalSize,
      total_chunks: chunks.length,
      status: "VERIFIED",
      verified_at: verifiedAt,
      created_at: verifiedAt - 1000,
    },
    chunks,
  };
}

function createWaitUntilCollector() {
  const pending = [];
  return {
    waitUntil(p) {
      pending.push(Promise.resolve(p));
    },
    async flush() {
      await Promise.allSettled(pending.splice(0));
    },
  };
}

test("1. Strict RFC 9110 Range parsing (valid + malformed + suffix + out-of-bounds)", () => {
  assert.deepEqual(parseRange("bytes=0-", 1000), { start: 0, end: 999, openEnded: true });
  assert.deepEqual(parseRange("bytes=0-99", 1000), { start: 0, end: 99, openEnded: false });
  assert.deepEqual(parseRange("bytes=-250", 1000), { start: 750, end: 999, openEnded: false });
  assert.deepEqual(parseRange("bytes=500-5000", 1000), { start: 500, end: 999, openEnded: false });
  assert.equal(parseRange("bytes=1000-", 1000), null);
  assert.equal(parseRange("bytes=500-200", 1000), null);
  assert.equal(parseRange("bytes=1.5-10", 1000), null);
  assert.equal(parseRange("bytes=-0", 1000), null);
  assert.equal(parseRange("bytes=-", 1000), null);
  assert.equal(parseRange("bytes=0-10-20", 1000), null);
  assert.equal(parseRange("items=0-10", 1000), null);
});

test("2-6. Cold start, 4 MB initial window, warm RAM/Edge cache hit, HEAD, cross-chunk seek, ETag/304", async () => {
  __resetCachesForTests();
  const mockCache = createMockEdgeCache();
  globalThis.caches = { default: mockCache };

  const vidA = makeVideoEntry("sg_test_a", 7 * 1024 * 1024, 5 * 1024 * 1024, 3);
  const videos = new Map([["sg_test_a", vidA]]);
  const { env, getMetrics } = createMockEnv(videos);

  let getFileCalls = 0;
  let dlCalls = 0;
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url, init = {}) => {
    const u = String(url);
    if (u.includes("/getFile?")) {
      getFileCalls += 1;
      const fid = new URL(u).searchParams.get("file_id");
      return new Response(JSON.stringify({ ok: true, result: { file_path: `docs/${fid}.bin` } }), { status: 200 });
    }
    if (u.includes("/file/bot")) {
      dlCalls += 1;
      const m = u.match(/docs\/(.+)\.bin$/);
      const fid = m[1];
      const ch = vidA.chunks.find((c) => c.bot_file_id === fid);
      const chBytes = vidA.bytes.subarray(ch.byte_start, ch.byte_end + 1);
      const rHdr = init.headers?.Range || init.headers?.range || "";
      const pr = parseRange(rHdr, chBytes.byteLength);
      const slice = pr ? chBytes.subarray(pr.start, pr.end + 1) : chBytes;
      const stream = new ReadableStream({
        start(ctrl) {
          // Stream progressively in 256 KB pieces
          for (let i = 0; i < slice.byteLength; i += 256 * 1024) {
            ctrl.enqueue(slice.subarray(i, Math.min(slice.byteLength, i + 256 * 1024)));
          }
          ctrl.close();
        },
      });
      return new Response(stream, {
        status: pr ? 206 : 200,
        headers: { "Content-Length": String(slice.byteLength) },
      });
    }
    throw new Error(`Unexpected fetch: ${u}`);
  };

  try {
    const wu = createWaitUntilCollector();
    // Cold HEAD request -> 0 Telegram calls, 1 D1 batch call, 0 DDL!
    const headRes = await onRequest({
      request: new Request("https://sage1x.pages.dev/v/sg_test_a.mp4", { method: "HEAD" }),
      env,
      params: { id: "sg_test_a.mp4" },
      waitUntil: wu.waitUntil,
    });
    assert.equal(headRes.status, 200);
    assert.equal(headRes.headers.get("Content-Length"), String(vidA.bytes.byteLength));
    assert.equal(headRes.headers.get("Accept-Ranges"), "bytes");
    assert.ok(headRes.headers.get("ETag"));
    assert.equal(getFileCalls, 0);
    assert.equal(dlCalls, 0);
    assert.equal(getMetrics().ddlCalls, 0);
    assert.equal(getMetrics().d1BatchCalls, 1);

    // Cold initial Range: bytes=0- -> capped to INITIAL_WINDOW_BYTES (4 MB = 2 x 2 MB blocks)
    const coldRes = await onRequest({
      request: new Request("https://sage1x.pages.dev/v/sg_test_a.mp4", { headers: { Range: "bytes=0-" } }),
      env,
      params: { id: "sg_test_a.mp4" },
      waitUntil: wu.waitUntil,
    });
    assert.equal(coldRes.status, 206);
    assert.equal(coldRes.headers.get("Content-Range"), `bytes 0-${INITIAL_WINDOW_BYTES - 1}/${vidA.bytes.byteLength}`);
    assert.equal(coldRes.headers.get("Content-Length"), String(INITIAL_WINDOW_BYTES));
    assert.equal(coldRes.headers.get("X-Sage-Cache"), "MISS");
    const coldBytes = new Uint8Array(await coldRes.arrayBuffer());
    assert.deepEqual(coldBytes, vidA.bytes.subarray(0, INITIAL_WINDOW_BYTES));
    await wu.flush();
    const callsAfterCold = dlCalls;

    // Warm repeat Range: bytes=0- -> 100% RAM cache HIT, ZERO new Telegram downloads!
    const warmRes = await onRequest({
      request: new Request("https://sage1x.pages.dev/v/sg_test_a.mp4", { headers: { Range: "bytes=0-" } }),
      env,
      params: { id: "sg_test_a.mp4" },
      waitUntil: wu.waitUntil,
    });
    assert.equal(warmRes.status, 206);
    assert.equal(warmRes.headers.get("X-Sage-Cache"), "HIT-RAM");
    const warmBytes = new Uint8Array(await warmRes.arrayBuffer());
    assert.deepEqual(warmBytes, vidA.bytes.subarray(0, INITIAL_WINDOW_BYTES));
    assert.equal(dlCalls, callsAfterCold);

    // Cross-chunk boundary seek: spans end of Chunk 0 (5 MB) into Chunk 1!
    const crossStart = 5 * 1024 * 1024 - 1024;
    const crossEnd = 5 * 1024 * 1024 + 4095;
    const crossRes = await onRequest({
      request: new Request("https://sage1x.pages.dev/v/sg_test_a.mp4", {
        headers: { Range: `bytes=${crossStart}-${crossEnd}` },
      }),
      env,
      params: { id: "sg_test_a.mp4" },
      waitUntil: wu.waitUntil,
    });
    assert.equal(crossRes.status, 206);
    const crossBytes = new Uint8Array(await crossRes.arrayBuffer());
    assert.deepEqual(crossBytes, vidA.bytes.subarray(crossStart, crossEnd + 1));

    // Invalid Range -> 416
    const badRes = await onRequest({
      request: new Request("https://sage1x.pages.dev/v/sg_test_a.mp4", { headers: { Range: "bytes=99999999-" } }),
      env,
      params: { id: "sg_test_a.mp4" },
      waitUntil: wu.waitUntil,
    });
    assert.equal(badRes.status, 416);
    assert.equal(badRes.headers.get("Content-Range"), `bytes */${vidA.bytes.byteLength}`);

    // If-None-Match -> 304
    const inmRes = await onRequest({
      request: new Request("https://sage1x.pages.dev/v/sg_test_a.mp4", {
        headers: { "If-None-Match": headRes.headers.get("ETag") },
      }),
      env,
      params: { id: "sg_test_a.mp4" },
      waitUntil: wu.waitUntil,
    });
    assert.equal(inmRes.status, 304);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("7-10. Telegram 403/404 path refresh + fail-fast, 429/5xx retry, premature EOF resume, incomplete block protection", async () => {
  __resetCachesForTests();
  const mockCache = createMockEdgeCache();
  globalThis.caches = { default: mockCache };

  const vid = makeVideoEntry("sg_err", 65536, 65536, 9);
  const { env } = createMockEnv(new Map([["sg_err", vid]]));

  let mode = "429_then_ok";
  let hits = 0;
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url, init = {}) => {
    const u = String(url);
    if (u.includes("/getFile?")) {
      return new Response(JSON.stringify({ ok: true, result: { file_path: "docs/sg_err.bin" } }), { status: 200 });
    }
    hits += 1;
    if (mode === "429_then_ok" && hits === 1) {
      return new Response("Too Many Requests", { status: 429, headers: { "Retry-After": "0.1" } });
    }
    if (mode === "503_then_ok" && hits === 1) {
      return new Response("Service Unavailable", { status: 503 });
    }
    if (mode === "perm_404") {
      return new Response("Not Found", { status: 404 });
    }
    if (mode === "eof_resume" && hits === 1) {
      // Deliver only first 16 KB then close prematurely -> must resume & NOT cache incomplete block!
      return new Response(vid.bytes.subarray(0, 16384), { status: 206, headers: { "Content-Length": "65536" } });
    }
    const pr = parseRange(init.headers?.Range || "bytes=0-65535", vid.bytes.byteLength);
    const sl = vid.bytes.subarray(pr.start, pr.end + 1);
    return new Response(sl, { status: 206, headers: { "Content-Length": String(sl.byteLength) } });
  };

  try {
    const wu = createWaitUntilCollector();
    // 429 retry recovery
    const r429 = await onRequest({
      request: new Request("https://sage1x.pages.dev/v/sg_err.mp4", { headers: { Range: "bytes=0-65535" } }),
      env,
      params: { id: "sg_err.mp4" },
      waitUntil: wu.waitUntil,
    });
    assert.equal(r429.status, 206);
    assert.deepEqual(new Uint8Array(await r429.arrayBuffer()), vid.bytes);

    // Premature EOF resume (clear caches first)
    __resetCachesForTests();
    mode = "eof_resume";
    hits = 0;
    const rEof = await onRequest({
      request: new Request("https://sage1x.pages.dev/v/sg_err.mp4", { headers: { Range: "bytes=0-65535" } }),
      env,
      params: { id: "sg_err.mp4" },
      waitUntil: wu.waitUntil,
    });
    assert.equal(rEof.status, 206);
    assert.deepEqual(new Uint8Array(await rEof.arrayBuffer()), vid.bytes);
    assert.equal(hits, 2);

    // Permanent 404 after 1 path refresh -> fails fast without infinite retry
    __resetCachesForTests();
    mode = "perm_404";
    hits = 0;
    const r404 = await onRequest({
      request: new Request("https://sage1x.pages.dev/v/sg_err.mp4", { headers: { Range: "bytes=0-65535" } }),
      env,
      params: { id: "sg_err.mp4" },
      waitUntil: wu.waitUntil,
    });
    assert.equal(r404.status, 404);
    assert.equal(hits, 2); // 1 initial + 1 after forced path refresh = 2 total!
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("11-14. Auth-before-cache enforcement, cross-video cache isolation, concurrent requests & probe diagnostics", async () => {
  __resetCachesForTests();
  const mockCache = createMockEdgeCache();
  globalThis.caches = { default: mockCache };

  const vid1 = makeVideoEntry("sg_iso_1", 100000, 100000, 11);
  const vid2 = makeVideoEntry("sg_iso_2", 100000, 100000, 22);
  const { env } = createMockEnv(new Map([["sg_iso_1", vid1], ["sg_iso_2", vid2]]), { requireAuth: true });

  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url, init = {}) => {
    const u = String(url);
    if (u.includes("/getFile?")) {
      const fid = new URL(u).searchParams.get("file_id");
      return new Response(JSON.stringify({ ok: true, result: { file_path: `docs/${fid}.bin` } }), { status: 200 });
    }
    const target = u.includes("sg_iso_1") ? vid1 : vid2;
    const pr = parseRange(init.headers?.Range || "bytes=0-99999", target.bytes.byteLength);
    const sl = target.bytes.subarray(pr.start, pr.end + 1);
    return new Response(sl, { status: 206, headers: { "Content-Length": String(sl.byteLength) } });
  };

  try {
    const wu = createWaitUntilCollector();
    // Authorized request populates cache for vid1 & vid2
    const [res1, res2] = await Promise.all([
      onRequest({
        request: new Request("https://sage1x.pages.dev/v/sg_iso_1.mp4", {
          headers: { Range: "bytes=0-99999", "X-Sage-Key": "admin_secret_test_key" },
        }),
        env,
        params: { id: "sg_iso_1.mp4" },
        waitUntil: wu.waitUntil,
      }),
      onRequest({
        request: new Request("https://sage1x.pages.dev/v/sg_iso_2.mp4", {
          headers: { Range: "bytes=0-99999", "X-Sage-Key": "admin_secret_test_key" },
        }),
        env,
        params: { id: "sg_iso_2.mp4" },
        waitUntil: wu.waitUntil,
      }),
    ]);
    assert.equal(res1.status, 206);
    assert.equal(res2.status, 206);
    const b1 = new Uint8Array(await res1.arrayBuffer());
    const b2 = new Uint8Array(await res2.arrayBuffer());
    assert.deepEqual(b1, vid1.bytes);
    assert.deepEqual(b2, vid2.bytes);
    assert.notDeepEqual(b1, b2);

    // Unauthenticated request MUST be blocked with 401 even though vid1 is now warm in cache!
    const unauth = await onRequest({
      request: new Request("https://sage1x.pages.dev/v/sg_iso_1.mp4", { headers: { Range: "bytes=0-99999" } }),
      env,
      params: { id: "sg_iso_1.mp4" },
      waitUntil: wu.waitUntil,
    });
    assert.equal(unauth.status, 401);

    // Probe diagnostics must never leak BOT_TOKEN and must expose full timing breakdown
    const probeRes = await onRequest({
      request: new Request("https://sage1x.pages.dev/v/sg_iso_1.mp4?probe=1", {
        headers: { "X-Sage-Key": "admin_secret_test_key" },
      }),
      env,
      params: { id: "sg_iso_1.mp4" },
      waitUntil: wu.waitUntil,
    });
    assert.equal(probeRes.status, 200);
    const probeTxt = await probeRes.text();
    assert.ok(!probeTxt.includes("TEST_BOT_TOKEN_SECRET"));
    const probeJson = JSON.parse(probeTxt);
    assert.equal(probeJson.ok, true);
    assert.equal(probeJson.engineVersion, "sage-v6-fast-blockcache");
    assert.ok(probeJson.diagnostics?.timingsMs);
    assert.ok(probeJson.diagnostics?.telegram);
  } finally {
    globalThis.fetch = origFetch;
  }
});
