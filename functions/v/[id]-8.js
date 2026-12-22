import { CORS_HEADERS, metaCacheRequest, validateChunkManifest, verifyAuth } from "../_lib/db.js";

// ============================================================================
// S.A.G.E Cloud — Ultra-Fast Parallel Sliding-Window Streaming Engine (v7)
// Fixes real-world slow startup on large MP4s (e.g. 7 MB+ faststart moov atoms):
//   1. Full Chunk-0 startup window (up to 19 MB, min 12 MB) so 7-15 MB `moov` +
//      initial playable keyframes arrive in ONE continuous HTTP 206 stream
//      (eliminates multi-roundtrip Range stalls caused by 4 MB cutoff)
//   2. Parallel 4x Sliding-Window Virtual Segmentation (inspired by Marya v8):
//      - Slot 0 & 1: 512 KB (instant TTFB!)
//      - Slots 2..8: 1 MB (streams 7 MB moov + keyframes at 4x Telegram speed!)
//      - Remaining slots: 2 MB (keeps total subrequests <= 15 per 19 MB chunk,
//        safely under Cloudflare Pages Free 50-subrequest limit)
//   3. Two-Tier Deterministic Segment Cache:
//      - Tier 1: Bounded 24 MB LRU isolate RAM cache (works immediately on *.pages.dev)
//      - Tier 2: Synthetic HTTP 200 Cloudflare Edge Cache API (auto-active on custom domains)
//   4. Zero DDL / ensureSchema() on playback hot path (1-roundtrip D1 batch lookup)
//   5. Strict RFC 9110 Range, HEAD, ETag, If-None-Match, If-Range & 416 compliance
//   6. Per-read body idle timeout (12s), mid-segment tail recovery, incomplete-segment
//      cache protection, and immediate AbortController cleanup on client disconnect
// ============================================================================

export const INITIAL_FIRST_SEG_BYTES = 512 * 1024;          // 512 KB first two slots (fast TTFB)
export const MEDIUM_SEG_BYTES = 1024 * 1024;                // 1 MB slots for 1..8 MB (moov turbo zone)
export const LARGE_SEG_BYTES = 2 * 1024 * 1024;             // 2 MB slots beyond 8 MB (low subrequest count)
export const MIN_INITIAL_WINDOW_BYTES = 12 * 1024 * 1024;   // Minimum 12 MB startup window (or full Chunk 0)
export const SEEK_WINDOW_BYTES = 8 * 1024 * 1024;           // 8 MB open-ended seek window (covers tail moov too)
export const MAX_PARALLEL_SEGMENTS = 4;                     // 4x concurrent Telegram Range fetches (4x throughput!)
const MID_SLOT_SKIP_LIMIT_BYTES = 128 * 1024;               // Avoid >128 KB wasted prefix on unaligned cold seeks
const MAX_RAM_CACHE_BYTES = 24 * 1024 * 1024;               // 24 MB hard isolate RAM ceiling (OOM-safe)
const SEG_RAM_TTL_MS = 10 * 60 * 1000;                      // 10 min RAM segment TTL
const META_RAM_TTL_MS = 10 * 60 * 1000;                     // 10 min RAM video metadata TTL
const PATH_RAM_TTL_MS = 40 * 60 * 1000;                     // 40 min RAM Telegram file_path TTL (TG expires ~60m)
const TG_GETFILE_TIMEOUT_MS = 8000;                         // 8s timeout for Telegram getFile
const TG_HEADER_TIMEOUT_MS = 15000;                         // 15s connect + header TTFB timeout
const TG_BODY_IDLE_TIMEOUT_MS = 12000;                      // 12s per-read stalled-body idle timeout
const TG_MAX_RETRIES = 3;
const MAX_IN_STREAM_RESUMES = 2;

let isolateRequestCount = 0;

const videoMetaRam = new Map();
const tgPathRam = new Map();
const inFlightMeta = new Map();
const inFlightPaths = new Map();

// Bounded byte-budget LRU RAM cache for deterministic virtual segments (prevents Worker 128 MB OOM)
const segRamMap = new Map();
let segRamTotalBytes = 0;

export function __resetCachesForTests() {
  videoMetaRam.clear();
  tgPathRam.clear();
  inFlightMeta.clear();
  inFlightPaths.clear();
  segRamMap.clear();
  segRamTotalBytes = 0;
  isolateRequestCount = 0;
}

function nowMs() {
  return typeof performance !== "undefined" && typeof performance.now === "function"
    ? performance.now()
    : Date.now();
}

function roundMs(v) {
  return Math.max(0, Math.round(Number(v || 0) * 10) / 10);
}

function getDefaultCache() {
  try {
    if (typeof caches !== "undefined" && caches && caches.default) {
      return caches.default;
    }
  } catch (_) {}
  return null;
}

function canAttemptEdgeCache(hostname) {
  const h = String(hostname || "").toLowerCase();
  if (!h || h === "localhost" || h === "127.0.0.1") return false;
  return Boolean(getDefaultCache());
}

function pruneMap(map, maxSize, isExpired) {
  if (map.size <= maxSize) return;
  for (const [k, v] of map) {
    if (isExpired(v) || map.size > maxSize) map.delete(k);
    if (map.size <= Math.floor(maxSize * 0.8)) break;
  }
}

function ramSegGet(key, expectedLen) {
  const entry = segRamMap.get(key);
  if (!entry) return null;
  const now = Date.now();
  if (now >= entry.exp || !entry.bytes || entry.bytes.byteLength !== expectedLen) {
    segRamTotalBytes = Math.max(0, segRamTotalBytes - (entry.size || 0));
    segRamMap.delete(key);
    return null;
  }
  segRamMap.delete(key);
  segRamMap.set(key, entry);
  return entry.bytes;
}

function ramSegSet(key, bytes, expectedLen) {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength !== expectedLen) return false;
  if (bytes.byteLength === 0 || bytes.byteLength > LARGE_SEG_BYTES) return false;
  const now = Date.now();

  const existing = segRamMap.get(key);
  if (existing) {
    segRamTotalBytes = Math.max(0, segRamTotalBytes - existing.size);
    segRamMap.delete(key);
  }

  if (segRamTotalBytes + bytes.byteLength > MAX_RAM_CACHE_BYTES) {
    for (const [k, v] of segRamMap) {
      if (now >= v.exp) {
        segRamTotalBytes = Math.max(0, segRamTotalBytes - v.size);
        segRamMap.delete(k);
      }
    }
  }

  while (segRamMap.size > 0 && segRamTotalBytes + bytes.byteLength > MAX_RAM_CACHE_BYTES) {
    const oldestKey = segRamMap.keys().next().value;
    const oldestVal = segRamMap.get(oldestKey);
    segRamTotalBytes = Math.max(0, segRamTotalBytes - (oldestVal?.size || 0));
    segRamMap.delete(oldestKey);
  }

  segRamMap.set(key, { bytes, size: bytes.byteLength, exp: now + SEG_RAM_TTL_MS });
  segRamTotalBytes += bytes.byteLength;
  return true;
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function parseRetryAfterMs(headers, fallbackMs = 1000) {
  const raw = headers?.get?.("Retry-After");
  if (!raw) return fallbackMs;
  const sec = Number(raw);
  if (Number.isFinite(sec) && sec > 0) {
    return Math.min(8000, Math.max(250, Math.floor(sec * 1000)));
  }
  const dateMs = Date.parse(raw);
  if (Number.isFinite(dateMs)) {
    const delta = dateMs - Date.now();
    if (delta > 0) return Math.min(8000, Math.max(250, delta));
  }
  return fallbackMs;
}

function createPermanentError(message, status = 0) {
  const err = new Error(message);
  err.permanent = true;
  if (status) err.status = status;
  return err;
}

function linkAbortSignals(signals, childCtrl) {
  const unlinks = [];
  for (const sig of signals) {
    if (!sig) continue;
    if (sig.aborted) {
      childCtrl.abort();
      return () => {};
    }
    const onAbort = () => childCtrl.abort();
    sig.addEventListener("abort", onAbort, { once: true });
    unlinks.push(() => sig.removeEventListener("abort", onAbort));
  }
  return () => {
    for (const fn of unlinks) {
      try { fn(); } catch (_) {}
    }
  };
}

// Fetch with header timeout that keeps AbortController alive for body-idle timeout & disconnect cancel
async function fetchWithHeaderTimeout(url, options = {}, timeoutMs = 15000, parentSignals = []) {
  const ctrl = new AbortController();
  const unlink = linkAbortSignals(parentSignals, ctrl);
  let headerTimedOut = false;
  const timer = setTimeout(() => {
    headerTimedOut = true;
    ctrl.abort();
  }, timeoutMs);
  try {
    const resp = await fetch(url, { ...options, signal: ctrl.signal });
    clearTimeout(timer);
    return { resp, ctrl, cleanup: unlink };
  } catch (err) {
    clearTimeout(timer);
    unlink();
    if (headerTimedOut) {
      const te = new Error(`Upstream header timeout after ${timeoutMs}ms`);
      te.code = "HEADER_TIMEOUT";
      throw te;
    }
    throw err;
  }
}

async function readWithIdleTimeout(reader, idleMs, upstreamCtrl) {
  let timer = null;
  let timedOut = false;
  try {
    const timeoutPromise = new Promise((_, reject) => {
      timer = setTimeout(() => {
        timedOut = true;
        try { upstreamCtrl?.abort(); } catch (_) {}
        const err = new Error(`Upstream body read stalled for ${idleMs}ms`);
        err.code = "BODY_IDLE_TIMEOUT";
        reject(err);
      }, idleMs);
    });
    return await Promise.race([reader.read(), timeoutPromise]);
  } catch (err) {
    if (timedOut) {
      await reader.cancel().catch(() => {});
    }
    throw err;
  } finally {
    if (timer !== null) clearTimeout(timer);
  }
}

export function parseRange(header, totalSize) {
  if (!header || !Number.isInteger(totalSize) || totalSize <= 0) return null;
  const trimmed = String(header).trim();
  if (!/^bytes=/i.test(trimmed)) return null;
  const spec = trimmed.slice(6).split(",")[0].trim();
  const parts = spec.split("-");
  if (parts.length !== 2) return null;
  const sStr = parts[0].trim();
  const eStr = parts[1].trim();
  if (!/^\d*$/.test(sStr) || !/^\d*$/.test(eStr)) return null;
  if (sStr === "" && eStr === "") return null;

  let start, end;
  let openEnded = false;
  if (sStr === "") {
    const suffix = Number(eStr);
    if (!Number.isSafeInteger(suffix) || suffix <= 0) return null;
    start = Math.max(0, totalSize - suffix);
    end = totalSize - 1;
  } else {
    start = Number(sStr);
    if (!Number.isSafeInteger(start) || start < 0 || start >= totalSize) return null;
    if (eStr === "") {
      end = totalSize - 1;
      openEnded = true;
    } else {
      end = Number(eStr);
      if (!Number.isSafeInteger(end) || end < start) return null;
    }
  }
  return { start, end: Math.min(end, totalSize - 1), openEnded };
}

function etagMatchesHeader(ifNoneMatch, etag) {
  if (!ifNoneMatch || !etag) return false;
  const raw = String(ifNoneMatch).trim();
  if (raw === "*") return true;
  const norm = (s) => {
    const t = s.trim();
    return t.startsWith("W/") || t.startsWith("w/") ? t.slice(2) : t;
  };
  const target = norm(etag);
  return raw.split(",").some((part) => norm(part) === target);
}

// Deterministic virtual slot boundaries inside any chunk:
//   - Chunk 0:
//       Slot 0: 0..512 KB (fast TTFB!)
//       Slot 1: 512 KB..1 MB (aligns to 1 MB)
//       Slots 2..8: 1 MB each (1..8 MB -> full faststart moov turbo zone at 4x parallel!)
//       Slots 9+: 2 MB each (8..19 MB -> keeps total slots <= 15 per 19 MB chunk)
//   - Chunks 1+:
//       2 MB uniform slots (or 1 MB first two slots for responsive cross-chunk seeks)
export function getChunkVirtualSlots(chunkIndex, chunkSize) {
  const slots = [];
  let pos = 0;
  let slotIdx = 0;

  while (pos < chunkSize) {
    let step;
    if (chunkIndex === 0) {
      if (pos < 1024 * 1024) step = INITIAL_FIRST_SEG_BYTES;       // 512 KB (0..512K, 512K..1M)
      else if (pos < 8 * 1024 * 1024) step = MEDIUM_SEG_BYTES;     // 1 MB (1M..8M)
      else step = LARGE_SEG_BYTES;                                 // 2 MB (8M..19M)
    } else {
      if (pos < 2 * 1024 * 1024) step = MEDIUM_SEG_BYTES;          // 1 MB (0..2M)
      else step = LARGE_SEG_BYTES;                                 // 2 MB (2M..19M)
    }
    const end = Math.min(chunkSize - 1, pos + step - 1);
    slots.push({ slotIdx, slotStart: pos, slotEnd: end, slotLen: end - pos + 1 });
    pos = end + 1;
    slotIdx += 1;
  }
  return slots;
}

export function buildReadPlan(chunks, start, end, { allowVirtualCache = true } = {}) {
  const ops = [];
  let lastChunkArrayIdx = -1;

  for (let i = 0; i < chunks.length; i++) {
    const ch = chunks[i];
    if (ch.byte_end < start || ch.byte_start > end) continue;
    lastChunkArrayIdx = i;

    const localStart = Math.max(0, start - ch.byte_start);
    const localEnd = Math.min(ch.chunk_size - 1, end - ch.byte_start);

    if (!allowVirtualCache) {
      // ?dl=1 full download mode: 1 subrequest per 19 MB chunk (zero 50-subrequest limit issues!)
      ops.push({
        ch,
        slotIdx: -1,
        slotStart: localStart,
        slotEnd: localEnd,
        slotExpectedLen: localEnd - localStart + 1,
        sliceStart: localStart,
        sliceEnd: localEnd,
        useSegCache: false,
      });
      continue;
    }

    const slots = getChunkVirtualSlots(ch.chunk_index, ch.chunk_size);
    for (let s = 0; s < slots.length; s++) {
      const sl = slots[s];
      if (sl.slotEnd < localStart || sl.slotStart > localEnd) continue;
      ops.push({
        ch,
        slotIdx: sl.slotIdx,
        slotStart: sl.slotStart,
        slotEnd: sl.slotEnd,
        slotExpectedLen: sl.slotLen,
        sliceStart: Math.max(localStart, sl.slotStart),
        sliceEnd: Math.min(localEnd, sl.slotEnd),
        useSegCache: true,
      });
    }
  }
  return { ops, lastChunkArrayIdx };
}

function buildSegCacheIdentity(urlObj, videoId, versionTag, ch, slotIdx, slotStart, slotEnd) {
  const fileSig = String(ch.bot_file_id || "").slice(-16).replace(/[^a-zA-Z0-9_-]/g, "");
  const ramKey = `v7:${videoId}:${versionTag}:${ch.chunk_index}:${fileSig}:${slotIdx}:${slotStart}-${slotEnd}`;
  const edgeUrl = `${urlObj.origin}/__sage_seg_v7/${encodeURIComponent(videoId)}/${encodeURIComponent(versionTag)}/${ch.chunk_index}/${encodeURIComponent(fileSig)}/${slotIdx}/${slotStart}-${slotEnd}`;
  return { ramKey, edgeReq: new Request(edgeUrl, { method: "GET" }) };
}

async function readSegFromEdgeCache(edgeReq, expectedLen, hostname) {
  if (!canAttemptEdgeCache(hostname)) return null;
  const cache = getDefaultCache();
  if (!cache) return null;
  try {
    const hit = await cache.match(edgeReq);
    if (!hit || hit.status !== 200) return null;
    const cl = Number(hit.headers.get("Content-Length") || 0);
    if (cl > 0 && cl !== expectedLen) {
      await cache.delete(edgeReq).catch(() => {});
      return null;
    }
    const buf = new Uint8Array(await hit.arrayBuffer());
    if (buf.byteLength !== expectedLen) {
      await cache.delete(edgeReq).catch(() => {});
      return null;
    }
    return buf;
  } catch (_) {
    return null;
  }
}

function writeSegToEdgeCache(edgeReq, bytes, expectedLen, hostname, waitUntil) {
  if (!canAttemptEdgeCache(hostname)) return;
  if (!(bytes instanceof Uint8Array) || bytes.byteLength !== expectedLen) return;
  const cache = getDefaultCache();
  if (!cache) return;
  const putPromise = cache
    .put(
      edgeReq,
      new Response(bytes, {
        status: 200,
        headers: {
          "Content-Type": "application/octet-stream",
          "Content-Length": String(expectedLen),
          "Cache-Control": "public, max-age=86400, immutable",
        },
      })
    )
    .catch(() => {});
  if (typeof waitUntil === "function") waitUntil(putPromise);
}

// D1 playback metadata lookup — ZERO ensureSchema() DDL on hot path, 1 single D1 batch round-trip!
async function getVideoMetaCached(env, urlObj, videoId, waitUntil, stats, bypassCache = false) {
  const t0 = nowMs();
  const now = Date.now();
  if (!bypassCache) {
    const ramHit = videoMetaRam.get(videoId);
    if (ramHit && now < ramHit.exp) {
      stats.metaCache = "HIT-RAM";
      stats.d1MetaMs += nowMs() - t0;
      return ramHit.data;
    }
    if (inFlightMeta.has(videoId)) {
      try {
        const shared = await inFlightMeta.get(videoId);
        if (shared) {
          stats.metaCache = "HIT-COALESCED";
          stats.d1MetaMs += nowMs() - t0;
          return shared;
        }
      } catch (_) {}
    }
  }

  const useEdge = canAttemptEdgeCache(urlObj.hostname);
  const cReq = useEdge ? metaCacheRequest(videoId, urlObj.origin) : null;
  const cache = useEdge ? getDefaultCache() : null;

  const job = (async () => {
    if (cReq && cache && !bypassCache) {
      try {
        const edgeHit = await cache.match(cReq);
        if (edgeHit) {
          const parsed = await edgeHit.json();
          if (parsed && parsed.video && Array.isArray(parsed.chunks) && parsed.chunks.length) {
            videoMetaRam.set(videoId, { data: parsed, exp: Date.now() + META_RAM_TTL_MS });
            pruneMap(videoMetaRam, 240, (v) => Date.now() >= v.exp);
            stats.metaCache = "HIT-EDGE";
            return parsed;
          }
        }
      } catch (_) {}
    }

    let video = null;
    let chunks = [];
    try {
      const qVideo = env.DB.prepare(
        `SELECT id, title, file_size, total_chunks, status, verified_at, created_at FROM videos WHERE id = ?`
      ).bind(videoId);
      const qChunks = env.DB.prepare(
        `SELECT chunk_index, bot_file_id, byte_start, byte_end, chunk_size
         FROM chunks WHERE video_id = ? ORDER BY chunk_index ASC`
      ).bind(videoId);

      if (typeof env.DB.batch === "function") {
        const [vRes, cRes] = await env.DB.batch([qVideo, qChunks]);
        video = (vRes?.results && vRes.results[0]) || null;
        chunks = cRes?.results || [];
      } else {
        const [vRow, cRes] = await Promise.all([qVideo.first(), qChunks.all()]);
        video = vRow || null;
        chunks = cRes?.results || [];
      }
    } catch (err) {
      const msg = String(err?.message || err);
      if (/no such table/i.test(msg)) return null;
      throw err;
    }

    if (!video || !video.total_chunks || !chunks.length) return null;

    const versionTag = String(video.verified_at || video.created_at || 0);
    const data = { video, chunks, versionTag };
    videoMetaRam.set(videoId, { data, exp: Date.now() + META_RAM_TTL_MS });
    pruneMap(videoMetaRam, 240, (v) => Date.now() >= v.exp);
    stats.metaCache = "MISS-D1";

    if (cReq && cache && typeof waitUntil === "function") {
      waitUntil(
        cache
          .put(
            cReq,
            new Response(JSON.stringify(data), {
              status: 200,
              headers: { "Content-Type": "application/json", "Cache-Control": "public, max-age=3600" },
            })
          )
          .catch(() => {})
      );
    }
    return data;
  })();

  if (!bypassCache) inFlightMeta.set(videoId, job);
  try {
    return await job;
  } finally {
    stats.d1MetaMs += nowMs() - t0;
    if (!bypassCache && inFlightMeta.get(videoId) === job) {
      inFlightMeta.delete(videoId);
    }
  }
}

async function getTelegramFilePath(urlObj, botToken, fileId, forceRefresh, waitUntil, stats, parentSignals = [], reqPathMap = null) {
  const now = Date.now();
  if (!forceRefresh) {
    const ramHit = tgPathRam.get(fileId);
    if (ramHit && now < ramHit.exp) {
      return ramHit.path;
    }
    // Request-local deduplication (safe for 4x parallel workers inside the SAME request without cross-request I/O!)
    if (reqPathMap && reqPathMap.has(fileId)) {
      return await reqPathMap.get(fileId);
    }
  } else {
    tgPathRam.delete(fileId);
    if (reqPathMap) reqPathMap.delete(fileId);
  }

  const inflightKey = `${fileId}:${forceRefresh ? 1 : 0}`;
  if (!reqPathMap && inFlightPaths.has(inflightKey)) {
    try {
      const shared = await inFlightPaths.get(inflightKey);
      if (shared) return shared;
    } catch (_) {}
  }

  const useEdge = canAttemptEdgeCache(urlObj.hostname);
  const cache = useEdge ? getDefaultCache() : null;
  const cacheKey = useEdge ? new Request(`${urlObj.origin}/__sage_tgpath_v7/${encodeURIComponent(fileId)}`) : null;

  const job = (async () => {
    if (cacheKey && cache && !forceRefresh) {
      try {
        const cached = await cache.match(cacheKey);
        if (cached && cached.status === 200) {
          const p = await cached.text();
          if (p) {
            tgPathRam.set(fileId, { path: p, exp: Date.now() + PATH_RAM_TTL_MS });
            pruneMap(tgPathRam, 600, (v) => Date.now() >= v.exp);
            return p;
          }
        }
      } catch (_) {}
    }

    let lastErr = null;
    for (let attempt = 0; attempt < TG_MAX_RETRIES; attempt++) {
      const tCall = nowMs();
      try {
        stats.tgGetFileCalls += 1;
        const { resp: res, cleanup } = await fetchWithHeaderTimeout(
          `https://api.telegram.org/bot${botToken}/getFile?file_id=${encodeURIComponent(fileId)}`,
          {},
          TG_GETFILE_TIMEOUT_MS,
          parentSignals
        );
        try {
          stats.tgGetFileMs += nowMs() - tCall;
          if (res.status === 429) {
            const j429 = await res.json().catch(() => ({}));
            const waitSec = Number(j429?.parameters?.retry_after || 0);
            const waitMs = waitSec > 0 ? Math.min(8000, waitSec * 1000) : parseRetryAfterMs(res.headers, 1000 * (attempt + 1));
            lastErr = new Error("Telegram getFile rate limited (429)");
            if (attempt + 1 < TG_MAX_RETRIES) {
              stats.tgRetries += 1;
              await sleep(waitMs);
              continue;
            }
            throw lastErr;
          }
          if (res.status >= 500) {
            try { await res.body?.cancel?.(); } catch (_) {}
            lastErr = new Error(`Telegram getFile transient HTTP ${res.status}`);
            if (attempt + 1 < TG_MAX_RETRIES) {
              stats.tgRetries += 1;
              await sleep(350 * (attempt + 1) + Math.floor(Math.random() * 200));
              continue;
            }
            throw lastErr;
          }
          if ([400, 401, 403, 404].includes(res.status)) {
            const jErr = await res.json().catch(() => ({}));
            throw createPermanentError(
              `Telegram getFile rejected (HTTP ${res.status}): ${jErr?.description || res.status}`,
              res.status
            );
          }

          const data = await res.json().catch(() => ({}));
          if (!data.ok || !data.result?.file_path) {
            const desc = String(data.description || res.status);
            if (/wrong file_id|invalid file_id|file is too big|not found|unauthorized|forbidden/i.test(desc)) {
              throw createPermanentError(`Telegram getFile failed: ${desc}`, res.status);
            }
            throw new Error(`Telegram getFile failed: ${desc}`);
          }

          const filePath = data.result.file_path;
          tgPathRam.set(fileId, { path: filePath, exp: Date.now() + PATH_RAM_TTL_MS });
          pruneMap(tgPathRam, 600, (v) => Date.now() >= v.exp);

          if (cacheKey && cache && typeof waitUntil === "function") {
            waitUntil(
              cache
                .put(cacheKey, new Response(filePath, { status: 200, headers: { "Cache-Control": "public, max-age=2400" } }))
                .catch(() => {})
            );
          }
          return filePath;
        } finally {
          cleanup();
        }
      } catch (err) {
        lastErr = err;
        const aborted = parentSignals.some((s) => s?.aborted);
        if (err?.permanent || aborted || attempt + 1 >= TG_MAX_RETRIES) {
          throw err;
        }
        stats.tgRetries += 1;
        await sleep(300 * (attempt + 1) + Math.floor(Math.random() * 200));
      }
    }
    throw lastErr || new Error("Telegram getFile failed");
  })();

  if (reqPathMap && !forceRefresh) reqPathMap.set(fileId, job);
  inFlightPaths.set(inflightKey, job);
  try {
    return await job;
  } catch (err) {
    if (reqPathMap && reqPathMap.get(fileId) === job) reqPathMap.delete(fileId);
    throw err;
  } finally {
    if (inFlightPaths.get(inflightKey) === job) {
      inFlightPaths.delete(inflightKey);
    }
  }
}

async function fetchTelegramRange(urlObj, botToken, ch, localStart, localEnd, waitUntil, stats, parentSignals = [], reqPathMap = null) {
  const needLen = localEnd - localStart + 1;
  let forceRefreshPath = false;
  let refreshedOnce = false;
  let lastErr = null;

  for (let attempt = 0; attempt < TG_MAX_RETRIES; attempt++) {
    try {
      const filePath = await getTelegramFilePath(
        urlObj,
        botToken,
        ch.bot_file_id,
        forceRefreshPath,
        waitUntil,
        stats,
        parentSignals,
        reqPathMap
      );
      const tgUrl = `https://api.telegram.org/file/bot${botToken}/${filePath}`;
      const tDl = nowMs();
      stats.tgDownloadCalls += 1;
      const { resp: tgResp, ctrl, cleanup } = await fetchWithHeaderTimeout(
        tgUrl,
        { headers: { Range: `bytes=${localStart}-${localEnd}` } },
        TG_HEADER_TIMEOUT_MS,
        parentSignals
      );
      const headerMs = nowMs() - tDl;
      if (stats.tgFirstByteMs === 0) {
        stats.tgFirstByteMs = headerMs;
      }

      if ((tgResp.ok || tgResp.status === 206) && tgResp.body) {
        const respLen = Number(tgResp.headers.get("Content-Length") || 0);
        if (tgResp.status === 206 && respLen > 0 && respLen < needLen) {
          try { await tgResp.body.cancel(); } catch (_) {}
          cleanup();
          lastErr = new Error(`Telegram 206 Content-Length mismatch (${respLen} < ${needLen})`);
          if (attempt + 1 < TG_MAX_RETRIES) {
            stats.tgRetries += 1;
            await sleep(300 * (attempt + 1));
            continue;
          }
          throw lastErr;
        }
        const isExact206 = tgResp.status === 206 && (!respLen || respLen === needLen);
        const isExactWhole = tgResp.status === 200 && localStart === 0 && (!respLen || respLen === needLen);
        return {
          body: tgResp.body,
          status: tgResp.status,
          respLen,
          skip: isExact206 ? 0 : localStart,
          take: needLen,
          exactZeroCopy: isExact206 || isExactWhole,
          ctrl,
          cleanup,
        };
      }

      const st = tgResp.status;
      const retryMs = st === 429 ? parseRetryAfterMs(tgResp.headers, 1000 * (attempt + 1)) : 0;
      try { await tgResp.body?.cancel?.(); } catch (_) {}
      cleanup();

      if ([401, 403, 404].includes(st)) {
        if (!refreshedOnce) {
          refreshedOnce = true;
          forceRefreshPath = true;
          stats.tgRetries += 1;
          continue;
        }
        throw createPermanentError(`Telegram chunk fetch rejected (HTTP ${st})`, st);
      }
      if (st === 429 && attempt + 1 < TG_MAX_RETRIES) {
        stats.tgRetries += 1;
        await sleep(retryMs);
        continue;
      }
      if (st >= 500 && attempt + 1 < TG_MAX_RETRIES) {
        stats.tgRetries += 1;
        await sleep(350 * (attempt + 1) + Math.floor(Math.random() * 200));
        continue;
      }
      throw createPermanentError(`Telegram chunk fetch failed (HTTP ${st})`, st);
    } catch (err) {
      lastErr = err;
      const aborted = parentSignals.some((s) => s?.aborted);
      if (err?.permanent || aborted || attempt + 1 >= TG_MAX_RETRIES) {
        throw err;
      }
      stats.tgRetries += 1;
      await sleep(300 * (attempt + 1) + Math.floor(Math.random() * 200));
    }
  }
  throw lastErr || new Error("Telegram chunk fetch failed after retries");
}

// Open a single virtual segment from RAM/Edge cache or Telegram upstream
async function openSegmentSource(op, ctx, extraSignal = null) {
  const { urlObj, botToken, videoId, versionTag, waitUntil, stats, signal, forceDownload, reqPathMap } = ctx;
  const needLen = op.sliceEnd - op.sliceStart + 1;
  const parentSignals = [signal, extraSignal].filter(Boolean);

  if (op.useSegCache) {
    const { ramKey, edgeReq } = buildSegCacheIdentity(urlObj, videoId, versionTag, op.ch, op.slotIdx, op.slotStart, op.slotEnd);
    const ramBytes = ramSegGet(ramKey, op.slotExpectedLen);
    if (ramBytes) {
      stats.segCacheHitsRam += 1;
      const subStart = op.sliceStart - op.slotStart;
      return { kind: "memory", sourceTag: "HIT-RAM", bytes: ramBytes.subarray(subStart, subStart + needLen) };
    }

    const edgeBytes = await readSegFromEdgeCache(edgeReq, op.slotExpectedLen, urlObj.hostname);
    if (edgeBytes) {
      stats.segCacheHitsEdge += 1;
      ramSegSet(ramKey, edgeBytes, op.slotExpectedLen);
      const subStart = op.sliceStart - op.slotStart;
      return { kind: "memory", sourceTag: "HIT-EDGE", bytes: edgeBytes.subarray(subStart, subStart + needLen) };
    }

    stats.segCacheMisses += 1;
    const offsetInSlot = op.sliceStart - op.slotStart;
    const shouldFillFullSlot = !forceDownload && offsetInSlot <= MID_SLOT_SKIP_LIMIT_BYTES;

    if (shouldFillFullSlot) {
      const opened = await fetchTelegramRange(
        urlObj,
        botToken,
        op.ch,
        op.slotStart,
        op.slotEnd,
        waitUntil,
        stats,
        parentSignals,
        reqPathMap
      );
      return {
        kind: "stream",
        sourceTag: "MISS",
        opened,
        fetchStart: op.slotStart,
        fetchEnd: op.slotEnd,
        sliceStart: op.sliceStart,
        sliceEnd: op.sliceEnd,
        fillCache: { ramKey, edgeReq, expectedLen: op.slotExpectedLen },
      };
    }
  }

  const opened = await fetchTelegramRange(
    urlObj,
    botToken,
    op.ch,
    op.sliceStart,
    op.sliceEnd,
    waitUntil,
    stats,
    parentSignals,
    reqPathMap
  );
  return {
    kind: "stream",
    sourceTag: "MISS",
    opened,
    fetchStart: op.sliceStart,
    fetchEnd: op.sliceEnd,
    sliceStart: op.sliceStart,
    sliceEnd: op.sliceEnd,
    fillCache: null,
  };
}

// ============================================================================
// PARALLEL 4x SLIDING-WINDOW STREAM ENGINE
// - Keeps up to 4 virtual segments downloading concurrently from Telegram!
// - Streams Seg 0 (512 KB) to browser immediately while Segs 1, 2, 3 (3 MB)
//   are already downloading in parallel -> 4x faster 7 MB moov + keyframe delivery!
// - Cancels ALL in-flight AbortControllers immediately on client disconnect.
// ============================================================================
function createParallelSlidingWindowEngine(ops, ctx, maxParallel = MAX_PARALLEL_SEGMENTS) {
  const streamAbortCtrl = new AbortController();
  const pool = new Map(); // opIdx -> { promise, ctrl }
  let aborted = false;

  const effParallel = Math.max(1, Math.min(maxParallel, ops.length));

  function cancelAllPool() {
    aborted = true;
    try { streamAbortCtrl.abort(); } catch (_) {}
    for (const [, entry] of pool) {
      try { entry.ctrl.abort(); } catch (_) {}
      entry.promise
        .then((src) => {
          if (src?.kind === "stream" && src.opened) {
            try { src.opened.ctrl?.abort(); } catch (_) {}
            src.opened.body?.cancel?.().catch(() => {});
            try { src.opened.cleanup?.(); } catch (_) {}
          }
        })
        .catch(() => {});
    }
    pool.clear();
  }

  function primeSegment(idx) {
    if (aborted || idx >= ops.length || pool.has(idx)) return;
    const segCtrl = new AbortController();
    const promise = openSegmentSource(ops[idx], ctx, segCtrl.signal);
    // Attach no-op catch so pre-fetched promises rejected on disconnect never cause unhandledRejection
    promise.catch(() => {});
    pool.set(idx, { promise, ctrl: segCtrl });
  }

  // Launch initial parallel window (up to 4 segments concurrently!)
  // Wait: if op 0's chunk path is not cached yet, all 4 share ONE getFile call via ctx.reqPathMap!
  function primeInitialWindow() {
    for (let i = 0; i < effParallel; i++) {
      primeSegment(i);
    }
  }

  function finishSlotFillInBackground(reader, ctrl, cleanup, buf, writePos, expectedLen, meta) {
    if (cleanup) {
      try { cleanup(); } catch (_) {}
    }
    if (!meta || !buf || writePos >= expectedLen || typeof ctx.waitUntil !== "function") {
      if (reader) reader.cancel().catch(() => {});
      return;
    }
    ctx.waitUntil(
      (async () => {
        let pos = writePos;
        try {
          while (pos < expectedLen) {
            const { done, value } = await readWithIdleTimeout(reader, TG_BODY_IDLE_TIMEOUT_MS, ctrl);
            if (done) break;
            if (!value || !value.byteLength) continue;
            const take = Math.min(value.byteLength, expectedLen - pos);
            buf.set(value.subarray(0, take), pos);
            pos += take;
          }
          if (pos === expectedLen) {
            ramSegSet(meta.ramKey, buf, expectedLen);
            writeSegToEdgeCache(meta.edgeReq, buf, expectedLen, ctx.urlObj.hostname, null);
          }
        } catch (_) {
          // Never cache incomplete or errored segments
        } finally {
          await reader.cancel().catch(() => {});
        }
      })()
    );
  }

  function createReadableStream(preOpenedFirst = null) {
    let opIdx = preOpenedFirst ? 1 : 0;
    let curOp = preOpenedFirst ? ops[0] : null;
    let curSource = preOpenedFirst || null;

    let activeReader = null;
    let activeCtrl = null;
    let activeCleanup = null;
    let skipBeforeFetchStart = 0;
    let blockCursor = 0;
    let deliveredToClient = 0;
    let clientNeed = 0;
    let resumeAttempts = 0;
    let cacheBuf = null;
    let cacheWritePos = 0;
    let cacheMeta = null;

    function initStreamState(source, op) {
      curOp = op;
      curSource = source;
      if (source.kind === "stream") {
        activeReader = source.opened.body.getReader();
        activeCtrl = source.opened.ctrl;
        activeCleanup = source.opened.cleanup;
        skipBeforeFetchStart = source.opened.skip || 0;
        blockCursor = source.fetchStart;
        deliveredToClient = 0;
        clientNeed = source.sliceEnd - source.sliceStart + 1;
        resumeAttempts = 0;
        if (source.fillCache && source.fillCache.expectedLen <= LARGE_SEG_BYTES) {
          cacheBuf = new Uint8Array(source.fillCache.expectedLen);
          cacheWritePos = 0;
          cacheMeta = source.fillCache;
        } else {
          cacheBuf = null;
          cacheWritePos = 0;
          cacheMeta = null;
        }
      }
    }

    function releaseActiveUpstream(abortSocket = false) {
      const r = activeReader;
      const c = activeCtrl;
      const cl = activeCleanup;
      activeReader = null;
      activeCtrl = null;
      activeCleanup = null;
      if (abortSocket) {
        try { c?.abort(); } catch (_) {}
      }
      if (r) r.cancel().catch(() => {});
      if (cl) {
        try { cl(); } catch (_) {}
      }
    }

    if (preOpenedFirst) {
      initStreamState(preOpenedFirst, ops[0]);
    }

    return new ReadableStream({
      async pull(controller) {
        try {
          while (true) {
            if (aborted) return;

            if (curSource && curSource.kind === "memory") {
              const outBytes = curSource.bytes;
              curSource = null;
              curOp = null;
              if (outBytes && outBytes.byteLength > 0) {
                controller.enqueue(outBytes);
                if (opIdx >= ops.length) {
                  cancelAllPool();
                  controller.close();
                }
                return;
              }
            }

            if (!curSource) {
              if (opIdx >= ops.length) {
                cancelAllPool();
                controller.close();
                return;
              }
              const currentIdx = opIdx++;
              // Keep sliding window primed ahead!
              primeSegment(currentIdx);
              for (let ahead = 1; ahead < effParallel; ahead++) {
                primeSegment(currentIdx + ahead);
              }
              const entry = pool.get(currentIdx);
              pool.delete(currentIdx);
              const nextSrc = await entry.promise;
              initStreamState(nextSrc, ops[currentIdx]);
              continue;
            }

            let readRes;
            try {
              readRes = await readWithIdleTimeout(activeReader, TG_BODY_IDLE_TIMEOUT_MS, activeCtrl);
            } catch (readErr) {
              releaseActiveUpstream(true);
              cacheBuf = null;
              cacheMeta = null;
              if (resumeAttempts < MAX_IN_STREAM_RESUMES && curOp && deliveredToClient < clientNeed && !aborted) {
                resumeAttempts += 1;
                const resumeStart = curSource.sliceStart + deliveredToClient;
                const reopened = await fetchTelegramRange(
                  ctx.urlObj,
                  ctx.botToken,
                  curOp.ch,
                  resumeStart,
                  curSource.sliceEnd,
                  ctx.waitUntil,
                  ctx.stats,
                  [ctx.signal, streamAbortCtrl.signal],
                  ctx.reqPathMap
                );
                activeReader = reopened.body.getReader();
                activeCtrl = reopened.ctrl;
                activeCleanup = reopened.cleanup;
                skipBeforeFetchStart = reopened.skip || 0;
                blockCursor = resumeStart;
                continue;
              }
              throw readErr;
            }

            const { done, value } = readRes;
            if (done) {
              const finishedFullSlot = Boolean(cacheMeta && cacheBuf && cacheWritePos === cacheMeta.expectedLen);
              if (finishedFullSlot) {
                ramSegSet(cacheMeta.ramKey, cacheBuf, cacheMeta.expectedLen);
                writeSegToEdgeCache(cacheMeta.edgeReq, cacheBuf, cacheMeta.expectedLen, ctx.urlObj.hostname, ctx.waitUntil);
              }
              releaseActiveUpstream(false);

              if (deliveredToClient < clientNeed) {
                cacheBuf = null;
                cacheMeta = null;
                if (resumeAttempts < MAX_IN_STREAM_RESUMES && curOp && !aborted) {
                  resumeAttempts += 1;
                  const resumeStart = curSource.sliceStart + deliveredToClient;
                  const reopened = await fetchTelegramRange(
                    ctx.urlObj,
                    ctx.botToken,
                    curOp.ch,
                    resumeStart,
                    curSource.sliceEnd,
                    ctx.waitUntil,
                    ctx.stats,
                    [ctx.signal, streamAbortCtrl.signal],
                    ctx.reqPathMap
                  );
                  activeReader = reopened.body.getReader();
                  activeCtrl = reopened.ctrl;
                  activeCleanup = reopened.cleanup;
                  skipBeforeFetchStart = reopened.skip || 0;
                  blockCursor = resumeStart;
                  continue;
                }
                throw new Error(
                  `Premature EOF on chunk ${curOp?.ch?.chunk_index}: missing ${clientNeed - deliveredToClient} bytes`
                );
              }

              curSource = null;
              curOp = null;
              cacheBuf = null;
              cacheMeta = null;
              continue;
            }

            let chunk = value;
            if (!chunk || chunk.byteLength === 0) continue;

            if (skipBeforeFetchStart > 0) {
              if (chunk.byteLength <= skipBeforeFetchStart) {
                skipBeforeFetchStart -= chunk.byteLength;
                continue;
              }
              chunk = chunk.subarray(skipBeforeFetchStart);
              skipBeforeFetchStart = 0;
            }

            const chunkStart = blockCursor;
            const chunkEnd = chunkStart + chunk.byteLength - 1;
            blockCursor += chunk.byteLength;

            if (cacheBuf && cacheMeta && cacheWritePos < cacheMeta.expectedLen) {
              const takeCache = Math.min(chunk.byteLength, cacheMeta.expectedLen - cacheWritePos);
              cacheBuf.set(chunk.subarray(0, takeCache), cacheWritePos);
              cacheWritePos += takeCache;
            }

            const wantStart = curSource.sliceStart + deliveredToClient;
            const wantEnd = curSource.sliceEnd;
            let emitSlice = null;
            if (chunkEnd >= wantStart && chunkStart <= wantEnd) {
              const relFrom = Math.max(0, wantStart - chunkStart);
              const relTo = Math.min(chunk.byteLength, wantEnd - chunkStart + 1);
              if (relTo > relFrom) {
                emitSlice = chunk.subarray(relFrom, relTo);
                deliveredToClient += emitSlice.byteLength;
              }
            }

            const opCompleteForClient = deliveredToClient >= clientNeed;
            if (opCompleteForClient) {
              if (cacheBuf && cacheMeta && cacheWritePos === cacheMeta.expectedLen) {
                ramSegSet(cacheMeta.ramKey, cacheBuf, cacheMeta.expectedLen);
                writeSegToEdgeCache(cacheMeta.edgeReq, cacheBuf, cacheMeta.expectedLen, ctx.urlObj.hostname, ctx.waitUntil);
                releaseActiveUpstream(false);
              } else if (cacheBuf && cacheMeta && cacheWritePos < cacheMeta.expectedLen && opIdx >= ops.length && !aborted) {
                const bgReader = activeReader;
                const bgCtrl = activeCtrl;
                const bgCleanup = activeCleanup;
                const bgBuf = cacheBuf;
                const bgPos = cacheWritePos;
                const bgMeta = cacheMeta;
                activeReader = null;
                activeCtrl = null;
                activeCleanup = null;
                finishSlotFillInBackground(bgReader, bgCtrl, bgCleanup, bgBuf, bgPos, bgMeta.expectedLen, bgMeta);
              } else {
                releaseActiveUpstream(false);
              }
              curSource = null;
              curOp = null;
              cacheBuf = null;
              cacheMeta = null;
            }

            if (emitSlice && emitSlice.byteLength > 0) {
              controller.enqueue(emitSlice);
              if (opCompleteForClient && opIdx >= ops.length) {
                cancelAllPool();
                controller.close();
              }
              return;
            }
          }
        } catch (err) {
          releaseActiveUpstream(true);
          cancelAllPool();
          cacheBuf = null;
          cacheMeta = null;
          controller.error(err);
        }
      },
      async cancel() {
        releaseActiveUpstream(true);
        cancelAllPool();
        cacheBuf = null;
        cacheMeta = null;
      },
    });
  }

  return {
    primeInitialWindow,
    async awaitFirst() {
      const entry = pool.get(0);
      pool.delete(0);
      return await entry.promise;
    },
    cancelAllPool,
    createReadableStream,
  };
}

function inspectMp4HeadBoxes(bytes) {
  const boxes = [];
  let off = 0;
  while (off + 8 <= bytes.length && boxes.length < 8) {
    const size =
      ((bytes[off] << 24) >>> 0) +
      (bytes[off + 1] << 16) +
      (bytes[off + 2] << 8) +
      bytes[off + 3];
    const type = String.fromCharCode(bytes[off + 4], bytes[off + 5], bytes[off + 6], bytes[off + 7]);
    boxes.push(`${type}:${size}`);
    if (size < 8) break;
    off += size;
  }
  return boxes;
}

function extractMoovSize(headBoxes) {
  for (const b of headBoxes) {
    if (b.startsWith("moov:")) {
      const sz = Number(b.slice(5));
      if (Number.isFinite(sz) && sz > 0) return sz;
    }
  }
  return 0;
}

async function readExactSliceBytes(sl, maxBytes) {
  const reader = sl.body.getReader();
  const parts = [];
  let total = 0;
  let toSkip = sl.skip || 0;
  try {
    while (total < maxBytes) {
      const { done, value } = await readWithIdleTimeout(reader, TG_BODY_IDLE_TIMEOUT_MS, sl.ctrl);
      if (done) break;
      let chunk = value;
      if (toSkip > 0) {
        if (chunk.byteLength <= toSkip) {
          toSkip -= chunk.byteLength;
          continue;
        }
        chunk = chunk.subarray(toSkip);
        toSkip = 0;
      }
      const take = Math.min(chunk.byteLength, maxBytes - total);
      parts.push(chunk.subarray(0, take));
      total += take;
    }
  } finally {
    await reader.cancel().catch(() => {});
    if (typeof sl.cleanup === "function") sl.cleanup();
  }
  const merged = new Uint8Array(total);
  let pos = 0;
  for (const p of parts) {
    merged.set(p, pos);
    pos += p.byteLength;
  }
  return merged;
}

function summarizeCacheHeader(stats) {
  const hits = stats.segCacheHitsRam + stats.segCacheHitsEdge;
  if (hits > 0 && stats.segCacheMisses === 0) {
    return stats.segCacheHitsRam > 0 && stats.segCacheHitsEdge === 0 ? "HIT-RAM" : "HIT-EDGE";
  }
  if (hits > 0 && stats.segCacheMisses > 0) return "PARTIAL-HIT";
  if (stats.segCacheMisses > 0) return "MISS";
  return "BYPASS";
}

function buildTimingHeaders(stats) {
  const totalMs = roundMs(nowMs() - stats.reqStartMs);
  const d1Ms = roundMs(stats.d1MetaMs);
  const tgfMs = roundMs(stats.tgGetFileMs);
  const tgbMs = roundMs(stats.tgFirstByteMs);
  return {
    "X-Sage-Cache": summarizeCacheHeader(stats),
    "X-Sage-Tg-Calls": `${stats.tgGetFileCalls}:${stats.tgDownloadCalls}`,
    "X-Sage-Timing": `meta=${d1Ms};tgf=${tgfMs};tgb=${tgbMs};tot=${totalMs};cold=${stats.runtimeCold ? 1 : 0}`,
    "Server-Timing": `meta;dur=${d1Ms}, tg_getfile;dur=${tgfMs}, tg_ttfb;dur=${tgbMs}, total;dur=${totalMs}`,
  };
}

export async function onRequest(context) {
  const reqStartMs = nowMs();
  const runtimeCold = isolateRequestCount === 0;
  isolateRequestCount += 1;

  const { request, env, params } = context;
  const waitUntil = typeof context.waitUntil === "function" ? context.waitUntil.bind(context) : null;

  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }
  if (request.method !== "GET" && request.method !== "HEAD") {
    return new Response("Method Not Allowed", { status: 405, headers: CORS_HEADERS });
  }

  const botToken = (env.BOT_TOKEN || "").trim();
  if (!botToken || !env.DB) {
    return new Response("Server not configured (BOT_TOKEN / DB missing)", { status: 500 });
  }

  const stats = {
    reqStartMs,
    runtimeCold,
    authMs: 0,
    d1MetaMs: 0,
    metaCache: "NONE",
    tgGetFileMs: 0,
    tgFirstByteMs: 0,
    tgGetFileCalls: 0,
    tgDownloadCalls: 0,
    tgRetries: 0,
    segCacheHitsRam: 0,
    segCacheHitsEdge: 0,
    segCacheMisses: 0,
  };

  // SECURITY: Always enforce authorization BEFORE touching any metadata or cached video bytes!
  const requireAuth = String(env.SAGE_REQUIRE_PLAYBACK_AUTH || "").trim().toLowerCase() === "true";
  if (requireAuth) {
    const tAuth = nowMs();
    const auth = await verifyAuth(request, env, waitUntil);
    stats.authMs = nowMs() - tAuth;
    if (!auth.ok) {
      return new Response("Unauthorized", {
        status: 401,
        headers: { ...CORS_HEADERS, "Cache-Control": "no-store" },
      });
    }
  }

  const rawId = String(params.id || "");
  const videoId = rawId.replace(/\.mp4$/i, "");
  const url = new URL(request.url);
  const forceDownload = url.searchParams.get("dl") === "1";
  const isProbe = url.searchParams.get("probe") === "1";

  let meta;
  try {
    meta = await getVideoMetaCached(env, url, videoId, waitUntil, stats, isProbe);
  } catch (err) {
    return new Response(`Metadata error: ${String(err?.message || err)}`, {
      status: 500,
      headers: { ...CORS_HEADERS, "Cache-Control": "no-store" },
    });
  }
  if (!meta) {
    return new Response("Video not found", { status: 404, headers: CORS_HEADERS });
  }

  const { video, chunks, versionTag } = meta;
  const totalSize = Number(video.file_size);
  const etag = `"sage-${videoId}-${totalSize}-${chunks.length}-${versionTag}"`;
  const reqPathMap = new Map();
  const window0Bytes = Math.min(totalSize, Math.max(chunks[0].chunk_size, MIN_INITIAL_WINDOW_BYTES));

  if (isProbe) {
    try {
      const manifestCheck = validateChunkManifest(chunks, totalSize);
      const sumChunks = chunks.reduce((a, c) => a + Number(c.chunk_size || 0), 0);
      const ch0 = chunks[0];
      const probeEnd = Math.min(ch0.chunk_size - 1, 65535);

      const firstSlotLen = Math.min(ch0.chunk_size, INITIAL_FIRST_SEG_BYTES);
      const { ramKey: seg0RamKey, edgeReq: seg0EdgeReq } = buildSegCacheIdentity(
        url,
        videoId,
        versionTag,
        ch0,
        0,
        0,
        firstSlotLen - 1
      );
      const seg0RamHit = Boolean(ramSegGet(seg0RamKey, firstSlotLen));
      const seg0EdgeHit = !seg0RamHit && Boolean(await readSegFromEdgeCache(seg0EdgeReq, firstSlotLen, url.hostname));

      const sl0 = await fetchTelegramRange(url, botToken, ch0, 0, probeEnd, waitUntil, stats, [request.signal], reqPathMap);
      const headBytes = await readExactSliceBytes(sl0, Math.min(4096, probeEnd + 1));
      const firstPlayableByteMs = nowMs() - reqStartMs;
      const headBoxes = inspectMp4HeadBoxes(headBytes);
      const headValid = headBytes.length >= 16 && headBoxes.some((b) => b.startsWith("ftyp:"));
      const moovSizeBytes = extractMoovSize(headBoxes);

      const lastCh = chunks[chunks.length - 1];
      const tailLen = Math.min(1024, lastCh.chunk_size);
      const tailStart = Math.max(0, lastCh.chunk_size - tailLen);

      const extraChecks = [
        (async () => {
          const tailSl = await fetchTelegramRange(
            url,
            botToken,
            lastCh,
            tailStart,
            lastCh.chunk_size - 1,
            waitUntil,
            stats,
            [request.signal],
            reqPathMap
          );
          const tailBytes = await readExactSliceBytes(tailSl, tailLen);
          return tailBytes.length === tailLen;
        })(),
      ];

      if (chunks.length >= 3) {
        const midCh = chunks[Math.floor(chunks.length / 2)];
        const midLen = Math.min(1024, midCh.chunk_size);
        extraChecks.push(
          (async () => {
            const midSl = await fetchTelegramRange(
              url,
              botToken,
              midCh,
              0,
              midLen - 1,
              waitUntil,
              stats,
              [request.signal],
              reqPathMap
            );
            const midBytes = await readExactSliceBytes(midSl, midLen);
            return midBytes.length === midLen;
          })()
        );
      }

      const [tailCheckOk, midRes] = await Promise.all(extraChecks);
      const midCheckOk = chunks.length >= 3 ? Boolean(midRes) : true;

      const allChecksOk = Boolean(
        manifestCheck.ok &&
        Number(video.total_chunks) === chunks.length &&
        totalSize === sumChunks &&
        headValid &&
        tailCheckOk &&
        midCheckOk
      );

      const totalElapsedMs = nowMs() - reqStartMs;
      const upstreamMs = stats.tgGetFileMs + stats.tgFirstByteMs;
      const backendOverheadMs = Math.max(0, firstPlayableByteMs - upstreamMs);

      return new Response(
        JSON.stringify(
          {
            ok: allChecksOk,
            videoId,
            status: video.status || "VERIFIED",
            fileSize: totalSize,
            sumChunkSizes: sumChunks,
            sizeMatchesChunks: totalSize === sumChunks,
            expectedChunks: Number(video.total_chunks),
            totalChunks: chunks.length,
            contiguousChunks: manifestCheck.ok,
            manifestError: manifestCheck.ok ? null : manifestCheck.error,
            chunk0Size: ch0.chunk_size,
            tgStatus: sl0.status,
            tgContentLength: sl0.respLen,
            tgRangeSupported: sl0.status === 206,
            headBoxes,
            headValid,
            moovSizeBytes,
            moovFitsInWindow0: moovSizeBytes > 0 ? moovSizeBytes + 64 <= window0Bytes : true,
            tailCheckOk,
            midCheckOk,
            window0Bytes,
            parallelWorkers: MAX_PARALLEL_SEGMENTS,
            engineVersion: "sage-v7-parallel-turbo",
            ms: Math.round(totalElapsedMs),
            diagnostics: {
              runtimeCold,
              range: { start: 0, end: probeEnd },
              timingsMs: {
                auth: roundMs(stats.authMs),
                d1Meta: roundMs(stats.d1MetaMs),
                tgGetFile: roundMs(stats.tgGetFileMs),
                tgFirstByte: roundMs(stats.tgFirstByteMs),
                firstPlayableByte: roundMs(firstPlayableByteMs),
                backendOverhead: roundMs(backendOverheadMs),
                total: roundMs(totalElapsedMs),
              },
              cache: {
                meta: stats.metaCache,
                seg0: seg0RamHit ? "HIT-RAM" : seg0EdgeHit ? "HIT-EDGE" : "MISS",
                ramCacheBytes: segRamTotalBytes,
                ramCacheSegments: segRamMap.size,
                edgeCacheAvailable: canAttemptEdgeCache(url.hostname),
              },
              telegram: {
                getFileCalls: stats.tgGetFileCalls,
                downloadCalls: stats.tgDownloadCalls,
                retries: stats.tgRetries,
              },
            },
          },
          null,
          2
        ),
        {
          status: allChecksOk ? 200 : 422,
          headers: { ...CORS_HEADERS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
        }
      );
    } catch (err) {
      return new Response(
        JSON.stringify({
          ok: false,
          videoId,
          error: String(err?.message || err),
          ms: Math.round(nowMs() - reqStartMs),
        }),
        { status: 502, headers: { ...CORS_HEADERS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" } }
      );
    }
  }

  // Conditional If-None-Match (304 Not Modified) for non-Range requests
  const rawRangeHeader = request.headers.get("Range");
  const ifRangeHeader = request.headers.get("If-Range");
  const effectiveRangeHeader =
    rawRangeHeader && ifRangeHeader && ifRangeHeader.trim() !== etag ? null : rawRangeHeader;

  if (!effectiveRangeHeader && !forceDownload && etagMatchesHeader(request.headers.get("If-None-Match"), etag)) {
    return new Response(null, {
      status: 304,
      headers: {
        ...CORS_HEADERS,
        ETag: etag,
        "Cache-Control": requireAuth ? "private, max-age=3600" : "public, max-age=86400, immutable",
        ...(requireAuth ? { Vary: "Authorization, X-Sage-Key" } : {}),
        ...buildTimingHeaders(stats),
        "X-Sage-Mode": "304",
      },
    });
  }

  const parsed = effectiveRangeHeader ? parseRange(effectiveRangeHeader, totalSize) : null;
  if (effectiveRangeHeader && !parsed) {
    return new Response("Range Not Satisfiable", {
      status: 416,
      headers: {
        ...CORS_HEADERS,
        "Content-Range": `bytes */${totalSize}`,
        ETag: etag,
      },
    });
  }

  let start = parsed ? parsed.start : 0;
  let end = parsed ? parsed.end : totalSize - 1;

  // Smart open-ended Range windowing:
  // - start === 0: full Chunk 0 (19 MB, min 12 MB) so even 7-15 MB faststart `moov` + first keyframes
  //   stream in ONE continuous HTTP 206 response at 4x parallel Telegram speed (ZERO extra round-trips!)
  // - seeks (start > 0): 8 MB window (covers tail `moov` + smooth 4x parallel seek playback!)
  if (parsed && !forceDownload && parsed.openEnded) {
    if (start === 0) {
      end = Math.min(totalSize - 1, window0Bytes - 1);
    } else {
      end = Math.min(totalSize - 1, start + SEEK_WINDOW_BYTES - 1);
    }
  }

  const contentLength = end - start + 1;
  const safeName = String(video.title || videoId).replace(/[^a-zA-Z0-9._ -]/g, "_") + ".mp4";

  const baseHeaders = {
    ...CORS_HEADERS,
    "Content-Type": "video/mp4",
    "Accept-Ranges": "bytes",
    "Content-Length": String(contentLength),
    ETag: etag,
    "Cache-Control": requireAuth ? "private, max-age=3600" : "public, max-age=86400, immutable",
    ...(requireAuth ? { Vary: "Authorization, X-Sage-Key" } : {}),
    "Cross-Origin-Resource-Policy": "cross-origin",
    "X-Content-Type-Options": "nosniff",
    "Content-Disposition": `${forceDownload ? "attachment" : "inline"}; filename="${safeName}"`,
  };
  if (parsed) {
    baseHeaders["Content-Range"] = `bytes ${start}-${end}/${totalSize}`;
  }

  if (request.method === "HEAD") {
    return new Response(null, {
      status: parsed ? 206 : 200,
      headers: {
        ...baseHeaders,
        ...buildTimingHeaders(stats),
        "X-Sage-Mode": "HEAD",
      },
    });
  }

  const { ops, lastChunkArrayIdx } = buildReadPlan(chunks, start, end, {
    allowVirtualCache: !forceDownload,
  });
  if (!ops.length) {
    return new Response("Chunk range missing", { status: 404, headers: CORS_HEADERS });
  }

  // Non-blocking Telegram file_path pre-warm for next chunk when nearing seam
  if (typeof waitUntil === "function" && lastChunkArrayIdx >= 0 && lastChunkArrayIdx + 1 < chunks.length) {
    const lastCh = chunks[lastChunkArrayIdx];
    if (end >= lastCh.byte_end - 4 * 1024 * 1024) {
      const nextCh = chunks[lastChunkArrayIdx + 1];
      waitUntil(
        getTelegramFilePath(url, botToken, nextCh.bot_file_id, false, waitUntil, {
          tgGetFileCalls: 0,
          tgGetFileMs: 0,
          tgRetries: 0,
        }).catch(() => {})
      );
    }
  }

  const streamCtx = {
    urlObj: url,
    botToken,
    videoId,
    versionTag,
    waitUntil,
    stats,
    signal: request.signal,
    forceDownload,
    reqPathMap,
  };

  // Non-range full GET (direct browser tab open without Range header): lazy progressive stream
  if (!parsed && !forceDownload) {
    const engine = createParallelSlidingWindowEngine(ops, streamCtx, 2);
    const lazyStream = engine.createReadableStream(null);
    return new Response(lazyStream, {
      status: 200,
      headers: {
        ...baseHeaders,
        ...buildTimingHeaders(stats),
        "X-Sage-Mode": "LAZY-DOC",
      },
    });
  }

  // Kick off up to 4 parallel segments simultaneously (or 1x for ?dl=1 bulk chunks),
  // then await ONLY Segment 0 headers so error status is exact while Segs 1-3 are already downloading!
  const parallelN = forceDownload ? 1 : MAX_PARALLEL_SEGMENTS;
  const engine = createParallelSlidingWindowEngine(ops, streamCtx, parallelN);
  engine.primeInitialWindow();

  let firstOpenedSource;
  try {
    firstOpenedSource = await engine.awaitFirst();
  } catch (err) {
    engine.cancelAllPool();
    const outStatus = err?.status === 404 ? 404 : 502;
    return new Response(`Upstream Telegram delivery error: ${String(err?.message || err)}`, {
      status: outStatus,
      headers: {
        ...CORS_HEADERS,
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store",
        ...buildTimingHeaders(stats),
      },
    });
  }

  // Ultra-fast single-slot RAM/Edge hit (e.g. small 64 KB / 512 KB range) -> zero stream overhead!
  if (ops.length === 1 && firstOpenedSource.kind === "memory") {
    engine.cancelAllPool();
    return new Response(firstOpenedSource.bytes, {
      status: parsed ? 206 : 200,
      headers: {
        ...baseHeaders,
        ...buildTimingHeaders(stats),
        "X-Sage-Mode": firstOpenedSource.sourceTag === "HIT-RAM" ? "SEG-RAM-206" : "SEG-EDGE-206",
      },
    });
  }

  const stream = engine.createReadableStream(firstOpenedSource);
  const modeLabel = forceDownload
    ? "DL-STREAM"
    : firstOpenedSource.kind === "memory"
      ? (firstOpenedSource.sourceTag === "HIT-RAM" ? "TURBO-4X-RAM" : "TURBO-4X-EDGE")
      : (ops.length > 1 ? "TURBO-4X-STREAM" : "SEG-STREAM-206");

  return new Response(stream, {
    status: parsed ? 206 : 200,
    headers: {
      ...baseHeaders,
      ...buildTimingHeaders(stats),
      "X-Sage-Mode": modeLabel,
    },
  });
}
