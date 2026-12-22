import { CORS_HEADERS, metaCacheRequest, validateChunkManifest, verifyAuth } from "../_lib/db.js";

// ============================================================================
// S.A.G.E Cloud — Ultra-Fast Video Delivery Engine (v6 — Block-Cached Streaming)
// - Zero DDL / ensureSchema() on playback hot path (1-roundtrip D1 batch lookup)
// - 4 MB initial playback & seek window (2 x 2 MB aligned blocks; down from 19 MB)
// - Real 2 MB two-tier block cache:
//     Tier 1: Bounded 24 MB LRU isolate RAM cache (works immediately on *.pages.dev)
//     Tier 2: Synthetic HTTP 200 Cloudflare Edge Cache API (works automatically on custom domains)
// - Progressive ReadableStream forwarding (streams first bytes immediately on cache miss)
// - Incomplete-block protection (never caches truncated/errored upstream reads)
// - Per-read body idle timeout + AbortController disconnect cleanup
// - Strict RFC 9110 Range, HEAD, ETag, If-None-Match, If-Range & 416 compliance
// ============================================================================

export const CACHE_BLOCK_BYTES = 2 * 1024 * 1024;           // 2 MB internal cache blocks
export const INITIAL_WINDOW_BYTES = 4 * 1024 * 1024;        // 4 MB initial Range: bytes=0- window
export const SEEK_WINDOW_BYTES = 4 * 1024 * 1024;           // 4 MB open-ended seek window
const MID_BLOCK_SKIP_LIMIT_BYTES = 256 * 1024;              // Avoid wasting >256 KB prefix skip on cold mid-block seeks
const MAX_RAM_CACHE_BYTES = 24 * 1024 * 1024;               // 24 MB hard isolate RAM ceiling (12 x 2 MB blocks)
const BLOCK_RAM_TTL_MS = 10 * 60 * 1000;                    // 10 min RAM block TTL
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

// Bounded byte-budget LRU RAM cache for 2 MB video blocks (prevents Worker 128 MB OOM)
const blockRamMap = new Map();
let blockRamTotalBytes = 0;

export function __resetCachesForTests() {
  videoMetaRam.clear();
  tgPathRam.clear();
  inFlightMeta.clear();
  inFlightPaths.clear();
  blockRamMap.clear();
  blockRamTotalBytes = 0;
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

function ramBlockGet(key, expectedLen) {
  const entry = blockRamMap.get(key);
  if (!entry) return null;
  const now = Date.now();
  if (now >= entry.exp || !entry.bytes || entry.bytes.byteLength !== expectedLen) {
    blockRamTotalBytes = Math.max(0, blockRamTotalBytes - (entry.size || 0));
    blockRamMap.delete(key);
    return null;
  }
  // Refresh LRU recency
  blockRamMap.delete(key);
  blockRamMap.set(key, entry);
  return entry.bytes;
}

function ramBlockSet(key, bytes, expectedLen) {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength !== expectedLen) return false;
  if (bytes.byteLength === 0 || bytes.byteLength > CACHE_BLOCK_BYTES) return false;
  const now = Date.now();

  const existing = blockRamMap.get(key);
  if (existing) {
    blockRamTotalBytes = Math.max(0, blockRamTotalBytes - existing.size);
    blockRamMap.delete(key);
  }

  if (blockRamTotalBytes + bytes.byteLength > MAX_RAM_CACHE_BYTES) {
    for (const [k, v] of blockRamMap) {
      if (now >= v.exp) {
        blockRamTotalBytes = Math.max(0, blockRamTotalBytes - v.size);
        blockRamMap.delete(k);
      }
    }
  }

  while (blockRamMap.size > 0 && blockRamTotalBytes + bytes.byteLength > MAX_RAM_CACHE_BYTES) {
    const oldestKey = blockRamMap.keys().next().value;
    const oldestVal = blockRamMap.get(oldestKey);
    blockRamTotalBytes = Math.max(0, blockRamTotalBytes - (oldestVal?.size || 0));
    blockRamMap.delete(oldestKey);
  }

  blockRamMap.set(key, { bytes, size: bytes.byteLength, exp: now + BLOCK_RAM_TTL_MS });
  blockRamTotalBytes += bytes.byteLength;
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

function linkAbortSignal(parentSignal, childCtrl) {
  if (!parentSignal) return () => {};
  if (parentSignal.aborted) {
    childCtrl.abort();
    return () => {};
  }
  const onAbort = () => childCtrl.abort();
  parentSignal.addEventListener("abort", onAbort, { once: true });
  return () => parentSignal.removeEventListener("abort", onAbort);
}

// Fetch with header timeout that keeps AbortController alive for downstream body-idle timeout & disconnect cancel
async function fetchWithHeaderTimeout(url, options = {}, timeoutMs = 15000, parentSignal = null) {
  const ctrl = new AbortController();
  const unlink = linkAbortSignal(parentSignal, ctrl);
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

function buildBlockCacheIdentity(urlObj, videoId, versionTag, ch, bIdx, bStart, bEnd) {
  const fileSig = String(ch.bot_file_id || "").slice(-16).replace(/[^a-zA-Z0-9_-]/g, "");
  const ramKey = `v6:${videoId}:${versionTag}:${ch.chunk_index}:${fileSig}:${bIdx}:${bStart}-${bEnd}`;
  const edgeUrl = `${urlObj.origin}/__sage_blk_v6/${encodeURIComponent(videoId)}/${encodeURIComponent(versionTag)}/${ch.chunk_index}/${encodeURIComponent(fileSig)}/${bIdx}/${bStart}-${bEnd}`;
  return { ramKey, edgeReq: new Request(edgeUrl, { method: "GET" }) };
}

async function readBlockFromEdgeCache(edgeReq, expectedLen, hostname) {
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

function writeBlockToEdgeCache(edgeReq, bytes, expectedLen, hostname, waitUntil) {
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
      } catch (_) {
        // Cross-request I/O isolation fallback: continue with own request lookup
      }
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
      if (/no such table/i.test(msg)) {
        return null;
      }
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

async function getTelegramFilePath(urlObj, botToken, fileId, forceRefresh, waitUntil, stats, parentSignal = null) {
  const now = Date.now();
  if (!forceRefresh) {
    const ramHit = tgPathRam.get(fileId);
    if (ramHit && now < ramHit.exp) {
      return ramHit.path;
    }
  } else {
    tgPathRam.delete(fileId);
  }

  const inflightKey = `${fileId}:${forceRefresh ? 1 : 0}`;
  if (inFlightPaths.has(inflightKey)) {
    try {
      const shared = await inFlightPaths.get(inflightKey);
      if (shared) return shared;
    } catch (_) {
      // Fall through cleanly if isolate isolates cross-request I/O promises
    }
  }

  const useEdge = canAttemptEdgeCache(urlObj.hostname);
  const cache = useEdge ? getDefaultCache() : null;
  const cacheKey = useEdge ? new Request(`${urlObj.origin}/__sage_tgpath_v6/${encodeURIComponent(fileId)}`) : null;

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
          parentSignal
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
        if (err?.permanent || parentSignal?.aborted || attempt + 1 >= TG_MAX_RETRIES) {
          throw err;
        }
        stats.tgRetries += 1;
        await sleep(300 * (attempt + 1) + Math.floor(Math.random() * 200));
      }
    }
    throw lastErr || new Error("Telegram getFile failed");
  })();

  inFlightPaths.set(inflightKey, job);
  try {
    return await job;
  } finally {
    if (inFlightPaths.get(inflightKey) === job) {
      inFlightPaths.delete(inflightKey);
    }
  }
}

async function fetchTelegramRange(urlObj, botToken, ch, localStart, localEnd, waitUntil, stats, parentSignal = null) {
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
        parentSignal
      );
      const tgUrl = `https://api.telegram.org/file/bot${botToken}/${filePath}`;
      const tDl = nowMs();
      stats.tgDownloadCalls += 1;
      const { resp: tgResp, ctrl, cleanup } = await fetchWithHeaderTimeout(
        tgUrl,
        { headers: { Range: `bytes=${localStart}-${localEnd}` } },
        TG_HEADER_TIMEOUT_MS,
        parentSignal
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

      // Expired Telegram file_path URLs return 401/403/404 -> refresh path ONCE, then fail fast permanently!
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
      if (err?.permanent || parentSignal?.aborted || attempt + 1 >= TG_MAX_RETRIES) {
        throw err;
      }
      stats.tgRetries += 1;
      await sleep(300 * (attempt + 1) + Math.floor(Math.random() * 200));
    }
  }
  throw lastErr || new Error("Telegram chunk fetch failed after retries");
}

// Build block-aligned execution plan for any [start, end] video range across 1 or more Telegram chunks
export function buildReadPlan(chunks, start, end, { allowBlockCache = true } = {}) {
  const ops = [];
  let lastChunkArrayIdx = -1;

  for (let i = 0; i < chunks.length; i++) {
    const ch = chunks[i];
    if (ch.byte_end < start || ch.byte_start > end) continue;
    lastChunkArrayIdx = i;

    const localStart = Math.max(0, start - ch.byte_start);
    const localEnd = Math.min(ch.chunk_size - 1, end - ch.byte_start);

    if (!allowBlockCache) {
      ops.push({
        ch,
        bIdx: -1,
        bStart: localStart,
        bEnd: localEnd,
        blockExpectedLen: localEnd - localStart + 1,
        sliceStart: localStart,
        sliceEnd: localEnd,
        useBlockCache: false,
      });
      continue;
    }

    let pos = localStart;
    while (pos <= localEnd) {
      const bIdx = Math.floor(pos / CACHE_BLOCK_BYTES);
      const bStart = bIdx * CACHE_BLOCK_BYTES;
      const bEnd = Math.min(ch.chunk_size - 1, bStart + CACHE_BLOCK_BYTES - 1);
      const sliceEnd = Math.min(localEnd, bEnd);
      ops.push({
        ch,
        bIdx,
        bStart,
        bEnd,
        blockExpectedLen: bEnd - bStart + 1,
        sliceStart: pos,
        sliceEnd,
        useBlockCache: true,
      });
      pos = sliceEnd + 1;
    }
  }
  return { ops, lastChunkArrayIdx };
}

// Resolve a single operation from RAM/Edge cache or open progressive Telegram stream
async function openOperationSource(op, ctx) {
  const { urlObj, botToken, videoId, versionTag, waitUntil, stats, signal, forceDownload } = ctx;
  const needLen = op.sliceEnd - op.sliceStart + 1;

  if (op.useBlockCache) {
    const { ramKey, edgeReq } = buildBlockCacheIdentity(urlObj, videoId, versionTag, op.ch, op.bIdx, op.bStart, op.bEnd);
    const ramBytes = ramBlockGet(ramKey, op.blockExpectedLen);
    if (ramBytes) {
      stats.blockCacheHitsRam += 1;
      const subStart = op.sliceStart - op.bStart;
      return { kind: "memory", sourceTag: "HIT-RAM", bytes: ramBytes.subarray(subStart, subStart + needLen) };
    }

    const edgeBytes = await readBlockFromEdgeCache(edgeReq, op.blockExpectedLen, urlObj.hostname);
    if (edgeBytes) {
      stats.blockCacheHitsEdge += 1;
      ramBlockSet(ramKey, edgeBytes, op.blockExpectedLen);
      const subStart = op.sliceStart - op.bStart;
      return { kind: "memory", sourceTag: "HIT-EDGE", bytes: edgeBytes.subarray(subStart, subStart + needLen) };
    }

    stats.blockCacheMisses += 1;
    const offsetInBlock = op.sliceStart - op.bStart;
    const shouldFillFullBlock = !forceDownload && offsetInBlock <= MID_BLOCK_SKIP_LIMIT_BYTES;

    if (shouldFillFullBlock) {
      const opened = await fetchTelegramRange(
        urlObj,
        botToken,
        op.ch,
        op.bStart,
        op.bEnd,
        waitUntil,
        stats,
        signal
      );
      return {
        kind: "stream",
        sourceTag: "MISS",
        opened,
        fetchStart: op.bStart,
        fetchEnd: op.bEnd,
        sliceStart: op.sliceStart,
        sliceEnd: op.sliceEnd,
        fillCache: { ramKey, edgeReq, expectedLen: op.blockExpectedLen },
      };
    }
  }

  // Direct exact sub-range stream (for ?dl=1 downloads or mid-block cold seeks > 256 KB offset)
  const opened = await fetchTelegramRange(
    urlObj,
    botToken,
    op.ch,
    op.sliceStart,
    op.sliceEnd,
    waitUntil,
    stats,
    signal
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

// Progressive ReadableStream that:
// 1. Delivers bytes to browser immediately as they arrive (never buffers whole video in RAM)
// 2. Simultaneously fills & verifies exact 2 MB cache blocks on aligned misses
// 3. Enforces per-read body idle timeout + resumes seamlessly on premature EOF
// 4. Cleans up upstream Telegram sockets on client disconnect (cancel)
function createProgressiveBlockStream(firstOpSource, ops, ctx) {
  let opIdx = firstOpSource ? 1 : 0;
  let curOp = firstOpSource ? ops[0] : null;
  let curSource = firstOpSource || null;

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
  let cancelled = false;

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
      if (source.fillCache && source.fillCache.expectedLen <= CACHE_BLOCK_BYTES) {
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
    if (r) {
      r.cancel().catch(() => {});
    }
    if (cl) {
      try { cl(); } catch (_) {}
    }
  }

  // Finish draining remaining bytes of an aligned 2 MB block in background (waitUntil) after a small head probe (e.g. bytes=0-65535)
  function finishBlockFillInBackground(reader, ctrl, cleanup, buf, writePos, expectedLen, meta) {
    // Detach request.signal first so closing the client's 64 KB response does not abort the background block fill!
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
            ramBlockSet(meta.ramKey, buf, expectedLen);
            writeBlockToEdgeCache(meta.edgeReq, buf, expectedLen, ctx.urlObj.hostname, null);
          }
        } catch (_) {
          // Never cache incomplete or errored blocks
        } finally {
          await reader.cancel().catch(() => {});
        }
      })()
    );
  }

  if (firstOpSource) {
    initStreamState(firstOpSource, ops[0]);
  }

  return new ReadableStream({
    async pull(controller) {
      try {
        while (true) {
          if (cancelled) return;

          if (curSource && curSource.kind === "memory") {
            const outBytes = curSource.bytes;
            curSource = null;
            curOp = null;
            if (outBytes && outBytes.byteLength > 0) {
              controller.enqueue(outBytes);
              if (opIdx >= ops.length) controller.close();
              return;
            }
          }

          if (!curSource) {
            if (opIdx >= ops.length) {
              controller.close();
              return;
            }
            const nextOp = ops[opIdx++];
            const nextSrc = await openOperationSource(nextOp, ctx);
            initStreamState(nextSrc, nextOp);
            continue;
          }

          let readRes;
          try {
            readRes = await readWithIdleTimeout(activeReader, TG_BODY_IDLE_TIMEOUT_MS, activeCtrl);
          } catch (readErr) {
            releaseActiveUpstream(true);
            cacheBuf = null;
            cacheMeta = null;
            if (resumeAttempts < MAX_IN_STREAM_RESUMES && curOp && deliveredToClient < clientNeed && !cancelled) {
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
                ctx.signal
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
            const finishedFullBlock = Boolean(cacheMeta && cacheBuf && cacheWritePos === cacheMeta.expectedLen);
            if (finishedFullBlock) {
              ramBlockSet(cacheMeta.ramKey, cacheBuf, cacheMeta.expectedLen);
              writeBlockToEdgeCache(cacheMeta.edgeReq, cacheBuf, cacheMeta.expectedLen, ctx.urlObj.hostname, ctx.waitUntil);
            }
            releaseActiveUpstream(false);

            if (deliveredToClient < clientNeed) {
              cacheBuf = null;
              cacheMeta = null;
              if (resumeAttempts < MAX_IN_STREAM_RESUMES && curOp && !cancelled) {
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
                  ctx.signal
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
              ramBlockSet(cacheMeta.ramKey, cacheBuf, cacheMeta.expectedLen);
              writeBlockToEdgeCache(cacheMeta.edgeReq, cacheBuf, cacheMeta.expectedLen, ctx.urlObj.hostname, ctx.waitUntil);
              releaseActiveUpstream(false);
            } else if (cacheBuf && cacheMeta && cacheWritePos < cacheMeta.expectedLen && opIdx >= ops.length && !cancelled) {
              const bgReader = activeReader;
              const bgCtrl = activeCtrl;
              const bgCleanup = activeCleanup;
              const bgBuf = cacheBuf;
              const bgPos = cacheWritePos;
              const bgMeta = cacheMeta;
              activeReader = null;
              activeCtrl = null;
              activeCleanup = null;
              finishBlockFillInBackground(bgReader, bgCtrl, bgCleanup, bgBuf, bgPos, bgMeta.expectedLen, bgMeta);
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
              controller.close();
            }
            return;
          }
        }
      } catch (err) {
        releaseActiveUpstream(true);
        cacheBuf = null;
        cacheMeta = null;
        controller.error(err);
      }
    },
    async cancel() {
      cancelled = true;
      releaseActiveUpstream(true);
      cacheBuf = null;
      cacheMeta = null;
    },
  });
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
  const hits = stats.blockCacheHitsRam + stats.blockCacheHitsEdge;
  if (hits > 0 && stats.blockCacheMisses === 0) {
    return stats.blockCacheHitsRam > 0 && stats.blockCacheHitsEdge === 0 ? "HIT-RAM" : "HIT-EDGE";
  }
  if (hits > 0 && stats.blockCacheMisses > 0) return "PARTIAL-HIT";
  if (stats.blockCacheMisses > 0) return "MISS";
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
    blockCacheHitsRam: 0,
    blockCacheHitsEdge: 0,
    blockCacheMisses: 0,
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

  if (isProbe) {
    try {
      const manifestCheck = validateChunkManifest(chunks, totalSize);
      const sumChunks = chunks.reduce((a, c) => a + Number(c.chunk_size || 0), 0);
      const ch0 = chunks[0];
      const probeEnd = Math.min(ch0.chunk_size - 1, 65535);

      const { ramKey: blk0RamKey, edgeReq: blk0EdgeReq } = buildBlockCacheIdentity(
        url,
        videoId,
        versionTag,
        ch0,
        0,
        0,
        Math.min(ch0.chunk_size - 1, CACHE_BLOCK_BYTES - 1)
      );
      const blk0ExpectedLen = Math.min(ch0.chunk_size, CACHE_BLOCK_BYTES);
      const blk0RamHit = Boolean(ramBlockGet(blk0RamKey, blk0ExpectedLen));
      const blk0EdgeHit = !blk0RamHit && Boolean(await readBlockFromEdgeCache(blk0EdgeReq, blk0ExpectedLen, url.hostname));

      const sl0 = await fetchTelegramRange(url, botToken, ch0, 0, probeEnd, waitUntil, stats, request.signal);
      const headBytes = await readExactSliceBytes(sl0, Math.min(4096, probeEnd + 1));
      const firstPlayableByteMs = nowMs() - reqStartMs;
      const headBoxes = inspectMp4HeadBoxes(headBytes);
      const headValid = headBytes.length >= 16 && headBoxes.some((b) => b.startsWith("ftyp:"));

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
            request.signal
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
              request.signal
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
            tailCheckOk,
            midCheckOk,
            window0Bytes: Math.min(totalSize, INITIAL_WINDOW_BYTES),
            engineVersion: "sage-v6-fast-blockcache",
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
                block0: blk0RamHit ? "HIT-RAM" : blk0EdgeHit ? "HIT-EDGE" : "MISS",
                blockSizeBytes: CACHE_BLOCK_BYTES,
                ramCacheBytes: blockRamTotalBytes,
                ramCacheBlocks: blockRamMap.size,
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
          diagnostics: {
            runtimeCold,
            timingsMs: {
              d1Meta: roundMs(stats.d1MetaMs),
              tgGetFile: roundMs(stats.tgGetFileMs),
              tgFirstByte: roundMs(stats.tgFirstByteMs),
              total: roundMs(nowMs() - reqStartMs),
            },
            telegram: {
              getFileCalls: stats.tgGetFileCalls,
              downloadCalls: stats.tgDownloadCalls,
              retries: stats.tgRetries,
            },
          },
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

  // Ultra-fast startup & seek windowing (4 MB aligned to 2 MB cache blocks instead of 19 MB!)
  if (parsed && !forceDownload && parsed.openEnded) {
    if (start === 0) {
      end = Math.min(totalSize - 1, INITIAL_WINDOW_BYTES - 1);
    } else {
      const targetEnd = Math.min(totalSize - 1, start + SEEK_WINDOW_BYTES - 1);
      let curCh = null;
      for (let i = 0; i < chunks.length; i++) {
        if (targetEnd >= chunks[i].byte_start && targetEnd <= chunks[i].byte_end) {
          curCh = chunks[i];
          break;
        }
      }
      if (curCh) {
        const localTarget = targetEnd - curCh.byte_start;
        const nextBoundary = (Math.floor(localTarget / CACHE_BLOCK_BYTES) + 1) * CACHE_BLOCK_BYTES - 1;
        const alignedGlobal = curCh.byte_start + Math.min(curCh.chunk_size - 1, nextBoundary);
        end = alignedGlobal - targetEnd <= MID_BLOCK_SKIP_LIMIT_BYTES
          ? Math.min(totalSize - 1, alignedGlobal)
          : targetEnd;
      } else {
        end = targetEnd;
      }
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

  // HEAD never downloads actual video bytes from Telegram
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
    allowBlockCache: !forceDownload,
  });
  if (!ops.length) {
    return new Response("Chunk range missing", { status: 404, headers: CORS_HEADERS });
  }

  // Non-blocking Telegram file_path pre-warm ONLY when approaching next chunk boundary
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
  };

  if (!parsed && !forceDownload) {
    const lazyStream = createProgressiveBlockStream(null, ops, streamCtx);
    return new Response(lazyStream, {
      status: 200,
      headers: {
        ...baseHeaders,
        ...buildTimingHeaders(stats),
        "X-Sage-Mode": "LAZY-DOC",
      },
    });
  }

  let firstOpenedSource;
  try {
    firstOpenedSource = await openOperationSource(ops[0], streamCtx);
  } catch (err) {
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

  if (ops.length === 1 && firstOpenedSource.kind === "memory") {
    return new Response(firstOpenedSource.bytes, {
      status: parsed ? 206 : 200,
      headers: {
        ...baseHeaders,
        ...buildTimingHeaders(stats),
        "X-Sage-Mode": firstOpenedSource.sourceTag === "HIT-RAM" ? "BLOCK-RAM-206" : "BLOCK-EDGE-206",
      },
    });
  }

  if (ops.length === 1 && firstOpenedSource.kind === "stream" && !firstOpenedSource.fillCache && firstOpenedSource.opened.exactZeroCopy) {
    const stream = createProgressiveBlockStream(firstOpenedSource, ops, streamCtx);
    return new Response(stream, {
      status: parsed ? 206 : 200,
      headers: {
        ...baseHeaders,
        ...buildTimingHeaders(stats),
        "X-Sage-Mode": forceDownload ? "DL-STREAM" : "DIRECT-206",
      },
    });
  }

  const stream = createProgressiveBlockStream(firstOpenedSource, ops, streamCtx);
  const modeLabel = forceDownload
    ? "DL-STREAM"
    : firstOpenedSource.kind === "memory"
      ? (firstOpenedSource.sourceTag === "HIT-RAM" ? "BLOCK-RAM-MULTI" : "BLOCK-EDGE-MULTI")
      : (ops.length > 1 ? "BLOCK-STREAM-MULTI" : "BLOCK-STREAM-206");

  return new Response(stream, {
    status: parsed ? 206 : 200,
    headers: {
      ...baseHeaders,
      ...buildTimingHeaders(stats),
      "X-Sage-Mode": modeLabel,
    },
  });
}
