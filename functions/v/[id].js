import { CORS_HEADERS, ensureSchema, metaCacheRequest } from "../_lib/db.js";

const MIN_TAIL_BRIDGE_BYTES = 3 * 1024 * 1024;    // If < 3 MB left in current chunk, smoothly bridge into next chunk
const BRIDGE_WINDOW_BYTES = 10 * 1024 * 1024;     // 10 MB cross-boundary seek/playback window
const MIN_FIRST_WINDOW_BYTES = 14 * 1024 * 1024;  // Covers large 10-12 MB moov boxes + first frames in ONE single fetch!
const META_RAM_TTL_MS = 5 * 60 * 1000;
const PATH_RAM_TTL_MS = 30 * 60 * 1000;

const videoMetaRam = new Map();     // videoId -> { data, exp }
const tgPathRam = new Map();        // fileId -> { path, exp }
const inFlightMeta = new Map();     // videoId -> Promise
const inFlightPaths = new Map();    // fileId -> Promise

function canUseEdgeCache(hostname) {
  const h = String(hostname || "").toLowerCase();
  // Cloudflare Cache API (caches.default) is a NO-OP on *.pages.dev / *.workers.dev — only active on custom zones!
  return Boolean(h && !h.endsWith(".pages.dev") && !h.endsWith(".workers.dev") && h !== "localhost");
}

function pruneMap(map, maxSize, isExpired) {
  if (map.size <= maxSize) return;
  for (const [k, v] of map) {
    if (isExpired(v) || map.size > maxSize) map.delete(k);
    if (map.size <= Math.floor(maxSize * 0.8)) break;
  }
}

function parseRange(header, totalSize) {
  if (!header || !header.startsWith("bytes=")) return null;
  const spec = header.slice(6).split(",")[0].trim();
  const [sStr, eStr] = spec.split("-");
  let start, end;
  let openEnded = false;
  if (sStr === "") {
    const suffix = Number(eStr);
    if (!Number.isFinite(suffix) || suffix <= 0) return null;
    start = Math.max(0, totalSize - suffix);
    end = totalSize - 1;
  } else {
    start = Number(sStr);
    if (eStr === "") {
      end = totalSize - 1;
      openEnded = true;
    } else {
      end = Number(eStr);
    }
  }
  if (!Number.isFinite(start) || !Number.isFinite(end) || start < 0 || start > end || start >= totalSize) {
    return null;
  }
  return { start, end: Math.min(end, totalSize - 1), openEnded };
}

async function getVideoMetaCached(env, urlObj, videoId, waitUntil) {
  const now = Date.now();
  const ramHit = videoMetaRam.get(videoId);
  if (ramHit && now < ramHit.exp) return ramHit.data;

  if (inFlightMeta.has(videoId)) return await inFlightMeta.get(videoId);

  const useCache = canUseEdgeCache(urlObj.hostname);
  const job = (async () => {
    const cReq = useCache ? metaCacheRequest(videoId, urlObj.origin) : null;
    if (cReq) {
      try {
        const edgeHit = await caches.default.match(cReq);
        if (edgeHit) {
          const parsed = await edgeHit.json();
          if (parsed && parsed.video && Array.isArray(parsed.chunks) && parsed.chunks.length) {
            videoMetaRam.set(videoId, { data: parsed, exp: now + META_RAM_TTL_MS });
            pruneMap(videoMetaRam, 240, (v) => now >= v.exp);
            return parsed;
          }
        }
      } catch (_) {}
    }

    await ensureSchema(env.DB);
    const [video, chunksRes] = await Promise.all([
      env.DB.prepare(`SELECT id, title, file_size, total_chunks FROM videos WHERE id = ?`).bind(videoId).first(),
      env.DB.prepare(
        `SELECT chunk_index, bot_file_id, byte_start, byte_end, chunk_size
         FROM chunks WHERE video_id = ? ORDER BY chunk_index ASC`
      ).bind(videoId).all(),
    ]);
    const chunks = chunksRes?.results || [];
    if (!video || !video.total_chunks || !chunks.length) return null;

    const data = { video, chunks };
    videoMetaRam.set(videoId, { data, exp: now + META_RAM_TTL_MS });
    pruneMap(videoMetaRam, 240, (v) => now >= v.exp);

    if (cReq && typeof waitUntil === "function") {
      waitUntil(
        caches.default.put(
          cReq,
          new Response(JSON.stringify(data), {
            headers: { "Content-Type": "application/json", "Cache-Control": "public, max-age=3600" },
          })
        ).catch(() => {})
      );
    }
    return data;
  })();

  inFlightMeta.set(videoId, job);
  try {
    return await job;
  } finally {
    inFlightMeta.delete(videoId);
  }
}

async function getTelegramFilePath(urlObj, botToken, fileId, forceRefresh = false, waitUntil = null) {
  const now = Date.now();
  if (!forceRefresh) {
    const ramHit = tgPathRam.get(fileId);
    if (ramHit && now < ramHit.exp) return ramHit.path;
  } else {
    tgPathRam.delete(fileId);
  }

  const inflightKey = `${fileId}:${forceRefresh ? 1 : 0}`;
  if (inFlightPaths.has(inflightKey)) return await inFlightPaths.get(inflightKey);

  const useCache = canUseEdgeCache(urlObj.hostname);
  const job = (async () => {
    const cacheKey = useCache ? new Request(`${urlObj.origin}/__sage_tgpath_v5/${encodeURIComponent(fileId)}`) : null;
    if (cacheKey && !forceRefresh) {
      try {
        const cached = await caches.default.match(cacheKey);
        if (cached) {
          const p = await cached.text();
          if (p) {
            tgPathRam.set(fileId, { path: p, exp: now + PATH_RAM_TTL_MS });
            pruneMap(tgPathRam, 600, (v) => now >= v.exp);
            return p;
          }
        }
      } catch (_) {}
    }

    const res = await fetch(`https://api.telegram.org/bot${botToken}/getFile?file_id=${encodeURIComponent(fileId)}`);
    const data = await res.json();
    if (!data.ok || !data.result?.file_path) {
      throw new Error(`Telegram getFile failed: ${data.description || res.status}`);
    }
    const filePath = data.result.file_path;
    tgPathRam.set(fileId, { path: filePath, exp: now + PATH_RAM_TTL_MS });
    pruneMap(tgPathRam, 600, (v) => now >= v.exp);

    if (cacheKey && typeof waitUntil === "function") {
      waitUntil(
        caches.default.put(
          cacheKey,
          new Response(filePath, { headers: { "Cache-Control": "public, max-age=2400" } })
        ).catch(() => {})
      );
    }
    return filePath;
  })();

  inFlightPaths.set(inflightKey, job);
  try {
    return await job;
  } finally {
    inFlightPaths.delete(inflightKey);
  }
}

// Fetches exact byte range [localStart..localEnd] from Telegram Bot API file server!
// - Zero tee() on *.pages.dev (prevents workerd tee deadlock / memory bloat!)
// - Sends Range: bytes=localStart-localEnd so Telegram serves ONLY the requested 1-3 MB slice when supported!
// - Handles both 206 Partial Content (zero-copy!) and 200 OK (clean low-RAM slice!) seamlessly!
async function fetchTelegramSlice(urlObj, botToken, ch, localStart, localEnd, waitUntil = null) {
  const needLen = localEnd - localStart + 1;
  for (let attempt = 0; attempt < 2; attempt++) {
    const filePath = await getTelegramFilePath(urlObj, botToken, ch.bot_file_id, attempt > 0, waitUntil);
    const tgUrl = `https://api.telegram.org/file/bot${botToken}/${filePath}`;
    const tgResp = await fetch(tgUrl, {
      headers: { Range: `bytes=${localStart}-${localEnd}` },
    });
    if ((tgResp.ok || tgResp.status === 206) && tgResp.body) {
      const respLen = Number(tgResp.headers.get("Content-Length") || 0);
      const isExact206 = tgResp.status === 206 && (!respLen || respLen === needLen);
      const isExactWhole = tgResp.status === 200 && localStart === 0 && (!respLen || respLen === needLen);
      return {
        body: tgResp.body,
        status: tgResp.status,
        respLen,
        skip: isExact206 ? 0 : localStart,
        take: needLen,
        exactZeroCopy: isExact206 || isExactWhole,
      };
    }
    if (attempt === 0 && [401, 403, 404].includes(tgResp.status)) {
      try { await tgResp.body?.cancel?.(); } catch (_) {}
      continue;
    }
    throw new Error(`Telegram chunk fetch failed (HTTP ${tgResp.status})`);
  }
  throw new Error("Telegram chunk fetch failed after path refresh");
}

// Backpressure-safe lazy pull() stream:
// - NEVER uses tee() or buffers whole 19 MB chunks in RAM
// - Closes immediately the exact byte `remaining === 0` (fixes Chrome waiting-for-EOF hang!)
// - Lazy mode (firstOpened === null) lets Chrome's initial document GET get 200 headers in ~15ms with 0 wasted Telegram fetches!
function createLazySliceStream(firstOpened, jobs, urlObj, botToken, waitUntil) {
  let activeReader = firstOpened ? firstOpened.body.getReader() : null;
  let skip = firstOpened ? firstOpened.skip : 0;
  let remaining = firstOpened ? firstOpened.take : 0;
  let jobIdx = firstOpened ? 1 : 0;

  return new ReadableStream({
    async pull(controller) {
      try {
        while (true) {
          if (remaining <= 0) {
            if (activeReader) {
              await activeReader.cancel().catch(() => {});
              activeReader = null;
            }
            if (jobIdx >= jobs.length) {
              controller.close();
              return;
            }
            const nextJob = jobs[jobIdx++];
            const opened = await fetchTelegramSlice(
              urlObj,
              botToken,
              nextJob.ch,
              nextJob.localStart,
              nextJob.localEnd,
              waitUntil
            );
            activeReader = opened.body.getReader();
            skip = opened.skip;
            remaining = opened.take;
          }

          const { done, value } = await activeReader.read();
          if (done) {
            remaining = 0;
            continue;
          }
          let buf = value;
          if (skip > 0) {
            if (buf.byteLength <= skip) {
              skip -= buf.byteLength;
              continue;
            }
            buf = buf.subarray(skip);
            skip = 0;
          }
          if (buf.byteLength > remaining) {
            buf = buf.subarray(0, remaining);
          }
          if (buf.byteLength > 0) {
            remaining -= buf.byteLength;
            controller.enqueue(buf);
            if (remaining <= 0) {
              if (activeReader) {
                await activeReader.cancel().catch(() => {});
                activeReader = null;
              }
              if (jobIdx >= jobs.length) {
                controller.close();
              }
            }
            return;
          }
        }
      } catch (err) {
        if (activeReader) {
          await activeReader.cancel().catch(() => {});
          activeReader = null;
        }
        controller.error(err);
      }
    },
    async cancel() {
      if (activeReader) {
        await activeReader.cancel().catch(() => {});
        activeReader = null;
      }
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

export async function onRequest(context) {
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

  const rawId = String(params.id || "");
  const videoId = rawId.replace(/\.mp4$/i, "");
  const url = new URL(request.url);
  const forceDownload = url.searchParams.get("dl") === "1";

  const meta = await getVideoMetaCached(env, url, videoId, waitUntil);
  if (!meta) {
    return new Response("Video not found", { status: 404, headers: CORS_HEADERS });
  }

  const { video, chunks } = meta;
  const totalSize = Number(video.file_size);

  // 1-Second Safe Stream Diagnostic (?probe=1) — zero secrets/tokens exposed!
  if (url.searchParams.get("probe") === "1") {
    const t0 = Date.now();
    try {
      const ch0 = chunks[0];
      const probeEnd = Math.min(ch0.chunk_size - 1, 65535);
      const sl = await fetchTelegramSlice(url, botToken, ch0, 0, probeEnd, waitUntil);
      const reader = sl.body.getReader();
      const got = [];
      let gotLen = 0;
      while (gotLen < 4096) {
        const { done, value } = await reader.read();
        if (done) break;
        got.push(value);
        gotLen += value.byteLength;
      }
      await reader.cancel().catch(() => {});
      const merged = new Uint8Array(Math.min(gotLen, 4096));
      let pos = 0;
      for (const part of got) {
        const slice = part.subarray(0, merged.length - pos);
        merged.set(slice, pos);
        pos += slice.length;
        if (pos >= merged.length) break;
      }
      const sumChunks = chunks.reduce((a, c) => a + Number(c.chunk_size || 0), 0);
      return new Response(
        JSON.stringify(
          {
            ok: true,
            videoId,
            fileSize: totalSize,
            sumChunkSizes: sumChunks,
            sizeMatchesChunks: totalSize === sumChunks,
            totalChunks: chunks.length,
            chunk0Size: ch0.chunk_size,
            tgStatus: sl.status,
            tgContentLength: sl.respLen,
            tgRangeSupported: sl.status === 206,
            headBoxes: inspectMp4HeadBoxes(merged),
            window0Bytes: Math.min(totalSize, Math.max(ch0.chunk_size, MIN_FIRST_WINDOW_BYTES)),
            engineVersion: "sage-v4-chunk-aligned-zerocopy",
            ms: Date.now() - t0,
          },
          null,
          2
        ),
        { headers: { ...CORS_HEADERS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" } }
      );
    } catch (err) {
      return new Response(
        JSON.stringify({ ok: false, videoId, error: String(err?.message || err), ms: Date.now() - t0 }),
        { status: 502, headers: { ...CORS_HEADERS, "Content-Type": "application/json; charset=utf-8" } }
      );
    }
  }

  const rangeHeader = request.headers.get("Range");
  const parsed = rangeHeader ? parseRange(rangeHeader, totalSize) : null;

  if (rangeHeader && !parsed) {
    return new Response("Range Not Satisfiable", {
      status: 416,
      headers: { ...CORS_HEADERS, "Content-Range": `bytes */${totalSize}` },
    });
  }

  let start = parsed ? parsed.start : 0;
  let end = parsed ? parsed.end : totalSize - 1;

  // CHUNK-ALIGNED ZERO-COPY STREAMING WINDOW (v4):
  // Fixes 10-15s startup spin on 2-hr lectures with large 8-12 MB moov headers!
  // - Initial bytes=0- -> streams entire Chunk 0 (19 MB) in ONE single ZERO-COPY-206 Telegram fetch (moov + first ~2 min!)
  // - Mid-file open-ended Ranges -> aligns to current chunk end (100% ZERO-COPY-206, 1 Telegram fetch!), bridging seamlessly if <3 MB left
  // - Full downloads (?dl=1 or no Range) -> uncapped full file streaming
  if (parsed && !forceDownload && parsed.openEnded) {
    let curCh = null;
    for (let i = 0; i < chunks.length; i++) {
      if (start >= chunks[i].byte_start && start <= chunks[i].byte_end) {
        curCh = chunks[i];
        break;
      }
    }
    if (start === 0) {
      const ch0End = curCh ? curCh.byte_end : (MIN_FIRST_WINDOW_BYTES - 1);
      end = Math.min(totalSize - 1, Math.max(ch0End, MIN_FIRST_WINDOW_BYTES - 1));
    } else if (curCh) {
      const remInChunk = curCh.byte_end - start + 1;
      if (remInChunk >= MIN_TAIL_BRIDGE_BYTES || curCh.byte_end >= totalSize - 1) {
        end = Math.min(totalSize - 1, curCh.byte_end);
      } else {
        end = Math.min(totalSize - 1, start + BRIDGE_WINDOW_BYTES - 1);
      }
    } else {
      end = Math.min(totalSize - 1, start + BRIDGE_WINDOW_BYTES - 1);
    }
  }

  const contentLength = end - start + 1;
  const safeName = String(video.title || videoId).replace(/[^a-zA-Z0-9._ -]/g, "_") + ".mp4";

  const baseHeaders = {
    ...CORS_HEADERS,
    "Content-Type": "video/mp4",
    "Accept-Ranges": "bytes",
    "Content-Length": String(contentLength),
    "Cache-Control": "public, max-age=86400, immutable",
    "Cross-Origin-Resource-Policy": "cross-origin",
    "X-Content-Type-Options": "nosniff",
    "Content-Disposition": `${forceDownload ? "attachment" : "inline"}; filename="${safeName}"`,
  };
  if (parsed) {
    baseHeaders["Content-Range"] = `bytes ${start}-${end}/${totalSize}`;
  }

  if (request.method === "HEAD") {
    return new Response(null, { status: parsed ? 206 : 200, headers: { ...baseHeaders, "X-Sage-Mode": "HEAD" } });
  }

  const jobs = [];
  let lastChunkArrayIdx = -1;
  for (let i = 0; i < chunks.length; i++) {
    const ch = chunks[i];
    if (ch.byte_end < start || ch.byte_start > end) continue;
    jobs.push({
      ch,
      localStart: Math.max(0, start - ch.byte_start),
      localEnd: Math.min(ch.chunk_size - 1, end - ch.byte_start),
    });
    lastChunkArrayIdx = i;
  }
  if (!jobs.length) {
    return new Response("Chunk range missing", { status: 404, headers: CORS_HEADERS });
  }

  // Silently pre-warm next chunk's Telegram file_path (always warm Chunk 1 on startup + near chunk boundaries!)
  if (typeof waitUntil === "function" && lastChunkArrayIdx >= 0 && lastChunkArrayIdx + 1 < chunks.length) {
    const lastJob = jobs[jobs.length - 1];
    if (start === 0 || lastJob.localEnd >= lastJob.ch.chunk_size - 6 * 1024 * 1024) {
      const nextCh = chunks[lastChunkArrayIdx + 1];
      waitUntil(getTelegramFilePath(url, botToken, nextCh.bot_file_id, false, waitUntil).catch(() => {}));
    }
  }

  // FAST DOCUMENT-OPEN PATH:
  // When user opens /v/id.mp4 directly in browser address bar (no Range, not ?dl=1),
  // return 200 headers in ~15ms with a LAZY stream so Chrome immediately switches to <video> Range: bytes=0-
  // without wasting a 19 MB Telegram fetch!
  if (!parsed && !forceDownload) {
    const lazyStream = createLazySliceStream(null, jobs, url, botToken, waitUntil);
    return new Response(lazyStream, {
      status: 200,
      headers: { ...baseHeaders, "X-Sage-Mode": "LAZY-DOC" },
    });
  }

  const first = jobs[0];
  const firstOpened = await fetchTelegramSlice(url, botToken, first.ch, first.localStart, first.localEnd, waitUntil);

  // ZERO-COPY FAST PATH: Telegram returned exact requested byte slice (206 or full chunk 200)!
  if (jobs.length === 1 && firstOpened.exactZeroCopy) {
    return new Response(firstOpened.body, {
      status: parsed ? 206 : 200,
      headers: { ...baseHeaders, "X-Sage-Mode": firstOpened.status === 206 ? "ZERO-COPY-206" : "ZERO-COPY-200" },
    });
  }

  const stream = createLazySliceStream(firstOpened, jobs, url, botToken, waitUntil);
  return new Response(stream, {
    status: parsed ? 206 : 200,
    headers: { ...baseHeaders, "X-Sage-Mode": firstOpened.status === 206 ? "MULTI-206" : "SLICE-200" },
  });
}
