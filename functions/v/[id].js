import { CORS_HEADERS, ensureSchema, metaCacheRequest } from "../_lib/db.js";

const FIRST_WINDOW_BYTES = 2 * 1024 * 1024;  // 2 MB instant startup window for bytes=0- (~25s of 480p video!)
const STREAM_WINDOW_BYTES = 4 * 1024 * 1024; // 4 MB smooth streaming window for subsequent seeks/playback
const META_RAM_TTL_MS = 5 * 60 * 1000;
const PATH_RAM_TTL_MS = 30 * 60 * 1000;

const videoMetaRam = new Map();     // videoId -> { data, exp }
const tgPathRam = new Map();        // fileId -> { path, exp }
const inFlightMeta = new Map();     // videoId -> Promise
const inFlightPaths = new Map();    // fileId -> Promise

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

async function getVideoMetaCached(env, origin, videoId, waitUntil) {
  const now = Date.now();
  const ramHit = videoMetaRam.get(videoId);
  if (ramHit && now < ramHit.exp) return ramHit.data;

  if (inFlightMeta.has(videoId)) return await inFlightMeta.get(videoId);

  const job = (async () => {
    const cache = caches.default;
    const cReq = metaCacheRequest(videoId, origin);
    try {
      const edgeHit = await cache.match(cReq);
      if (edgeHit) {
        const parsed = await edgeHit.json();
        if (parsed && parsed.video && Array.isArray(parsed.chunks) && parsed.chunks.length) {
          videoMetaRam.set(videoId, { data: parsed, exp: now + META_RAM_TTL_MS });
          pruneMap(videoMetaRam, 240, (v) => now >= v.exp);
          return parsed;
        }
      }
    } catch (_) {}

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

    const putJob = cache.put(
      cReq,
      new Response(JSON.stringify(data), {
        headers: { "Content-Type": "application/json", "Cache-Control": "public, max-age=3600" },
      })
    ).catch(() => {});
    if (typeof waitUntil === "function") waitUntil(putJob);

    return data;
  })();

  inFlightMeta.set(videoId, job);
  try {
    return await job;
  } finally {
    inFlightMeta.delete(videoId);
  }
}

async function getTelegramFilePath(origin, botToken, fileId, forceRefresh = false, waitUntil = null) {
  const now = Date.now();
  if (!forceRefresh) {
    const ramHit = tgPathRam.get(fileId);
    if (ramHit && now < ramHit.exp) return ramHit.path;
  } else {
    tgPathRam.delete(fileId);
  }

  const inflightKey = `${fileId}:${forceRefresh ? 1 : 0}`;
  if (inFlightPaths.has(inflightKey)) return await inFlightPaths.get(inflightKey);

  const job = (async () => {
    const cache = caches.default;
    const cacheKey = new Request(`${origin}/__sage_tgpath_v5/${encodeURIComponent(fileId)}`);
    if (!forceRefresh) {
      try {
        const cached = await cache.match(cacheKey);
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
      throw new Error(`Telegram getFile failed: ${JSON.stringify(data)}`);
    }
    const filePath = data.result.file_path;
    tgPathRam.set(fileId, { path: filePath, exp: now + PATH_RAM_TTL_MS });
    pruneMap(tgPathRam, 600, (v) => now >= v.exp);

    const putJob = cache.put(
      cacheKey,
      new Response(filePath, { headers: { "Cache-Control": "public, max-age=2400" } })
    ).catch(() => {});
    if (typeof waitUntil === "function") waitUntil(putJob);

    return filePath;
  })();

  inFlightPaths.set(inflightKey, job);
  try {
    return await job;
  } finally {
    inFlightPaths.delete(inflightKey);
  }
}

async function fetchTelegramFullChunk(origin, botToken, fileId, waitUntil = null) {
  for (let attempt = 0; attempt < 2; attempt++) {
    const filePath = await getTelegramFilePath(origin, botToken, fileId, attempt > 0, waitUntil);
    const tgUrl = `https://api.telegram.org/file/bot${botToken}/${filePath}`;
    // Telegram Bot API ignores Range headers and always returns 200 OK (full <=19 MB chunk)
    const tgResp = await fetch(tgUrl);
    if (tgResp.ok && tgResp.body) return tgResp;
    if (attempt === 0 && [401, 403, 404].includes(tgResp.status)) {
      try { await tgResp.body?.cancel?.(); } catch (_) {}
      continue;
    }
    throw new Error(`Telegram chunk fetch failed (${tgResp.status})`);
  }
  throw new Error("Telegram chunk fetch failed after path refresh");
}

// Opens a slice [localStart..localEnd] of a 19 MB Telegram chunk using Cloudflare PoP Edge Cache!
// - Cache HIT: Cloudflare natively serves exact Range (206) or fast edge body (~5ms, 0 Telegram load!)
// - Cache MISS: Fetches full 19 MB chunk ONCE from Telegram, tees it so client streams immediately
//   while background waitUntil() caches the entire 19 MB chunk for 24h!
async function openChunkSlice(origin, botToken, ch, localStart, localEnd, waitUntil) {
  const cache = caches.default;
  const chunkUrl = `${origin}/__sage_chunk_v5/${encodeURIComponent(ch.bot_file_id)}`;
  const needLen = localEnd - localStart + 1;

  // 1. Try Cloudflare PoP Edge Cache with native Range support (~5ms HIT!)
  try {
    const rangeReq = new Request(chunkUrl, {
      headers: { Range: `bytes=${localStart}-${localEnd}` },
    });
    const hit = await cache.match(rangeReq);
    if (hit && hit.body) {
      const hitLen = Number(hit.headers.get("Content-Length") || 0);
      const isExact206 = hit.status === 206 && (!hitLen || hitLen === needLen);
      const isFullWhole = hit.status === 200 && localStart === 0 && needLen === ch.chunk_size;
      return {
        body: hit.body,
        skip: isExact206 ? 0 : localStart,
        take: needLen,
        exactZeroCopy: isExact206 || isFullWhole,
        hit: true,
      };
    }
  } catch (_) {}

  // 2. Cold MISS: fetch full 19 MB chunk ONCE from Telegram & cache in background via tee()!
  const tgResp = await fetchTelegramFullChunk(origin, botToken, ch.bot_file_id, waitUntil);
  const respLen = Number(tgResp.headers.get("Content-Length") || 0);
  const canCacheFull =
    tgResp.status === 200 &&
    typeof waitUntil === "function" &&
    typeof tgResp.body.tee === "function" &&
    (!respLen || respLen === ch.chunk_size);

  if (canCacheFull) {
    const [clientBranch, cacheBranch] = tgResp.body.tee();
    const cacheResp = new Response(cacheBranch, {
      status: 200,
      headers: {
        "Content-Type": "application/octet-stream",
        "Content-Length": String(ch.chunk_size),
        "Accept-Ranges": "bytes",
        "Cache-Control": "public, max-age=86400, immutable",
      },
    });
    waitUntil(cache.put(new Request(chunkUrl), cacheResp).catch(() => {}));
    return {
      body: clientBranch,
      skip: localStart,
      take: needLen,
      exactZeroCopy: localStart === 0 && needLen === ch.chunk_size,
      hit: false,
    };
  }

  return {
    body: tgResp.body,
    skip: localStart,
    take: needLen,
    exactZeroCopy: localStart === 0 && needLen === ch.chunk_size,
    hit: false,
  };
}

function createSliceStream(firstOpened, remainingJobs, origin, botToken, waitUntil) {
  let activeReader = firstOpened.body.getReader();
  let skip = firstOpened.skip;
  let remaining = firstOpened.take;
  let jobIdx = 0;

  return new ReadableStream({
    async pull(controller) {
      try {
        while (true) {
          if (remaining <= 0) {
            if (activeReader) {
              await activeReader.cancel().catch(() => {});
              activeReader = null;
            }
            if (jobIdx >= remainingJobs.length) {
              controller.close();
              return;
            }
            const nextJob = remainingJobs[jobIdx++];
            const opened = await openChunkSlice(
              origin,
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
            if (remaining <= 0 && activeReader) {
              await activeReader.cancel().catch(() => {});
              activeReader = null;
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
  const origin = url.origin;
  const forceDownload = url.searchParams.get("dl") === "1";

  const meta = await getVideoMetaCached(env, origin, videoId, waitUntil);
  if (!meta) {
    return new Response("Video not found", { status: 404, headers: CORS_HEADERS });
  }

  const { video, chunks } = meta;
  const totalSize = Number(video.file_size);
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

  // INSTANT-START STREAMING WINDOW:
  // - Initial bytes=0- -> fast 2 MB response (moov + ~25s playback in ~250ms while full 19 MB chunk caches!)
  // - Subsequent open-ended streaming Ranges -> 4 MB slices (served at ~5ms from cached 19 MB chunk!)
  // - Full downloads (?dl=1 or no Range) -> uncapped full file streaming
  if (parsed && !forceDownload && parsed.openEnded) {
    const winBytes = start === 0 ? FIRST_WINDOW_BYTES : STREAM_WINDOW_BYTES;
    end = Math.min(totalSize - 1, start + winBytes - 1);
  }

  const contentLength = end - start + 1;
  const safeName = String(video.title || videoId).replace(/[^a-zA-Z0-9._ -]/g, "_") + ".mp4";

  const baseHeaders = {
    ...CORS_HEADERS,
    "Content-Type": "video/mp4",
    "Accept-Ranges": "bytes",
    "Content-Length": String(contentLength),
    "Cache-Control": "public, max-age=3600",
    "Cross-Origin-Resource-Policy": "cross-origin",
    "X-Content-Type-Options": "nosniff",
    "Content-Disposition": `${forceDownload ? "attachment" : "inline"}; filename="${safeName}"`,
  };
  if (parsed) {
    baseHeaders["Content-Range"] = `bytes ${start}-${end}/${totalSize}`;
  }

  if (request.method === "HEAD") {
    return new Response(null, { status: parsed ? 206 : 200, headers: { ...baseHeaders, "X-Sage-Cache": "HEAD" } });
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

  // Silently pre-warm next chunk's Telegram file_path when approaching the end of current 19 MB chunk!
  if (typeof waitUntil === "function" && lastChunkArrayIdx >= 0 && lastChunkArrayIdx + 1 < chunks.length) {
    const lastJob = jobs[jobs.length - 1];
    if (lastJob.localEnd >= lastJob.ch.chunk_size - 5 * 1024 * 1024) {
      const nextCh = chunks[lastChunkArrayIdx + 1];
      waitUntil(getTelegramFilePath(origin, botToken, nextCh.bot_file_id, false, waitUntil).catch(() => {}));
    }
  }

  const first = jobs[0];
  const firstOpened = await openChunkSlice(origin, botToken, first.ch, first.localStart, first.localEnd, waitUntil);

  // Zero-copy fast path when single chunk returned exact byte range from Edge Cache or Telegram!
  if (jobs.length === 1 && firstOpened.exactZeroCopy) {
    return new Response(firstOpened.body, {
      status: parsed ? 206 : 200,
      headers: { ...baseHeaders, "X-Sage-Cache": firstOpened.hit ? "HIT" : "MISS" },
    });
  }

  const stream = createSliceStream(firstOpened, jobs.slice(1), origin, botToken, waitUntil);
  return new Response(stream, {
    status: parsed ? 206 : 200,
    headers: { ...baseHeaders, "X-Sage-Cache": firstOpened.hit ? "HIT" : "MISS" },
  });
}
