import { CORS_HEADERS, ensureSchema, metaCacheRequest } from "../_lib/db.js";

const BLOCK_SIZE = 2 * 1024 * 1024;             // 2 MB aligned Edge Cache blocks
const STREAM_WINDOW_BYTES = 4 * 1024 * 1024;    // 4 MB cap for open-ended/huge streaming Ranges (<=3 subrequests!)
const MAX_BLOCK_CACHED_RANGE = 8 * 1024 * 1024; // Exact Range up to 8 MB uses 2 MB Edge blocks (<=5 subrequests!)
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

async function getVideoMetaCached(env, videoId, waitUntil) {
  const now = Date.now();
  const ramHit = videoMetaRam.get(videoId);
  if (ramHit && now < ramHit.exp) return ramHit.data;

  if (inFlightMeta.has(videoId)) return await inFlightMeta.get(videoId);

  const job = (async () => {
    const cache = caches.default;
    const cReq = metaCacheRequest(videoId);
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

async function getTelegramFilePath(botToken, fileId, forceRefresh = false, waitUntil = null) {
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
    const cacheKey = new Request(`https://sage-cache.internal/tg-path-v4/${encodeURIComponent(fileId)}`);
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

async function fetchTelegramChunkRange(botToken, fileId, localStart, localEnd, waitUntil = null) {
  for (let attempt = 0; attempt < 2; attempt++) {
    const filePath = await getTelegramFilePath(botToken, fileId, attempt > 0, waitUntil);
    const tgUrl = `https://api.telegram.org/file/bot${botToken}/${filePath}`;
    const tgResp = await fetch(tgUrl, {
      headers: { Range: `bytes=${localStart}-${localEnd}` },
    });
    if ((tgResp.ok || tgResp.status === 206) && tgResp.body) return tgResp;
    if (attempt === 0 && [401, 403, 404].includes(tgResp.status)) {
      try { await tgResp.body?.cancel?.(); } catch (_) {}
      continue;
    }
    throw new Error(`Telegram chunk fetch failed (${tgResp.status})`);
  }
  throw new Error("Telegram chunk fetch failed after path refresh");
}

function buildBlockPlan(chunks, start, end) {
  const plan = [];
  for (const ch of chunks) {
    if (ch.byte_end < start || ch.byte_start > end) continue;
    const chLocalStart = Math.max(0, start - ch.byte_start);
    const chLocalEnd = Math.min(ch.chunk_size - 1, end - ch.byte_start);
    let bStart = Math.floor(chLocalStart / BLOCK_SIZE) * BLOCK_SIZE;
    while (bStart <= chLocalEnd) {
      const bEnd = Math.min(ch.chunk_size - 1, bStart + BLOCK_SIZE - 1);
      const sliceStart = Math.max(chLocalStart, bStart) - bStart;
      const sliceEnd = Math.min(chLocalEnd, bEnd) - bStart;
      plan.push({
        fileId: ch.bot_file_id,
        chunkSize: ch.chunk_size,
        bStart,
        bEnd,
        blockLen: bEnd - bStart + 1,
        sliceStart,
        sliceLen: sliceEnd - sliceStart + 1,
      });
      bStart = bEnd + 1;
    }
  }
  return plan;
}

async function openEdgeCachedBlock(botToken, blk, waitUntil) {
  const cache = caches.default;
  const blkKey = new Request(
    `https://sage-media-edge.internal/blk/v4/${encodeURIComponent(blk.fileId)}/${blk.bStart}-${blk.bEnd}`
  );

  try {
    const hit = await cache.match(blkKey);
    if (hit && hit.body) {
      return { body: hit.body, skipBase: blk.sliceStart, hit: true };
    }
  } catch (_) {}

  const tgResp = await fetchTelegramChunkRange(botToken, blk.fileId, blk.bStart, blk.bEnd, waitUntil);
  const respLen = Number(tgResp.headers.get("Content-Length") || 0);
  const isExactBlock =
    (tgResp.status === 206 || (blk.bStart === 0 && blk.bEnd === blk.chunkSize - 1)) &&
    (!respLen || respLen === blk.blockLen);

  if (isExactBlock && typeof waitUntil === "function") {
    const [clientBranch, cacheBranch] = tgResp.body.tee();
    const cacheResp = new Response(cacheBranch, {
      status: 200,
      headers: {
        "Content-Type": "application/octet-stream",
        "Content-Length": String(blk.blockLen),
        "Cache-Control": "public, max-age=86400, immutable",
      },
    });
    waitUntil(cache.put(blkKey, cacheResp).catch(() => {}));
    return { body: clientBranch, skipBase: blk.sliceStart, hit: false };
  }

  const skipBase = tgResp.status === 206 ? blk.sliceStart : (blk.bStart + blk.sliceStart);
  return { body: tgResp.body, skipBase, hit: false };
}

async function pumpSlice(body, skipBytes, takeBytes, controller) {
  const reader = body.getReader();
  let skip = skipBytes;
  let remaining = takeBytes;
  try {
    while (remaining > 0) {
      const { done, value } = await reader.read();
      if (done) break;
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
      controller.enqueue(buf);
      remaining -= buf.byteLength;
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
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

  const meta = await getVideoMetaCached(env, videoId, waitUntil);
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

  // HEAVY-TRAFFIC EDGE CDN WINDOW:
  // For streaming (<video> sends open-ended Range: bytes=0-), cap each 206 response to 4 MB
  // so 2 MB Cloudflare PoP Edge Cache handles 1,000-5,000+ concurrent viewers with 0 Telegram load!
  // For direct full downloads (?dl=1 or no Range header), stream uncapped across 19 MB chunks.
  const requestedLen = end - start + 1;
  if (parsed && !forceDownload && (parsed.openEnded || requestedLen > MAX_BLOCK_CACHED_RANGE)) {
    end = Math.min(totalSize - 1, start + STREAM_WINDOW_BYTES - 1);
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

  // PATH 1: HEAVY-TRAFFIC 2 MB EDGE-CACHED BLOCK ENGINE (99% of all video playback & 4 MB Range downloads!)
  if (contentLength <= MAX_BLOCK_CACHED_RANGE) {
    const plan = buildBlockPlan(chunks, start, end);
    if (plan.length === 1 && plan[0].sliceStart === 0 && plan[0].sliceLen === plan[0].blockLen) {
      const blk = await openEdgeCachedBlock(botToken, plan[0], waitUntil);
      return new Response(blk.body, {
        status: parsed ? 206 : 200,
        headers: { ...baseHeaders, "X-Sage-Cache": blk.hit ? "HIT" : "MISS" },
      });
    }

    const firstOpened = await openEdgeCachedBlock(botToken, plan[0], waitUntil);
    const stream = new ReadableStream({
      async start(controller) {
        try {
          await pumpSlice(firstOpened.body, firstOpened.skipBase, plan[0].sliceLen, controller);
          for (let i = 1; i < plan.length; i++) {
            const opened = await openEdgeCachedBlock(botToken, plan[i], waitUntil);
            await pumpSlice(opened.body, opened.skipBase, plan[i].sliceLen, controller);
          }
          controller.close();
        } catch (err) {
          controller.error(err);
        }
      },
    });
    return new Response(stream, {
      status: parsed ? 206 : 200,
      headers: { ...baseHeaders, "X-Sage-Cache": firstOpened.hit ? "HIT" : "MISS" },
    });
  }

  // PATH 2: DIRECT FULL-FILE STREAMING (?dl=1 or >8 MB downloads -> 1 subrequest per 19 MB chunk!)
  const neededChunks = chunks.filter((c) => c.byte_end >= start && c.byte_start <= end);
  if (neededChunks.length === 1) {
    const ch = neededChunks[0];
    const localStart = Math.max(0, start - ch.byte_start);
    const localEnd = Math.min(ch.chunk_size - 1, end - ch.byte_start);
    const tgResp = await fetchTelegramChunkRange(botToken, ch.bot_file_id, localStart, localEnd, waitUntil);
    if (tgResp.status === 206 || (localStart === 0 && localEnd === ch.chunk_size - 1)) {
      return new Response(tgResp.body, {
        status: parsed ? 206 : 200,
        headers: { ...baseHeaders, "X-Sage-Cache": "STREAM" },
      });
    }
  }

  const stream = new ReadableStream({
    async start(controller) {
      try {
        for (const ch of neededChunks) {
          const localStart = Math.max(0, start - ch.byte_start);
          const localEnd = Math.min(ch.chunk_size - 1, end - ch.byte_start);
          const needLen = localEnd - localStart + 1;
          const tgResp = await fetchTelegramChunkRange(botToken, ch.bot_file_id, localStart, localEnd, waitUntil);
          const skip = tgResp.status === 206 ? 0 : localStart;
          await pumpSlice(tgResp.body, skip, needLen, controller);
        }
        controller.close();
      } catch (err) {
        controller.error(err);
      }
    },
  });

  return new Response(stream, {
    status: parsed ? 206 : 200,
    headers: { ...baseHeaders, "X-Sage-Cache": "STREAM" },
  });
}
