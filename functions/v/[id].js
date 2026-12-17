import { CORS_HEADERS, VIDEO_META_CACHE_PREFIX, ensureSchema } from "../_lib/db.js";

function parseRange(header, totalSize) {
  if (!header || !header.startsWith("bytes=")) return null;
  const spec = header.slice(6).split(",")[0].trim();
  const [sStr, eStr] = spec.split("-");
  let start, end;
  if (sStr === "") {
    const suffix = Number(eStr);
    if (!Number.isFinite(suffix) || suffix <= 0) return null;
    start = Math.max(0, totalSize - suffix);
    end = totalSize - 1;
  } else {
    start = Number(sStr);
    end = eStr === "" ? totalSize - 1 : Number(eStr);
  }
  if (!Number.isFinite(start) || !Number.isFinite(end) || start < 0 || start > end || start >= totalSize) {
    return null;
  }
  return { start, end: Math.min(end, totalSize - 1) };
}

function getEdgeCache() {
  return typeof caches !== "undefined" && caches.default ? caches.default : null;
}

async function getVideoWithChunks(db, videoId) {
  const cache = getEdgeCache();
  const cacheKey = new Request(`${VIDEO_META_CACHE_PREFIX}${encodeURIComponent(videoId)}`);
  if (cache) {
    try {
      const cached = await cache.match(cacheKey);
      if (cached) {
        const parsed = await cached.json();
        if (parsed && parsed.video && Array.isArray(parsed.chunks) && parsed.chunks.length) {
          return parsed;
        }
      }
    } catch (_) {}
  }

  const [video, chunksRes] = await Promise.all([
    db.prepare(`SELECT * FROM videos WHERE id = ?`).bind(videoId).first(),
    db.prepare(
      `SELECT chunk_index, bot_file_id, byte_start, byte_end, chunk_size
       FROM chunks WHERE video_id = ? ORDER BY chunk_index ASC`
    ).bind(videoId).all(),
  ]);
  const chunks = chunksRes?.results || [];
  const payload = { video, chunks };

  if (cache && video && video.total_chunks && chunks.length) {
    await cache.put(
      cacheKey,
      new Response(JSON.stringify(payload), {
        headers: {
          "Content-Type": "application/json",
          "Cache-Control": "public, max-age=300",
        },
      })
    ).catch(() => {});
  }
  return payload;
}

async function getTelegramFilePath(botToken, fileId, forceRefresh = false) {
  const cache = getEdgeCache();
  const cacheKey = new Request(`https://sage-cache.internal/tg-path-v2/${encodeURIComponent(fileId)}`);
  if (!forceRefresh && cache) {
    const cached = await cache.match(cacheKey);
    if (cached) {
      const p = await cached.text();
      if (p) return p;
    }
  }

  const res = await fetch(`https://api.telegram.org/bot${botToken}/getFile?file_id=${encodeURIComponent(fileId)}`);
  const data = await res.json();
  if (!data.ok || !data.result?.file_path) {
    throw new Error(`Telegram getFile failed: ${JSON.stringify(data)}`);
  }
  const filePath = data.result.file_path;
  if (cache) {
    await cache.put(
      cacheKey,
      new Response(filePath, { headers: { "Cache-Control": "public, max-age=2400" } })
    ).catch(() => {});
  }
  return filePath;
}

async function fetchTelegramChunkRange(botToken, fileId, localStart, localEnd, prefetchedPath = null) {
  for (let attempt = 0; attempt < 2; attempt++) {
    const filePath = (attempt === 0 && prefetchedPath)
      ? prefetchedPath
      : await getTelegramFilePath(botToken, fileId, attempt > 0);
    const tgUrl = `https://api.telegram.org/file/bot${botToken}/${filePath}`;
    const tgResp = await fetch(tgUrl, {
      headers: { Range: `bytes=${localStart}-${localEnd}` },
    });
    if (tgResp.ok && tgResp.body) return tgResp;
    if (attempt === 0 && [401, 403, 404].includes(tgResp.status)) {
      try { await tgResp.body?.cancel?.(); } catch (_) {}
      continue;
    }
    try { await tgResp.body?.cancel?.(); } catch (_) {}
    throw new Error(`Telegram chunk fetch failed (${tgResp.status})`);
  }
  throw new Error("Telegram chunk fetch failed after refresh");
}

export async function onRequest(context) {
  const { request, env, params } = context;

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

  await ensureSchema(env.DB);
  const rawId = String(params.id || "");
  const videoId = rawId.replace(/\.mp4$/i, "");
  const url = new URL(request.url);
  const forceDownload = url.searchParams.get("dl") === "1";

  const { video, chunks } = await getVideoWithChunks(env.DB, videoId);
  if (!video || !video.total_chunks) {
    return new Response("Video not found", { status: 404, headers: CORS_HEADERS });
  }
  if (!chunks.length) {
    return new Response("Chunks missing", { status: 404, headers: CORS_HEADERS });
  }

  const totalSize = Number(video.file_size);
  const rangeHeader = request.headers.get("Range");
  const parsed = rangeHeader ? parseRange(rangeHeader, totalSize) : null;

  if (rangeHeader && !parsed) {
    return new Response("Range Not Satisfiable", {
      status: 416,
      headers: { ...CORS_HEADERS, "Content-Range": `bytes */${totalSize}` },
    });
  }

  const start = parsed ? parsed.start : 0;
  const end = parsed ? parsed.end : totalSize - 1;
  const contentLength = end - start + 1;
  const safeName = String(video.title || videoId).replace(/[^a-zA-Z0-9._ -]/g, "_") + ".mp4";

  const respHeaders = {
    ...CORS_HEADERS,
    "Content-Type": "video/mp4",
    "Accept-Ranges": "bytes",
    "Content-Length": String(contentLength),
    "Cache-Control": "public, max-age=3600",
    "Content-Disposition": `${forceDownload ? "attachment" : "inline"}; filename="${safeName}"`,
  };
  if (parsed) {
    respHeaders["Content-Range"] = `bytes ${start}-${end}/${totalSize}`;
  }

  if (request.method === "HEAD") {
    return new Response(null, { status: parsed ? 206 : 200, headers: respHeaders });
  }

  const neededChunks = chunks.filter((c) => c.byte_end >= start && c.byte_start <= end);

  // Fast zero-copy path when request fits inside a single 19 MB chunk (95%+ of seeks & Range downloads!)
  let initialResp = null;
  if (neededChunks.length === 1) {
    const ch = neededChunks[0];
    const localStart = Math.max(0, start - ch.byte_start);
    const localEnd = Math.min(ch.chunk_size - 1, end - ch.byte_start);
    const tgResp = await fetchTelegramChunkRange(botToken, ch.bot_file_id, localStart, localEnd);
    if (tgResp.status === 206 || (localStart === 0 && localEnd === ch.chunk_size - 1)) {
      return new Response(tgResp.body, { status: parsed ? 206 : 200, headers: respHeaders });
    }
    // Telegram returned 200 for a mid-chunk slice: reuse response body directly (no leak, no duplicate fetch!)
    initialResp = tgResp;
  }

  // Pull-based streaming with strict consumer backpressure & next-chunk file_path prefetch
  let chunkIdx = 0;
  let reader = null;
  let skip = 0;
  let remaining = 0;
  let prefetchedPathPromise = null;

  async function openNextChunk() {
    while (chunkIdx < neededChunks.length) {
      const idx = chunkIdx++;
      const ch = neededChunks[idx];
      const localStart = Math.max(0, start - ch.byte_start);
      const localEnd = Math.min(ch.chunk_size - 1, end - ch.byte_start);
      const needLen = localEnd - localStart + 1;
      if (needLen <= 0) continue;

      const curPrefetch = prefetchedPathPromise;
      const upcoming = neededChunks[chunkIdx];
      prefetchedPathPromise = upcoming
        ? getTelegramFilePath(botToken, upcoming.bot_file_id).catch(() => null)
        : null;

      let tgResp;
      if (idx === 0 && initialResp) {
        tgResp = initialResp;
        initialResp = null;
      } else {
        const pathHint = curPrefetch ? await curPrefetch : null;
        tgResp = await fetchTelegramChunkRange(botToken, ch.bot_file_id, localStart, localEnd, pathHint);
      }

      reader = tgResp.body.getReader();
      skip = tgResp.status === 206 ? 0 : localStart;
      remaining = needLen;
      return true;
    }
    return false;
  }

  const stream = new ReadableStream({
    async pull(controller) {
      try {
        while (true) {
          if (!reader || remaining <= 0) {
            if (reader) {
              await reader.cancel().catch(() => {});
              reader = null;
            }
            const opened = await openNextChunk();
            if (!opened) {
              controller.close();
              return;
            }
          }

          const { done, value } = await reader.read();
          if (done) {
            reader = null;
            if (remaining > 0) {
              throw new Error(`Upstream Telegram chunk ended early (${remaining} bytes short)`);
            }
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
            if (remaining === 0 && reader) {
              await reader.cancel().catch(() => {});
              reader = null;
            }
            return;
          }
        }
      } catch (err) {
        if (reader) {
          await reader.cancel().catch(() => {});
          reader = null;
        }
        controller.error(err);
      }
    },
    async cancel() {
      if (reader) {
        await reader.cancel().catch(() => {});
        reader = null;
      }
      if (initialResp) {
        await initialResp.body?.cancel?.().catch(() => {});
        initialResp = null;
      }
    },
  });

  return new Response(stream, {
    status: parsed ? 206 : 200,
    headers: respHeaders,
  });
}
