import { CORS_HEADERS, ensureSchema } from "../_lib/db.js";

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

async function getTelegramFilePath(botToken, fileId, forceRefresh = false) {
  const cache = caches.default;
  const cacheKey = new Request(`https://sage-cache.internal/tg-path-v2/${encodeURIComponent(fileId)}`);
  if (!forceRefresh) {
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
  await cache.put(
    cacheKey,
    new Response(filePath, { headers: { "Cache-Control": "public, max-age=2400" } })
  ).catch(() => {});
  return filePath;
}

async function fetchTelegramChunkRange(botToken, fileId, localStart, localEnd) {
  for (let attempt = 0; attempt < 2; attempt++) {
    const filePath = await getTelegramFilePath(botToken, fileId, attempt > 0);
    const tgUrl = `https://api.telegram.org/file/bot${botToken}/${filePath}`;
    const tgResp = await fetch(tgUrl, {
      headers: { Range: `bytes=${localStart}-${localEnd}` },
    });
    if (tgResp.ok && tgResp.body) return tgResp;
    if (attempt === 0 && [401, 403, 404].includes(tgResp.status)) {
      try { await tgResp.body?.cancel?.(); } catch (_) {}
      continue;
    }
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

  const video = await env.DB.prepare(`SELECT * FROM videos WHERE id = ?`).bind(videoId).first();
  if (!video || !video.total_chunks) {
    return new Response("Video not found", { status: 404, headers: CORS_HEADERS });
  }

  const chunksRes = await env.DB.prepare(
    `SELECT chunk_index, bot_file_id, byte_start, byte_end, chunk_size
     FROM chunks WHERE video_id = ? ORDER BY chunk_index ASC`
  ).bind(videoId).all();
  const chunks = chunksRes.results || [];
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
  if (neededChunks.length === 1) {
    const ch = neededChunks[0];
    const localStart = Math.max(0, start - ch.byte_start);
    const localEnd = Math.min(ch.chunk_size - 1, end - ch.byte_start);
    const tgResp = await fetchTelegramChunkRange(botToken, ch.bot_file_id, localStart, localEnd);
    if (tgResp.status === 206 || (localStart === 0 && localEnd === ch.chunk_size - 1)) {
      return new Response(tgResp.body, { status: parsed ? 206 : 200, headers: respHeaders });
    }
  }

  const stream = new ReadableStream({
    async start(controller) {
      try {
        for (const ch of neededChunks) {
          const localStart = Math.max(0, start - ch.byte_start);
          const localEnd = Math.min(ch.chunk_size - 1, end - ch.byte_start);
          const needLen = localEnd - localStart + 1;

          const tgResp = await fetchTelegramChunkRange(botToken, ch.bot_file_id, localStart, localEnd);
          const reader = tgResp.body.getReader();
          let skip = tgResp.status === 206 ? 0 : localStart;
          let remaining = needLen;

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
          await reader.cancel().catch(() => {});
        }
        controller.close();
      } catch (err) {
        controller.error(err);
      }
    },
  });

  return new Response(stream, {
    status: parsed ? 206 : 200,
    headers: respHeaders,
  });
}
