import { CORS_HEADERS, ensureSchema, metaCacheRequest, validateChunkManifest } from "../_lib/db.js";

const MIN_TAIL_BRIDGE_BYTES = 3 * 1024 * 1024;
const BRIDGE_WINDOW_BYTES = 10 * 1024 * 1024;
const MIN_FIRST_WINDOW_BYTES = 14 * 1024 * 1024;
const META_RAM_TTL_MS = 5 * 60 * 1000;
const PATH_RAM_TTL_MS = 30 * 60 * 1000;
const TG_GETFILE_TIMEOUT_MS = 10000;
const TG_CHUNK_TIMEOUT_MS = 20000;
const TG_MAX_RETRIES = 3;
const MAX_IN_STREAM_RESUMES = 2;

const videoMetaRam = new Map();
const tgPathRam = new Map();
const inFlightMeta = new Map();
const inFlightPaths = new Map();

function canUseEdgeCache(hostname) {
  const h = String(hostname || "").toLowerCase();
  return Boolean(h && !h.endsWith(".pages.dev") && !h.endsWith(".workers.dev") && h !== "localhost");
}

function pruneMap(map, maxSize, isExpired) {
  if (map.size <= maxSize) return;
  for (const [k, v] of map) {
    if (isExpired(v) || map.size > maxSize) map.delete(k);
    if (map.size <= Math.floor(maxSize * 0.8)) break;
  }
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
  return fallbackMs;
}

async function fetchWithTimeout(url, options = {}, timeoutMs = 15000) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: ctrl.signal });
  } finally {
    clearTimeout(timer);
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

async function getVideoMetaCached(env, urlObj, videoId, waitUntil, bypassCache = false) {
  const now = Date.now();
  if (!bypassCache) {
    const ramHit = videoMetaRam.get(videoId);
    if (ramHit && now < ramHit.exp) return ramHit.data;
    if (inFlightMeta.has(videoId)) return await inFlightMeta.get(videoId);
  }

  const useCache = canUseEdgeCache(urlObj.hostname);
  const job = (async () => {
    const cReq = useCache ? metaCacheRequest(videoId, urlObj.origin) : null;
    if (cReq && !bypassCache) {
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
      env.DB.prepare(`SELECT id, title, file_size, total_chunks, status, verified_at FROM videos WHERE id = ?`).bind(videoId).first(),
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

  if (!bypassCache) inFlightMeta.set(videoId, job);
  try {
    return await job;
  } finally {
    if (!bypassCache) inFlightMeta.delete(videoId);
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

    let lastErr = null;
    for (let attempt = 0; attempt < TG_MAX_RETRIES; attempt++) {
      try {
        const res = await fetchWithTimeout(
          `https://api.telegram.org/bot${botToken}/getFile?file_id=${encodeURIComponent(fileId)}`,
          {},
          TG_GETFILE_TIMEOUT_MS
        );
        if (res.status === 429) {
          const j429 = await res.json().catch(() => ({}));
          const waitSec = Number(j429?.parameters?.retry_after || 0);
          const waitMs = waitSec > 0 ? Math.min(8000, waitSec * 1000) : parseRetryAfterMs(res.headers, 1200 * (attempt + 1));
          lastErr = new Error("Telegram getFile rate limited (429)");
          if (attempt + 1 < TG_MAX_RETRIES) {
            await sleep(waitMs);
            continue;
          }
          throw lastErr;
        }
        if (res.status >= 500) {
          try { await res.body?.cancel?.(); } catch (_) {}
          lastErr = new Error(`Telegram getFile transient HTTP ${res.status}`);
          if (attempt + 1 < TG_MAX_RETRIES) {
            await sleep(400 * (attempt + 1) + Math.floor(Math.random() * 250));
            continue;
          }
          throw lastErr;
        }
        const data = await res.json().catch(() => ({}));
        if (!data.ok || !data.result?.file_path) {
          throw new Error(`Telegram getFile failed: ${data.description || res.status}`);
        }
        const filePath = data.result.file_path;
        tgPathRam.set(fileId, { path: filePath, exp: Date.now() + PATH_RAM_TTL_MS });
        pruneMap(tgPathRam, 600, (v) => Date.now() >= v.exp);

        if (cacheKey && typeof waitUntil === "function") {
          waitUntil(
            caches.default.put(
              cacheKey,
              new Response(filePath, { headers: { "Cache-Control": "public, max-age=2400" } })
            ).catch(() => {})
          );
        }
        return filePath;
      } catch (err) {
        lastErr = err;
        const msg = String(err?.message || "");
        const isPermanent = /wrong file_id|invalid file_id|file is too big|400|404/i.test(msg);
        if (isPermanent || attempt + 1 >= TG_MAX_RETRIES) {
          throw err;
        }
        await sleep(350 * (attempt + 1) + Math.floor(Math.random() * 200));
      }
    }
    throw lastErr || new Error("Telegram getFile failed");
  })();

  inFlightPaths.set(inflightKey, job);
  try {
    return await job;
  } finally {
    inFlightPaths.delete(inflightKey);
  }
}

async function fetchTelegramSlice(urlObj, botToken, ch, localStart, localEnd, waitUntil = null) {
  const needLen = localEnd - localStart + 1;
  let forceRefreshPath = false;
  let lastErr = null;

  for (let attempt = 0; attempt < TG_MAX_RETRIES; attempt++) {
    try {
      const filePath = await getTelegramFilePath(urlObj, botToken, ch.bot_file_id, forceRefreshPath, waitUntil);
      const tgUrl = `https://api.telegram.org/file/bot${botToken}/${filePath}`;
      const tgResp = await fetchWithTimeout(
        tgUrl,
        { headers: { Range: `bytes=${localStart}-${localEnd}` } },
        TG_CHUNK_TIMEOUT_MS
      );

      if ((tgResp.ok || tgResp.status === 206) && tgResp.body) {
        const respLen = Number(tgResp.headers.get("Content-Length") || 0);
        if (tgResp.status === 206 && respLen > 0 && respLen < needLen) {
          try { await tgResp.body.cancel(); } catch (_) {}
          lastErr = new Error(`Telegram 206 Content-Length mismatch (${respLen} < ${needLen})`);
          if (attempt + 1 < TG_MAX_RETRIES) {
            await sleep(350 * (attempt + 1));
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
        };
      }

      const st = tgResp.status;
      const retryMs = st === 429 ? parseRetryAfterMs(tgResp.headers, 1200 * (attempt + 1)) : 0;
      try { await tgResp.body?.cancel?.(); } catch (_) {}

      if ([401, 403, 404].includes(st) && !forceRefreshPath) {
        forceRefreshPath = true;
        continue;
      }
      if (st === 429 && attempt + 1 < TG_MAX_RETRIES) {
        await sleep(retryMs);
        continue;
      }
      if (st >= 500 && attempt + 1 < TG_MAX_RETRIES) {
        await sleep(400 * (attempt + 1) + Math.floor(Math.random() * 250));
        continue;
      }
      throw new Error(`Telegram chunk fetch failed (HTTP ${st})`);
    } catch (err) {
      lastErr = err;
      if (attempt + 1 >= TG_MAX_RETRIES) throw err;
      await sleep(350 * (attempt + 1) + Math.floor(Math.random() * 200));
    }
  }
  throw lastErr || new Error("Telegram chunk fetch failed after retries");
}

function createLazySliceStream(firstOpened, jobs, urlObj, botToken, waitUntil) {
  let activeReader = firstOpened ? firstOpened.body.getReader() : null;
  let activeJob = firstOpened ? jobs[0] : null;
  let skip = firstOpened ? firstOpened.skip : 0;
  let remaining = firstOpened ? firstOpened.take : 0;
  let deliveredInJob = 0;
  let resumeAttempts = 0;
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
            activeJob = jobs[jobIdx++];
            deliveredInJob = 0;
            resumeAttempts = 0;
            const opened = await fetchTelegramSlice(
              urlObj,
              botToken,
              activeJob.ch,
              activeJob.localStart,
              activeJob.localEnd,
              waitUntil
            );
            activeReader = opened.body.getReader();
            skip = opened.skip;
            remaining = opened.take;
          }

          const { done, value } = await activeReader.read();
          if (done) {
            if (remaining > 0) {
              if (activeJob && resumeAttempts < MAX_IN_STREAM_RESUMES) {
                resumeAttempts += 1;
                const resumeStart = activeJob.localStart + deliveredInJob;
                if (resumeStart <= activeJob.localEnd) {
                  const reopened = await fetchTelegramSlice(
                    urlObj,
                    botToken,
                    activeJob.ch,
                    resumeStart,
                    activeJob.localEnd,
                    waitUntil
                  );
                  activeReader = reopened.body.getReader();
                  skip = reopened.skip;
                  continue;
                }
              }
              throw new Error(`Premature EOF on chunk ${activeJob?.ch?.chunk_index}: missing ${remaining} bytes`);
            }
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
            deliveredInJob += buf.byteLength;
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

async function readExactSliceBytes(sl, maxBytes) {
  const reader = sl.body.getReader();
  const parts = [];
  let total = 0;
  let toSkip = sl.skip || 0;
  try {
    while (total < maxBytes) {
      const { done, value } = await reader.read();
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
  }
  const merged = new Uint8Array(total);
  let pos = 0;
  for (const p of parts) {
    merged.set(p, pos);
    pos += p.byteLength;
  }
  return merged;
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
  const isProbe = url.searchParams.get("probe") === "1";

  const meta = await getVideoMetaCached(env, url, videoId, waitUntil, isProbe);
  if (!meta) {
    return new Response("Video not found", { status: 404, headers: CORS_HEADERS });
  }

  const { video, chunks } = meta;
  const totalSize = Number(video.file_size);

  if (isProbe) {
    const t0 = Date.now();
    try {
      const manifestCheck = validateChunkManifest(chunks, totalSize);
      const sumChunks = chunks.reduce((a, c) => a + Number(c.chunk_size || 0), 0);
      const ch0 = chunks[0];
      const probeEnd = Math.min(ch0.chunk_size - 1, 65535);
      const sl0 = await fetchTelegramSlice(url, botToken, ch0, 0, probeEnd, waitUntil);
      const headBytes = await readExactSliceBytes(sl0, Math.min(4096, probeEnd + 1));
      const headBoxes = inspectMp4HeadBoxes(headBytes);
      const headValid = headBytes.length >= 16 && headBoxes.some((b) => b.startsWith("ftyp:"));

      const lastCh = chunks[chunks.length - 1];
      const tailLen = Math.min(1024, lastCh.chunk_size);
      const tailStart = Math.max(0, lastCh.chunk_size - tailLen);
      const tailSl = await fetchTelegramSlice(url, botToken, lastCh, tailStart, lastCh.chunk_size - 1, waitUntil);
      const tailBytes = await readExactSliceBytes(tailSl, tailLen);
      const tailCheckOk = tailBytes.length === tailLen;

      let midCheckOk = true;
      if (chunks.length >= 3) {
        const midCh = chunks[Math.floor(chunks.length / 2)];
        const midLen = Math.min(1024, midCh.chunk_size);
        const midSl = await fetchTelegramSlice(url, botToken, midCh, 0, midLen - 1, waitUntil);
        const midBytes = await readExactSliceBytes(midSl, midLen);
        midCheckOk = midBytes.length === midLen;
      }

      const allChecksOk = Boolean(
        manifestCheck.ok &&
        Number(video.total_chunks) === chunks.length &&
        totalSize === sumChunks &&
        headValid &&
        tailCheckOk &&
        midCheckOk
      );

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
            window0Bytes: Math.min(totalSize, Math.max(ch0.chunk_size, MIN_FIRST_WINDOW_BYTES)),
            engineVersion: "sage-v5-verified-zerocopy",
            ms: Date.now() - t0,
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
        JSON.stringify({ ok: false, videoId, error: String(err?.message || err), ms: Date.now() - t0 }),
        { status: 502, headers: { ...CORS_HEADERS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" } }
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

  if (typeof waitUntil === "function" && lastChunkArrayIdx >= 0 && lastChunkArrayIdx + 1 < chunks.length) {
    const lastJob = jobs[jobs.length - 1];
    if (start === 0 || lastJob.localEnd >= lastJob.ch.chunk_size - 6 * 1024 * 1024) {
      const nextCh = chunks[lastChunkArrayIdx + 1];
      waitUntil(getTelegramFilePath(url, botToken, nextCh.bot_file_id, false, waitUntil).catch(() => {}));
    }
  }

  if (!parsed && !forceDownload) {
    const lazyStream = createLazySliceStream(null, jobs, url, botToken, waitUntil);
    return new Response(lazyStream, {
      status: 200,
      headers: { ...baseHeaders, "X-Sage-Mode": "LAZY-DOC" },
    });
  }

  const first = jobs[0];
  let firstOpened;
  try {
    firstOpened = await fetchTelegramSlice(url, botToken, first.ch, first.localStart, first.localEnd, waitUntil);
  } catch (err) {
    return new Response(`Upstream Telegram delivery error: ${String(err?.message || err)}`, {
      status: 502,
      headers: { ...CORS_HEADERS, "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" },
    });
  }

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
