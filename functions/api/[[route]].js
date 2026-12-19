import {
  CORS_HEADERS,
  buildExtKey,
  ensureSchema,
  jsonRes,
  metaCacheRequest,
  randomHex,
  sha256Hex,
  timingSafeEqual,
  verifyAuth,
} from "../_lib/db.js";

const LOCK_TTL_MS = 35 * 60 * 1000;

function cleanRepo(raw) {
  return String(raw || "")
    .trim()
    .replace(/^https?:\/\/github\.com\//i, "")
    .replace(/\.git$/i, "")
    .replace(/^\/+|\/+$/g, "");
}

export async function onRequest(context) {
  const { request, env, params } = context;
  const waitUntil = typeof context.waitUntil === "function" ? context.waitUntil.bind(context) : null;

  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  if (!env.DB) {
    return jsonRes({ ok: false, error: "D1 Binding 'DB' missing in Cloudflare Pages Settings." }, 500);
  }

  await ensureSchema(env.DB);
  const pathParts = Array.isArray(params.route) ? params.route : [params.route].filter(Boolean);
  const route = pathParts.join("/");
  const url = new URL(request.url);
  const origin = url.origin;

  // --- AUTH: LOGIN / LOGOUT / ME ---
  if (route === "login" && request.method === "POST") {
    const body = await request.json().catch(() => ({}));
    const key = String(body.key || "").trim();
    const expected = String(env.SAGE_ADMIN_KEY || "").trim();
    if (!expected || !timingSafeEqual(key, expected)) {
      return jsonRes({ ok: false, error: "Invalid Admin Key" }, 401);
    }
    return jsonRes(
      { ok: true },
      200,
      {
        "Set-Cookie": `sage_admin_key=${encodeURIComponent(key)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=2592000`,
      }
    );
  }

  if (route === "logout" && request.method === "POST") {
    return jsonRes(
      { ok: true },
      200,
      { "Set-Cookie": "sage_admin_key=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0" }
    );
  }

  if (route === "me" && request.method === "GET") {
    const auth = await verifyAuth(request, env, waitUntil);
    const repo = cleanRepo(env.GITHUB_REPO);
    return jsonRes({
      ok: true,
      version: "4.0-edge-cdn",
      authenticated: auth.ok,
      isAdmin: auth.isAdmin,
      actor: auth.ok ? auth.actor : "",
      githubReady: Boolean(env.GITHUB_PAT && repo),
      botReady: Boolean(env.BOT_TOKEN),
      repo: auth.isAdmin ? repo : "",
    });
  }

  const auth = await verifyAuth(request, env, waitUntil);
  if (!auth.ok) {
    return jsonRes({ ok: false, error: "Unauthorized — valid SAGE_ADMIN_KEY or API key required." }, 401);
  }

  // --- ADMIN-ONLY: ACTIVE UPLOAD LOCKS MANAGER (/api/locks) ---
  if (route === "locks" && request.method === "GET") {
    if (!auth.isAdmin) return jsonRes({ ok: false, error: "Admin access required." }, 403);
    const now = Date.now();
    await env.DB.prepare(`DELETE FROM upload_locks WHERE expires_at < ?`).bind(now).run().catch(() => {});
    const res = await env.DB.prepare(
      `SELECT lock_key, title, actor, expires_at, created_at FROM upload_locks ORDER BY created_at DESC LIMIT 50`
    ).all();
    return jsonRes({ ok: true, locks: res.results || [] });
  }

  if (route === "locks" && request.method === "DELETE") {
    if (!auth.isAdmin) return jsonRes({ ok: false, error: "Admin access required." }, 403);
    const keyParam = (url.searchParams.get("key") || "").trim();
    if (keyParam) {
      await env.DB.prepare(`DELETE FROM upload_locks WHERE lock_key = ?`).bind(keyParam).run();
      return jsonRes({ ok: true, cleared: keyParam });
    }
    await env.DB.prepare(`DELETE FROM upload_locks`).run();
    return jsonRes({ ok: true, cleared: "all" });
  }

  // --- ADMIN-ONLY: 1-CLICK TRIGGER AUTO-ARCHIVER (/api/trigger-archiver) ---
  if (route === "trigger-archiver" && request.method === "POST") {
    if (!auth.isAdmin) return jsonRes({ ok: false, error: "Admin access required." }, 403);
    const pat = (env.GITHUB_PAT || "").trim();
    const repo = cleanRepo(env.GITHUB_REPO);
    const branch = (env.GITHUB_BRANCH || "main").trim();
    if (!pat || !repo) {
      return jsonRes({ ok: false, error: "GITHUB_PAT ya GITHUB_REPO set nahi hai." }, 500);
    }
    const body = await request.json().catch(() => ({}));
    const ghRes = await fetch(
      `https://api.github.com/repos/${repo}/actions/workflows/sage-auto-archiver.yml/dispatches`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${pat}`,
          Accept: "application/vnd.github+json",
          "User-Agent": "SAGE-Cloud-Worker/4.0",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          ref: branch,
          inputs: {
            batch_ids: String(body.batch_ids || "").trim(),
            mode: String(body.mode || "dual"),
            quality: String(body.quality || "480p"),
            max_per_run: String(body.max_per_run || "3"),
          },
        }),
      }
    );
    if (ghRes.status === 204) {
      return jsonRes({
        ok: true,
        queued: true,
        actionsUrl: `https://github.com/${repo}/actions/workflows/sage-auto-archiver.yml`,
      });
    }
    const errText = await ghRes.text();
    return jsonRes({ ok: false, error: `GitHub API (${ghRes.status}): ${errText}` }, ghRes.status);
  }

  // --- ADMIN-ONLY: API KEY GENERATOR & REVOCATION (/api/keys) ---
  if (route === "keys" && request.method === "GET") {
    if (!auth.isAdmin) return jsonRes({ ok: false, error: "Admin access required." }, 403);
    const res = await env.DB.prepare(
      `SELECT id, label, key_prefix, scopes, active, last_used_at, created_at
       FROM api_keys ORDER BY created_at DESC LIMIT 50`
    ).all();
    return jsonRes({ ok: true, keys: res.results || [] });
  }

  if (route === "keys" && request.method === "POST") {
    if (!auth.isAdmin) return jsonRes({ ok: false, error: "Admin access required." }, 403);
    const body = await request.json().catch(() => ({}));
    const label = String(body.label || "External App").trim().slice(0, 60) || "External App";
    const scopes = String(body.scopes || "upload,read").trim().slice(0, 60) || "upload,read";
    const id = `key_${randomHex(6)}`;
    const rawKey = `sgk_${randomHex(24)}`;
    const keyHash = await sha256Hex(rawKey);
    const keyPrefix = `${rawKey.slice(0, 12)}...${rawKey.slice(-4)}`;
    const now = Date.now();

    await env.DB.prepare(
      `INSERT INTO api_keys (id, label, key_hash, key_prefix, scopes, active, created_at)
       VALUES (?, ?, ?, ?, ?, 1, ?)`
    ).bind(id, label, keyHash, keyPrefix, scopes, now).run();

    return jsonRes({
      ok: true,
      id,
      label,
      scopes,
      key_prefix: keyPrefix,
      api_key: rawKey,
      created_at: now,
    });
  }

  if (pathParts[0] === "keys" && pathParts[1] && request.method === "DELETE") {
    if (!auth.isAdmin) return jsonRes({ ok: false, error: "Admin access required." }, 403);
    const id = pathParts[1];
    await env.DB.prepare(`DELETE FROM api_keys WHERE id = ?`).bind(id).run();
    return jsonRes({ ok: true, revoked: id });
  }

  // --- ZERO-DUPLICATE CHECK (/api/check-hash) ---
  if (route === "check-hash" && request.method === "GET") {
    const hash = (url.searchParams.get("hash") || "").trim();
    const extKey = (url.searchParams.get("ext_key") || "").trim();
    let row = null;

    if (extKey) {
      row = await env.DB.prepare(
        `SELECT id, title, file_size, duration, total_chunks, full_msg_id, full_channel_id, ext_key
         FROM videos WHERE ext_key = ? AND total_chunks > 0 ORDER BY created_at DESC LIMIT 1`
      ).bind(extKey).first();
    }
    if (!row && hash) {
      row = await env.DB.prepare(
        `SELECT id, title, file_size, duration, total_chunks, full_msg_id, full_channel_id, ext_key
         FROM videos WHERE sha256 = ? AND total_chunks > 0 ORDER BY created_at DESC LIMIT 1`
      ).bind(hash).first();
    }
    return jsonRes({
      ok: true,
      exists: Boolean(row),
      video: row || null,
      urls: row
        ? { stream: `${origin}/v/${row.id}.mp4`, download: `${origin}/v/${row.id}.mp4?dl=1` }
        : null,
    });
  }

  // --- ATOMIC UPLOAD LOCKS (/api/lock/acquire & /api/lock/release) ---
  if (route === "lock/acquire" && request.method === "POST") {
    const body = await request.json().catch(() => ({}));
    const lockKey = String(body.lock_key || "").trim().slice(0, 160);
    const title = String(body.title || "").trim().slice(0, 140);
    if (!lockKey) return jsonRes({ ok: false, error: "Missing lock_key" }, 400);

    const forceReupload = body.force === true || String(body.force || "").toLowerCase() === "true";
    const now = Date.now();
    await env.DB.prepare(`DELETE FROM upload_locks WHERE expires_at < ?`).bind(now).run().catch(() => {});

    if (!forceReupload) {
      const existing = await env.DB.prepare(
        `SELECT id, title, file_size, duration, total_chunks, full_msg_id, full_channel_id
         FROM videos WHERE ext_key = ? AND total_chunks > 0 ORDER BY created_at DESC LIMIT 1`
      ).bind(lockKey).first();
      if (existing) {
        return jsonRes({
          ok: true,
          acquired: false,
          alreadyUploaded: true,
          video: existing,
          urls: { stream: `${origin}/v/${existing.id}.mp4`, download: `${origin}/v/${existing.id}.mp4?dl=1` },
        });
      }
    }

    const activeLock = await env.DB.prepare(
      `SELECT lock_key, title, actor, expires_at FROM upload_locks WHERE lock_key = ? AND expires_at > ? LIMIT 1`
    ).bind(lockKey, now).first();
    const canClaimDispatch = Boolean(body.claim_dispatch) && activeLock && activeLock.actor === "dispatched";
    if (activeLock && !canClaimDispatch && !forceReupload) {
      return jsonRes({
        ok: true,
        acquired: false,
        inProgress: true,
        lock: activeLock,
      });
    }

    const expiresAt = now + LOCK_TTL_MS;
    const lockActor = body.claim_dispatch ? "running" : (auth.actor || "running");
    await env.DB.prepare(
      `INSERT OR REPLACE INTO upload_locks (lock_key, title, actor, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?)`
    ).bind(lockKey, title, lockActor, expiresAt, now).run();

    return jsonRes({ ok: true, acquired: true, claimed: canClaimDispatch, lock_key: lockKey, expires_at: expiresAt });
  }

  if (route === "lock/release" && request.method === "POST") {
    const body = await request.json().catch(() => ({}));
    const lockKey = String(body.lock_key || "").trim().slice(0, 160);
    if (lockKey) {
      await env.DB.prepare(`DELETE FROM upload_locks WHERE lock_key = ?`).bind(lockKey).run().catch(() => {});
    }
    return jsonRes({ ok: true, released: lockKey });
  }

  // --- REGISTER UPLOADED VIDEO + CHUNKS (/api/register) ---
  if (route === "register" && request.method === "POST") {
    const body = await request.json().catch(() => null);
    if (!body || !body.id || !body.title) {
      return jsonRes({ ok: false, error: "Missing id or title" }, 400);
    }
    const chunks = Array.isArray(body.chunks) ? body.chunks : [];
    const extKey = buildExtKey(body.batch_id, body.video_id, body.ext_key);
    const vidId = String(body.id);

    const stmts = [
      env.DB.prepare(
        `INSERT INTO videos
         (id, title, file_size, duration, width, height, sha256, mode, total_chunks, full_msg_id, full_channel_id, source_tag, ext_key, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
           title = excluded.title,
           file_size = CASE WHEN excluded.file_size > 0 THEN excluded.file_size ELSE videos.file_size END,
           duration = CASE WHEN excluded.duration > 0 THEN excluded.duration ELSE videos.duration END,
           width = CASE WHEN excluded.width > 0 THEN excluded.width ELSE videos.width END,
           height = CASE WHEN excluded.height > 0 THEN excluded.height ELSE videos.height END,
           sha256 = COALESCE(excluded.sha256, videos.sha256),
           total_chunks = CASE WHEN excluded.total_chunks > 0 THEN excluded.total_chunks ELSE videos.total_chunks END,
           full_msg_id = COALESCE(excluded.full_msg_id, videos.full_msg_id),
           full_channel_id = COALESCE(excluded.full_channel_id, videos.full_channel_id),
           mode = CASE
             WHEN COALESCE(excluded.full_msg_id, videos.full_msg_id) IS NOT NULL
                  AND (CASE WHEN excluded.total_chunks > 0 THEN excluded.total_chunks ELSE videos.total_chunks END) > 0
             THEN 'dual'
             ELSE excluded.mode
           END,
           ext_key = COALESCE(excluded.ext_key, videos.ext_key)`
      ).bind(
        vidId,
        String(body.title),
        Number(body.file_size || 0),
        Number(body.duration || 0),
        Number(body.width || 0),
        Number(body.height || 0),
        body.sha256 ? String(body.sha256) : null,
        String(body.mode || "dual"),
        chunks.length,
        body.full_msg_id ? Number(body.full_msg_id) : null,
        body.full_channel_id ? String(body.full_channel_id) : null,
        String(body.source_tag || "sage-cloud"),
        extKey || null,
        Date.now()
      ),
    ];

    for (const c of chunks) {
      stmts.push(
        env.DB.prepare(
          `INSERT OR REPLACE INTO chunks (video_id, chunk_index, bot_file_id, msg_id, byte_start, byte_end, chunk_size)
           VALUES (?, ?, ?, ?, ?, ?, ?)`
        ).bind(
          vidId,
          Number(c.chunk_index),
          String(c.bot_file_id),
          c.msg_id ? Number(c.msg_id) : null,
          Number(c.byte_start),
          Number(c.byte_end),
          Number(c.chunk_size)
        )
      );
    }

    if (extKey) {
      stmts.push(env.DB.prepare(`DELETE FROM upload_locks WHERE lock_key = ?`).bind(extKey));
    }

    for (let i = 0; i < stmts.length; i += 40) {
      await env.DB.batch(stmts.slice(i, i + 40));
    }

    const purgeJob = caches.default.delete(metaCacheRequest(vidId, origin)).catch(() => {});
    if (typeof waitUntil === "function") waitUntil(purgeJob);

    return jsonRes({
      ok: true,
      id: vidId,
      ext_key: extKey || null,
      urls: chunks.length
        ? { stream: `${origin}/v/${vidId}.mp4`, download: `${origin}/v/${vidId}.mp4?dl=1` }
        : null,
    });
  }

  // --- LIST / SEARCH / FILTER / PAGINATE VIDEOS (/api/videos) ---
  if (route === "videos" && request.method === "GET") {
    const q = (url.searchParams.get("q") || "").trim();
    const modeFilter = (url.searchParams.get("mode") || "").trim().toLowerCase();
    const limit = Math.min(100, Math.max(1, Number(url.searchParams.get("limit") || 40)));
    const offset = Math.max(0, Number(url.searchParams.get("offset") || 0));

    const where = [];
    const binds = [];
    if (q) {
      where.push(`(title LIKE ? OR source_tag LIKE ? OR ext_key LIKE ? OR id LIKE ?)`);
      binds.push(`%${q}%`, `%${q}%`, `%${q}%`, `%${q}%`);
    }
    if (["dual", "chunks_only", "full_only"].includes(modeFilter)) {
      where.push(`mode = ?`);
      binds.push(modeFilter);
    }
    const whereSql = where.length ? `WHERE ${where.join(" AND ")}` : "";

    const [rows, stats, locksCount] = await Promise.all([
      env.DB.prepare(
        `SELECT * FROM videos ${whereSql} ORDER BY created_at DESC LIMIT ? OFFSET ?`
      ).bind(...binds, limit + 1, offset).all(),
      env.DB.prepare(
        `SELECT COUNT(*) AS count, COALESCE(SUM(file_size), 0) AS total_bytes, COALESCE(SUM(total_chunks), 0) AS total_chunks FROM videos`
      ).first(),
      env.DB.prepare(
        `SELECT COUNT(*) AS active_locks FROM upload_locks WHERE expires_at > ?`
      ).bind(Date.now()).first().catch(() => ({ active_locks: 0 })),
    ]);

    const rawList = rows.results || [];
    const hasMore = rawList.length > limit;
    const sliced = hasMore ? rawList.slice(0, limit) : rawList;

    const items = sliced.map((v) => ({
      ...v,
      stream_url: v.total_chunks > 0 ? `${origin}/v/${v.id}.mp4` : null,
      download_url: v.total_chunks > 0 ? `${origin}/v/${v.id}.mp4?dl=1` : null,
    }));
    return jsonRes({
      ok: true,
      stats: { ...(stats || { count: 0, total_bytes: 0, total_chunks: 0 }), active_locks: locksCount?.active_locks || 0 },
      hasMore,
      nextOffset: hasMore ? offset + limit : null,
      videos: items,
    });
  }

  // --- RENAME VIDEO TITLE (Admin-Only PATCH /api/videos/:id) ---
  if (pathParts[0] === "videos" && pathParts[1] && request.method === "PATCH") {
    if (!auth.isAdmin) return jsonRes({ ok: false, error: "Admin access required." }, 403);
    const id = pathParts[1];
    const body = await request.json().catch(() => ({}));
    const newTitle = String(body.title || "").trim().slice(0, 140);
    if (!newTitle) return jsonRes({ ok: false, error: "Title cannot be empty." }, 400);
    await env.DB.prepare(`UPDATE videos SET title = ? WHERE id = ?`).bind(newTitle, id).run();
    const purgeJob = caches.default.delete(metaCacheRequest(id, origin)).catch(() => {});
    if (typeof waitUntil === "function") waitUntil(purgeJob);
    return jsonRes({ ok: true, id, title: newTitle });
  }

  // --- DELETE VIDEO METADATA + PURGE EDGE CACHE (Admin-Only) ---
  if (pathParts[0] === "videos" && pathParts[1] && request.method === "DELETE") {
    if (!auth.isAdmin) return jsonRes({ ok: false, error: "Admin access required." }, 403);
    const id = pathParts[1];
    await env.DB.batch([
      env.DB.prepare(`DELETE FROM chunks WHERE video_id = ?`).bind(id),
      env.DB.prepare(`DELETE FROM videos WHERE id = ?`).bind(id),
    ]);
    const purgeJob = caches.default.delete(metaCacheRequest(id, origin)).catch(() => {});
    if (typeof waitUntil === "function") waitUntil(purgeJob);
    return jsonRes({ ok: true, deleted: id });
  }

  // --- DISPATCH GITHUB ACTIONS TURBO UPLOAD (/api/dispatch) ---
  if (route === "dispatch" && request.method === "POST") {
    const pat = (env.GITHUB_PAT || "").trim();
    const repo = cleanRepo(env.GITHUB_REPO);
    const branch = (env.GITHUB_BRANCH || "main").trim();
    if (!pat || !repo) {
      return jsonRes({ ok: false, error: "GITHUB_PAT ya GITHUB_REPO Cloudflare env vars mein set nahi hai." }, 500);
    }

    const body = await request.json().catch(() => ({}));
    const sourceUrl = String(body.source_url || body.m3u8_url || body.url || "").trim();
    const title = String(body.title || "").trim().slice(0, 140);
    if (!sourceUrl || !title) {
      return jsonRes({ ok: false, error: "source_url aur title zaruri hain." }, 400);
    }

    const batchId = String(body.batch_id || body.batchId || "").trim();
    const videoId = String(body.video_id || body.videoId || "").trim();
    const extraIds = String(body.extra_ids || body.extraIds || "").trim();
    const proxyBase = String(body.proxy_base || body.proxyBase || "").trim();
    const clearKeys = String(body.clear_keys || body.clearKeys || "").trim().slice(0, 600);
    const msmCallbackUrl = String(body.msm_callback_url || body.msmCallbackUrl || "").trim();
    const forceReupload = body.force === true || String(body.force || "").toLowerCase() === "true";
    const extKey = buildExtKey(batchId, videoId, body.ext_key);

    if (extKey && forceReupload) {
      const nowF = Date.now();
      await env.DB.prepare(
        `INSERT OR REPLACE INTO upload_locks (lock_key, title, actor, expires_at, created_at) VALUES (?, ?, ?, ?, ?)`
      ).bind(extKey, title, "dispatched", nowF + 5 * 60 * 1000, nowF).run().catch(() => {});
    }

    if (extKey && !forceReupload) {
      const now = Date.now();
      const existing = await env.DB.prepare(
        `SELECT id, title, file_size, total_chunks, full_msg_id FROM videos WHERE ext_key = ? AND total_chunks > 0 ORDER BY created_at DESC LIMIT 1`
      ).bind(extKey).first();
      if (existing) {
        return jsonRes({
          ok: true,
          queued: false,
          skipped: true,
          duplicate: true,
          message: "Already uploaded in S.A.G.E Cloud (duplicate prevented).",
          video: existing,
          urls: { stream: `${origin}/v/${existing.id}.mp4`, download: `${origin}/v/${existing.id}.mp4?dl=1` },
        });
      }

      const activeLock = await env.DB.prepare(
        `SELECT lock_key, expires_at FROM upload_locks WHERE lock_key = ? AND expires_at > ? LIMIT 1`
      ).bind(extKey, now).first();
      if (activeLock) {
        return jsonRes({
          ok: true,
          queued: false,
          skipped: true,
          inProgress: true,
          message: "Upload already running on GitHub Actions (duplicate prevented).",
          actionsUrl: `https://github.com/${repo}/actions/workflows/sage-uploader.yml`,
        });
      }

      await env.DB.prepare(
        `INSERT OR REPLACE INTO upload_locks (lock_key, title, actor, expires_at, created_at) VALUES (?, ?, ?, ?, ?)`
      ).bind(extKey, title, "dispatched", now + 5 * 60 * 1000, now).run().catch(() => {});
    }

    const ghUrl = `https://api.github.com/repos/${repo}/actions/workflows/sage-uploader.yml/dispatches`;
    const ghRes = await fetch(ghUrl, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${pat}`,
        Accept: "application/vnd.github+json",
        "User-Agent": "SAGE-Cloud-Worker/4.0",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        ref: branch,
        inputs: {
          source_url: sourceUrl,
          title,
          mode: String(body.mode || "dual"),
          quality: String(body.quality || "480p"),
          video_id: videoId,
          batch_id: batchId,
          extra_ids: extraIds,
          proxy_base: proxyBase,
          clear_keys: clearKeys,
          msm_callback_url: msmCallbackUrl,
          force_reupload: forceReupload ? "true" : "false",
        },
      }),
    });

    if (ghRes.status === 204) {
      return jsonRes({
        ok: true,
        queued: true,
        ext_key: extKey || null,
        actionsUrl: `https://github.com/${repo}/actions/workflows/sage-uploader.yml`,
      });
    }

    if (extKey) {
      await env.DB.prepare(`DELETE FROM upload_locks WHERE lock_key = ?`).bind(extKey).run().catch(() => {});
    }
    const errText = await ghRes.text();
    return jsonRes({ ok: false, error: `GitHub API (${ghRes.status}): ${errText}` }, ghRes.status);
  }

  return jsonRes({ ok: false, error: "Route not found" }, 404);
}
