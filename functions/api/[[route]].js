import {
  CORS_HEADERS,
  buildExtKey,
  ensureSchema,
  hasScope,
  jsonRes,
  purgeVideoMetaCache,
  randomHex,
  sha256Hex,
  timingSafeEqual,
  verifyAuth,
} from "../_lib/db.js";

const LOCK_TTL_MS = 35 * 60 * 1000; // 35 min upload lease
const MIN_LOCK_TTL_MS = 60 * 1000;  // 1 min minimum lease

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
    const repo = String(env.GITHUB_REPO || "").trim().replace(/^https?:\/\/github\.com\//i, "").replace(/\.git$/i, "").replace(/^\/+|\/+$/g, "");
    return jsonRes({
      ok: true,
      authenticated: auth.ok,
      isAdmin: auth.isAdmin,
      actor: auth.ok ? auth.actor : "",
      githubReady: Boolean(env.GITHUB_PAT && repo),
      repo: auth.isAdmin ? repo : "",
    });
  }

  // --- ALL ROUTES BELOW REQUIRE AUTH (ADMIN KEY OR GENERATED sgk_ API KEY) ---
  const auth = await verifyAuth(request, env, waitUntil);
  if (!auth.ok) {
    return jsonRes({ ok: false, error: "Unauthorized — valid SAGE_ADMIN_KEY or API key required." }, 401);
  }

  // =========================================================================
  // ADMIN-ONLY: API KEY GENERATOR & REVOCATION (/api/keys)
  // =========================================================================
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
      api_key: rawKey, // Shown ONCE to admin!
      created_at: now,
    });
  }

  if (pathParts[0] === "keys" && pathParts[1] && request.method === "DELETE") {
    if (!auth.isAdmin) return jsonRes({ ok: false, error: "Admin access required." }, 403);
    const id = pathParts[1];
    await env.DB.prepare(`DELETE FROM api_keys WHERE id = ?`).bind(id).run();
    return jsonRes({ ok: true, revoked: id });
  }

  // =========================================================================
  // ZERO-DUPLICATE CHECK (/api/check-hash?hash=...&ext_key=...)
  // =========================================================================
  if (route === "check-hash" && request.method === "GET") {
    if (!hasScope(auth, "read")) return jsonRes({ ok: false, error: "API key missing 'read' scope." }, 403);
    const hash = (url.searchParams.get("hash") || "").trim();
    const extKey = (url.searchParams.get("ext_key") || "").trim();
    let row = null;

    if (extKey) {
      row = await env.DB.prepare(
        `SELECT id, title, file_size, duration, total_chunks, full_msg_id, ext_key
         FROM videos WHERE ext_key = ? AND total_chunks > 0 ORDER BY created_at DESC LIMIT 1`
      ).bind(extKey).first();
    }
    if (!row && hash) {
      row = await env.DB.prepare(
        `SELECT id, title, file_size, duration, total_chunks, full_msg_id, ext_key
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

  // =========================================================================
  // ATOMIC UPLOAD & SESSION LOCKS (/api/lock/acquire & /api/lock/release)
  // =========================================================================
  if (route === "lock/acquire" && request.method === "POST") {
    if (!hasScope(auth, "upload")) return jsonRes({ ok: false, error: "API key missing 'upload' scope." }, 403);
    const body = await request.json().catch(() => ({}));
    const lockKey = String(body.lock_key || "").trim().slice(0, 160);
    const title = String(body.title || "").trim().slice(0, 140);
    const owner = String(body.owner || "").trim().slice(0, 80);
    if (!lockKey) return jsonRes({ ok: false, error: "Missing lock_key" }, 400);

    const reqTtl = Number(body.ttl_ms);
    const ttlMs = Number.isFinite(reqTtl) && reqTtl > 0
      ? Math.max(MIN_LOCK_TTL_MS, Math.min(LOCK_TTL_MS, reqTtl))
      : LOCK_TTL_MS;
    const now = Date.now();

    // Clean expired locks atomically before checking/acquiring
    await env.DB.prepare(`DELETE FROM upload_locks WHERE expires_at <= ?`).bind(now).run().catch(() => {});

    // 1. Check if already uploaded in videos table!
    const existing = await env.DB.prepare(
      `SELECT id, title, file_size, duration, total_chunks, full_msg_id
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

    // 2. Atomic INSERT OR IGNORE to prevent TOCTOU double-acquisition races
    const expiresAt = now + ttlMs;
    const lockActor = owner || (body.claim_dispatch ? "running" : (auth.actor || "running"));
    const ins = await env.DB.prepare(
      `INSERT OR IGNORE INTO upload_locks (lock_key, title, actor, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?)`
    ).bind(lockKey, title, lockActor, expiresAt, now).run();

    if ((ins?.meta?.changes ?? 0) > 0) {
      return jsonRes({ ok: true, acquired: true, claimed: false, lock_key: lockKey, expires_at: expiresAt });
    }

    // 3. Row already exists — check atomic claim of 'dispatched' reservation
    if (body.claim_dispatch) {
      const claimRes = await env.DB.prepare(
        `UPDATE upload_locks SET title = ?, actor = ?, expires_at = ?, created_at = ?
         WHERE lock_key = ? AND actor = 'dispatched'`
      ).bind(title, lockActor, expiresAt, now, lockKey).run();
      if ((claimRes?.meta?.changes ?? 0) > 0) {
        return jsonRes({ ok: true, acquired: true, claimed: true, lock_key: lockKey, expires_at: expiresAt });
      }
    }

    // 4. Re-entrant lease renewal if the same owner already holds this lock
    if (owner) {
      const renewRes = await env.DB.prepare(
        `UPDATE upload_locks SET expires_at = ? WHERE lock_key = ? AND actor = ?`
      ).bind(expiresAt, lockKey, owner).run();
      if ((renewRes?.meta?.changes ?? 0) > 0) {
        return jsonRes({ ok: true, acquired: true, renewed: true, lock_key: lockKey, expires_at: expiresAt });
      }
    }

    const activeLock = await env.DB.prepare(
      `SELECT lock_key, title, actor, expires_at FROM upload_locks WHERE lock_key = ? AND expires_at > ? LIMIT 1`
    ).bind(lockKey, now).first();

    return jsonRes({
      ok: true,
      acquired: false,
      inProgress: true,
      lock: activeLock || { lock_key: lockKey, actor: "busy" },
    });
  }

  if (route === "lock/release" && request.method === "POST") {
    if (!hasScope(auth, "upload")) return jsonRes({ ok: false, error: "API key missing 'upload' scope." }, 403);
    const body = await request.json().catch(() => ({}));
    const lockKey = String(body.lock_key || "").trim().slice(0, 160);
    const owner = String(body.owner || "").trim().slice(0, 80);
    if (lockKey) {
      if (owner) {
        await env.DB.prepare(`DELETE FROM upload_locks WHERE lock_key = ? AND actor = ?`).bind(lockKey, owner).run().catch(() => {});
      } else {
        await env.DB.prepare(`DELETE FROM upload_locks WHERE lock_key = ?`).bind(lockKey).run().catch(() => {});
      }
    }
    return jsonRes({ ok: true, released: lockKey });
  }

  // =========================================================================
  // REGISTER UPLOADED VIDEO + CHUNKS (/api/register)
  // =========================================================================
  if (route === "register" && request.method === "POST") {
    if (!hasScope(auth, "upload")) return jsonRes({ ok: false, error: "API key missing 'upload' scope." }, 403);
    const body = await request.json().catch(() => null);
    if (!body || !body.id || !body.title) {
      return jsonRes({ ok: false, error: "Missing id or title" }, 400);
    }
    const chunks = Array.isArray(body.chunks) ? body.chunks : [];
    const extKey = buildExtKey(body.batch_id, body.video_id, body.ext_key);

    const stmts = [
      env.DB.prepare(
        `INSERT OR REPLACE INTO videos
         (id, title, file_size, duration, width, height, sha256, mode, total_chunks, full_msg_id, full_channel_id, source_tag, ext_key, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).bind(
        String(body.id),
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
          String(body.id),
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

    await purgeVideoMetaCache(String(body.id));

    return jsonRes({
      ok: true,
      id: body.id,
      ext_key: extKey || null,
      urls: chunks.length
        ? { stream: `${origin}/v/${body.id}.mp4`, download: `${origin}/v/${body.id}.mp4?dl=1` }
        : null,
    });
  }

  // =========================================================================
  // LIST / SEARCH VIDEOS (/api/videos)
  // =========================================================================
  if (route === "videos" && request.method === "GET") {
    if (!hasScope(auth, "read")) return jsonRes({ ok: false, error: "API key missing 'read' scope." }, 403);
    const q = (url.searchParams.get("q") || "").trim();
    const limit = Math.min(100, Math.max(1, Number(url.searchParams.get("limit") || 50)));
    let rows;
    if (q) {
      rows = await env.DB.prepare(
        `SELECT * FROM videos WHERE title LIKE ? OR source_tag LIKE ? OR ext_key LIKE ? OR id LIKE ? ORDER BY created_at DESC LIMIT ?`
      ).bind(`%${q}%`, `%${q}%`, `%${q}%`, `%${q}%`, limit).all();
    } else {
      rows = await env.DB.prepare(
        `SELECT * FROM videos ORDER BY created_at DESC LIMIT ?`
      ).bind(limit).all();
    }
    const stats = await env.DB.prepare(
      `SELECT COUNT(*) AS count, COALESCE(SUM(file_size), 0) AS total_bytes FROM videos`
    ).first();

    const items = (rows.results || []).map((v) => ({
      ...v,
      stream_url: v.total_chunks > 0 ? `${origin}/v/${v.id}.mp4` : null,
      download_url: v.total_chunks > 0 ? `${origin}/v/${v.id}.mp4?dl=1` : null,
    }));
    return jsonRes({ ok: true, stats, videos: items });
  }

  // =========================================================================
  // DELETE VIDEO METADATA (Admin-Only)
  // =========================================================================
  if (pathParts[0] === "videos" && pathParts[1] && request.method === "DELETE") {
    if (!auth.isAdmin) return jsonRes({ ok: false, error: "Admin access required." }, 403);
    const id = pathParts[1];
    await env.DB.batch([
      env.DB.prepare(`DELETE FROM chunks WHERE video_id = ?`).bind(id),
      env.DB.prepare(`DELETE FROM videos WHERE id = ?`).bind(id),
    ]);
    await purgeVideoMetaCache(String(id));
    return jsonRes({ ok: true, deleted: id });
  }

  // =========================================================================
  // DISPATCH GITHUB ACTIONS MTPROTO UPLOAD (/api/dispatch)
  // Works for Admin Dashboard AND external apps (MSM Study) using sgk_ API Key!
  // =========================================================================
  if (route === "dispatch" && request.method === "POST") {
    if (!hasScope(auth, "upload")) return jsonRes({ ok: false, error: "API key missing 'upload' scope." }, 403);
    const pat = (env.GITHUB_PAT || "").trim();
    const repo = (env.GITHUB_REPO || "").trim().replace(/^https?:\/\/github\.com\//i, "").replace(/\.git$/i, "").replace(/^\/+|\/+$/g, "");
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
    const msmCallbackUrl = String(body.msm_callback_url || body.msmCallbackUrl || "").trim();
    const forceReupload = body.force === true;
    const extKey = buildExtKey(batchId, videoId, body.ext_key);

    // Zero-Duplicate Guard BEFORE triggering GitHub Actions (atomic reservation)
    let reservedDispatchLock = false;
    if (extKey && !forceReupload) {
      const now = Date.now();
      await env.DB.prepare(`DELETE FROM upload_locks WHERE lock_key = ? AND expires_at <= ?`).bind(extKey, now).run().catch(() => {});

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

      // Atomic 5-min pending dispatch lock (claimed & upgraded as soon as GitHub runner boots)
      const ins = await env.DB.prepare(
        `INSERT OR IGNORE INTO upload_locks (lock_key, title, actor, expires_at, created_at) VALUES (?, ?, 'dispatched', ?, ?)`
      ).bind(extKey, title, now + 5 * 60 * 1000, now).run();
      if ((ins?.meta?.changes ?? 0) === 0) {
        return jsonRes({
          ok: true,
          queued: false,
          skipped: true,
          inProgress: true,
          message: "Upload already running on GitHub Actions (duplicate prevented).",
          actionsUrl: `https://github.com/${repo}/actions/workflows/sage-uploader.yml`,
        });
      }
      reservedDispatchLock = true;
    }

    const ghUrl = `https://api.github.com/repos/${repo}/actions/workflows/sage-uploader.yml/dispatches`;
    const ghRes = await fetch(ghUrl, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${pat}`,
        Accept: "application/vnd.github+json",
        "User-Agent": "SAGE-Cloud-Worker",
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
          msm_callback_url: msmCallbackUrl,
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

    // Dispatch failed -> release only our pending dispatch reservation
    if (extKey && reservedDispatchLock) {
      await env.DB.prepare(`DELETE FROM upload_locks WHERE lock_key = ? AND actor = 'dispatched'`).bind(extKey).run().catch(() => {});
    }
    const errText = await ghRes.text();
    return jsonRes({ ok: false, error: `GitHub API (${ghRes.status}): ${errText}` }, ghRes.status);
  }

  return jsonRes({ ok: false, error: "Route not found" }, 404);
}
