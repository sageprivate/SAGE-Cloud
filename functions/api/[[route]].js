import { CORS_HEADERS, ensureSchema, isAuthorized, jsonRes } from "../_lib/db.js";

export async function onRequest(context) {
  const { request, env, params } = context;

  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  if (!env.DB) {
    return jsonRes({ ok: false, error: "D1 Binding 'DB' missing in Cloudflare Pages Settings." }, 500);
  }

  await ensureSchema(env.DB);
  const pathParts = params.route || [];
  const route = pathParts.join("/");
  const url = new URL(request.url);

  if (route === "login" && request.method === "POST") {
    const body = await request.json().catch(() => ({}));
    const key = String(body.key || "").trim();
    const expected = String(env.SAGE_ADMIN_KEY || "").trim();
    if (!expected || key !== expected) {
      return jsonRes({ ok: false, error: "Invalid Admin Key" }, 401);
    }
    return jsonRes(
      { ok: true },
      200,
      { "Set-Cookie": `sage_admin_key=${encodeURIComponent(key)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=2592000` }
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
    const auth = isAuthorized(request, env);
    return jsonRes({
      ok: true,
      authenticated: auth,
      githubReady: Boolean(env.GITHUB_PAT && env.GITHUB_REPO),
      repo: auth ? (env.GITHUB_REPO || "") : "",
    });
  }

  if (!isAuthorized(request, env)) {
    return jsonRes({ ok: false, error: "Unauthorized" }, 401);
  }

  if (route === "check-hash" && request.method === "GET") {
    const hash = (url.searchParams.get("hash") || "").trim();
    if (!hash) return jsonRes({ ok: true, exists: false });
    const row = await env.DB.prepare(
      `SELECT id, title, file_size, total_chunks FROM videos WHERE sha256 = ? AND total_chunks > 0 LIMIT 1`
    ).bind(hash).first();
    return jsonRes({ ok: true, exists: Boolean(row), video: row || null });
  }

  if (route === "register" && request.method === "POST") {
    const body = await request.json().catch(() => null);
    if (!body || !body.id || !body.title) {
      return jsonRes({ ok: false, error: "Missing id or title" }, 400);
    }
    const chunks = Array.isArray(body.chunks) ? body.chunks : [];
    const stmts = [
      env.DB.prepare(
        `INSERT OR REPLACE INTO videos
         (id, title, file_size, duration, width, height, sha256, mode, total_chunks, full_msg_id, full_channel_id, source_tag, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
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

    for (let i = 0; i < stmts.length; i += 40) {
      await env.DB.batch(stmts.slice(i, i + 40));
    }

    const origin = url.origin;
    return jsonRes({
      ok: true,
      id: body.id,
      urls: chunks.length
        ? { stream: `${origin}/v/${body.id}.mp4`, download: `${origin}/v/${body.id}.mp4?dl=1` }
        : null,
    });
  }

  if (route === "videos" && request.method === "GET") {
    const q = (url.searchParams.get("q") || "").trim();
    const limit = Math.min(100, Math.max(1, Number(url.searchParams.get("limit") || 50)));
    let rows;
    if (q) {
      rows = await env.DB.prepare(
        `SELECT * FROM videos WHERE title LIKE ? OR source_tag LIKE ? ORDER BY created_at DESC LIMIT ?`
      ).bind(`%${q}%`, `%${q}%`, limit).all();
    } else {
      rows = await env.DB.prepare(
        `SELECT * FROM videos ORDER BY created_at DESC LIMIT ?`
      ).bind(limit).all();
    }
    const stats = await env.DB.prepare(
      `SELECT COUNT(*) AS count, COALESCE(SUM(file_size), 0) AS total_bytes FROM videos`
    ).first();

    const origin = url.origin;
    const items = (rows.results || []).map((v) => ({
      ...v,
      stream_url: v.total_chunks > 0 ? `${origin}/v/${v.id}.mp4` : null,
      download_url: v.total_chunks > 0 ? `${origin}/v/${v.id}.mp4?dl=1` : null,
    }));
    return jsonRes({ ok: true, stats, videos: items });
  }

  if (pathParts[0] === "videos" && pathParts[1] && request.method === "DELETE") {
    const id = pathParts[1];
    await env.DB.batch([
      env.DB.prepare(`DELETE FROM chunks WHERE video_id = ?`).bind(id),
      env.DB.prepare(`DELETE FROM videos WHERE id = ?`).bind(id),
    ]);
    return jsonRes({ ok: true, deleted: id });
  }

  if (route === "dispatch" && request.method === "POST") {
    const pat = (env.GITHUB_PAT || "").trim();
    const repo = (env.GITHUB_REPO || "").trim().replace(/^https?:\/\/github\.com\//i, "").replace(/\.git$/i, "").replace(/^\/+|\/+$/g, "");
    const branch = (env.GITHUB_BRANCH || "main").trim();
    if (!pat || !repo) {
      return jsonRes({ ok: false, error: "GITHUB_PAT ya GITHUB_REPO Cloudflare env vars mein set nahi hai." }, 500);
    }

    const body = await request.json().catch(() => ({}));
    if (!body.source_url || !body.title) {
      return jsonRes({ ok: false, error: "source_url aur title zaruri hain." }, 400);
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
          source_url: String(body.source_url).trim(),
          title: String(body.title).trim(),
          mode: String(body.mode || "dual"),
          quality: String(body.quality || "480p"),
          video_id: String(body.video_id || ""),
          batch_id: String(body.batch_id || ""),
          msm_callback_url: String(body.msm_callback_url || ""),
        },
      }),
    });

    if (ghRes.status === 204) {
      return jsonRes({
        ok: true,
        queued: true,
        actionsUrl: `https://github.com/${repo}/actions/workflows/sage-uploader.yml`,
      });
    }
    const errText = await ghRes.text();
    return jsonRes({ ok: false, error: `GitHub API (${ghRes.status}): ${errText}` }, ghRes.status);
  }

  return jsonRes({ ok: false, error: "Route not found" }, 404);
}
