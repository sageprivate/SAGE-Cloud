import {
  BACKUP_STATE_SET,
  CORS_HEADERS,
  RESUMABLE_BACKUP_STATES,
  TERMINAL_BACKUP_STATES,
  isValidBackupTransition,
  buildExtKey,
  ensureSchema,
  jsonRes,
  metaCacheRequest,
  randomHex,
  sanitizeDiagText,
  sha256Hex,
  timingSafeEqual,
  validateChunkManifest,
  verifyAuth,
} from "../_lib/db.js";

const DEFAULT_LEASE_MS = 10 * 60 * 1000;
const MAX_LEASE_MS = 30 * 60 * 1000;
const DISPATCH_LEASE_MS = 6 * 60 * 1000;

function cleanRepo(raw) {
  return String(raw || "")
    .trim()
    .replace(/^https?:\/\/github\.com\//i, "")
    .replace(/\.git$/i, "")
    .replace(/^\/+|\/+$/g, "");
}

function clampLeaseMs(rawMs, fallback = DEFAULT_LEASE_MS) {
  const n = Number(rawMs);
  if (!Number.isFinite(n) || n <= 0) return fallback;
  return Math.max(60 * 1000, Math.min(MAX_LEASE_MS, Math.floor(n)));
}

const DIRECT_MAX_CHUNK_BYTES = 19 * 1024 * 1024 + 512 * 1024; // 19.5 MB ceiling (under Telegram 20 MB getFile limit)
const DIRECT_MAX_CHUNKS = 500; // Up to 500 x 16 MB = 8 GB per file!

function parseChunkChannelList(raw) {
  const seen = new Set();
  const list = [];
  for (const part of String(raw || "").split(/[,;\s]+/)) {
    const s = part.trim();
    if (/^-?\d{5,20}$/.test(s) && !seen.has(s)) {
      seen.add(s);
      list.push(s);
    }
  }
  return list;
}

async function resolveChunkChannelIds(env) {
  const fromEnv = parseChunkChannelList(env.CHUNK_CHANNEL_ID || env.TG_CHANNEL_ID || env.STORAGE_CHANNEL_ID || "");
  if (fromEnv.length) return fromEnv;
  try {
    const row = await env.DB.prepare(`SELECT value FROM sage_settings WHERE key = 'chunk_channel_id' LIMIT 1`).first();
    if (row && row.value) {
      const parsed = parseChunkChannelList(row.value);
      if (parsed.length) return parsed;
    }
  } catch (_) {}
  return [];
}

async function resolveChunkChannelId(env) {
  const list = await resolveChunkChannelIds(env);
  return list.join(",");
}

async function telegramSendChunkDocument(botToken, chatId, filename, bytesBuf) {
  const endpoint = `https://api.telegram.org/bot${botToken}/sendDocument`;
  let lastErr = "Telegram sendDocument failed";
  let lastStatus = 502;
  let retryAfterSec = 0;

  for (let att = 0; att < 2; att++) {
    const form = new FormData();
    form.append("chat_id", String(chatId));
    form.append("disable_notification", "true");
    form.append("document", new Blob([bytesBuf], { type: "application/octet-stream" }), filename);

    let res;
    try {
      res = await fetch(endpoint, { method: "POST", body: form });
    } catch (err) {
      lastErr = `Telegram network error: ${sanitizeDiagText(err?.message || err, 140)}`;
      lastStatus = 502;
      if (att === 0) {
        await new Promise((r) => setTimeout(r, 1200));
        continue;
      }
      break;
    }

    const data = await res.json().catch(() => null);
    if (res.ok && data?.ok && data?.result) {
      const msg = data.result;
      const doc = msg.document || msg.video || msg.audio;
      const fileId = doc?.file_id ? String(doc.file_id) : "";
      if (fileId) {
        return { ok: true, bot_file_id: fileId, msg_id: Number(msg.message_id || 0) || null };
      }
      lastErr = "Telegram response missing document.file_id";
      lastStatus = 502;
      break;
    }

    const tgCode = Number(data?.error_code || res.status || 502);
    const tgDesc = sanitizeDiagText(data?.description || `HTTP ${res.status}`, 180);
    if (tgCode === 429) {
      const ra = Math.max(1, Math.min(60, Number(data?.parameters?.retry_after || 5)));
      retryAfterSec = ra;
      lastErr = `Telegram FloodWait (${ra}s): ${tgDesc}`;
      lastStatus = 429;
      if (att === 0 && ra <= 10) {
        await new Promise((r) => setTimeout(r, (ra + 1) * 1000));
        continue;
      }
      break;
    }
    lastErr = `Telegram HTTP ${tgCode}: ${tgDesc}`;
    lastStatus = tgCode >= 400 && tgCode < 500 ? tgCode : 502;
    if (att === 0 && lastStatus >= 500) {
      await new Promise((r) => setTimeout(r, 1200));
      continue;
    }
    break;
  }

  return { ok: false, status: lastStatus, error: lastErr, retryAfterSec };
}

async function telegramVerifyFileAccessible(botToken, fileId) {
  try {
    const res = await fetch(
      `https://api.telegram.org/bot${botToken}/getFile?file_id=${encodeURIComponent(fileId)}`,
      { method: "GET" }
    );
    const data = await res.json().catch(() => null);
    return Boolean(res.ok && data?.ok && data?.result?.file_path);
  } catch (_) {
    return false;
  }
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
    const chunkCh = await resolveChunkChannelId(env);
    return jsonRes({
      ok: true,
      version: "5.1-direct-resumable",
      authenticated: auth.ok,
      isAdmin: auth.isAdmin,
      actor: auth.ok ? auth.actor : "",
      githubReady: Boolean(env.GITHUB_PAT && repo),
      botReady: Boolean(env.BOT_TOKEN),
      chunkChannelConfigured: Boolean(chunkCh),
      directUploadReady: Boolean(env.BOT_TOKEN && chunkCh),
      repo: auth.isAdmin ? repo : "",
    });
  }

  const auth = await verifyAuth(request, env, waitUntil);
  if (!auth.ok) {
    return jsonRes({ ok: false, error: "Unauthorized — valid SAGE_ADMIN_KEY or API key required." }, 401);
  }

  if (route === "locks" && request.method === "GET") {
    if (!auth.isAdmin) return jsonRes({ ok: false, error: "Admin access required." }, 403);
    const now = Date.now();
    await env.DB.prepare(`DELETE FROM upload_locks WHERE expires_at <= ?`).bind(now).run().catch(() => {});
    const res = await env.DB.prepare(
      `SELECT lock_key, title, actor, owner_id, job_id, heartbeat_at, expires_at, created_at
       FROM upload_locks ORDER BY created_at DESC LIMIT 50`
    ).all();
    return jsonRes({ ok: true, locks: res.results || [] });
  }

  if (route === "locks" && request.method === "DELETE") {
    if (!auth.isAdmin) return jsonRes({ ok: false, error: "Admin access required." }, 403);
    const keyParam = (url.searchParams.get("key") || "").trim();
    const expiredOnly = url.searchParams.get("expired_only") === "1";
    if (expiredOnly) {
      const r = await env.DB.prepare(`DELETE FROM upload_locks WHERE expires_at <= ?`).bind(Date.now()).run();
      return jsonRes({ ok: true, cleared: "expired", changes: r.meta?.changes || 0 });
    }
    if (keyParam) {
      await env.DB.prepare(`DELETE FROM upload_locks WHERE lock_key = ?`).bind(keyParam).run();
      return jsonRes({ ok: true, cleared: keyParam });
    }
    await env.DB.prepare(`DELETE FROM upload_locks`).run();
    return jsonRes({ ok: true, cleared: "all" });
  }


  if (route === "chapter-dispatch" && request.method === "POST") {
    if (!auth.isAdmin && !(auth.scopes || []).includes("upload")) {
      return jsonRes({ ok: false, error: "Upload scope or Admin access required." }, 403);
    }
    const pat = (env.GITHUB_PAT || "").trim();
    const repo = cleanRepo(env.GITHUB_REPO);
    const branch = (env.GITHUB_BRANCH || "main").trim();
    if (!pat || !repo) {
      return jsonRes({ ok: false, error: "GITHUB_PAT or GITHUB_REPO is not configured in Cloudflare env vars." }, 500);
    }
    const body = await request.json().catch(() => ({}));
    const batchId = String(body.batch_id || body.batchId || "").trim().slice(0, 80);
    const subjectId = String(body.subject_id || body.subjectId || "").trim().slice(0, 80);
    const altSubjectId = String(body.alt_subject_id || body.altSubjectId || "").trim().slice(0, 80);
    const topicId = String(body.topic_id || body.topicId || "").trim().slice(0, 80);
    const chapterName = String(body.chapter_name || body.chapterName || "Chapter Backup").trim().slice(0, 120);
    const rawMode = String(body.mode || "dual").trim().toLowerCase();
    const mode = ["dual", "chunks_only", "full_only"].includes(rawMode) ? rawMode : "dual";
    const quality = String(body.quality || "480p").trim().slice(0, 24);
    const maxPerRun = String(Math.max(1, Math.min(25, Number(body.max_per_run || body.maxPerRun || 8) || 8)));
    const force = (body.force === true || String(body.force || "").toLowerCase() === "true") ? "true" : "false";
    const rawVidIds = Array.isArray(body.video_ids || body.videoIds)
      ? (body.video_ids || body.videoIds).join(",")
      : String(body.video_ids || body.videoIds || "");
    const videoIds = rawVidIds.replace(/[^a-zA-Z0-9,_-]/g, "").slice(0, 1800);

    if (!batchId || !subjectId || !topicId) {
      return jsonRes({ ok: false, error: "batch_id, subject_id, and topic_id are required." }, 400);
    }

    const ghRes = await fetch(
      `https://api.github.com/repos/${repo}/actions/workflows/sage-chapter-backup.yml/dispatches`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${pat}`,
          Accept: "application/vnd.github+json",
          "User-Agent": "SAGE-Cloud-Worker/5.2",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          ref: branch,
          inputs: {
            batch_id: batchId,
            subject_id: subjectId,
            alt_subject_id: altSubjectId,
            topic_id: topicId,
            chapter_name: chapterName,
            mode,
            quality,
            max_per_run: maxPerRun,
            force,
            video_ids: videoIds,
          },
        }),
      }
    );

    if (ghRes.status === 204) {
      return jsonRes({
        ok: true,
        queued: true,
        chapter_name: chapterName,
        mode,
        max_per_run: Number(maxPerRun),
        actionsUrl: `https://github.com/${repo}/actions/workflows/sage-chapter-backup.yml`,
      });
    }
    const errText = sanitizeDiagText(await ghRes.text(), 300);
    return jsonRes({ ok: false, error: `GitHub API (${ghRes.status}): ${errText}` }, ghRes.status);
  }

  if (route === "trigger-archiver" && request.method === "POST") {
    if (!auth.isAdmin) return jsonRes({ ok: false, error: "Admin access required." }, 403);
    const pat = (env.GITHUB_PAT || "").trim();
    const repo = cleanRepo(env.GITHUB_REPO);
    const branch = (env.GITHUB_BRANCH || "main").trim();
    if (!pat || !repo) {
      return jsonRes({ ok: false, error: "GITHUB_PAT or GITHUB_REPO is not configured." }, 500);
    }
    const body = await request.json().catch(() => ({}));
    const ghRes = await fetch(
      `https://api.github.com/repos/${repo}/actions/workflows/sage-auto-archiver.yml/dispatches`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${pat}`,
          Accept: "application/vnd.github+json",
          "User-Agent": "SAGE-Cloud-Worker/5.0",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          ref: branch,
          inputs: {
            batch_ids: String(body.batch_ids || "").trim(),
            mode: String(body.mode || "dual"),
            quality: String(body.quality || "480p"),
            max_per_run: String(body.max_per_run || "4"),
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
    const errText = sanitizeDiagText(await ghRes.text(), 300);
    return jsonRes({ ok: false, error: `GitHub API (${ghRes.status}): ${errText}` }, ghRes.status);
  }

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

  if (route === "check-hash" && request.method === "GET") {
    const hash = (url.searchParams.get("hash") || "").trim();
    const extKey = (url.searchParams.get("ext_key") || "").trim();
    let row = null;

    if (extKey) {
      row = await env.DB.prepare(
        `SELECT id, title, file_size, duration, total_chunks, full_msg_id, full_channel_id, ext_key, status, verified_at
         FROM videos
         WHERE ext_key = ? AND total_chunks > 0 AND (status = 'VERIFIED' OR status IS NULL)
         ORDER BY created_at DESC LIMIT 1`
      ).bind(extKey).first();
    }
    if (!row && hash) {
      row = await env.DB.prepare(
        `SELECT id, title, file_size, duration, total_chunks, full_msg_id, full_channel_id, ext_key, status, verified_at
         FROM videos
         WHERE sha256 = ? AND total_chunks > 0 AND (status = 'VERIFIED' OR status IS NULL)
         ORDER BY created_at DESC LIMIT 1`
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

  if (route === "lock/acquire" && request.method === "POST") {
    const body = await request.json().catch(() => ({}));
    const lockKey = String(body.lock_key || "").trim().slice(0, 160);
    const title = String(body.title || "").trim().slice(0, 140);
    const ownerId = String(body.owner_id || `own_${randomHex(8)}`).trim().slice(0, 120);
    const jobId = String(body.job_id || "").trim().slice(0, 80) || null;
    const leaseMs = clampLeaseMs(body.lease_ms, DEFAULT_LEASE_MS);
    if (!lockKey) return jsonRes({ ok: false, error: "Missing lock_key" }, 400);

    const forceReupload = body.force === true || String(body.force || "").toLowerCase() === "true";
    const claimDispatch = Boolean(body.claim_dispatch);
    const now = Date.now();

    await env.DB.prepare(`DELETE FROM upload_locks WHERE expires_at <= ?`).bind(now).run().catch(() => {});

    if (!forceReupload) {
      const existing = await env.DB.prepare(
        `SELECT id, title, file_size, duration, total_chunks, full_msg_id, full_channel_id, status, verified_at
         FROM videos
         WHERE ext_key = ? AND total_chunks > 0 AND (status = 'VERIFIED' OR status IS NULL)
         ORDER BY created_at DESC LIMIT 1`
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

    const expiresAt = now + leaseMs;
    const lockActor = claimDispatch ? "running" : (auth.actor || "running");

    const upsertSql = claimDispatch
      ? `INSERT INTO upload_locks (lock_key, title, actor, owner_id, job_id, heartbeat_at, expires_at, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?6)
         ON CONFLICT(lock_key) DO UPDATE SET
           title = excluded.title,
           actor = excluded.actor,
           owner_id = excluded.owner_id,
           job_id = COALESCE(excluded.job_id, upload_locks.job_id),
           heartbeat_at = excluded.heartbeat_at,
           expires_at = excluded.expires_at
         WHERE upload_locks.expires_at <= ?6
            OR upload_locks.actor = 'dispatched'
            OR upload_locks.owner_id = ?4`
      : `INSERT INTO upload_locks (lock_key, title, actor, owner_id, job_id, heartbeat_at, expires_at, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?6)
         ON CONFLICT(lock_key) DO UPDATE SET
           title = excluded.title,
           actor = excluded.actor,
           owner_id = excluded.owner_id,
           job_id = COALESCE(excluded.job_id, upload_locks.job_id),
           heartbeat_at = excluded.heartbeat_at,
           expires_at = excluded.expires_at
         WHERE upload_locks.expires_at <= ?6
            OR upload_locks.owner_id = ?4`;

    await env.DB.prepare(upsertSql)
      .bind(lockKey, title, lockActor, ownerId, jobId, now, expiresAt)
      .run();

    const currentLock = await env.DB.prepare(
      `SELECT lock_key, title, actor, owner_id, job_id, heartbeat_at, expires_at, created_at
       FROM upload_locks WHERE lock_key = ? LIMIT 1`
    ).bind(lockKey).first();

    if (!currentLock || currentLock.owner_id !== ownerId) {
      return jsonRes({
        ok: true,
        acquired: false,
        inProgress: true,
        lock: currentLock || null,
      });
    }

    return jsonRes({
      ok: true,
      acquired: true,
      lock_key: lockKey,
      owner_id: ownerId,
      job_id: currentLock.job_id || jobId,
      lease_ms: leaseMs,
      expires_at: currentLock.expires_at,
    });
  }

  if (route === "lock/renew" && request.method === "POST") {
    const body = await request.json().catch(() => ({}));
    const lockKey = String(body.lock_key || "").trim().slice(0, 160);
    const ownerId = String(body.owner_id || "").trim().slice(0, 120);
    const leaseMs = clampLeaseMs(body.lease_ms, DEFAULT_LEASE_MS);
    if (!lockKey || !ownerId) {
      return jsonRes({ ok: false, error: "Missing lock_key or owner_id" }, 400);
    }
    const now = Date.now();
    const newExp = now + leaseMs;
    const res = await env.DB.prepare(
      `UPDATE upload_locks
       SET expires_at = ?1, heartbeat_at = ?2
       WHERE lock_key = ?3 AND owner_id = ?4 AND expires_at > ?2`
    ).bind(newExp, now, lockKey, ownerId).run();

    const renewed = Number(res.meta?.changes || 0) > 0;
    if (!renewed) {
      return jsonRes({ ok: false, renewed: false, error: "Lock lease lost or not owned by caller." }, 409);
    }
    return jsonRes({ ok: true, renewed: true, lock_key: lockKey, owner_id: ownerId, expires_at: newExp });
  }

  if (route === "lock/release" && request.method === "POST") {
    const body = await request.json().catch(() => ({}));
    const lockKey = String(body.lock_key || "").trim().slice(0, 160);
    const ownerId = String(body.owner_id || "").trim().slice(0, 120);
    if (!lockKey) return jsonRes({ ok: false, error: "Missing lock_key" }, 400);

    if (ownerId) {
      const res = await env.DB.prepare(
        `DELETE FROM upload_locks WHERE lock_key = ? AND owner_id = ?`
      ).bind(lockKey, ownerId).run();
      return jsonRes({
        ok: true,
        released: Number(res.meta?.changes || 0) > 0,
        lock_key: lockKey,
        owner_id: ownerId,
      });
    }
    if (auth.isAdmin && body.force_admin === true) {
      await env.DB.prepare(`DELETE FROM upload_locks WHERE lock_key = ?`).bind(lockKey).run();
      return jsonRes({ ok: true, released: true, lock_key: lockKey });
    }
    return jsonRes({ ok: false, error: "owner_id required to release upload lock safely." }, 400);
  }

  async function createExplicitRetryJob(origJob, { titleOverride = "", modeOverride = "", runId = null, sourceTagOverride = "" } = {}) {
    const now = Date.now();
    // Duplicate-retry guard: never create a second active retry job for the same parent_job_id or ext_key
    let activeRetry = await env.DB.prepare(
      `SELECT * FROM backup_jobs
       WHERE parent_job_id = ? AND state NOT IN ('VERIFIED', 'FAILED_PERMANENT')
       ORDER BY updated_at DESC LIMIT 1`
    ).bind(origJob.job_id).first();
    if (!activeRetry && origJob.ext_key) {
      activeRetry = await env.DB.prepare(
        `SELECT * FROM backup_jobs
         WHERE ext_key = ? AND state NOT IN ('VERIFIED', 'FAILED_PERMANENT')
         ORDER BY updated_at DESC LIMIT 1`
      ).bind(origJob.ext_key).first();
    }
    if (activeRetry) {
      const ckptRes = await env.DB.prepare(
        `SELECT chunk_index, byte_start, byte_end, expected_size, chunk_sha256, bot_file_id, msg_id, status, updated_at
         FROM backup_chunk_checkpoints WHERE job_id = ? ORDER BY chunk_index ASC`
      ).bind(activeRetry.job_id).all();
      return {
        ok: true,
        resumed: true,
        retried: false,
        duplicate_retry_prevented: true,
        parent_job_id: origJob.job_id,
        job: activeRetry,
        chunks: ckptRes.results || [],
      };
    }

    // Copy only valid UPLOADED/VERIFIED checkpoints from the failed job (never silently discard completed chunks)
    const prevCkptsRes = await env.DB.prepare(
      `SELECT chunk_index, byte_start, byte_end, expected_size, chunk_sha256, bot_file_id, msg_id, status
       FROM backup_chunk_checkpoints
       WHERE job_id = ? AND status IN ('UPLOADED', 'VERIFIED') AND bot_file_id IS NOT NULL AND bot_file_id != ''
       ORDER BY chunk_index ASC`
    ).bind(origJob.job_id).all();
    const validCkpts = (prevCkptsRes.results || []).filter(
      (c) => Number.isInteger(Number(c.chunk_index)) && Number(c.expected_size) > 0 && Number(c.byte_end) - Number(c.byte_start) + 1 === Number(c.expected_size)
    );

    const newJobId = `job_${randomHex(8)}`;
    const hasReusable = validCkpts.length > 0;
    const newBackupId = hasReusable && origJob.backup_id ? String(origJob.backup_id) : `sg_${randomHex(6)}`;
    const nextRetryCount = Number(origJob.retry_count || 0) + 1;
    const retryIdemKey = `retry:${origJob.job_id}:${nextRetryCount}:${randomHex(3)}`;

    const stmts = [
      env.DB.prepare(
        `INSERT INTO backup_jobs
         (job_id, parent_job_id, backup_id, ext_key, idempotency_key, title, mode, state,
          file_size, expected_chunks, duration, width, height, sha256, source_tag,
          failure_stage, failure_category, failure_detail, retry_count, run_id, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'RETRY_QUEUED',
                 ?8, ?9, ?10, ?11, ?12, ?13, ?14,
                 NULL, NULL, NULL, ?15, ?16, ?17, ?17)`
      ).bind(
        newJobId,
        origJob.job_id,
        newBackupId,
        origJob.ext_key || null,
        retryIdemKey,
        titleOverride || origJob.title || "SAGE Lecture",
        modeOverride || origJob.mode || "dual",
        hasReusable ? Number(origJob.file_size || 0) : 0,
        hasReusable ? Number(origJob.expected_chunks || 0) : 0,
        hasReusable ? Number(origJob.duration || 0) : 0,
        hasReusable ? Number(origJob.width || 0) : 0,
        hasReusable ? Number(origJob.height || 0) : 0,
        hasReusable ? (origJob.sha256 || null) : null,
        sourceTagOverride || origJob.source_tag || "sage-cloud",
        nextRetryCount,
        runId,
        now
      ),
    ];

    for (const ck of validCkpts) {
      stmts.push(
        env.DB.prepare(
          `INSERT INTO backup_chunk_checkpoints
           (job_id, backup_id, chunk_index, byte_start, byte_end, expected_size, chunk_sha256, bot_file_id, msg_id, status, updated_at)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)`
        ).bind(
          newJobId,
          newBackupId,
          Number(ck.chunk_index),
          Number(ck.byte_start),
          Number(ck.byte_end),
          Number(ck.expected_size),
          ck.chunk_sha256 || null,
          String(ck.bot_file_id),
          ck.msg_id ? Number(ck.msg_id) : null,
          String(ck.status || "UPLOADED"),
          now
        )
      );
    }

    for (let i = 0; i < stmts.length; i += 40) {
      await env.DB.batch(stmts.slice(i, i + 40));
    }

    const created = await env.DB.prepare(`SELECT * FROM backup_jobs WHERE job_id = ? LIMIT 1`).bind(newJobId).first();
    const copiedCkpts = await env.DB.prepare(
      `SELECT chunk_index, byte_start, byte_end, expected_size, chunk_sha256, bot_file_id, msg_id, status, updated_at
       FROM backup_chunk_checkpoints WHERE job_id = ? ORDER BY chunk_index ASC`
    ).bind(newJobId).all();

    return {
      ok: true,
      resumed: false,
      retried: true,
      duplicate_retry_prevented: false,
      parent_job_id: origJob.job_id,
      job: created,
      chunks: copiedCkpts.results || [],
    };
  }

  if (route === "jobs/init" && request.method === "POST") {
    const body = await request.json().catch(() => ({}));
    const title = String(body.title || "SAGE Lecture").trim().slice(0, 140);
    const mode = String(body.mode || "dual").trim().toLowerCase();
    const extKey = buildExtKey(body.batch_id, body.video_id, body.ext_key);
    const reqJobId = String(body.job_id || "").trim().slice(0, 80);
    const idempotencyKey = String(body.idempotency_key || "").trim().slice(0, 160) || null;
    const forceNew = body.force_new === true || String(body.force_new || "").toLowerCase() === "true";
    const explicitRetry = body.explicit_retry === true || String(body.explicit_retry || "").toLowerCase() === "true" || forceNew;
    const runId = String(body.run_id || "").trim().slice(0, 80) || null;
    const sourceTag = String(body.source_tag || body.batch_id || "sage-cloud").trim().slice(0, 120);
    const now = Date.now();

    // 1. Look up genuinely resumable (non-terminal) job ONLY
    let activeJob = null;
    let terminalJob = null;

    if (reqJobId) {
      const byId = await env.DB.prepare(`SELECT * FROM backup_jobs WHERE job_id = ? LIMIT 1`).bind(reqJobId).first();
      if (byId) {
        if (TERMINAL_BACKUP_STATES.has(byId.state)) terminalJob = byId;
        else activeJob = byId;
      }
    }
    if (!activeJob && idempotencyKey && !forceNew) {
      const byIdem = await env.DB.prepare(
        `SELECT * FROM backup_jobs WHERE idempotency_key = ? LIMIT 1`
      ).bind(idempotencyKey).first();
      if (byIdem) {
        if (TERMINAL_BACKUP_STATES.has(byIdem.state)) terminalJob = terminalJob || byIdem;
        else activeJob = byIdem;
      }
    }
    if (!activeJob && extKey) {
      activeJob = await env.DB.prepare(
        `SELECT * FROM backup_jobs
         WHERE ext_key = ? AND state NOT IN ('VERIFIED', 'FAILED_PERMANENT')
         ORDER BY updated_at DESC LIMIT 1`
      ).bind(extKey).first();
    }

    // Resume genuinely resumable active job
    if (activeJob) {
      const ckptRes = await env.DB.prepare(
        `SELECT chunk_index, byte_start, byte_end, expected_size, chunk_sha256, bot_file_id, msg_id, status, updated_at
         FROM backup_chunk_checkpoints
         WHERE job_id = ? ORDER BY chunk_index ASC`
      ).bind(activeJob.job_id).all();
      await env.DB.prepare(
        `UPDATE backup_jobs SET run_id = COALESCE(?, run_id), updated_at = ? WHERE job_id = ?`
      ).bind(runId, now, activeJob.job_id).run().catch(() => {});
      return jsonRes({
        ok: true,
        resumed: true,
        job: activeJob,
        chunks: ckptRes.results || [],
      });
    }

    // 2. Check if most recent job for extKey is terminal FAILED_PERMANENT
    if (!terminalJob && extKey) {
      const latestExt = await env.DB.prepare(
        `SELECT * FROM backup_jobs WHERE ext_key = ? ORDER BY updated_at DESC LIMIT 1`
      ).bind(extKey).first();
      if (latestExt && latestExt.state === "FAILED_PERMANENT") {
        terminalJob = latestExt;
      }
    }

    if (terminalJob && terminalJob.state === "FAILED_PERMANENT") {
      // NEVER automatically resume a terminal FAILED_PERMANENT job!
      if (!explicitRetry) {
        return jsonRes({
          ok: true,
          resumed: false,
          skipped_terminal: true,
          terminal_job: terminalJob,
          job: terminalJob,
          chunks: [],
        });
      }
      // Controlled explicit retry: preserve original failed job & create linked RETRY_QUEUED job
      const retryRes = await createExplicitRetryJob(terminalJob, {
        titleOverride: title,
        modeOverride: mode,
        runId,
        sourceTagOverride: sourceTag,
      });
      return jsonRes(retryRes);
    }

    // 3. Create brand-new QUEUED job (avoid colliding with any historical VERIFIED idempotency_key)
    let safeIdemKey = idempotencyKey;
    if (safeIdemKey) {
      const dupIdem = await env.DB.prepare(`SELECT job_id FROM backup_jobs WHERE idempotency_key = ? LIMIT 1`).bind(safeIdemKey).first();
      if (dupIdem) safeIdemKey = `${safeIdemKey}:${randomHex(4)}`;
    }

    const newJobId = (reqJobId && !terminalJob) ? reqJobId : `job_${randomHex(8)}`;
    const backupId = String(body.backup_id || `sg_${randomHex(6)}`).trim().slice(0, 48);
    await env.DB.prepare(
      `INSERT INTO backup_jobs
       (job_id, parent_job_id, backup_id, ext_key, idempotency_key, title, mode, state, source_tag, run_id, created_at, updated_at)
       VALUES (?, NULL, ?, ?, ?, ?, ?, 'QUEUED', ?, ?, ?, ?)`
    ).bind(
      newJobId,
      backupId,
      extKey || null,
      safeIdemKey,
      title,
      mode,
      sourceTag,
      runId,
      now,
      now
    ).run();

    const created = await env.DB.prepare(`SELECT * FROM backup_jobs WHERE job_id = ? LIMIT 1`).bind(newJobId).first();
    return jsonRes({ ok: true, resumed: false, job: created, chunks: [] });
  }

  // --- CONTROLLED EXPLICIT RETRY ENDPOINT (POST /api/jobs/:jobId/retry) ---
  if (pathParts[0] === "jobs" && pathParts[1] && pathParts[2] === "retry" && request.method === "POST") {
    const failedJobId = pathParts[1];
    const body = await request.json().catch(() => ({}));
    const origJob = await env.DB.prepare(`SELECT * FROM backup_jobs WHERE job_id = ? LIMIT 1`).bind(failedJobId).first();
    if (!origJob) return jsonRes({ ok: false, error: "Job not found" }, 404);
    if (origJob.state === "VERIFIED") {
      return jsonRes({ ok: false, error: "Cannot retry a VERIFIED backup job." }, 409);
    }
    if (origJob.state !== "FAILED_PERMANENT" && origJob.state !== "FAILED_RETRYABLE") {
      return jsonRes({
        ok: true,
        resumed: true,
        duplicate_retry_prevented: true,
        job: origJob,
        message: `Job is already active in state ${origJob.state}.`,
      });
    }
    const retryRes = await createExplicitRetryJob(origJob, {
      titleOverride: body.title ? String(body.title).trim().slice(0, 140) : "",
      modeOverride: body.mode ? String(body.mode).trim().toLowerCase() : "",
      runId: body.run_id ? String(body.run_id).trim().slice(0, 80) : null,
    });
    return jsonRes(retryRes, retryRes.retried ? 201 : 200);
  }

  if (route === "jobs" && request.method === "GET") {
    const stateFilter = (url.searchParams.get("state") || "").trim().toUpperCase();
    const extFilter = (url.searchParams.get("ext_key") || "").trim();
    const resumableOnly = url.searchParams.get("resumable") === "1";
    const limit = Math.min(100, Math.max(1, Number(url.searchParams.get("limit") || 40)));

    const where = [];
    const binds = [];
    if (resumableOnly) {
      const ph = RESUMABLE_BACKUP_STATES.map(() => "?").join(", ");
      where.push(`state IN (${ph})`);
      binds.push(...RESUMABLE_BACKUP_STATES);
    } else if (stateFilter && BACKUP_STATE_SET.has(stateFilter)) {
      where.push(`state = ?`);
      binds.push(stateFilter);
    }
    if (extFilter) {
      where.push(`ext_key = ?`);
      binds.push(extFilter);
    }
    const whereSql = where.length ? `WHERE ${where.join(" AND ")}` : "";
    const rows = await env.DB.prepare(
      `SELECT * FROM backup_jobs ${whereSql} ORDER BY updated_at DESC LIMIT ?`
    ).bind(...binds, limit).all();
    return jsonRes({ ok: true, jobs: rows.results || [] });
  }

  if (pathParts[0] === "jobs" && pathParts[1] && !pathParts[2] && request.method === "GET") {
    const jobId = pathParts[1];
    const [job, ckpts] = await Promise.all([
      env.DB.prepare(`SELECT * FROM backup_jobs WHERE job_id = ? LIMIT 1`).bind(jobId).first(),
      env.DB.prepare(
        `SELECT chunk_index, byte_start, byte_end, expected_size, chunk_sha256, bot_file_id, msg_id, status, updated_at
         FROM backup_chunk_checkpoints WHERE job_id = ? ORDER BY chunk_index ASC`
      ).bind(jobId).all(),
    ]);
    if (!job) return jsonRes({ ok: false, error: "Job not found" }, 404);
    return jsonRes({ ok: true, job, chunks: ckpts.results || [] });
  }

  if (pathParts[0] === "jobs" && pathParts[1] && pathParts[2] === "state" && request.method === "POST") {
    const jobId = pathParts[1];
    const body = await request.json().catch(() => ({}));
    const nextState = String(body.state || "").trim().toUpperCase();
    if (!BACKUP_STATE_SET.has(nextState)) {
      return jsonRes({ ok: false, error: `Invalid backup state: ${nextState}` }, 400);
    }
    const existing = await env.DB.prepare(`SELECT * FROM backup_jobs WHERE job_id = ? LIMIT 1`).bind(jobId).first();
    if (!existing) return jsonRes({ ok: false, error: "Job not found" }, 404);

    if (nextState === "VERIFIED") {
      return jsonRes({ ok: false, error: "Use POST /api/jobs/:jobId/verify to promote a backup to VERIFIED." }, 400);
    }

    // Enforce the EXACT same state machine transition rules on D1 as in Python!
    if (!isValidBackupTransition(existing.state, nextState)) {
      return jsonRes(
        {
          ok: false,
          error: `Invalid backup state transition: ${existing.state} -> ${nextState}`,
          current_state: existing.state,
          requested_state: nextState,
        },
        409
      );
    }

    const now = Date.now();
    const newSha = body.sha256 ? String(body.sha256).trim() : null;
    const newSize = Number(body.file_size || 0);
    let invalidatedChunks = false;
    if (
      (newSha && existing.sha256 && newSha !== existing.sha256) ||
      (newSize > 0 && existing.file_size > 0 && newSize !== existing.file_size)
    ) {
      await env.DB.prepare(`DELETE FROM backup_chunk_checkpoints WHERE job_id = ?`).bind(jobId).run();
      invalidatedChunks = true;
    }

    const isFailureState = nextState === "FAILED_RETRYABLE" || nextState === "FAILED_PERMANENT";
    const updRes = await env.DB.prepare(
      `UPDATE backup_jobs SET
         state = ?1,
         source_type = COALESCE(?2, source_type),
         file_size = CASE WHEN ?3 > 0 THEN ?3 ELSE file_size END,
         expected_chunks = CASE WHEN ?4 > 0 THEN ?4 ELSE expected_chunks END,
         duration = CASE WHEN ?5 > 0 THEN ?5 ELSE duration END,
         width = CASE WHEN ?6 > 0 THEN ?6 ELSE width END,
         height = CASE WHEN ?7 > 0 THEN ?7 ELSE height END,
         sha256 = COALESCE(?8, sha256),
         full_msg_id = COALESCE(?9, full_msg_id),
         full_channel_id = COALESCE(?10, full_channel_id),
         failure_stage = CASE WHEN ?17 = 1 THEN ?11 ELSE failure_stage END,
         failure_category = CASE WHEN ?17 = 1 THEN ?12 ELSE failure_category END,
         failure_detail = CASE WHEN ?17 = 1 THEN ?13 ELSE failure_detail END,
         retry_count = CASE WHEN ?14 >= 0 THEN ?14 ELSE retry_count END,
         updated_at = ?15
       WHERE job_id = ?16 AND state = ?18`
    ).bind(
      nextState,
      body.source_type ? String(body.source_type).slice(0, 32) : null,
      newSize,
      Number(body.expected_chunks || 0),
      Number(body.duration || 0),
      Number(body.width || 0),
      Number(body.height || 0),
      newSha,
      body.full_msg_id ? Number(body.full_msg_id) : null,
      body.full_channel_id ? String(body.full_channel_id) : null,
      body.failure_stage ? String(body.failure_stage).slice(0, 64) : null,
      body.failure_category ? String(body.failure_category).slice(0, 64) : null,
      body.failure_detail ? sanitizeDiagText(body.failure_detail, 350) : null,
      body.retry_count !== undefined ? Number(body.retry_count) : -1,
      now,
      jobId,
      isFailureState ? 1 : 0,
      existing.state
    ).run();

    if (Number(updRes.meta?.changes || 0) === 0) {
      return jsonRes({ ok: false, error: "Concurrent state transition conflict; reload job state." }, 409);
    }

    return jsonRes({ ok: true, job_id: jobId, prev_state: existing.state, state: nextState, invalidated_chunks: invalidatedChunks });
  }

  if (pathParts[0] === "jobs" && pathParts[1] && pathParts[2] === "chunk" && request.method === "POST") {
    const jobId = pathParts[1];
    const body = await request.json().catch(() => null);
    if (!body) return jsonRes({ ok: false, error: "Invalid JSON body" }, 400);

    const job = await env.DB.prepare(`SELECT job_id, backup_id, expected_chunks FROM backup_jobs WHERE job_id = ? LIMIT 1`).bind(jobId).first();
    if (!job) return jsonRes({ ok: false, error: "Job not found" }, 404);

    const idx = Number(body.chunk_index);
    const bStart = Number(body.byte_start);
    const bEnd = Number(body.byte_end);
    const expSize = Number(body.expected_size ?? body.chunk_size);
    const fid = String(body.bot_file_id || "").trim();
    const msgId = body.msg_id ? Number(body.msg_id) : null;
    const chunkSha = body.chunk_sha256 ? String(body.chunk_sha256).trim().slice(0, 64) : null;
    const status = String(body.status || "UPLOADED").trim().toUpperCase();

    if (!Number.isInteger(idx) || idx < 0) return jsonRes({ ok: false, error: "Invalid chunk_index" }, 400);
    if (!Number.isInteger(bStart) || !Number.isInteger(bEnd) || !Number.isInteger(expSize) || expSize <= 0 || bEnd - bStart + 1 !== expSize) {
      return jsonRes({ ok: false, error: "Invalid chunk byte range or expected_size" }, 400);
    }
    if ((status === "UPLOADED" || status === "VERIFIED") && !fid) {
      return jsonRes({ ok: false, error: "bot_file_id required for completed chunk checkpoint" }, 400);
    }

    const now = Date.now();
    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO backup_chunk_checkpoints
         (job_id, backup_id, chunk_index, byte_start, byte_end, expected_size, chunk_sha256, bot_file_id, msg_id, status, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
         ON CONFLICT(job_id, chunk_index) DO UPDATE SET
           byte_start = excluded.byte_start,
           byte_end = excluded.byte_end,
           expected_size = excluded.expected_size,
           chunk_sha256 = COALESCE(excluded.chunk_sha256, backup_chunk_checkpoints.chunk_sha256),
           bot_file_id = excluded.bot_file_id,
           msg_id = excluded.msg_id,
           status = excluded.status,
           updated_at = excluded.updated_at`
      ).bind(jobId, job.backup_id, idx, bStart, bEnd, expSize, chunkSha, fid || null, msgId, status, now),
      env.DB.prepare(
        `UPDATE backup_jobs
         SET state = CASE WHEN state IN ('QUEUED','DOWNLOADING','DOWNLOAD_VERIFIED','UPLOADING_CHUNKS') THEN 'CHUNKS_PARTIALLY_UPLOADED' ELSE state END,
             updated_at = ?1
         WHERE job_id = ?2`
      ).bind(now, jobId),
    ]);

    return jsonRes({ ok: true, job_id: jobId, chunk_index: idx, status });
  }

  if (pathParts[0] === "jobs" && pathParts[1] && pathParts[2] === "verify" && request.method === "POST") {
    const jobId = pathParts[1];
    const body = await request.json().catch(() => ({}));
    const job = await env.DB.prepare(`SELECT * FROM backup_jobs WHERE job_id = ? LIMIT 1`).bind(jobId).first();
    if (!job) return jsonRes({ ok: false, error: "Job not found" }, 404);

    const videoId = String(body.backup_id || job.backup_id || "").trim();
    const probeReport = body.probe && typeof body.probe === "object" ? body.probe : null;
    const rangeChecks = body.range_checks && typeof body.range_checks === "object" ? body.range_checks : null;

    if (job.mode === "full_only") {
      if (!job.full_msg_id && !body.full_msg_id) {
        return jsonRes({ ok: false, error: "Cannot verify full_only job without full_msg_id" }, 400);
      }
      const now = Date.now();
      await env.DB.batch([
        env.DB.prepare(
          `UPDATE backup_jobs SET state = 'VERIFIED', verified_at = ?1, updated_at = ?1, verification_json = ?2,
           failure_stage = NULL, failure_category = NULL, failure_detail = NULL WHERE job_id = ?3`
        ).bind(now, JSON.stringify({ mode: "full_only", full_msg_id: body.full_msg_id || job.full_msg_id }), jobId),
        env.DB.prepare(
          `UPDATE videos SET status = 'VERIFIED', verified_at = ?1 WHERE id = ?2`
        ).bind(now, videoId),
      ]);
      return jsonRes({ ok: true, verified: true, job_id: jobId, backup_id: videoId });
    }

    const [videoRow, chunkRowsRes] = await Promise.all([
      env.DB.prepare(`SELECT * FROM videos WHERE id = ? LIMIT 1`).bind(videoId).first(),
      env.DB.prepare(
        `SELECT chunk_index, bot_file_id, msg_id, byte_start, byte_end, chunk_size
         FROM chunks WHERE video_id = ? ORDER BY chunk_index ASC`
      ).bind(videoId).all(),
    ]);

    if (!videoRow) {
      return jsonRes({ ok: false, error: `Video metadata missing in D1 for ${videoId}` }, 422);
    }
    const d1Chunks = chunkRowsRes.results || [];
    if (Number(videoRow.total_chunks) !== d1Chunks.length) {
      return jsonRes({
        ok: false,
        error: `Chunk count mismatch in D1: videos.total_chunks=${videoRow.total_chunks}, actual=${d1Chunks.length}`,
      }, 422);
    }
    const manifestCheck = validateChunkManifest(d1Chunks, videoRow.file_size);
    if (!manifestCheck.ok) {
      return jsonRes({ ok: false, error: `Chunk manifest validation failed: ${manifestCheck.error}` }, 422);
    }
    if (!probeReport || probeReport.ok !== true || probeReport.sizeMatchesChunks !== true || probeReport.contiguousChunks !== true) {
      return jsonRes({ ok: false, error: "Playback probe report missing or failed required checks." }, 422);
    }
    if (rangeChecks && rangeChecks.ok !== true) {
      return jsonRes({ ok: false, error: "Byte-range content integrity check failed." }, 422);
    }

    const now = Date.now();
    const verSummary = JSON.stringify({
      probe: probeReport,
      range_checks: rangeChecks || null,
      verified_chunks: manifestCheck.count,
      verified_bytes: manifestCheck.totalBytes,
      verified_at: now,
    });

    await env.DB.batch([
      env.DB.prepare(
        `UPDATE videos SET status = 'VERIFIED', verified_at = ?1, job_id = ?2 WHERE id = ?3`
      ).bind(now, jobId, videoId),
      env.DB.prepare(
        `UPDATE backup_chunk_checkpoints SET status = 'VERIFIED', updated_at = ?1 WHERE job_id = ?2 AND status = 'UPLOADED'`
      ).bind(now, jobId),
      env.DB.prepare(
        `UPDATE backup_jobs SET state = 'VERIFIED', verified_at = ?1, updated_at = ?1, verification_json = ?2,
         failure_stage = NULL, failure_category = NULL, failure_detail = NULL WHERE job_id = ?3`
      ).bind(now, verSummary, jobId),
    ]);

    const purgeJob = caches.default.delete(metaCacheRequest(videoId, origin)).catch(() => {});
    if (typeof waitUntil === "function") waitUntil(purgeJob);

    return jsonRes({
      ok: true,
      verified: true,
      job_id: jobId,
      backup_id: videoId,
      urls: { stream: `${origin}/v/${videoId}.mp4`, download: `${origin}/v/${videoId}.mp4?dl=1` },
    });
  }


  // --- ADMIN SETTINGS (e.g. CHUNK_CHANNEL_ID for Direct Large-File Uploads) ---
  if (route === "settings" && request.method === "GET") {
    if (!auth.isAdmin) return jsonRes({ ok: false, error: "Admin key required" }, 403);
    const chunkCh = await resolveChunkChannelId(env);
    return jsonRes({
      ok: true,
      chunk_channel_id: chunkCh,
      from_env: Boolean(env.CHUNK_CHANNEL_ID || env.TG_CHANNEL_ID || env.STORAGE_CHANNEL_ID),
      bot_ready: Boolean(env.BOT_TOKEN),
      direct_upload_ready: Boolean(env.BOT_TOKEN && chunkCh),
    });
  }

  if (route === "settings" && request.method === "POST") {
    if (!auth.isAdmin) return jsonRes({ ok: false, error: "Admin key required" }, 403);
    const body = await request.json().catch(() => ({}));
    const chList = parseChunkChannelList(body.chunk_channel_id || "");
    if (!chList.length) {
      return jsonRes({ ok: false, error: "Invalid Telegram Channel ID (expected numeric ID like -100xxxxxxxxxx, comma-separated for multiple)." }, 400);
    }
    const ch = chList.join(",");
    await env.DB.prepare(
      `INSERT INTO sage_settings (key, value, updated_at) VALUES ('chunk_channel_id', ?, ?)
       ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`
    ).bind(ch, Date.now()).run();
    return jsonRes({ ok: true, chunk_channel_id: ch, direct_upload_ready: Boolean(env.BOT_TOKEN && ch) });
  }

  // --- DIRECT RESUMABLE LARGE-FILE UPLOAD (16-19 MB Chunks -> Telegram Bot API -> Verified D1) ---
  if (route === "direct-upload/init" && request.method === "POST") {
    if (!auth.isAdmin && !(auth.scopes || []).includes("upload")) {
      return jsonRes({ ok: false, error: "Upload scope required" }, 403);
    }
    const botToken = String(env.BOT_TOKEN || "").trim();
    if (!botToken) {
      return jsonRes({ ok: false, code: "MISSING_BOT_TOKEN", error: "BOT_TOKEN is not configured in S.A.G.E Cloud Cloudflare Pages env." }, 503);
    }
    const chunkChannelId = await resolveChunkChannelId(env);
    if (!chunkChannelId) {
      return jsonRes({
        ok: false,
        code: "MISSING_CHANNEL_ID",
        error: "CHUNK_CHANNEL_ID is not set. Save your Telegram Chunk Channel ID (-100...) in S.A.G.E Cloud Direct Upload settings or Cloudflare Pages Env.",
      }, 400);
    }

    const body = await request.json().catch(() => null);
    if (!body) return jsonRes({ ok: false, error: "Invalid JSON body" }, 400);

    const title = String(body.title || body.filename || "Uploaded Video").trim().slice(0, 160);
    const fileSize = Math.floor(Number(body.file_size || 0));
    const chunkSize = Math.floor(Number(body.chunk_size || (16 * 1024 * 1024)));
    const totalChunks = Math.floor(Number(body.total_chunks || Math.ceil(fileSize / Math.max(1, chunkSize))));
    const duration = Math.max(0, Math.floor(Number(body.duration || 0)));
    const width = Math.max(0, Math.floor(Number(body.width || 0)));
    const height = Math.max(0, Math.floor(Number(body.height || 0)));
    const fingerprint = String(body.fingerprint || "").replace(/[^a-zA-Z0-9:_-]/g, "").slice(0, 96);
    const extKey = buildExtKey(body.batch_id, body.video_id, body.ext_key);
    const forceNew = Boolean(body.force_new);

    if (!Number.isFinite(fileSize) || fileSize <= 0) {
      return jsonRes({ ok: false, error: "Invalid file_size (must be > 0)" }, 400);
    }
    if (!Number.isInteger(chunkSize) || chunkSize < 256 * 1024 || chunkSize > DIRECT_MAX_CHUNK_BYTES) {
      return jsonRes({ ok: false, error: `Invalid chunk_size (allowed 256 KB to ${DIRECT_MAX_CHUNK_BYTES} bytes)` }, 400);
    }
    if (!Number.isInteger(totalChunks) || totalChunks < 1 || totalChunks > DIRECT_MAX_CHUNKS) {
      return jsonRes({ ok: false, error: `total_chunks out of range (1..${DIRECT_MAX_CHUNKS})` }, 400);
    }
    const expectedTotal = Math.ceil(fileSize / chunkSize);
    if (expectedTotal !== totalChunks) {
      return jsonRes({ ok: false, error: `total_chunks (${totalChunks}) does not match ceil(file_size/chunk_size) (${expectedTotal})` }, 400);
    }

    const now = Date.now();
    const idemKey = fingerprint ? `direct:${fingerprint}:${fileSize}:${totalChunks}` : "";
    let jobRow = null;
    let resumed = false;

    if (idemKey && !forceNew) {
      const existing = await env.DB.prepare(
        `SELECT * FROM backup_jobs WHERE idempotency_key = ? LIMIT 1`
      ).bind(idemKey).first();
      if (existing) {
        if (existing.state === "VERIFIED") {
          const vid = await env.DB.prepare(`SELECT id, file_size, total_chunks FROM videos WHERE id = ? AND status = 'VERIFIED' LIMIT 1`).bind(existing.backup_id).first();
          if (vid && Number(vid.total_chunks || 0) === totalChunks) {
            return jsonRes({
              ok: true,
              already_verified: true,
              resumed: true,
              job_id: existing.job_id,
              backup_id: existing.backup_id,
              total_chunks: totalChunks,
              chunk_size: chunkSize,
              uploaded_chunks: Array.from({ length: totalChunks }, (_, i) => i),
              missing_chunks: [],
              urls: {
                stream: `${origin}/v/${vid.id}.mp4`,
                download: `${origin}/v/${vid.id}.mp4?dl=1`,
                probe: `${origin}/v/${vid.id}.mp4?probe=1`,
              },
            });
          }
        } else if (existing.state !== "FAILED_PERMANENT" && Number(existing.file_size) === fileSize && Number(existing.expected_chunks) === totalChunks) {
          jobRow = existing;
          resumed = true;
          await env.DB.prepare(
            `UPDATE backup_jobs SET title = ?, ext_key = COALESCE(?, ext_key), duration = CASE WHEN ? > 0 THEN ? ELSE duration END, width = CASE WHEN ? > 0 THEN ? ELSE width END, height = CASE WHEN ? > 0 THEN ? ELSE height END, updated_at = ? WHERE job_id = ?`
          ).bind(title, extKey || null, duration, duration, width, width, height, height, now, existing.job_id).run();
        }
      }
    }

    if (!jobRow) {
      const jobId = `job_${randomHex(8)}`;
      const backupId = `sg_${randomHex(6)}`;
      const uniqueIdem = idemKey ? (forceNew ? `${idemKey}:${randomHex(4)}` : idemKey) : null;
      await env.DB.prepare(
        `INSERT INTO backup_jobs
         (job_id, backup_id, ext_key, idempotency_key, title, mode, source_type, state, file_size, expected_chunks, duration, width, height, sha256, source_tag, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, 'chunks_only', 'direct_local', 'UPLOADING_CHUNKS', ?, ?, ?, ?, ?, ?, 'direct-upload', ?, ?)`
      ).bind(
        jobId, backupId, extKey || null, uniqueIdem, title, fileSize, totalChunks, duration, width, height, fingerprint || null, now, now
      ).run();
      jobRow = { job_id: jobId, backup_id: backupId, file_size: fileSize, expected_chunks: totalChunks };
    }

    const { results: doneRows } = await env.DB.prepare(
      `SELECT chunk_index FROM backup_chunk_checkpoints WHERE job_id = ? AND status = 'UPLOADED' AND bot_file_id IS NOT NULL ORDER BY chunk_index ASC`
    ).bind(jobRow.job_id).all();
    const doneSet = new Set((doneRows || []).map((r) => Number(r.chunk_index)));
    const uploadedChunks = [];
    const missingChunks = [];
    for (let i = 0; i < totalChunks; i++) {
      if (doneSet.has(i)) uploadedChunks.push(i);
      else missingChunks.push(i);
    }

    return jsonRes({
      ok: true,
      already_verified: false,
      resumed,
      job_id: jobRow.job_id,
      backup_id: jobRow.backup_id,
      total_chunks: totalChunks,
      chunk_size: chunkSize,
      uploaded_chunks: uploadedChunks,
      missing_chunks: missingChunks,
    });
  }

  if (route === "direct-upload/chunk" && request.method === "POST") {
    if (!auth.isAdmin && !(auth.scopes || []).includes("upload")) {
      return jsonRes({ ok: false, error: "Upload scope required" }, 403);
    }
    const botToken = String(env.BOT_TOKEN || "").trim();
    const chunkChannelIds = await resolveChunkChannelIds(env);
    if (!botToken || !chunkChannelIds.length) {
      return jsonRes({ ok: false, error: "Direct upload not configured (BOT_TOKEN / CHUNK_CHANNEL_ID missing)." }, 503);
    }

    const jobId = String(url.searchParams.get("job_id") || request.headers.get("X-Job-Id") || "").trim();
    const chunkIndex = Number(url.searchParams.get("chunk_index") ?? request.headers.get("X-Chunk-Index"));
    const byteStart = Number(url.searchParams.get("byte_start") ?? request.headers.get("X-Byte-Start"));
    const byteEnd = Number(url.searchParams.get("byte_end") ?? request.headers.get("X-Byte-End"));

    if (!jobId || !Number.isInteger(chunkIndex) || chunkIndex < 0) {
      return jsonRes({ ok: false, error: "Missing or invalid job_id / chunk_index" }, 400);
    }
    if (!Number.isInteger(byteStart) || !Number.isInteger(byteEnd) || byteStart < 0 || byteEnd < byteStart) {
      return jsonRes({ ok: false, error: "Invalid byte_start / byte_end range" }, 400);
    }

    const job = await env.DB.prepare(`SELECT * FROM backup_jobs WHERE job_id = ? LIMIT 1`).bind(jobId).first();
    if (!job) return jsonRes({ ok: false, error: "Upload job not found" }, 404);
    if (chunkIndex >= Number(job.expected_chunks || 0)) {
      return jsonRes({ ok: false, error: `chunk_index ${chunkIndex} out of bounds` }, 400);
    }
    if (byteEnd >= Number(job.file_size || 0)) {
      return jsonRes({ ok: false, error: `byte_end ${byteEnd} exceeds file_size ${job.file_size}` }, 400);
    }

    const existingCkpt = await env.DB.prepare(
      `SELECT bot_file_id, msg_id, expected_size FROM backup_chunk_checkpoints WHERE job_id = ? AND chunk_index = ? AND status = 'UPLOADED' LIMIT 1`
    ).bind(jobId, chunkIndex).first();
    if (existingCkpt && existingCkpt.bot_file_id) {
      return jsonRes({
        ok: true,
        skipped: true,
        chunk_index: chunkIndex,
        bot_file_id: existingCkpt.bot_file_id,
        msg_id: existingCkpt.msg_id,
        chunk_size: existingCkpt.expected_size,
      });
    }

    const rawBuf = await request.arrayBuffer();
    const expectedLen = byteEnd - byteStart + 1;
    if (!rawBuf || rawBuf.byteLength === 0) {
      return jsonRes({ ok: false, error: "Empty chunk payload" }, 400);
    }
    if (rawBuf.byteLength > DIRECT_MAX_CHUNK_BYTES) {
      return jsonRes({ ok: false, error: `Chunk size ${rawBuf.byteLength} exceeds max ${DIRECT_MAX_CHUNK_BYTES}` }, 413);
    }
    if (rawBuf.byteLength !== expectedLen) {
      return jsonRes({ ok: false, error: `Chunk byte length mismatch: received ${rawBuf.byteLength}, expected ${expectedLen}` }, 400);
    }

    const partName = `${job.backup_id}_p${String(chunkIndex).padStart(4, "0")}.bin`;
    const primaryCh = chunkChannelIds[chunkIndex % chunkChannelIds.length];
    let tg = await telegramSendChunkDocument(botToken, primaryCh, partName, rawBuf);
    if (!tg.ok && tg.status === 429 && chunkChannelIds.length > 1) {
      const altCh = chunkChannelIds[(chunkIndex + 1) % chunkChannelIds.length];
      tg = await telegramSendChunkDocument(botToken, altCh, partName, rawBuf);
    }
    if (!tg.ok) {
      const extra = tg.retryAfterSec ? { "Retry-After": String(tg.retryAfterSec) } : {};
      return jsonRes({ ok: false, error: tg.error, retryable: tg.status === 429 || tg.status >= 500, retry_after: tg.retryAfterSec || 0 }, tg.status || 502, extra);
    }

    const now = Date.now();
    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO backup_chunk_checkpoints
         (job_id, backup_id, chunk_index, byte_start, byte_end, expected_size, bot_file_id, msg_id, status, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'UPLOADED', ?)
         ON CONFLICT(job_id, chunk_index) DO UPDATE SET
           byte_start = excluded.byte_start,
           byte_end = excluded.byte_end,
           expected_size = excluded.expected_size,
           bot_file_id = excluded.bot_file_id,
           msg_id = excluded.msg_id,
           status = 'UPLOADED',
           updated_at = excluded.updated_at`
      ).bind(jobId, job.backup_id, chunkIndex, byteStart, byteEnd, rawBuf.byteLength, tg.bot_file_id, tg.msg_id, now),
      env.DB.prepare(`UPDATE backup_jobs SET state = 'UPLOADING_CHUNKS', updated_at = ? WHERE job_id = ?`).bind(now, jobId),
    ]);

    return jsonRes({
      ok: true,
      skipped: false,
      chunk_index: chunkIndex,
      bot_file_id: tg.bot_file_id,
      msg_id: tg.msg_id,
      chunk_size: rawBuf.byteLength,
    });
  }

  if (route === "direct-upload/complete" && request.method === "POST") {
    if (!auth.isAdmin && !(auth.scopes || []).includes("upload")) {
      return jsonRes({ ok: false, error: "Upload scope required" }, 403);
    }
    const botToken = String(env.BOT_TOKEN || "").trim();
    const body = await request.json().catch(() => null);
    const jobId = String(body?.job_id || "").trim();
    if (!jobId) return jsonRes({ ok: false, error: "Missing job_id" }, 400);

    const job = await env.DB.prepare(`SELECT * FROM backup_jobs WHERE job_id = ? LIMIT 1`).bind(jobId).first();
    if (!job) return jsonRes({ ok: false, error: "Upload job not found" }, 404);

    const { results: ckpts } = await env.DB.prepare(
      `SELECT chunk_index, bot_file_id, msg_id, byte_start, byte_end, expected_size AS chunk_size
       FROM backup_chunk_checkpoints
       WHERE job_id = ? AND status = 'UPLOADED' AND bot_file_id IS NOT NULL
       ORDER BY chunk_index ASC`
    ).bind(jobId).all();

    const chunks = Array.isArray(ckpts) ? ckpts : [];
    const manifestCheck = validateChunkManifest(chunks, Number(job.file_size || 0));
    if (!manifestCheck.ok) {
      return jsonRes({
        ok: false,
        error: `Incomplete or invalid chunks (${chunks.length}/${job.expected_chunks}): ${manifestCheck.error}`,
      }, 422);
    }

    if (botToken) {
      const firstOk = await telegramVerifyFileAccessible(botToken, chunks[0].bot_file_id);
      const lastOk = chunks.length > 1 ? await telegramVerifyFileAccessible(botToken, chunks[chunks.length - 1].bot_file_id) : firstOk;
      if (!firstOk || !lastOk) {
        return jsonRes({ ok: false, error: "Telegram verification probe failed for uploaded chunks — please retry completion." }, 502);
      }
    }

    const now = Date.now();
    const vidId = String(job.backup_id);
    const finalTitle = String(body?.title || job.title || "Uploaded Video").trim().slice(0, 160);
    const extKey = buildExtKey(body?.batch_id, body?.video_id, body?.ext_key || job.ext_key || "");
    const duration = Math.max(0, Math.floor(Number(body?.duration || job.duration || 0)));
    const width = Math.max(0, Math.floor(Number(body?.width || job.width || 0)));
    const height = Math.max(0, Math.floor(Number(body?.height || job.height || 0)));

    const stmts = [
      env.DB.prepare(
        `INSERT INTO videos
         (id, title, file_size, duration, width, height, sha256, mode, total_chunks, full_msg_id, full_channel_id, source_tag, ext_key, status, verified_at, job_id, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, 'chunks_only', ?, NULL, NULL, 'direct-upload', ?, 'VERIFIED', ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
           title = excluded.title,
           file_size = excluded.file_size,
           duration = CASE WHEN excluded.duration > 0 THEN excluded.duration ELSE videos.duration END,
           width = CASE WHEN excluded.width > 0 THEN excluded.width ELSE videos.width END,
           height = CASE WHEN excluded.height > 0 THEN excluded.height ELSE videos.height END,
           total_chunks = excluded.total_chunks,
           ext_key = COALESCE(excluded.ext_key, videos.ext_key),
           status = 'VERIFIED',
           verified_at = excluded.verified_at,
           job_id = excluded.job_id`
      ).bind(vidId, finalTitle, Number(job.file_size), duration, width, height, job.sha256 || null, chunks.length, extKey || null, now, jobId, now),
      env.DB.prepare(`DELETE FROM chunks WHERE video_id = ?`).bind(vidId),
    ];

    for (const c of chunks) {
      stmts.push(
        env.DB.prepare(
          `INSERT INTO chunks (video_id, chunk_index, bot_file_id, msg_id, byte_start, byte_end, chunk_size)
           VALUES (?, ?, ?, ?, ?, ?, ?)`
        ).bind(vidId, Number(c.chunk_index), String(c.bot_file_id), c.msg_id ? Number(c.msg_id) : null, Number(c.byte_start), Number(c.byte_end), Number(c.chunk_size))
      );
    }

    stmts.push(
      env.DB.prepare(
        `UPDATE backup_jobs SET state = 'VERIFIED', verified_at = ?, updated_at = ? WHERE job_id = ?`
      ).bind(now, now, jobId)
    );

    for (let i = 0; i < stmts.length; i += 40) {
      await env.DB.batch(stmts.slice(i, i + 40));
    }

    const purgeJob = caches.default.delete(metaCacheRequest(vidId, origin)).catch(() => {});
    if (typeof waitUntil === "function") waitUntil(purgeJob);

    return jsonRes({
      ok: true,
      id: vidId,
      status: "VERIFIED",
      title: finalTitle,
      file_size: Number(job.file_size),
      total_chunks: chunks.length,
      ext_key: extKey || null,
      urls: {
        stream: `${origin}/v/${vidId}.mp4`,
        download: `${origin}/v/${vidId}.mp4?dl=1`,
        probe: `${origin}/v/${vidId}.mp4?probe=1`,
      },
    });
  }

  if (route === "register" && request.method === "POST") {
    const body = await request.json().catch(() => null);
    if (!body || !body.id || !body.title) {
      return jsonRes({ ok: false, error: "Missing id or title" }, 400);
    }
    const mode = String(body.mode || "dual").trim().toLowerCase();
    const chunks = Array.isArray(body.chunks) ? body.chunks : [];
    const fileSize = Number(body.file_size || 0);
    const extKey = buildExtKey(body.batch_id, body.video_id, body.ext_key);
    const vidId = String(body.id).trim();
    const jobId = body.job_id ? String(body.job_id).trim() : null;

    if (chunks.length > 0) {
      const check = validateChunkManifest(chunks, fileSize);
      if (!check.ok) {
        return jsonRes({ ok: false, error: `Refusing corrupt chunk manifest: ${check.error}` }, 422);
      }
    } else if (mode !== "full_only" && !body.full_msg_id) {
      return jsonRes({ ok: false, error: "Missing chunks for chunked upload registration." }, 400);
    }

    const existingRow = await env.DB.prepare(
      `SELECT id, status, verified_at, total_chunks FROM videos WHERE id = ? LIMIT 1`
    ).bind(vidId).first();
    const preserveVerified = Boolean(existingRow && existingRow.status === "VERIFIED" && chunks.length === 0 && body.full_msg_id);
    const nextStatus = preserveVerified ? "VERIFIED" : (body.require_verify === false ? "VERIFIED" : "REGISTERED");
    const now = Date.now();

    const stmts = [
      env.DB.prepare(
        `INSERT INTO videos
         (id, title, file_size, duration, width, height, sha256, mode, total_chunks, full_msg_id, full_channel_id, source_tag, ext_key, status, verified_at, job_id, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
           ext_key = COALESCE(excluded.ext_key, videos.ext_key),
           status = CASE WHEN videos.status = 'VERIFIED' AND excluded.total_chunks = 0 THEN 'VERIFIED' ELSE excluded.status END,
           job_id = COALESCE(excluded.job_id, videos.job_id)`
      ).bind(
        vidId,
        String(body.title),
        fileSize,
        Number(body.duration || 0),
        Number(body.width || 0),
        Number(body.height || 0),
        body.sha256 ? String(body.sha256) : null,
        mode,
        chunks.length,
        body.full_msg_id ? Number(body.full_msg_id) : null,
        body.full_channel_id ? String(body.full_channel_id) : null,
        String(body.source_tag || "sage-cloud"),
        extKey || null,
        nextStatus,
        nextStatus === "VERIFIED" ? (existingRow?.verified_at || now) : null,
        jobId,
        now
      ),
    ];

    if (chunks.length > 0) {
      stmts.push(env.DB.prepare(`DELETE FROM chunks WHERE video_id = ?`).bind(vidId));
      for (const c of chunks) {
        stmts.push(
          env.DB.prepare(
            `INSERT INTO chunks (video_id, chunk_index, bot_file_id, msg_id, byte_start, byte_end, chunk_size)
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
    }

    if (jobId) {
      stmts.push(
        env.DB.prepare(
          `UPDATE backup_jobs
           SET state = CASE WHEN state = 'VERIFIED' THEN 'VERIFIED' ELSE 'D1_REGISTERED' END,
               full_msg_id = COALESCE(?1, full_msg_id),
               full_channel_id = COALESCE(?2, full_channel_id),
               updated_at = ?3
           WHERE job_id = ?4`
        ).bind(
          body.full_msg_id ? Number(body.full_msg_id) : null,
          body.full_channel_id ? String(body.full_channel_id) : null,
          now,
          jobId
        )
      );
    }

    for (let i = 0; i < stmts.length; i += 40) {
      await env.DB.batch(stmts.slice(i, i + 40));
    }

    const purgeJob = caches.default.delete(metaCacheRequest(vidId, origin)).catch(() => {});
    if (typeof waitUntil === "function") waitUntil(purgeJob);

    return jsonRes({
      ok: true,
      id: vidId,
      status: nextStatus,
      ext_key: extKey || null,
      total_chunks: chunks.length || (existingRow?.total_chunks || 0),
      urls: (chunks.length || existingRow?.total_chunks)
        ? { stream: `${origin}/v/${vidId}.mp4`, download: `${origin}/v/${vidId}.mp4?dl=1`, probe: `${origin}/v/${vidId}.mp4?probe=1` }
        : null,
    });
  }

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
      status: v.status || "VERIFIED",
      stream_url: v.total_chunks > 0 ? `${origin}/v/${v.id}.mp4` : null,
      download_url: v.total_chunks > 0 ? `${origin}/v/${v.id}.mp4?dl=1` : null,
      probe_url: v.total_chunks > 0 ? `${origin}/v/${v.id}.mp4?probe=1` : null,
    }));
    return jsonRes({
      ok: true,
      stats: { ...(stats || { count: 0, total_bytes: 0, total_chunks: 0 }), active_locks: locksCount?.active_locks || 0 },
      hasMore,
      nextOffset: hasMore ? offset + limit : null,
      videos: items,
    });
  }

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

  if (route === "dispatch" && request.method === "POST") {
    const pat = (env.GITHUB_PAT || "").trim();
    const repo = cleanRepo(env.GITHUB_REPO);
    const branch = (env.GITHUB_BRANCH || "main").trim();
    if (!pat || !repo) {
      return jsonRes({ ok: false, error: "GITHUB_PAT or GITHUB_REPO is not configured in Cloudflare env vars." }, 500);
    }

    const body = await request.json().catch(() => ({}));
    const sourceUrl = String(body.source_url || body.m3u8_url || body.url || "").trim();
    const title = String(body.title || "").trim().slice(0, 140);
    if (!sourceUrl || !title) {
      return jsonRes({ ok: false, error: "source_url and title are required." }, 400);
    }

    const batchId = String(body.batch_id || body.batchId || "").trim();
    const videoId = String(body.video_id || body.videoId || "").trim();
    const subjectId = String(body.subject_id || body.subjectId || "").trim();
    const extraIds = String(body.extra_ids || body.extraIds || "").trim();
    const proxyBase = String(body.proxy_base || body.proxyBase || "").trim();
    const clearKeys = String(body.clear_keys || body.clearKeys || "").trim().slice(0, 600);
    const msmCallbackUrl = String(body.msm_callback_url || body.msmCallbackUrl || "").trim();
    let effectiveJobId = String(body.job_id || body.jobId || "").trim().slice(0, 80);
    const forceReupload = body.force === true || String(body.force || "").toLowerCase() === "true";
    const extKey = buildExtKey(batchId, videoId, body.ext_key);
    const dispatchOwner = `dispatch_${randomHex(6)}`;
    let retriedFromJobId = "";

    if (extKey && !forceReupload) {
      const now = Date.now();
      await env.DB.prepare(`DELETE FROM upload_locks WHERE expires_at <= ?`).bind(now).run().catch(() => {});

      const existing = await env.DB.prepare(
        `SELECT id, title, file_size, total_chunks, full_msg_id, status
         FROM videos
         WHERE ext_key = ? AND total_chunks > 0 AND (status = 'VERIFIED' OR status IS NULL)
         ORDER BY created_at DESC LIMIT 1`
      ).bind(extKey).first();
      if (existing) {
        return jsonRes({
          ok: true,
          queued: false,
          skipped: true,
          duplicate: true,
          message: "Already verified in S.A.G.E Cloud (duplicate prevented).",
          video: existing,
          urls: { stream: `${origin}/v/${existing.id}.mp4`, download: `${origin}/v/${existing.id}.mp4?dl=1` },
        });
      }

      const activeLock = await env.DB.prepare(
        `SELECT lock_key, actor, owner_id, expires_at FROM upload_locks WHERE lock_key = ? AND expires_at > ? LIMIT 1`
      ).bind(extKey, now).first();
      if (activeLock) {
        return jsonRes({
          ok: true,
          queued: false,
          skipped: true,
          inProgress: true,
          message: "Upload already running on GitHub Actions (duplicate prevented).",
          lock: activeLock,
          actionsUrl: `https://github.com/${repo}/actions/workflows/sage-uploader.yml`,
        });
      }
    }

    // Manual Admin /api/dispatch counts as an explicit retry if the lecture's latest job is FAILED_PERMANENT:
    // preserves the original failed job untouched and creates a linked RETRY_QUEUED job so 1-click upload works immediately!
    if (extKey && !effectiveJobId) {
      const activeJob = await env.DB.prepare(
        `SELECT job_id FROM backup_jobs
         WHERE ext_key = ? AND state NOT IN ('VERIFIED', 'FAILED_PERMANENT')
         ORDER BY updated_at DESC LIMIT 1`
      ).bind(extKey).first();
      if (activeJob) {
        effectiveJobId = String(activeJob.job_id || "");
      } else {
        const latestJob = await env.DB.prepare(
          `SELECT * FROM backup_jobs WHERE ext_key = ? ORDER BY updated_at DESC LIMIT 1`
        ).bind(extKey).first();
        if (latestJob && latestJob.state === "FAILED_PERMANENT") {
          const retryRes = await createExplicitRetryJob(latestJob, {
            titleOverride: title,
            modeOverride: String(body.mode || "dual").trim().toLowerCase(),
          });
          if (retryRes?.job?.job_id) {
            effectiveJobId = String(retryRes.job.job_id);
            retriedFromJobId = String(latestJob.job_id);
          }
        }
      }
    }

    if (extKey && !forceReupload) {
      const now = Date.now();
      await env.DB.prepare(
        `INSERT INTO upload_locks (lock_key, title, actor, owner_id, job_id, heartbeat_at, expires_at, created_at)
         VALUES (?1, ?2, 'dispatched', ?3, ?4, ?5, ?6, ?5)
         ON CONFLICT(lock_key) DO UPDATE SET
           title = excluded.title, actor = 'dispatched', owner_id = excluded.owner_id,
           job_id = excluded.job_id, heartbeat_at = excluded.heartbeat_at, expires_at = excluded.expires_at
         WHERE upload_locks.expires_at <= ?5`
      ).bind(extKey, title, dispatchOwner, effectiveJobId || null, now, now + DISPATCH_LEASE_MS).run();
    } else if (extKey && forceReupload) {
      const nowF = Date.now();
      await env.DB.prepare(
        `INSERT OR REPLACE INTO upload_locks (lock_key, title, actor, owner_id, job_id, heartbeat_at, expires_at, created_at)
         VALUES (?, ?, 'dispatched', ?, ?, ?, ?, ?)`
      ).bind(extKey, title, dispatchOwner, effectiveJobId || null, nowF, nowF + DISPATCH_LEASE_MS, nowF).run();
    }

    const ghUrl = `https://api.github.com/repos/${repo}/actions/workflows/sage-uploader.yml/dispatches`;
    const ghRes = await fetch(ghUrl, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${pat}`,
        Accept: "application/vnd.github+json",
        "User-Agent": "SAGE-Cloud-Worker/5.0",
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
          subject_id: subjectId,
          extra_ids: extraIds,
          proxy_base: proxyBase,
          clear_keys: clearKeys,
          msm_callback_url: msmCallbackUrl,
          job_id: effectiveJobId,
          force_reupload: forceReupload ? "true" : "false",
        },
      }),
    });

    if (ghRes.status === 204) {
      return jsonRes({
        ok: true,
        queued: true,
        ext_key: extKey || null,
        job_id: effectiveJobId || null,
        retried_from_job_id: retriedFromJobId || null,
        actionsUrl: `https://github.com/${repo}/actions/workflows/sage-uploader.yml`,
      });
    }

    if (extKey) {
      await env.DB.prepare(`DELETE FROM upload_locks WHERE lock_key = ? AND owner_id = ?`).bind(extKey, dispatchOwner).run().catch(() => {});
    }
    const errText = sanitizeDiagText(await ghRes.text(), 300);
    return jsonRes({ ok: false, error: `GitHub API (${ghRes.status}): ${errText}` }, ghRes.status);
  }

  return jsonRes({ ok: false, error: "Route not found" }, 404);
}
