export const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PATCH, DELETE, OPTIONS, HEAD",
  "Access-Control-Allow-Headers": "Content-Type, X-Sage-Key, Authorization, Range, X-Job-Id, X-Chunk-Index, X-Byte-Start, X-Byte-End, X-File-Name",
  "Access-Control-Expose-Headers": "Content-Length, Content-Range, Accept-Ranges, Content-Disposition, ETag, Server-Timing, X-Sage-Cache, X-Sage-Mode, X-Sage-Timing, X-Sage-Tg-Calls",
};

export const BACKUP_STATES = Object.freeze([
  "QUEUED",
  "RETRY_QUEUED",
  "DOWNLOADING",
  "DOWNLOAD_VERIFIED",
  "UPLOADING_CHUNKS",
  "CHUNKS_PARTIALLY_UPLOADED",
  "CHUNKS_UPLOADED",
  "FULL_VIDEO_UPLOADED",
  "D1_REGISTERED",
  "VERIFYING",
  "VERIFIED",
  "FAILED_RETRYABLE",
  "FAILED_PERMANENT",
]);

export const BACKUP_STATE_SET = new Set(BACKUP_STATES);

export const TERMINAL_BACKUP_STATES = new Set(["VERIFIED", "FAILED_PERMANENT"]);

export const RESUMABLE_BACKUP_STATES = Object.freeze([
  "QUEUED",
  "RETRY_QUEUED",
  "DOWNLOADING",
  "DOWNLOAD_VERIFIED",
  "UPLOADING_CHUNKS",
  "CHUNKS_PARTIALLY_UPLOADED",
  "CHUNKS_UPLOADED",
  "FULL_VIDEO_UPLOADED",
  "D1_REGISTERED",
  "VERIFYING",
  "FAILED_RETRYABLE",
]);

export const VALID_BACKUP_TRANSITIONS = Object.freeze({
  QUEUED: new Set(["DOWNLOADING", "UPLOADING_CHUNKS", "VERIFYING", "FAILED_RETRYABLE", "FAILED_PERMANENT"]),
  RETRY_QUEUED: new Set(["DOWNLOADING", "UPLOADING_CHUNKS", "VERIFYING", "FAILED_RETRYABLE", "FAILED_PERMANENT"]),
  DOWNLOADING: new Set(["DOWNLOADING", "DOWNLOAD_VERIFIED", "FAILED_RETRYABLE", "FAILED_PERMANENT"]),
  DOWNLOAD_VERIFIED: new Set(["DOWNLOADING", "UPLOADING_CHUNKS", "CHUNKS_PARTIALLY_UPLOADED", "CHUNKS_UPLOADED", "FULL_VIDEO_UPLOADED", "D1_REGISTERED", "FAILED_RETRYABLE", "FAILED_PERMANENT"]),
  UPLOADING_CHUNKS: new Set(["DOWNLOADING", "UPLOADING_CHUNKS", "CHUNKS_PARTIALLY_UPLOADED", "CHUNKS_UPLOADED", "FAILED_RETRYABLE", "FAILED_PERMANENT"]),
  CHUNKS_PARTIALLY_UPLOADED: new Set(["DOWNLOADING", "UPLOADING_CHUNKS", "CHUNKS_PARTIALLY_UPLOADED", "CHUNKS_UPLOADED", "FAILED_RETRYABLE", "FAILED_PERMANENT"]),
  CHUNKS_UPLOADED: new Set(["DOWNLOADING", "D1_REGISTERED", "FULL_VIDEO_UPLOADED", "VERIFYING", "FAILED_RETRYABLE", "FAILED_PERMANENT"]),
  FULL_VIDEO_UPLOADED: new Set(["D1_REGISTERED", "VERIFYING", "FAILED_RETRYABLE", "FAILED_PERMANENT"]),
  D1_REGISTERED: new Set(["DOWNLOADING", "VERIFYING", "FULL_VIDEO_UPLOADED", "FAILED_RETRYABLE", "FAILED_PERMANENT"]),
  VERIFYING: new Set(["VERIFYING", "VERIFIED", "FAILED_RETRYABLE", "FAILED_PERMANENT"]),
  VERIFIED: new Set([]),
  FAILED_RETRYABLE: new Set(["RETRY_QUEUED", "DOWNLOADING", "UPLOADING_CHUNKS", "CHUNKS_PARTIALLY_UPLOADED", "D1_REGISTERED", "VERIFYING", "FAILED_PERMANENT"]),
  FAILED_PERMANENT: new Set([]),
});

export function isValidBackupTransition(fromState, toState) {
  const from = String(fromState || "").trim().toUpperCase();
  const to = String(toState || "").trim().toUpperCase();
  if (!BACKUP_STATE_SET.has(from) || !BACKUP_STATE_SET.has(to)) return false;
  if (TERMINAL_BACKUP_STATES.has(from)) return false;
  if (from === to) return true;
  const allowed = VALID_BACKUP_TRANSITIONS[from];
  return Boolean(allowed && allowed.has(to));
}

const enc = new TextEncoder();

export function jsonRes(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
}

export async function sha256Hex(str) {
  const buf = await crypto.subtle.digest("SHA-256", enc.encode(String(str ?? "")));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function randomHex(byteLen = 16) {
  const bytes = crypto.getRandomValues(new Uint8Array(byteLen));
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function sanitizeDiagText(raw, maxLen = 300) {
  let s = String(raw ?? "");
  s = s.replace(/bot\d+:[A-Za-z0-9_-]{20,}/gi, "bot[REDACTED]");
  s = s.replace(/(Signature|Policy|Key-Pair-Id|token|key|secret|auth)=([^&\s"']+)/gi, "$1=[REDACTED]");
  s = s.replace(/sgk_[a-f0-9]{16,}/gi, "sgk_[REDACTED]");
  s = s.replace(/ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}/gi, "ghp_[REDACTED]");
  return s.slice(0, maxLen);
}

export function validateChunkManifest(chunks, expectedFileSize) {
  if (!Array.isArray(chunks) || chunks.length === 0) {
    return { ok: false, error: "Chunk list is empty" };
  }
  const sizeNum = Number(expectedFileSize || 0);
  if (!Number.isFinite(sizeNum) || sizeNum <= 0) {
    return { ok: false, error: "Invalid file_size (must be > 0)" };
  }

  const sorted = [...chunks].sort((a, b) => Number(a.chunk_index) - Number(b.chunk_index));
  let expectedStart = 0;
  let totalBytes = 0;

  for (let i = 0; i < sorted.length; i++) {
    const c = sorted[i];
    const idx = Number(c.chunk_index);
    const bStart = Number(c.byte_start);
    const bEnd = Number(c.byte_end);
    const cSize = Number(c.chunk_size ?? c.expected_size);
    const fid = String(c.bot_file_id || "").trim();

    if (!Number.isInteger(idx) || idx !== i) {
      return { ok: false, error: `Chunk index gap or duplicate: expected ${i}, got ${c.chunk_index}` };
    }
    if (!fid) {
      return { ok: false, error: `Chunk ${i} missing bot_file_id` };
    }
    if (!Number.isInteger(cSize) || cSize <= 0) {
      return { ok: false, error: `Chunk ${i} invalid chunk_size: ${cSize}` };
    }
    if (!Number.isInteger(bStart) || !Number.isInteger(bEnd) || bStart !== expectedStart) {
      return { ok: false, error: `Chunk ${i} byte_start mismatch: expected ${expectedStart}, got ${bStart}` };
    }
    if (bEnd - bStart + 1 !== cSize) {
      return { ok: false, error: `Chunk ${i} range length (${bEnd - bStart + 1}) != chunk_size (${cSize})` };
    }
    expectedStart = bEnd + 1;
    totalBytes += cSize;
  }

  if (totalBytes !== sizeNum) {
    return { ok: false, error: `Sum of chunk sizes (${totalBytes}) != file_size (${sizeNum})` };
  }
  return { ok: true, chunks: sorted, totalBytes, count: sorted.length };
}

let schemaReady = false;

export async function ensureSchema(db) {
  if (schemaReady) return;
  await db.batch([
    db.prepare(`CREATE TABLE IF NOT EXISTS videos (
      id TEXT PRIMARY KEY,
      title TEXT NOT NULL,
      file_size INTEGER NOT NULL DEFAULT 0,
      duration INTEGER NOT NULL DEFAULT 0,
      width INTEGER NOT NULL DEFAULT 0,
      height INTEGER NOT NULL DEFAULT 0,
      sha256 TEXT,
      mode TEXT NOT NULL DEFAULT 'dual',
      total_chunks INTEGER NOT NULL DEFAULT 0,
      full_msg_id INTEGER,
      full_channel_id TEXT,
      source_tag TEXT,
      ext_key TEXT,
      status TEXT NOT NULL DEFAULT 'VERIFIED',
      verified_at INTEGER,
      job_id TEXT,
      created_at INTEGER NOT NULL
    )`),
    db.prepare(`CREATE INDEX IF NOT EXISTS idx_videos_sha256 ON videos(sha256)`),
    db.prepare(`CREATE INDEX IF NOT EXISTS idx_videos_created ON videos(created_at DESC)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS chunks (
      video_id TEXT NOT NULL,
      chunk_index INTEGER NOT NULL,
      bot_file_id TEXT NOT NULL,
      msg_id INTEGER,
      byte_start INTEGER NOT NULL,
      byte_end INTEGER NOT NULL,
      chunk_size INTEGER NOT NULL,
      PRIMARY KEY (video_id, chunk_index)
    )`),
    db.prepare(`CREATE TABLE IF NOT EXISTS api_keys (
      id TEXT PRIMARY KEY,
      label TEXT NOT NULL,
      key_hash TEXT NOT NULL UNIQUE,
      key_prefix TEXT NOT NULL,
      scopes TEXT NOT NULL DEFAULT 'upload,read',
      active INTEGER NOT NULL DEFAULT 1,
      last_used_at INTEGER,
      created_at INTEGER NOT NULL
    )`),
    db.prepare(`CREATE TABLE IF NOT EXISTS upload_locks (
      lock_key TEXT PRIMARY KEY,
      title TEXT,
      actor TEXT,
      owner_id TEXT,
      job_id TEXT,
      heartbeat_at INTEGER,
      expires_at INTEGER NOT NULL,
      created_at INTEGER NOT NULL
    )`),
    db.prepare(`CREATE TABLE IF NOT EXISTS backup_jobs (
      job_id TEXT PRIMARY KEY,
      parent_job_id TEXT,
      backup_id TEXT NOT NULL,
      ext_key TEXT,
      idempotency_key TEXT UNIQUE,
      title TEXT NOT NULL,
      mode TEXT NOT NULL DEFAULT 'dual',
      source_type TEXT,
      state TEXT NOT NULL DEFAULT 'QUEUED',
      file_size INTEGER NOT NULL DEFAULT 0,
      expected_chunks INTEGER NOT NULL DEFAULT 0,
      duration INTEGER NOT NULL DEFAULT 0,
      width INTEGER NOT NULL DEFAULT 0,
      height INTEGER NOT NULL DEFAULT 0,
      sha256 TEXT,
      full_msg_id INTEGER,
      full_channel_id TEXT,
      source_tag TEXT,
      verification_json TEXT,
      failure_stage TEXT,
      failure_category TEXT,
      failure_detail TEXT,
      retry_count INTEGER NOT NULL DEFAULT 0,
      run_id TEXT,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL,
      verified_at INTEGER
    )`),
    db.prepare(`CREATE INDEX IF NOT EXISTS idx_backup_jobs_ext_key ON backup_jobs(ext_key, updated_at DESC)`),
    db.prepare(`CREATE INDEX IF NOT EXISTS idx_backup_jobs_state ON backup_jobs(state, updated_at DESC)`),
    db.prepare(`CREATE INDEX IF NOT EXISTS idx_backup_jobs_backup_id ON backup_jobs(backup_id)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS backup_chunk_checkpoints (
      job_id TEXT NOT NULL,
      backup_id TEXT NOT NULL,
      chunk_index INTEGER NOT NULL,
      byte_start INTEGER NOT NULL,
      byte_end INTEGER NOT NULL,
      expected_size INTEGER NOT NULL,
      chunk_sha256 TEXT,
      bot_file_id TEXT,
      msg_id INTEGER,
      status TEXT NOT NULL DEFAULT 'PENDING',
      updated_at INTEGER NOT NULL,
      PRIMARY KEY (job_id, chunk_index)
    )`),
    db.prepare(`CREATE INDEX IF NOT EXISTS idx_chunk_ckpt_backup ON backup_chunk_checkpoints(backup_id, chunk_index)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS sage_settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL,
      updated_at INTEGER NOT NULL
    )`),
  ]);

  const migrations = [
    `ALTER TABLE videos ADD COLUMN ext_key TEXT`,
    `ALTER TABLE videos ADD COLUMN status TEXT NOT NULL DEFAULT 'VERIFIED'`,
    `ALTER TABLE videos ADD COLUMN verified_at INTEGER`,
    `ALTER TABLE videos ADD COLUMN job_id TEXT`,
    `ALTER TABLE upload_locks ADD COLUMN owner_id TEXT`,
    `ALTER TABLE upload_locks ADD COLUMN job_id TEXT`,
    `ALTER TABLE upload_locks ADD COLUMN heartbeat_at INTEGER`,
    `CREATE INDEX IF NOT EXISTS idx_videos_ext_key ON videos(ext_key)`,
    `CREATE INDEX IF NOT EXISTS idx_videos_ext_status ON videos(ext_key, status, created_at DESC)`,
    `ALTER TABLE backup_jobs ADD COLUMN parent_job_id TEXT`,
    `CREATE INDEX IF NOT EXISTS idx_backup_jobs_parent_job_id ON backup_jobs(parent_job_id)`,
  ];
  for (const sql of migrations) {
    try {
      await db.prepare(sql).run();
    } catch (_) {}
  }

  schemaReady = true;
}

export function timingSafeEqual(a, b) {
  const aa = String(a ?? "");
  const bb = String(b ?? "");
  if (!aa || aa.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < aa.length; i++) {
    diff |= aa.charCodeAt(i) ^ bb.charCodeAt(i);
  }
  return diff === 0;
}

export function getCookie(request, name) {
  const raw = request.headers.get("Cookie") || "";
  for (const part of raw.split(";")) {
    const idx = part.indexOf("=");
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k === name) {
      try { return decodeURIComponent(v); } catch (_) { return v; }
    }
  }
  return "";
}

function extractRequestKey(request) {
  const xKey = (request.headers.get("X-Sage-Key") || "").trim();
  if (xKey) return xKey;
  const auth = (request.headers.get("Authorization") || "").trim();
  if (/^Bearer\s+/i.test(auth)) return auth.replace(/^Bearer\s+/i, "").trim();
  return "";
}

export function isAdminAuthorized(request, env) {
  const expected = (env.SAGE_ADMIN_KEY || "").trim();
  if (!expected) return false;
  const hdr = extractRequestKey(request);
  if (hdr && timingSafeEqual(hdr, expected)) return true;
  const cookieKey = getCookie(request, "sage_admin_key");
  if (cookieKey && timingSafeEqual(cookieKey, expected)) return true;
  return false;
}

export async function verifyAuth(request, env, waitUntil = null) {
  if (isAdminAuthorized(request, env)) {
    return { ok: true, isAdmin: true, actor: "admin", scopes: ["admin", "upload", "read"] };
  }

  const presented = extractRequestKey(request);
  if (!presented || !presented.startsWith("sgk_") || !env.DB) {
    return { ok: false, isAdmin: false, actor: "", scopes: [] };
  }

  try {
    await ensureSchema(env.DB);
    const keyHash = await sha256Hex(presented);
    const row = await env.DB.prepare(
      `SELECT id, label, scopes, active FROM api_keys WHERE key_hash = ? AND active = 1 LIMIT 1`
    ).bind(keyHash).first();
    if (!row) return { ok: false, isAdmin: false, actor: "", scopes: [] };

    const touchJob = env.DB.prepare(`UPDATE api_keys SET last_used_at = ? WHERE id = ?`)
      .bind(Date.now(), row.id).run().catch(() => {});
    if (typeof waitUntil === "function") waitUntil(touchJob);

    return {
      ok: true,
      isAdmin: false,
      actor: `key:${row.label}`,
      keyId: row.id,
      scopes: String(row.scopes || "upload,read").split(",").map((s) => s.trim()).filter(Boolean),
    };
  } catch (_) {
    return { ok: false, isAdmin: false, actor: "", scopes: [] };
  }
}

export function buildExtKey(batchId, videoId, explicitExtKey = "") {
  const exp = String(explicitExtKey || "").trim();
  if (exp) return exp.slice(0, 160);
  const b = String(batchId || "").trim();
  const v = String(videoId || "").trim();
  if (b && v) return `${b}:${v}`.slice(0, 160);
  if (v) return v.slice(0, 160);
  return "";
}

export function metaCacheRequest(videoId, origin = "https://sage1x.pages.dev") {
  const base = String(origin || "https://sage1x.pages.dev").replace(/\/+$/, "");
  return new Request(`${base}/__sage_meta_v5/${encodeURIComponent(String(videoId || ""))}`);
}
