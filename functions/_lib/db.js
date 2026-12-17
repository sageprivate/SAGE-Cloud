export const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS, HEAD",
  "Access-Control-Allow-Headers": "Content-Type, X-Sage-Key, Authorization, Range",
  "Access-Control-Expose-Headers": "Content-Length, Content-Range, Accept-Ranges, Content-Disposition",
};

export const VIDEO_META_CACHE_PREFIX = "https://sage-cache.internal/video-meta-v1/";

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

export async function purgeVideoMetaCache(videoId) {
  try {
    if (typeof caches === "undefined" || !caches.default || !videoId) return;
    const key = new Request(`${VIDEO_META_CACHE_PREFIX}${encodeURIComponent(String(videoId))}`);
    await caches.default.delete(key);
  } catch (_) {}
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
      expires_at INTEGER NOT NULL,
      created_at INTEGER NOT NULL
    )`),
  ]);

  // Safe migration for pre-v3 D1 databases without throwing an ALTER error on every cold start
  try {
    const cols = await db.prepare(`PRAGMA table_info(videos)`).all();
    const hasExtKey = (cols?.results || []).some((c) => c.name === "ext_key");
    if (!hasExtKey) {
      await db.prepare(`ALTER TABLE videos ADD COLUMN ext_key TEXT`).run();
    }
  } catch (_) {}
  try {
    await db.prepare(`CREATE INDEX IF NOT EXISTS idx_videos_ext_key ON videos(ext_key)`).run();
  } catch (_) {}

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

export function hasScope(auth, requiredScope) {
  if (!auth || !auth.ok) return false;
  if (auth.isAdmin) return true;
  const scopes = Array.isArray(auth.scopes) ? auth.scopes : [];
  return scopes.includes("admin") || scopes.includes(requiredScope);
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
