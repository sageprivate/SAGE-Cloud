export const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS, HEAD",
  "Access-Control-Allow-Headers": "Content-Type, X-Sage-Key, Range",
  "Access-Control-Expose-Headers": "Content-Length, Content-Range, Accept-Ranges, Content-Disposition",
};

export function jsonRes(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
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
      created_at INTEGER NOT NULL
    )`),
    db.prepare(`CREATE INDEX IF NOT EXISTS idx_videos_sha256 ON videos(sha256)`),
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
  ]);
  schemaReady = true;
}

function timingSafeEqual(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export function getCookie(request, name) {
  const raw = request.headers.get("Cookie") || "";
  for (const part of raw.split(";")) {
    const [k, ...rest] = part.trim().split("=");
    if (k === name) return decodeURIComponent(rest.join("="));
  }
  return "";
}

export function isAuthorized(request, env) {
  const expected = (env.SAGE_ADMIN_KEY || "").trim();
  if (!expected) return false;
  const headerKey = (request.headers.get("X-Sage-Key") || "").trim();
  if (headerKey && timingSafeEqual(headerKey, expected)) return true;
  const cookieKey = getCookie(request, "sage_admin_key");
  if (cookieKey && timingSafeEqual(cookieKey, expected)) return true;
  return false;
}
