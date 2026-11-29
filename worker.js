const COOKIE = "fasli_session";
const ADMIN_COOKIE = "fasli_admin";

async function sha256(value) {
  const data = new TextEncoder().encode(value);
  const hash = await crypto.subtle.digest("SHA-256", data);
  return [...new Uint8Array(hash)].map(x => x.toString(16).padStart(2, "0")).join("");
}
function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }
  });
}
function cookieValue(request, name) {
  const raw = request.headers.get("Cookie") || "";
  const item = raw.split(";").map(x => x.trim()).find(x => x.startsWith(name + "="));
  return item ? decodeURIComponent(item.slice(name.length + 1)) : "";
}
function setCookie(name, value, maxAge = 60 * 60 * 24 * 7) {
  return `${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
}
function clearCookie(name) {
  return `${name}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`;
}
async function getSession(request, env, role = "student") {
  const token = cookieValue(request, role === "admin" ? ADMIN_COOKIE : COOKIE);
  if (!token) return null;
  const tokenHash = await sha256(token);
  const row = await env.DB.prepare(
    "SELECT token_hash, role, last_seen FROM sessions WHERE token_hash = ? AND ended_at IS NULL"
  ).bind(tokenHash).first();
  if (!row || row.role !== role) return null;
  return { tokenHash, row };
}
async function createSession(env, role) {
  const token = crypto.randomUUID() + crypto.randomUUID();
  const tokenHash = await sha256(token);
  const now = new Date().toISOString();
  await env.DB.prepare(
    "INSERT INTO sessions (token_hash, role, created_at, last_seen) VALUES (?, ?, ?, ?)"
  ).bind(tokenHash, role, now, now).run();
  return token;
}
async function requireStudent(request, env) {
  const session = await getSession(request, env, "student");
  if (!session) return null;
  await env.DB.prepare("UPDATE sessions SET last_seen = ? WHERE token_hash = ?")
    .bind(new Date().toISOString(), session.tokenHash).run();
  return session;
}
async function api(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;
  if (request.method === "POST" && path === "/api/login") {
    const body = await request.json().catch(() => ({}));
    const username = String(body.username || "");
    const password = String(body.password || "");
    if (username !== (env.CLASS_USERNAME || "admire") || password !== (env.CLASS_PASSWORD || "admire")) {
      return json({ error: "اسم المستخدم أو كلمة المرور غير صحيحة" }, 401);
    }
    const token = await createSession(env, "student");
    return new Response(JSON.stringify({ ok: true }), {
      headers: {
        "content-type": "application/json; charset=utf-8",
        "set-cookie": setCookie(COOKIE, token),
        "cache-control": "no-store"
      }
    });
  }
  if (request.method === "POST" && path === "/api/logout") {
    const token = cookieValue(request, COOKIE);
    if (token) {
      const hash = await sha256(token);
      await env.DB.prepare("UPDATE sessions SET ended_at = ?, last_seen = ? WHERE token_hash = ? AND ended_at IS NULL")
        .bind(new Date().toISOString(), new Date().toISOString(), hash).run();
    }
    return new Response(JSON.stringify({ ok: true }), {
      headers: { "content-type": "application/json", "set-cookie": clearCookie(COOKIE), "cache-control": "no-store" }
    });
  }
  if (request.method === "GET" && path === "/api/me") {
    const session = await requireStudent(request, env);
    return json({ authenticated: !!session });
  }
  if (path === "/api/ping" && request.method === "POST") {
    const session = await requireStudent(request, env);
    return session ? json({ ok: true }) : json({ error: "انتهت الجلسة" }, 401);
  }
  if (path === "/api/notes" && request.method === "GET") {
    const session = await requireStudent(request, env);
    if (!session) return json({ error: "سجّل الدخول أولاً" }, 401);
    const { results } = await env.DB.prepare("SELECT id, title, subject, body, created_at FROM notes ORDER BY id DESC LIMIT 100").all();
    return json({ items: results || [] });
  }
  if (path === "/api/notes" && request.method === "POST") {
    const session = await requireStudent(request, env);
    if (!session) return json({ error: "سجّل الدخول أولاً" }, 401);
    const b = await request.json().catch(() => ({}));
    const title = String(b.title || "").trim().slice(0, 120);
    const subject = String(b.subject || "").trim().slice(0, 60);
    const body = String(b.body || "").trim().slice(0, 5000);
    if (!title || !body) return json({ error: "اكتب عنوان الملخص ومحتواه" }, 400);
    await env.DB.prepare("INSERT INTO notes (title, subject, body, created_at) VALUES (?, ?, ?, ?)")
      .bind(title, subject, body, new Date().toISOString()).run();
    return json({ ok: true });
  }
  if (path === "/api/discussions" && request.method === "GET") {
    const session = await requireStudent(request, env);
    if (!session) return json({ error: "سجّل الدخول أولاً" }, 401);
    const { results } = await env.DB.prepare("SELECT id, message, created_at FROM discussions ORDER BY id DESC LIMIT 100").all();
    return json({ items: results || [] });
  }
  if (path === "/api/discussions" && request.method === "POST") {
    const session = await requireStudent(request, env);
    if (!session) return json({ error: "سجّل الدخول أولاً" }, 401);
    const b = await request.json().catch(() => ({}));
    const message = String(b.message || "").trim().slice(0, 2000);
    if (!message) return json({ error: "اكتب رسالتك أولاً" }, 400);
    await env.DB.prepare("INSERT INTO discussions (message, created_at) VALUES (?, ?)")
      .bind(message, new Date().toISOString()).run();
    return json({ ok: true });
  }
  if (path === "/api/admin/login" && request.method === "POST") {
    const b = await request.json().catch(() => ({}));
    if (!env.ADMIN_PASSWORD) return json({ error: "لم يتم إعداد كلمة مرور المشرف بعد" }, 503);
    if (String(b.password || "") !== env.ADMIN_PASSWORD) return json({ error: "كلمة مرور المشرف غير صحيحة" }, 401);
    const token = await createSession(env, "admin");
    return new Response(JSON.stringify({ ok: true }), {
      headers: { "content-type": "application/json", "set-cookie": setCookie(ADMIN_COOKIE, token), "cache-control": "no-store" }
    });
  }
  if (path === "/api/admin/stats" && request.method === "GET") {
    const admin = await getSession(request, env, "admin");
    if (!admin) return json({ error: "غير مصرح" }, 401);
    const now = Date.now();
    const cutoff = new Date(now - 2 * 60 * 1000).toISOString();
    const total = await env.DB.prepare("SELECT COUNT(*) AS n FROM sessions WHERE role='student'").first();
    const active = await env.DB.prepare("SELECT COUNT(*) AS n FROM sessions WHERE role='student' AND ended_at IS NULL AND last_seen >= ?").bind(cutoff).first();
    const loggedOut = await env.DB.prepare("SELECT COUNT(*) AS n FROM sessions WHERE role='student' AND ended_at IS NOT NULL").first();
    const notes = await env.DB.prepare("SELECT COUNT(*) AS n FROM notes").first();
    const discussions = await env.DB.prepare("SELECT COUNT(*) AS n FROM discussions").first();
    const recent = await env.DB.prepare("SELECT created_at, last_seen, ended_at FROM sessions WHERE role='student' ORDER BY created_at DESC LIMIT 20").all();
    return json({
      totalLogins: total?.n || 0,
      activeSessions: active?.n || 0,
      explicitLogouts: loggedOut?.n || 0,
      notes: notes?.n || 0,
      discussions: discussions?.n || 0,
      recent: recent?.results || [],
      note: "الجلسات التي تغلق المتصفح دون تسجيل خروج تُحسب غير نشطة بعد دقيقتين تقريباً، ولا يمكن معرفة الخروج الفعلي بدقة من المتصفح."
    });
  }
  if (path === "/api/admin/logout" && request.method === "POST") {
    const token = cookieValue(request, ADMIN_COOKIE);
    if (token) {
      const hash = await sha256(token);
      await env.DB.prepare("UPDATE sessions SET ended_at = ?, last_seen = ? WHERE token_hash = ? AND ended_at IS NULL")
        .bind(new Date().toISOString(), new Date().toISOString(), hash).run();
    }
    return new Response(JSON.stringify({ ok: true }), {
      headers: { "content-type": "application/json", "set-cookie": clearCookie(ADMIN_COOKIE), "cache-control": "no-store" }
    });
  }
  return null;
}
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/api/")) {
      try {
        const response = await api(request, env);
        return response || json({ error: "غير موجود" }, 404);
      } catch (e) {
        return json({ error: "حدث خطأ في الخادم" }, 500);
      }
    }
    return env.ASSETS.fetch(request);
  }
};
