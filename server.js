"use strict";

const http = require("node:http");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { DatabaseSync } = require("node:sqlite");

const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || "0.0.0.0";
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "data");
const PUBLIC_DIR = path.join(__dirname, "public");
const SESSION_COOKIE = "skillswap_sid";
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;

const CATS = {
  "Programming": "T",
  "Web Development": "T",
  "Designing": "N",
  "Communication": "N",
  "Photography": "N",
  "Video Editing": "N"
};
const YEARS = ["First year", "Second year", "Third year", "Final year"];
const LEVELS = ["Beginner", "Intermediate", "Advanced"];
const MODES = ["Online", "Offline"];

fs.mkdirSync(DATA_DIR, { recursive: true });
const db = new DatabaseSync(path.join(DATA_DIR, "skillswap.db"));

db.exec(`
  PRAGMA foreign_keys = ON;
  PRAGMA journal_mode = WAL;

  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    year TEXT NOT NULL DEFAULT '',
    interests TEXT NOT NULL DEFAULT '',
    is_admin INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS skills (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK(kind IN ('teach', 'learn')),
    name TEXT NOT NULL,
    cat TEXT NOT NULL,
    level TEXT NOT NULL,
    mode TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS requests (
    id TEXT PRIMARY KEY,
    from_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    to_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    skill_name TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('pending', 'accepted', 'rejected')),
    date TEXT NOT NULL,
    created_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
  );
`);

const uid = () => Date.now().toString(36) + crypto.randomBytes(4).toString("hex");
const formatDay = () => new Date().toLocaleDateString("en-GB", { day: "2-digit", month: "short", year: "numeric" });

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${derived}`;
}

function verifyPassword(password, stored) {
  const [salt, expectedHex] = String(stored).split(":");
  if (!salt || !expectedHex) return false;
  const actual = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(expectedHex, "hex");
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

function seedAdmin() {
  const existing = db.prepare("SELECT id FROM users WHERE is_admin = 1 LIMIT 1").get();
  if (!existing) {
    db.prepare(
      "INSERT INTO users (id, name, email, password_hash, year, interests, is_admin, created_at) VALUES (?, ?, ?, ?, '', '', 1, ?)"
    ).run("admin", "Administrator", "admin@rvu.edu", hashPassword("admin123"), Date.now());
  }
}
seedAdmin();

function parseCookies(req) {
  const out = {};
  const header = req.headers.cookie;
  if (!header) return out;
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    out[key] = decodeURIComponent(val);
  }
  return out;
}

function isHttpsRequest(req) {
  const proto = String(req.headers["x-forwarded-proto"] || "").split(",")[0].trim().toLowerCase();
  return proto === "https" || Boolean(req.socket && req.socket.encrypted);
}

function setSessionCookie(req, res, token) {
  const maxAge = Math.floor(SESSION_TTL_MS / 1000);
  const secure = isHttpsRequest(req) ? "; Secure" : "";
  res.setHeader("Set-Cookie", `${SESSION_COOKIE}=${encodeURIComponent(token)}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${maxAge}${secure}`);
}

function clearSessionCookie(req, res) {
  const secure = isHttpsRequest(req) ? "; Secure" : "";
  res.setHeader("Set-Cookie", `${SESSION_COOKIE}=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0${secure}`);
}

function createSession(req, res, userId) {
  const token = crypto.randomBytes(32).toString("hex");
  db.prepare("INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)").run(
    token,
    userId,
    Date.now() + SESSION_TTL_MS
  );
  setSessionCookie(req, res, token);
}

function getAuthUser(req) {
  const token = parseCookies(req)[SESSION_COOKIE];
  if (!token) return null;
  const row = db
    .prepare(
      `SELECT u.id, u.name, u.email, u.year, u.interests, u.is_admin, s.expires_at
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token = ?`
    )
    .get(token);
  if (!row) return null;
  if (row.expires_at < Date.now()) {
    db.prepare("DELETE FROM sessions WHERE token = ?").run(token);
    return null;
  }
  return { ...row, token };
}

function getUserSkills(userId) {
  const rows = db.prepare("SELECT id, kind, name, cat, level, mode FROM skills WHERE user_id = ? ORDER BY rowid ASC").all(userId);
  return {
    teach: rows.filter(r => r.kind === "teach").map(({ id, name, cat, level, mode }) => ({ id, name, cat, level, mode })),
    learn: rows.filter(r => r.kind === "learn").map(({ id, name, cat, level, mode }) => ({ id, name, cat, level, mode }))
  };
}

function toPublicUser(row) {
  const { teach, learn } = getUserSkills(row.id);
  return {
    id: row.id,
    name: row.name,
    email: row.email,
    year: row.year,
    interests: row.interests,
    admin: Boolean(row.is_admin),
    teach,
    learn
  };
}

function scoreSkill(l, t) {
  return (
    (l.name.toLowerCase() === t.name.toLowerCase() ? 40 : 0) +
    (l.cat === t.cat ? 25 : 0) +
    (l.level === t.level ? 15 : 0) +
    (l.mode === t.mode ? 20 : 0)
  );
}

function getDiscoverRows(userId) {
  const myLearn = userId
    ? db.prepare("SELECT name, cat, level, mode FROM skills WHERE user_id = ? AND kind = 'learn'").all(userId)
    : [];
  const teachRows = userId
    ? db
        .prepare(
          `SELECT s.id, s.name, s.cat, s.level, s.mode, u.id AS mentor_id, u.name AS mentor_name, u.year AS mentor_year
           FROM skills s
           JOIN users u ON u.id = s.user_id
           WHERE s.kind = 'teach' AND u.is_admin = 0 AND u.id != ?`
        )
        .all(userId)
    : db
        .prepare(
          `SELECT s.id, s.name, s.cat, s.level, s.mode, u.id AS mentor_id, u.name AS mentor_name, u.year AS mentor_year
           FROM skills s
           JOIN users u ON u.id = s.user_id
           WHERE s.kind = 'teach' AND u.is_admin = 0`
        )
        .all();

  const reqRows = userId
    ? db.prepare("SELECT to_user_id, skill_name, status FROM requests WHERE from_user_id = ?").all(userId)
    : [];
  const reqMap = new Map(reqRows.map(r => [`${r.to_user_id}::${r.skill_name.toLowerCase()}`, r.status]));

  return teachRows
    .map(r => {
      const t = { id: r.id, name: r.name, cat: r.cat, level: r.level, mode: r.mode };
      const bestScore = myLearn.length ? Math.max(...myLearn.map(l => scoreSkill(l, t))) : 0;
      const requestStatus = reqMap.get(`${r.mentor_id}::${r.name.toLowerCase()}`) || null;
      return {
        m: { id: r.mentor_id, name: r.mentor_name, year: r.mentor_year },
        t,
        s: bestScore,
        requestStatus
      };
    })
    .sort((a, b) => b.s - a.s);
}

function sendJson(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
    "Cache-Control": "no-store"
  });
  res.end(body);
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on("data", chunk => {
      total += chunk.length;
      if (total > 1024 * 1024) {
        reject(Object.assign(new Error("Payload too large"), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (chunks.length === 0) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch {
        reject(Object.assign(new Error("Invalid JSON body"), { status: 400 }));
      }
    });
    req.on("error", reject);
  });
}

function requireUser(req, res) {
  const user = getAuthUser(req);
  if (!user) {
    sendJson(res, 401, { error: "Please log in first" });
    return null;
  }
  return user;
}

function requireAdmin(req, res) {
  const user = requireUser(req, res);
  if (!user) return null;
  if (!user.is_admin) {
    sendJson(res, 403, { error: "Admin access required" });
    return null;
  }
  return user;
}

async function handleApi(req, res, pathname) {
  const method = req.method;

  if (method === "GET" && pathname === "/api/health") {
    return sendJson(res, 200, { ok: true });
  }

  if (method === "GET" && pathname === "/api/me") {
    const user = getAuthUser(req);
    return sendJson(res, 200, { user: user ? toPublicUser(user) : null });
  }

  if (method === "POST" && pathname === "/api/auth/register") {
    const body = await readJson(req);
    const name = String(body.name || "").trim();
    const email = String(body.email || "").trim().toLowerCase();
    const year = YEARS.includes(body.year) ? body.year : YEARS[0];
    const password = String(body.password || "");

    if (!/^[A-Za-z ]{3,}$/.test(name)) {
      return sendJson(res, 400, { error: "Full name must be letters and spaces only, at least 3 characters" });
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return sendJson(res, 400, { error: "Enter a valid email" });
    }
    if (password.length < 6) {
      return sendJson(res, 400, { error: "Password must be at least 6 characters" });
    }

    const exists = db.prepare("SELECT id FROM users WHERE email = ?").get(email);
    if (exists) {
      return sendJson(res, 409, { error: "That email is already registered" });
    }

    const id = uid();
    db.prepare(
      "INSERT INTO users (id, name, email, password_hash, year, interests, is_admin, created_at) VALUES (?, ?, ?, ?, ?, '', 0, ?)"
    ).run(id, name, email, hashPassword(password), year, Date.now());

    createSession(req, res, id);
    const created = db.prepare("SELECT id, name, email, year, interests, is_admin FROM users WHERE id = ?").get(id);
    return sendJson(res, 201, { user: toPublicUser(created) });
  }

  if (method === "POST" && pathname === "/api/auth/login") {
    const body = await readJson(req);
    const email = String(body.email || "").trim().toLowerCase();
    const password = String(body.password || "");

    const row = db
      .prepare("SELECT id, name, email, password_hash, year, interests, is_admin FROM users WHERE email = ?")
      .get(email);
    if (!row || !verifyPassword(password, row.password_hash)) {
      return sendJson(res, 401, { error: "Email or password is incorrect" });
    }

    createSession(req, res, row.id);
    return sendJson(res, 200, { user: toPublicUser(row) });
  }

  if (method === "POST" && pathname === "/api/auth/logout") {
    const token = parseCookies(req)[SESSION_COOKIE];
    if (token) db.prepare("DELETE FROM sessions WHERE token = ?").run(token);
    clearSessionCookie(req, res);
    return sendJson(res, 200, { ok: true });
  }

  if (method === "PUT" && pathname === "/api/profile") {
    const user = requireUser(req, res);
    if (!user) return;
    const body = await readJson(req);
    const name = String(body.name || "").trim();
    const year = YEARS.includes(body.year) ? body.year : user.year;
    const interests = String(body.interests || "").trim().slice(0, 500);

    if (!/^[A-Za-z ]{3,}$/.test(name)) {
      return sendJson(res, 400, { error: "Full name must be letters and spaces only, at least 3 characters" });
    }

    db.prepare("UPDATE users SET name = ?, year = ?, interests = ? WHERE id = ?").run(name, year, interests, user.id);
    const updated = db.prepare("SELECT id, name, email, year, interests, is_admin FROM users WHERE id = ?").get(user.id);
    return sendJson(res, 200, { user: toPublicUser(updated) });
  }

  if (method === "POST" && pathname === "/api/skills") {
    const user = requireUser(req, res);
    if (!user) return;
    const body = await readJson(req);
    const kind = body.kind === "learn" ? "learn" : "teach";
    const name = String(body.name || "").trim();
    const cat = String(body.cat || "");
    const level = LEVELS.includes(body.level) ? body.level : LEVELS[0];
    const mode = MODES.includes(body.mode) ? body.mode : MODES[0];

    if (name.length < 2) return sendJson(res, 400, { error: "Enter the skill name" });
    if (!CATS[cat]) return sendJson(res, 400, { error: "Please select a category" });

    const existing = db
      .prepare("SELECT id FROM skills WHERE user_id = ? AND kind = ? AND LOWER(name) = LOWER(?)")
      .get(user.id, kind, name);
    if (existing) return sendJson(res, 409, { error: "You already listed that skill" });

    db.prepare("INSERT INTO skills (id, user_id, kind, name, cat, level, mode) VALUES (?, ?, ?, ?, ?, ?, ?)").run(
      uid(),
      user.id,
      kind,
      name,
      cat,
      level,
      mode
    );
    const updated = db.prepare("SELECT id, name, email, year, interests, is_admin FROM users WHERE id = ?").get(user.id);
    return sendJson(res, 201, { user: toPublicUser(updated) });
  }

  if (method === "DELETE" && pathname.startsWith("/api/skills/")) {
    const user = requireUser(req, res);
    if (!user) return;
    const skillId = decodeURIComponent(pathname.slice("/api/skills/".length));
    const result = db.prepare("DELETE FROM skills WHERE id = ? AND user_id = ?").run(skillId, user.id);
    if (result.changes === 0) return sendJson(res, 404, { error: "Skill not found" });
    const updated = db.prepare("SELECT id, name, email, year, interests, is_admin FROM users WHERE id = ?").get(user.id);
    return sendJson(res, 200, { user: toPublicUser(updated) });
  }

  if (method === "GET" && pathname === "/api/discover") {
    const user = getAuthUser(req);
    return sendJson(res, 200, { items: getDiscoverRows(user ? user.id : null) });
  }

  if (method === "GET" && pathname === "/api/dashboard") {
    const user = requireUser(req, res);
    if (!user) return;
    const skills = getUserSkills(user.id);
    const reqRows = db
      .prepare(
        `SELECT r.id, r.from_user_id, r.to_user_id, r.skill_name, r.status, r.date, r.created_at,
                uf.name AS from_name, ut.name AS to_name
         FROM requests r
         LEFT JOIN users uf ON uf.id = r.from_user_id
         LEFT JOIN users ut ON ut.id = r.to_user_id
         WHERE r.from_user_id = ? OR r.to_user_id = ?
         ORDER BY r.created_at DESC`
      )
      .all(user.id, user.id);

    const sentCount = reqRows.filter(r => r.from_user_id === user.id).length;
    const pendingReceived = reqRows.filter(r => r.to_user_id === user.id && r.status === "pending").length;
    const matches = getDiscoverRows(user.id).filter(x => x.s >= 40);

    return sendJson(res, 200, {
      stats: {
        skillsListed: skills.teach.length,
        pendingRequests: pendingReceived,
        requestsSent: sentCount,
        suggestedMatches: matches.length
      },
      recentRequests: reqRows.slice(0, 5).map(r => ({
        id: r.id,
        from: r.from_user_id,
        to: r.to_user_id,
        fromName: r.from_name || "(removed)",
        toName: r.to_name || "(removed)",
        skill: r.skill_name,
        status: r.status,
        date: r.date
      })),
      suggestions: matches.slice(0, 3)
    });
  }

  if (method === "GET" && pathname === "/api/requests") {
    const user = requireUser(req, res);
    if (!user) return;
    const rows = db
      .prepare(
        `SELECT r.id, r.from_user_id, r.to_user_id, r.skill_name, r.status, r.date,
                uf.name AS from_name, ut.name AS to_name
         FROM requests r
         LEFT JOIN users uf ON uf.id = r.from_user_id
         LEFT JOIN users ut ON ut.id = r.to_user_id
         WHERE r.from_user_id = ? OR r.to_user_id = ?
         ORDER BY r.created_at DESC`
      )
      .all(user.id, user.id);

    const format = r => ({
      id: r.id,
      from: r.from_user_id,
      to: r.to_user_id,
      fromName: r.from_name || "(removed)",
      toName: r.to_name || "(removed)",
      skill: r.skill_name,
      status: r.status,
      date: r.date
    });

    return sendJson(res, 200, {
      received: rows.filter(r => r.to_user_id === user.id).map(format),
      sent: rows.filter(r => r.from_user_id === user.id).map(format)
    });
  }

  if (method === "POST" && pathname === "/api/requests") {
    const user = requireUser(req, res);
    if (!user) return;
    const body = await readJson(req);
    const toUserId = String(body.toUserId || "");
    const skillName = String(body.skillName || "").trim();

    if (!toUserId || toUserId === user.id || !skillName) {
      return sendJson(res, 400, { error: "Invalid request" });
    }

    const mentor = db.prepare("SELECT id, name FROM users WHERE id = ? AND is_admin = 0").get(toUserId);
    if (!mentor) return sendJson(res, 404, { error: "Mentor not found" });

    const teaches = db
      .prepare("SELECT id, name FROM skills WHERE user_id = ? AND kind = 'teach' AND LOWER(name) = LOWER(?)")
      .get(toUserId, skillName);
    if (!teaches) return sendJson(res, 400, { error: "Mentor does not teach that skill" });

    const duplicate = db
      .prepare("SELECT id FROM requests WHERE from_user_id = ? AND to_user_id = ? AND LOWER(skill_name) = LOWER(?)")
      .get(user.id, toUserId, teaches.name);
    if (duplicate) return sendJson(res, 409, { error: "Request already sent" });

    db.prepare(
      "INSERT INTO requests (id, from_user_id, to_user_id, skill_name, status, date, created_at) VALUES (?, ?, ?, ?, 'pending', ?, ?)"
    ).run(uid(), user.id, toUserId, teaches.name, formatDay(), Date.now());

    return sendJson(res, 201, { ok: true, mentorName: mentor.name });
  }

  if (method === "PATCH" && pathname.startsWith("/api/requests/")) {
    const user = requireUser(req, res);
    if (!user) return;
    const reqId = decodeURIComponent(pathname.slice("/api/requests/".length));
    const body = await readJson(req);
    const status = body.status === "accepted" || body.status === "rejected" ? body.status : null;
    if (!status) return sendJson(res, 400, { error: "Invalid status" });

    const existing = db.prepare("SELECT id, to_user_id, status FROM requests WHERE id = ?").get(reqId);
    if (!existing || existing.to_user_id !== user.id) {
      return sendJson(res, 404, { error: "Request not found" });
    }
    if (existing.status !== "pending") {
      return sendJson(res, 409, { error: "Request already updated" });
    }

    db.prepare("UPDATE requests SET status = ? WHERE id = ?").run(status, reqId);
    return sendJson(res, 200, { ok: true, status });
  }

  if (method === "GET" && pathname === "/api/admin/overview") {
    if (!requireAdmin(req, res)) return;
    const students = db
      .prepare(
        `SELECT u.id, u.name, u.email, u.year,
                SUM(CASE WHEN s.kind = 'teach' THEN 1 ELSE 0 END) AS teach_count,
                SUM(CASE WHEN s.kind = 'learn' THEN 1 ELSE 0 END) AS learn_count
         FROM users u
         LEFT JOIN skills s ON s.user_id = u.id
         WHERE u.is_admin = 0
         GROUP BY u.id
         ORDER BY u.created_at ASC`
      )
      .all();

    const requests = db
      .prepare(
        `SELECT r.id, r.skill_name, r.status, r.date, uf.name AS from_name, ut.name AS to_name
         FROM requests r
         LEFT JOIN users uf ON uf.id = r.from_user_id
         LEFT JOIN users ut ON ut.id = r.to_user_id
         ORDER BY r.created_at DESC`
      )
      .all();

    return sendJson(res, 200, {
      stats: {
        students: students.length,
        totalSkills: students.reduce((sum, s) => sum + Number(s.teach_count || 0), 0),
        totalRequests: requests.length,
        pendingRequests: requests.filter(r => r.status === "pending").length
      },
      students: students.map(s => ({
        id: s.id,
        name: s.name,
        email: s.email,
        year: s.year,
        teachCount: Number(s.teach_count || 0),
        learnCount: Number(s.learn_count || 0)
      })),
      requests: requests.map(r => ({
        id: r.id,
        date: r.date,
        skill: r.skill_name,
        fromName: r.from_name || "(removed)",
        toName: r.to_name || "(removed)",
        status: r.status
      }))
    });
  }

  if (method === "POST" && pathname === "/api/admin/demo") {
    if (!requireAdmin(req, res)) return;
    const demoUsers = [
      ["demo0", "Aarav Nair", "demo1@rvu.edu", YEARS[1], "Python", "Programming", "Beginner", "Online", "Photography", "Photography", "Beginner", "Offline"],
      ["demo1", "Meera Iyer", "demo2@rvu.edu", YEARS[2], "Photography", "Photography", "Intermediate", "Offline", "Python", "Programming", "Beginner", "Online"],
      ["demo2", "Karthik Rao", "demo3@rvu.edu", YEARS[3], "Web Development", "Web Development", "Intermediate", "Online", "Designing", "Designing", "Beginner", "Online"]
    ];
    const demoPwHash = hashPassword("demo123");
    const insertUser = db.prepare(
      "INSERT OR IGNORE INTO users (id, name, email, password_hash, year, interests, is_admin, created_at) VALUES (?, ?, ?, ?, ?, '', 0, ?)"
    );
    const insertSkill = db.prepare(
      "INSERT INTO skills (id, user_id, kind, name, cat, level, mode) VALUES (?, ?, ?, ?, ?, ?, ?)"
    );

    for (const [id, name, email, year, ts, tc, tl, tm, ls, lc, ll, lm] of demoUsers) {
      const existing = db.prepare("SELECT id FROM users WHERE id = ? OR email = ?").get(id, email);
      if (existing) continue;
      insertUser.run(id, name, email, demoPwHash, year, Date.now());
      insertSkill.run(uid(), id, "teach", ts, tc, tl, tm);
      insertSkill.run(uid(), id, "learn", ls, lc, ll, lm);
    }
    return sendJson(res, 200, { ok: true });
  }

  if (method === "POST" && pathname === "/api/admin/wipe") {
    if (!requireAdmin(req, res)) return;
    db.exec("DELETE FROM requests; DELETE FROM skills; DELETE FROM users WHERE is_admin = 0;");
    return sendJson(res, 200, { ok: true });
  }

  return sendJson(res, 404, { error: "API route not found" });
}

function serveStatic(res, pathname) {
  const safePath = pathname === "/" ? "/index.html" : pathname;
  const resolved = path.normalize(path.join(PUBLIC_DIR, safePath));
  if (!resolved.startsWith(PUBLIC_DIR)) {
    res.writeHead(403);
    res.end("Forbidden");
    return;
  }

  let filePath = resolved;
  if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
    filePath = path.join(PUBLIC_DIR, "index.html");
  }

  const ext = path.extname(filePath).toLowerCase();
  const mime = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png"
  }[ext] || "application/octet-stream";

  res.writeHead(200, { "Content-Type": mime });
  fs.createReadStream(filePath).pipe(res);
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, `http://${req.headers.host || "localhost"}`);
    if (url.pathname.startsWith("/api/")) {
      await handleApi(req, res, url.pathname);
    } else {
      serveStatic(res, url.pathname);
    }
  } catch (err) {
    const status = err && err.status ? err.status : 500;
    sendJson(res, status, { error: status === 500 ? "Internal server error" : err.message });
  }
});

server.listen(PORT, HOST, () => {
  console.log(`SkillSwap server running on http://${HOST}:${PORT}`);
});
