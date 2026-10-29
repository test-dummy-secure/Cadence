// Node reads NODE_EXTRA_CA_CERTS once, before any application code runs —
// setting it via .env (which only takes effect after this file has already
// started) is too late for it to matter. This network sits behind a
// TLS-inspecting proxy (Zscaler) that Windows trusts but Node's own bundled
// CA list doesn't, which is what was causing every outbound call (ClickUp,
// Fireflies, Fathom) to fail with UNABLE_TO_GET_ISSUER_CERT_LOCALLY. If the
// exported trust bundle exists and isn't already active, transparently
// relaunch this same process with it set, so a plain `node server.js`
// keeps working with no env var for anyone to remember to set.
{
  const path = require("path");
  const fs = require("fs");
  if (!process.env.NODE_EXTRA_CA_CERTS) {
    const certBundle = path.join(__dirname, "windows-ca-bundle.pem");
    if (fs.existsSync(certBundle)) {
      const { spawn } = require("child_process");
      const child = spawn(process.execPath, process.argv.slice(1), {
        stdio: "inherit",
        env: { ...process.env, NODE_EXTRA_CA_CERTS: certBundle }
      });
      child.on("exit", code => process.exit(code === null ? 1 : code));
      ["SIGINT", "SIGTERM"].forEach(sig => process.on(sig, () => child.kill(sig)));
      return;
    }
  }
}

const path = require("path");
require("dotenv").config({ path: path.join(__dirname, ".env") });
const express = require("express");
const fs = require("fs");
const crypto = require("crypto");

const app = express();
// Behind a reverse proxy (Caddy or nginx on this same machine, as in DEPLOY_AWS.md) the real client
// address and protocol arrive in X-Forwarded-* headers. "loopback" trusts those headers only when the
// request really came from this machine, so a direct visitor can't forge them. Without this the sign-in
// lockout and the audit log would record the proxy's address for everyone, and the app wouldn't know the
// connection was HTTPS. TRUST_PROXY=<hop count | CIDR list | false> overrides the default.
{
  const tp = (process.env.TRUST_PROXY || "").trim();
  app.set("trust proxy", tp === "" ? "loopback" : tp === "false" ? false : /^\d+$/.test(tp) ? Number(tp) : tp);
}
app.disable("x-powered-by");
const PORT = process.env.PORT || 3000;
const DATA_DIR = path.join(__dirname, "data");
const DB_FILE = path.join(DATA_DIR, "db.json");

// Every console.log/console.error already scattered through this file
// (webhook warnings, ClickUp/Fathom/Fireflies errors, auto-sync cycle
// results, startup messages) also gets appended here, so what's happening
// in the background is checkable any time — not just while watching the
// terminal it was started from. Tail it in PowerShell with:
//   Get-Content data\cadence.log -Wait -Tail 20
const LOG_FILE = path.join(DATA_DIR, "cadence.log");
function appendLogLine(prefix, args) {
  try {
    if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
    // Error objects need special handling — JSON.stringify(new Error(...))
    // produces "{}" since message/stack aren't own-enumerable properties,
    // which was silently swallowing every real error detail written here
    // (console.error(e) for a raw Error) while the terminal's own output
    // (unaffected by this) showed it fine — exactly why this went unnoticed.
    const text = args.map(a => {
      if (a instanceof Error) return `${a.message}${a.stack ? "\n" + a.stack : ""}`;
      return typeof a === "string" ? a : JSON.stringify(a);
    }).join(" ");
    fs.appendFileSync(LOG_FILE, `[${new Date().toISOString()}]${prefix} ${text}\n`);
  } catch { /* logging must never crash the app */ }
}
const _origConsoleLog = console.log.bind(console);
const _origConsoleError = console.error.bind(console);
console.log = (...args) => { _origConsoleLog(...args); appendLogLine("", args); };
console.error = (...args) => { _origConsoleError(...args); appendLogLine(" ERROR:", args); };

// A fetch() network failure's real reason (DNS lookup failed, connection
// refused, certificate not trusted, timed out, ...) lives on err.cause, not
// err.message — which for every such failure is the same generic "fetch
// failed" string. Every place that logs a caught network error uses this
// instead, so an actual network/certificate problem is diagnosable from
// cadence.log instead of just repeating "fetch failed" with no clue why.
function describeError(e) {
  if (!e) return String(e);
  const cause = e.cause;
  if (!cause) return e.message || String(e);
  const causeDesc = cause.code || cause.message || String(cause);
  return `${e.message} (${causeDesc})`;
}

const SEED = {
  clients: [
    { id: "c1", name: "The Three Across", sector: "RPO", domain: "thethreeacross.com" },
    { id: "c2", name: "Kashti Finserv Pvt. Ltd.", sector: "Fintech", domain: "kashtifinserv.com" },
    { id: "c3", name: "Bajaj Capital Group", sector: "BFSI", domain: "bajajcapital.com" },
    { id: "c4", name: "pefrontoffice.com", sector: "Enterprise IT", domain: "pefrontoffice.com" }
  ],
  meetings: [
    { id: "m1", clientId: "c1", date: "2026-07-18", title: "July Posture Review" },
    { id: "m2", clientId: "c1", date: "2026-08-20", title: "August Posture Review" },
    { id: "m3", clientId: "c3", date: "2026-08-12", title: "IT Committee Sync — August" }
  ],
  actionItems: [
    { id: "a1", clientId: "c1", meetingId: "m1", title: "Onboard 4 unmanaged endpoints to CrowdStrike", tool: "CrowdStrike", owner: "IT Team", due: "2026-08-05", status: "done", source: "manual" },
    { id: "a2", clientId: "c1", meetingId: "m2", title: "Review 3 JumpCloud MFA exceptions flagged this cycle", tool: "JumpCloud", owner: "Sachin", due: "2026-09-10", status: "open", source: "ai" },
    { id: "a3", clientId: "c3", meetingId: "m3", title: "Close out Zscaler policy exception for finance VLAN", tool: "Zscaler", owner: "Network Team", due: "2026-08-22", status: "open", source: "manual" },
    { id: "a4", clientId: "c2", meetingId: null, title: "Confirm remediation owners for 2 open VAPT findings", tool: "General", owner: "", due: "2026-08-28", status: "pending_approval", source: "ai" }
  ]
};

// Every write to db.json goes through here. The JSON is written to a temp
// file in the same folder, flushed to disk, then renamed over the real file —
// a rename is atomic, so a crash, power cut or full disk mid-write leaves the
// previous good db.json untouched instead of a half-written, unparseable one.
// On Windows the rename can briefly fail with EPERM/EBUSY if antivirus or an
// indexer has the file open, so it retries a few times before giving up.
function sleepSync(ms) { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); }
function writeDbFile(db) {
  const json = JSON.stringify(db, null, 2);
  const tmp = DB_FILE + ".tmp";
  const fd = fs.openSync(tmp, "w");
  try { fs.writeSync(fd, json); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  let lastErr;
  for (let attempt = 0; attempt < 6; attempt++) {
    try { fs.renameSync(tmp, DB_FILE); return; }
    catch (e) {
      lastErr = e;
      if (!["EPERM", "EBUSY", "EACCES"].includes(e.code)) break;
      sleepSync(40 * (attempt + 1));
    }
  }
  try { fs.unlinkSync(tmp); } catch { /* best effort */ }
  throw lastErr;
}

function ensureDb() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(DB_FILE)) writeDbFile(SEED);
}

// Every date and time Cadence works with is IST (UTC+5:30), regardless of what
// zone the server's own clock is set to. Timestamps are stored as UTC ISO strings
// (unambiguous, and what the audit hash chain covers); these produce the IST date
// or time for anything shown to a person or compared with a due date. "today" is
// today's date in IST - not UTC, which would call 00:00-05:30 IST "yesterday".
const IST_TZ = "Asia/Kolkata";
const _istDateFmt = new Intl.DateTimeFormat("en-CA", { timeZone: IST_TZ, year: "numeric", month: "2-digit", day: "2-digit" });
const _istTimeFmt = new Intl.DateTimeFormat("en-GB", { timeZone: IST_TZ, hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
const _istValid = v => { const d = v instanceof Date ? v : new Date(v); return v && !isNaN(d) ? d : null; };
function istDate(v) { const d = _istValid(v); return d ? _istDateFmt.format(d) : ""; }                                          // 2026-10-27
function istDateTime(v) { const d = _istValid(v); return d ? `${_istDateFmt.format(d)} ${_istTimeFmt.format(d).slice(0, 5)}` : ""; } // 2026-10-27 15:56
function istDateTimeSec(v) { const d = _istValid(v); return d ? `${_istDateFmt.format(d)} ${_istTimeFmt.format(d)}` : ""; }        // 2026-10-27 15:56:01
const today = () => istDate(new Date());
function uid(prefix) { return prefix + crypto.randomBytes(5).toString("hex"); }

// A standalone, human-readable copy of a meeting's transcript and action
// items, written to disk the moment Fireflies sync first processes it —
// independent of both Fireflies (which could have the recording deleted
// later) and db.json itself (a plain .md file survives even a data-file
// rebuild). Never overwritten after that first write, same "one AI pass,
// ever" rule the sync itself follows — this is what was actually approved
// at the time, not a live-updating mirror.
const ARCHIVE_DIR = path.join(DATA_DIR, "archives");
function archiveFilePath(meetingId) { return path.join(ARCHIVE_DIR, `${meetingId}.md`); }
function meetingArchiveMarkdown(db, m) {
  const client = (db.clients || []).find(c => c.id === m.clientId);
  const items = (db.actionItems || []).filter(i => i.meetingId === m.id);
  const esc = s => String(s == null ? "" : s);
  const lines = [
    `# ${esc(m.title)}`,
    ``,
    `- **Client:** ${esc(client ? client.name : m.clientId)}`,
    `- **Date:** ${esc(m.date)}${m.scheduledTime ? " " + esc(m.scheduledTime) : ""}`,
    `- **Meeting id:** ${esc(m.id)}`,
    `- **Archived:** ${new Date().toISOString()}`,
    ``,
    `## Transcript`,
    ``,
    m.transcriptText ? m.transcriptText : "*No transcript text was available.*",
    ``,
    `## Fireflies — raw action items (stage 1)`,
    ``,
    m.firefliesActionItemsText ? m.firefliesActionItemsText : "*Fireflies found no action items on its own pass.*",
    ``,
    `## Groq — independent extraction (stage 2)`,
    ``
  ];
  if (Array.isArray(m.groqIndependentItems)) {
    lines.push(m.groqIndependentItems.length
      ? m.groqIndependentItems.map(it => `- ${esc(it.title)}${it.owner ? ` (@${esc(it.owner)})` : ""}`).join("\n")
      : "*Groq independently found zero action items on this transcript.*");
  } else {
    lines.push("*Groq stage did not run for this sync.*");
  }
  lines.push(``, `## Final reconciled action items (stage 3)`, ``);
  lines.push(items.length
    ? items.map(i => `- [${i.status === "done" ? "x" : " "}] ${esc(i.title)}${i.owner ? ` (@${esc(i.owner)})` : ""}${i.due ? ` — due ${esc(i.due)}` : ""}${i.confidence === "high" ? " — cross-verified" : ""}`).join("\n")
    : "*No action items linked to this meeting.*");
  return lines.join("\n") + "\n";
}
function archiveMeetingToDisk(db, m) {
  if (!fs.existsSync(ARCHIVE_DIR)) fs.mkdirSync(ARCHIVE_DIR, { recursive: true });
  fs.writeFileSync(archiveFilePath(m.id), meetingArchiveMarkdown(db, m));
}

// Your own company's email domain — used to tell which meeting attendee is
// the client vs. internal staff. Override via env var if it's ever different.
const INTERNAL_DOMAIN = process.env.INTERNAL_DOMAIN || "nxgsecure.com";
// Domains that talk to NxgSecure a lot but are never a customer — they're
// the vendors/tools NxgSecure itself deploys for customers, whose support
// systems email back about NxgSecure's own tickets/cases with them
// ("Your Case has been Closed", "A CrowdStrike agent has responded...").
// Without this, Agent 2 (M365 mail scan) treats every one of those as an
// unmatched inquiry needing a new tenant, which is wrong — they're noise,
// not prospects. Extend via VENDOR_NOISE_DOMAINS in .env (comma-separated)
// rather than editing code every time a new vendor's support domain shows up.
const VENDOR_NOISE_DOMAINS = new Set(
  `crowdstrike.com,zscaler.com,seceon.com,jumpcloud.com,tr.jumpcloud.com,checkpoint.com,trendmicro.com,powerdmarc.com,${process.env.VENDOR_NOISE_DOMAINS || ""}`
    .split(",").map(d => d.trim().toLowerCase()).filter(Boolean)
);

// ---------------------------------------------------------------------
// Auth: password hashing (scrypt, built into Node — no new dependency),
// stateless HMAC-signed session cookies (no session store needed either),
// and two roles — admin (sees/manages everything) and account_manager
// (scoped to assignedTenantIds). Deliberately dependency-free, same "stay
// lean and free" approach as the rest of this app's integrations.
// ---------------------------------------------------------------------
const SESSION_COOKIE = "cadence_session";
const SESSION_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000; // 7 days

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${hash}`;
}
function verifyPassword(password, stored) {
  if (!stored || !stored.includes(":")) return false;
  const [salt, hash] = stored.split(":");
  const candidate = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(hash, "hex");
  return candidate.length === expected.length && crypto.timingSafeEqual(candidate, expected);
}

// The HMAC secret that signs session tokens is generated once and kept in
// db.json (authSecret) so sessions survive a server restart. Cached in
// memory after the first read since it never changes at runtime.
let _authSecretCache = null;
function getAuthSecret() {
  if (_authSecretCache) return _authSecretCache;
  ensureDb();
  const db = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
  if (!db.authSecret) {
    db.authSecret = crypto.randomBytes(32).toString("hex");
    writeDbFile(db);
  }
  _authSecretCache = db.authSecret;
  return _authSecretCache;
}

// A session token is just {uid, exp} base64url-encoded plus an HMAC
// signature — no server-side session store, so nothing to clean up or
// lose on restart. Downside (acceptable for a local internal tool): a
// stolen token is valid until it expires, since there's no revocation
// list — logout just clears the cookie client-side.
function createSessionToken(userId) {
  const payload = JSON.stringify({ uid: userId, exp: Date.now() + SESSION_MAX_AGE_MS });
  const b64 = Buffer.from(payload).toString("base64url");
  const sig = crypto.createHmac("sha256", getAuthSecret()).update(b64).digest("base64url");
  return `${b64}.${sig}`;
}
function verifySessionToken(token) {
  if (!token || !token.includes(".")) return null;
  const [b64, sig] = token.split(".");
  const expectedSig = crypto.createHmac("sha256", getAuthSecret()).update(b64).digest("base64url");
  const a = Buffer.from(sig), b = Buffer.from(expectedSig);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const payload = JSON.parse(Buffer.from(b64, "base64url").toString());
    if (!payload.exp || Date.now() > payload.exp) return null;
    return payload;
  } catch {
    return null;
  }
}

function parseCookies(req) {
  const header = req.headers.cookie;
  const out = {};
  if (!header) return out;
  header.split(";").forEach(pair => {
    const idx = pair.indexOf("=");
    if (idx === -1) return;
    out[pair.slice(0, idx).trim()] = decodeURIComponent(pair.slice(idx + 1).trim());
  });
  return out;
}
// "Secure" tells the browser to send the cookie only over HTTPS. Added whenever this request arrived over
// HTTPS (directly, or through the proxy's X-Forwarded-Proto) or COOKIE_SECURE=1 forces it. Left off over
// plain http so a laptop or office-LAN install can still sign in.
const cookieSecure = req => !!(req && req.secure) || process.env.COOKIE_SECURE === "1";
function setSessionCookie(res, token, secure) {
  const maxAgeSec = Math.floor(SESSION_MAX_AGE_MS / 1000);
  res.setHeader("Set-Cookie", `${SESSION_COOKIE}=${encodeURIComponent(token)}; HttpOnly; Path=/; Max-Age=${maxAgeSec}; SameSite=Lax${secure ? "; Secure" : ""}`);
}
function clearSessionCookie(res, secure) {
  res.setHeader("Set-Cookie", `${SESSION_COOKIE}=; HttpOnly; Path=/; Max-Age=0; SameSite=Lax${secure ? "; Secure" : ""}`);
}

function findUserById(db, id) { return (db.users || []).find(u => u.id === id) || null; }
function findUserByEmail(db, email) {
  const e = (email || "").trim().toLowerCase();
  return (db.users || []).find(u => u.email.toLowerCase() === e) || null;
}
// Never send passwordHash to the browser — this is the only shape of a
// user that's ever allowed into a response body.
function publicUser(u) {
  return { id: u.id, email: u.email, role: u.role, assignedTenantIds: u.assignedTenantIds || [], displayName: u.displayName || "", createdAt: u.createdAt };
}

function requireAuth(req, res, next) {
  const payload = verifySessionToken(parseCookies(req)[SESSION_COOKIE]);
  if (!payload) return res.status(401).json({ error: "Not authenticated" });
  ensureDb();
  const db = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
  const user = findUserById(db, payload.uid);
  if (!user) return res.status(401).json({ error: "Not authenticated" });
  req.user = { id: user.id, email: user.email, role: user.role, assignedTenantIds: user.assignedTenantIds || [], displayName: user.displayName || "" };
  next();
}
// "superadmin" is a single, stricter tier above admin — every admin-gated
// action is still allowed (see requireAdmin below), but only the superadmin
// can touch the secrets-editing endpoints (see requireSuperAdmin). Exactly
// one superadmin exists at a time; see the bootstrapAuth migration and
// POST /api/users/:id/make-superadmin for how that invariant is kept.
function requireAdmin(req, res, next) {
  if (!req.user || (req.user.role !== "admin" && req.user.role !== "superadmin")) return res.status(403).json({ error: "Admin access required" });
  next();
}
function requireSuperAdmin(req, res, next) {
  if (!req.user || req.user.role !== "superadmin") return res.status(403).json({ error: "Only the super admin can do this" });
  next();
}
function userCanAccessClient(user, clientId) {
  if (!user) return false;
  if (user.role === "admin" || user.role === "superadmin") return true;
  return (user.assignedTenantIds || []).includes(clientId);
}
// Sends the 403 itself and returns false on denial, so call sites can just
// `if (!assertClientAccess(req, res, clientId)) return;`
function assertClientAccess(req, res, clientId) {
  if (userCanAccessClient(req.user, clientId)) return true;
  res.status(403).json({ error: "You don't have access to this tenant" });
  return false;
}

// A team_member has two distinct kinds of access, per how the role is
// meant to work: full tenant access for the accounts they're the Account
// Manager on (assignedTenantIds, same mechanism account_manager uses), PLUS
// access to any individual task assigned to them elsewhere — a task on a
// tenant they otherwise have no visibility into at all. The second kind is
// deliberately item-scoped, not tenant-scoped: matching on the Owner field
// against the display name set on their account, case-insensitively.
function userCanAccessItem(user, item) {
  if (userCanAccessClient(user, item.clientId)) return true;
  const name = (user && user.displayName || "").trim().toLowerCase();
  return !!(name && item.owner && item.owner.trim().toLowerCase() === name);
}
function assertItemAccess(req, res, item) {
  if (userCanAccessItem(req.user, item)) return true;
  res.status(403).json({ error: "You don't have access to this task" });
  return false;
}

// Creates the very first admin from ADMIN_EMAIL/ADMIN_PASSWORD in .env, but
// only when zero users exist yet — a one-time bootstrap, not a standing
// password reset, so it's safe to leave those vars set in .env afterward.
// Runs once at startup, same pattern as every other secret in this app:
// set in .env, never typed into chat or a form.
function bootstrapAuth() {
  ensureDb();
  const db = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
  let changed = false;
  if (!Array.isArray(db.users)) { db.users = []; changed = true; }
  if (!db.users.length) {
    const email = process.env.ADMIN_EMAIL;
    const password = process.env.ADMIN_PASSWORD;
    if (email && password) {
      db.users.push({
        id: uid("u"), email: email.trim().toLowerCase(),
        passwordHash: hashPassword(password), role: "admin",
        assignedTenantIds: [], createdAt: new Date().toISOString()
      });
      changed = true;
      console.log(`[auth] bootstrapped initial admin user: ${email.trim().toLowerCase()}`);
    } else {
      console.warn("[auth] No users exist yet and ADMIN_EMAIL/ADMIN_PASSWORD are not set in .env — set both and restart to create the first admin login.");
    }
  }
  // Rename from an earlier version of this feature that called the role
  // "owner" instead of "superadmin" — a straight rename, not a re-promotion.
  db.users.forEach(u => {
    if (u.role === "owner") { u.role = "superadmin"; changed = true; }
  });
  // One-time migration: every installation needs exactly one superadmin
  // (see requireSuperAdmin). The earliest-created admin becomes superadmin
  // automatically — no manual step needed for an existing install to get
  // this feature.
  if (db.users.length && !db.users.some(u => u.role === "superadmin")) {
    const admins = db.users.filter(u => u.role === "admin").sort((a, b) => (a.createdAt || "").localeCompare(b.createdAt || ""));
    if (admins.length) {
      admins[0].role = "superadmin";
      changed = true;
      console.log(`[auth] promoted ${admins[0].email} to super admin (one-time migration)`);
    }
  }
  if (changed) writeDbFile(db);
}

// Serializes every read-modify-write against db.json so that browser
// autosaves and webhook writes can never interleave and corrupt the file.
let writeQueue = Promise.resolve();
function serialize(task) {
  const run = writeQueue.then(task);
  writeQueue = run.then(() => {}, () => {});
  return run;
}

// ---------------------------------------------------------------------------
// Task IDs and due-date history. Both are applied centrally on every write
// (withDb, and the browser's blanket save) so no creation/sync path can forget
// them. Each tenant has a short unique prefix (BIZ) and a monotonic counter,
// giving tasks IDs like BIZ-045; Zoho-sourced tasks keep their ticket number
// as ZD-1234. originalDue is the first due date a task ever had; every later
// change is appended to dueHistory, so extensions can be analysed afterwards.
// ---------------------------------------------------------------------------
const PREFIX_STOPWORDS = new Set(["THE", "A", "AN", "OF", "AND"]);
function derivePrefix(name, taken) {
  const words = String(name || "").toUpperCase().split(/[^A-Z0-9]+/).filter(w => w && !PREFIX_STOPWORDS.has(w));
  const letters = (words[0] || "").replace(/[^A-Z]/g, "");
  const base = (letters.length >= 2 ? letters : "TSK").padEnd(3, "X");
  for (const cand of [base.slice(0, 3), base.slice(0, 4)]) if (!taken.has(cand)) return cand;
  for (let n = 2; ; n++) if (!taken.has(base.slice(0, 3) + n)) return base.slice(0, 3) + n;
}
function taskKeyNumber(key, prefix) {
  const m = String(key || "").match(/^([A-Z][A-Z0-9]*)-(\d+)$/);
  return m && m[1] === prefix ? Number(m[2]) : 0;
}
function ensureClientPrefix(db, client) {
  if (!client.idPrefix) client.idPrefix = derivePrefix(client.name, new Set(db.clients.filter(c => c !== client).map(c => c.idPrefix).filter(Boolean)));
  return client.idPrefix;
}
function allocateTaskKey(db, client) {
  const prefix = ensureClientPrefix(db, client);
  const highest = (db.actionItems || []).reduce((mx, i) => i.clientId === client.id ? Math.max(mx, taskKeyNumber(i.taskKey, prefix)) : mx, 0);
  client.taskSeq = Math.max(Number(client.taskSeq) || 0, highest) + 1;
  return `${prefix}-${String(client.taskSeq).padStart(3, "0")}`;
}
function dueSnapshot(db) {
  return new Map((db.actionItems || []).map(i => [i.id, { due: i.due || "", pending: i.status === "pending_approval" }]));
}
// A meeting closes itself once it has happened (its transcript has synced) and every
// task it produced has been decided, i.e. nothing is left waiting in Finalize Tasks.
// It reopens itself if a new task for it turns up for approval. Both only apply to a
// meeting closed by this rule: Complete / Reopen by hand always wins. A meeting with
// no transcript (a call held off Teams) stays manual-only.
const MEETING_COMPLETION_FIELDS = ["completedAt", "completionSource", "completionOverride"];
function reconcileMeetingCompletion(db) {
  const now = new Date().toISOString();
  const pendingFor = new Set((db.actionItems || []).filter(i => i.status === "pending_approval" && i.meetingId).map(i => i.meetingId));
  for (const m of db.meetings || []) {
    const pending = pendingFor.has(m.id);
    if (!m.completedAt) {
      if (m.transcriptSyncedAt && !pending && !m.completionOverride) { m.completedAt = now; m.completionSource = "auto"; }
    } else if (m.completionSource === "auto" && pending) {
      m.completedAt = null; m.completionSource = null;
    }
  }
}

function applyTaskMeta(db, prevDue) {
  const now = new Date().toISOString();
  if (!db.dueTrackingStartedAt) db.dueTrackingStartedAt = now;
  const items = db.actionItems || [];
  for (const i of items) {
    // A suggestion's due date is only a proposal; the baseline is the due date
    // the task has once approved, so pending items are not tracked.
    if (i.status === "pending_approval") continue;
    const due = i.due || "";
    const prev = prevDue ? prevDue.get(i.id) : undefined;
    const before = prev && !prev.pending ? prev.due : undefined;
    if (!i.originalDue) {
      const base = before || due;
      if (base) i.originalDue = base;
    }
    if (before && before !== due && i.originalDue) {
      if (!Array.isArray(i.dueHistory)) i.dueHistory = [];
      i.dueHistory.push({ from: before, to: due, at: now });
    }
  }
  for (const c of db.clients || []) ensureClientPrefix(db, c);
  const clientsById = new Map((db.clients || []).map(c => [c.id, c]));
  for (const i of items) {
    if (i.taskKey || !i.source) continue;
    if (i.source === "zoho" && i.zohoTicketNumber) i.taskKey = `ZD-${i.zohoTicketNumber}`;
  }
  items
    .filter(i => !i.taskKey && i.status !== "pending_approval" && clientsById.has(i.clientId)
      && (i.source !== "zoho" || i.zohoDatesTried || i.zohoCheckedAt))
    .sort((a, b) => String(a.createdAt || "").localeCompare(String(b.createdAt || "")))
    .forEach(i => { i.taskKey = allocateTaskKey(db, clientsById.get(i.clientId)); });
  reconcileMeetingCompletion(db);
}
// Fields only the server sets: a stale browser copy must never overwrite them.
const SERVER_OWNED_ITEM_FIELDS = ["taskKey", "originalDue", "dueHistory", "zohoCreatedAt", "zohoDueAt", "clickupKeyed", "resolution", "kbId", "complianceActivityId", "complianceUrl", "complianceDone", "complianceDoneAt", "complianceDateChanged"];
function restoreServerOwned(db, prevItems, prevClients, prevMeetings) {
  for (const i of db.actionItems || []) {
    const p = prevItems.get(i.id);
    if (!p) continue;
    for (const f of SERVER_OWNED_ITEM_FIELDS) if (p[f] !== undefined) i[f] = p[f];
  }
  for (const m of db.meetings || []) {
    const p = prevMeetings && prevMeetings.get(m.id);
    if (!p) continue;
    for (const f of MEETING_COMPLETION_FIELDS) { if (p[f] === undefined) delete m[f]; else m[f] = p[f]; }
  }
  for (const c of db.clients || []) {
    const p = prevClients.get(c.id);
    if (!p) continue;
    if (p.idPrefix) c.idPrefix = p.idPrefix;
    if (p.contacts) c.contacts = p.contacts;
    c.taskSeq = Math.max(Number(c.taskSeq) || 0, Number(p.taskSeq) || 0);
  }
}
function reserveTaskKey(itemId) {
  return withDb(db => {
    const i = db.actionItems.find(x => x.id === itemId);
    if (!i) return null;
    if (!i.taskKey) {
      const c = db.clients.find(x => x.id === i.clientId);
      if (c) i.taskKey = allocateTaskKey(db, c);
    }
    return i.taskKey || null;
  });
}
function reserveTenantTaskKey(clientId) {
  return withDb(db => {
    const c = db.clients.find(x => x.id === clientId);
    return c ? allocateTaskKey(db, c) : null;
  });
}
// ---------------------------------------------------------------------------
// Resolutions and the knowledge base. A closed task can carry a resolution
// (steps taken, root cause, how it was verified) and optionally spawn a
// knowledge-base draft with a stable KB-0001 style ID. Articles live in
// db.knowledgeBase, are served only through /api/kb, and are never published
// without a reviewer (admin or account manager) approving them.
// ---------------------------------------------------------------------------
const KB_STATUSES = ["draft", "published", "archived"];
const isKbReviewer = user => !!user && ["admin", "superadmin", "account_manager"].includes(user.role);
const clipText = (v, n) => String(v == null ? "" : v).trim().slice(0, n);
const resolutionRequired = item => ["P1", "P2"].includes(item.priority) || item.source === "zoho";
function cleanResolution(r) {
  if (!r || typeof r !== "object") return null;
  const out = { steps: clipText(r.steps, 4000), rootCause: clipText(r.rootCause, 1500), verification: clipText(r.verification, 1500) };
  return out.steps.length >= 10 ? out : null;
}
function nextKbId(db) {
  const highest = (db.knowledgeBase || []).reduce((mx, a) => Math.max(mx, Number(String(a.id).replace(/^KB-/, "")) || 0), 0);
  db.kbSeq = Math.max(Number(db.kbSeq) || 0, highest) + 1;
  return `KB-${String(db.kbSeq).padStart(4, "0")}`;
}
function cleanKbFields(b) {
  const tags = (Array.isArray(b.tags) ? b.tags : String(b.tags || "").split(","))
    .map(t => clipText(t, 30).toLowerCase()).filter(Boolean).slice(0, 10);
  return {
    title: clipText(b.title, 200), tool: clipText(b.tool, 60) || "General", tags,
    problem: clipText(b.problem, 2000), rootCause: clipText(b.rootCause, 1500), steps: clipText(b.steps, 6000),
    verification: clipText(b.verification, 1500), risks: clipText(b.risks, 1500), prevention: clipText(b.prevention, 1500)
  };
}
function createKbDraftFromItem(db, item, user) {
  if (!Array.isArray(db.knowledgeBase)) db.knowledgeBase = [];
  const now = new Date().toISOString();
  const article = {
    id: nextKbId(db), ...cleanKbFields({ title: item.title, tool: item.tool, problem: item.notes,
      rootCause: item.resolution.rootCause, steps: item.resolution.steps, verification: item.resolution.verification }),
    status: "draft",
    sources: [{ itemId: item.id, taskKey: item.taskKey || "", clientId: item.clientId }],
    createdBy: (user && user.email) || "system", createdAt: now, updatedAt: now, version: 1
  };
  db.knowledgeBase.push(article);
  item.kbId = article.id;
  return article;
}

const clickupTitle = (taskKey, title) => (taskKey ? `[${taskKey}] ${title}` : title);
const stripTaskKeyPrefix = name => String(name || "").replace(/^\[[A-Z][A-Z0-9]*-\d+\]\s*/, "");

function withDb(mutator) {
  return serialize(() => {
    ensureDb();
    const db = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    const prevDue = dueSnapshot(db);
    const result = mutator(db);
    applyTaskMeta(db, prevDue);
    writeDbFile(db);
    return result;
  });
}

// ---------------------------------------------------------------------------
// Backups. db.json is the whole business (clients, items, users, templates),
// so a timestamped, validated copy is taken at startup and then at most once
// per BACKUP_INTERVAL_HOURS (checked hourly), keeping the newest BACKUP_KEEP.
// Set BACKUP_DIR to a folder on another drive or a synced folder (OneDrive)
// so a disk failure doesn't take the backups with it. A copy that doesn't
// parse is never saved, so a corrupt db.json can't rotate the good ones out.
// ---------------------------------------------------------------------------
const BACKUP_DIR = process.env.BACKUP_DIR ? path.resolve(process.env.BACKUP_DIR) : path.join(DATA_DIR, "backups");
const BACKUP_KEEP = Math.max(3, Number(process.env.BACKUP_KEEP) || 30);
const BACKUP_INTERVAL_HOURS = Number(process.env.BACKUP_INTERVAL_HOURS) || 24;
const BACKUP_NAME_RE = /^db-\d{8}-\d{6}\.json$/;

function backupStamp(d = new Date()) {
  return d.toISOString().replace(/[-:]/g, "").replace("T", "-").slice(0, 15); // 20261008-143015
}
function listBackups() {
  try {
    return fs.readdirSync(BACKUP_DIR)
      .filter(n => BACKUP_NAME_RE.test(n))
      .sort().reverse()
      .map(name => {
        const st = fs.statSync(path.join(BACKUP_DIR, name));
        return { name, size: st.size, createdAt: st.mtime.toISOString() };
      });
  } catch { return []; }
}
function pruneBackups() {
  for (const b of listBackups().slice(BACKUP_KEEP)) {
    try { fs.unlinkSync(path.join(BACKUP_DIR, b.name)); } catch { /* best effort */ }
  }
}
function createBackup(reason) {
  return serialize(() => {
    ensureDb();
    const raw = fs.readFileSync(DB_FILE, "utf8");
    JSON.parse(raw); // throws on a corrupt db.json — never back that up
    fs.mkdirSync(BACKUP_DIR, { recursive: true });
    const name = `db-${backupStamp()}.json`;
    const dest = path.join(BACKUP_DIR, name);
    fs.writeFileSync(dest + ".tmp", raw);
    fs.renameSync(dest + ".tmp", dest);
    // The audit trail is append-only and never changes retroactively, so one
    // current copy (overwritten each time) is enough to keep it off the data disk.
    try { if (fs.existsSync(AUDIT_FILE)) fs.copyFileSync(AUDIT_FILE, path.join(BACKUP_DIR, "audit-latest.jsonl")); }
    catch (e) { console.error("[backup] could not copy the audit log:", e.message); }
    pruneBackups();
    console.log(`[backup] ${reason}: saved ${name} (${Math.round(raw.length / 1024)} KB) to ${BACKUP_DIR}`);
    return { name, size: raw.length };
  });
}
function backupIfDue() {
  const latest = listBackups()[0];
  const ageMs = latest ? Date.now() - new Date(latest.createdAt).getTime() : Infinity;
  if (ageMs < BACKUP_INTERVAL_HOURS * 3600 * 1000) return Promise.resolve(null);
  return createBackup(latest ? "scheduled" : "first backup").catch(e => console.error("[backup] failed:", e.message));
}
// If db.json can't be parsed at startup, set it aside and put the newest
// valid backup in its place instead of running (and answering every request
// with a 500) on a broken file. Nothing is deleted — the broken file is kept.
function restoreFromBackupIfCorrupt() {
  if (!fs.existsSync(DB_FILE)) return;
  try { JSON.parse(fs.readFileSync(DB_FILE, "utf8")); return; }
  catch (e) { console.error(`[backup] db.json is corrupt (${e.message})`); }
  for (const b of listBackups()) {
    try {
      const raw = fs.readFileSync(path.join(BACKUP_DIR, b.name), "utf8");
      JSON.parse(raw);
      const aside = `${DB_FILE}.corrupt-${backupStamp()}`;
      fs.renameSync(DB_FILE, aside);
      fs.writeFileSync(DB_FILE, raw);
      console.error(`[backup] RESTORED db.json from ${b.name} (taken ${b.createdAt}). The broken file was kept as ${path.basename(aside)}. Changes made after that backup are not in the restored copy.`);
      return;
    } catch { /* try the next-newest */ }
  }
  console.error("[backup] FATAL: db.json is corrupt and no valid backup was found. Not starting, so nothing gets overwritten. Fix or replace data/db.json by hand.");
  process.exit(1);
}

// ---------------------------------------------------------------------------
// Audit trail. Who did what, to what, when, from where.
//
// Kept in its own append-only file (data/audit.jsonl), NOT in db.json, so the
// browser's blanket autosave can never overwrite or drop it. Each line is one
// entry carrying the hash of the line before it (a hash chain), so editing,
// deleting or re-ordering an old entry breaks every hash after it and
// "Verify integrity" reports exactly where. Honest limits: someone with write
// access to the server could rebuild the whole chain, or cut entries off the
// end — keep the head hash shown on the Audit page somewhere outside this
// server (or rely on the copy saved with each backup) if that matters.
//
// What is recorded: every successful create/update/delete/sync made through
// the API (by route table below, with before/after values for the fields that
// actually changed), sign-ins (including failures and lockouts), changes made
// by the browser's autosave (diffed against what was stored), customer
// responses on the public acceptance link, and background syncs that changed
// something. Passwords, tokens, secrets and hashes are never written.
// ---------------------------------------------------------------------------
const AUDIT_FILE = path.join(DATA_DIR, "audit.jsonl");
const AUDIT_GENESIS = "0".repeat(64);
let auditState = null; // { seq, hash, needsNewline }

function auditHash(prev, body) {
  return crypto.createHash("sha256").update(prev + "|" + JSON.stringify(body)).digest("hex");
}
function auditLoadState() {
  if (auditState) return auditState;
  auditState = { seq: 0, hash: AUDIT_GENESIS, needsNewline: false };
  try {
    const raw = fs.readFileSync(AUDIT_FILE, "utf8");
    auditState.needsNewline = raw.length > 0 && !raw.endsWith("\n");
    const lines = raw.split("\n").filter(Boolean);
    for (let i = lines.length - 1; i >= 0; i--) {
      try { const last = JSON.parse(lines[i]); auditState.seq = last.seq; auditState.hash = last.hash; break; }
      catch { /* a half-written line from a crash — chain from the last good one */ }
    }
  } catch (e) { if (e.code !== "ENOENT") console.error("[audit] could not read audit file:", e.message); }
  return auditState;
}
// Synchronous on purpose: Node runs one thing at a time, so entries can never
// interleave, and the action is on disk before the response goes out.
function auditWrite(fields) {
  try {
    const st = auditLoadState();
    if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
    const body = { seq: st.seq + 1, ts: new Date().toISOString(), ...fields, prev: st.hash };
    const hash = auditHash(st.hash, body);
    fs.appendFileSync(AUDIT_FILE, (st.needsNewline ? "\n" : "") + JSON.stringify({ ...body, hash }) + "\n");
    st.seq = body.seq; st.hash = hash; st.needsNewline = false;
  } catch (e) {
    console.error("[audit] FAILED to record entry:", e.message, fields && fields.action);
  }
}
function auditReadAll() {
  let raw;
  try { raw = fs.readFileSync(AUDIT_FILE, "utf8"); } catch { return { entries: [], unreadable: [] }; }
  const entries = [], unreadable = [];
  raw.split("\n").forEach((line, i) => {
    if (!line) return;
    try { entries.push(JSON.parse(line)); } catch { unreadable.push(i + 1); }
  });
  return { entries, unreadable };
}
function auditVerify() {
  const { entries, unreadable } = auditReadAll();
  let prev = AUDIT_GENESIS, seq = 0;
  for (const e of entries) {
    const { hash, ...body } = e;
    if (body.prev !== prev) return { ok: false, entries: entries.length, badSeq: e.seq, reason: "An entry before this one was changed, removed or re-ordered.", unreadable };
    if (e.seq !== seq + 1) return { ok: false, entries: entries.length, badSeq: e.seq, reason: "Sequence numbers skip here — entries are missing.", unreadable };
    if (auditHash(prev, body) !== hash) return { ok: false, entries: entries.length, badSeq: e.seq, reason: "This entry's content doesn't match its fingerprint — it was edited.", unreadable };
    prev = hash; seq = e.seq;
  }
  return { ok: true, entries: entries.length, headSeq: seq, headHash: prev, unreadable };
}

const AUDIT_SECRET_KEY_RE = /pass(word)?|secret|token|api[_-]?key|authorization|credential|hash|cookie|private|^key$/i;
function auditClip(v, max = 160) {
  if (v == null) return v;
  if (typeof v === "string") return v.length > max ? v.slice(0, max) + "…" : v;
  if (typeof v === "number" || typeof v === "boolean") return v;
  if (Array.isArray(v)) return (v.length <= 12 && v.every(x => ["string", "number", "boolean"].includes(typeof x))) ? v.map(x => auditClip(x, 60)) : `[${v.length} items]`;
  return "[object]";
}
function auditSafeBody(body, redactKeys) {
  const out = {};
  let n = 0;
  for (const [k, v] of Object.entries(body && typeof body === "object" ? body : {})) {
    if (v === undefined || ++n > 25) continue;
    // A route that names exactly which fields are secret (e.g. only "value"
    // on the secrets endpoint, so the variable's name stays visible) uses that
    // list; every other route redacts by field-name pattern.
    const secret = redactKeys && redactKeys.length ? redactKeys.includes(k) : AUDIT_SECRET_KEY_RE.test(k);
    out[k] = secret ? "[redacted]" : auditClip(v);
  }
  return out;
}
const AUDIT_PRIMITIVES = new Set(["string", "number", "boolean"]);
function auditSnapshot(rec) {
  const out = {};
  for (const [k, v] of Object.entries(rec || {})) {
    if (AUDIT_SECRET_KEY_RE.test(k)) continue;
    if (v == null || AUDIT_PRIMITIVES.has(typeof v)) out[k] = v;
    else if (Array.isArray(v) && v.length <= 12 && v.every(x => AUDIT_PRIMITIVES.has(typeof x))) out[k] = v;
  }
  return out;
}
const auditNorm = v => (v == null || v === "") ? "" : JSON.stringify(v);
// Fields the app maintains itself (timestamps, sync bookkeeping) — a change to
// these alone isn't something a person did.
const AUDIT_NOISE_KEY_RE = /At$|^history$|^updatedBy$|^lastSynced|^zohoChecked|^zohoStatus|^clickupSynced|^remindersSent/;
function auditDiff(before, after) {
  const changes = {};
  let n = 0;
  for (const k of new Set([...Object.keys(before || {}), ...Object.keys(after || {})])) {
    if (AUDIT_NOISE_KEY_RE.test(k)) continue;
    if (auditNorm((before || {})[k]) === auditNorm((after || {})[k])) continue;
    if (++n > 20) break;
    changes[k] = [auditClip((before || {})[k], 120), auditClip((after || {})[k], 120)];
  }
  return changes;
}

// Which collection each kind of record lives in, and how to name it in the log.
const AUDIT_TYPES = {
  user:       { coll: "users",            label: r => r.email,                         client: () => null },
  item:       { coll: "actionItems",      label: r => r.title,                         client: r => r.clientId },
  client:     { coll: "clients",          label: r => r.name,                          client: r => r.id },
  meeting:    { coll: "meetings",         label: r => r.title,                         client: r => r.clientId },
  engagement: { coll: "engagements",      label: r => r.product || r.name || r.type,   client: r => r.clientId },
  risk:       { coll: "risks",            label: r => r.title,                         client: r => r.clientId },
  acceptance: { coll: "acceptances",      label: r => r.title || r.engagementId,       client: r => r.clientId },
  inquiry:    { coll: "inboundInquiries", label: r => r.title || r.senderEmail,        client: r => r.clientId },
  kb:         { coll: "knowledgeBase",    label: r => `${r.id} ${r.title}`,            client: () => null }
};
function auditFindRecord(db, type, id) {
  const t = AUDIT_TYPES[type];
  return t && id ? ((db && db[t.coll]) || []).find(r => r.id === id) : undefined;
}

// [method, route pattern, action code, record type the :id points at]
const AUDIT_ROUTE_DEFS = [
  ["POST", "/api/auth/logout", "auth.logout"],
  ["POST", "/api/auth/change-password", "auth.password_changed"],
  ["POST", "/api/users", "user.create", "user"],
  ["PATCH", "/api/users/:id", "user.update", "user"],
  ["DELETE", "/api/users/:id", "user.delete", "user"],
  ["POST", "/api/users/:id/make-superadmin", "user.make_superadmin", "user"],
  ["POST", "/api/settings/secrets", "settings.secret_updated", null, ["value"]],
  ["POST", "/api/backups/run", "backup.manual"],
  ["POST", "/api/dev/simulate-agent", "dev.simulate_agent"],
  ["POST", "/api/webhook/nxg360", "webhook.nxg360"],
  ["POST", "/api/webhook/notetaker", "webhook.notetaker"],
  ["POST", "/api/webhook/fathom", "webhook.fathom"],
  ["POST", "/api/fathom/sync-meetings", "sync.fathom"],
  ["POST", "/api/fireflies/sync-meetings", "sync.fireflies"],
  ["POST", "/api/clickup/sync-tenants", "sync.clickup_tenants"],
  ["POST", "/api/clickup/sync-tasks", "sync.clickup_tasks"],
  ["POST", "/api/reminders/check", "sync.reminders"],
  ["POST", "/api/zoho/sync-tickets", "sync.zoho"],
  ["POST", "/api/m365/scan-mail", "sync.m365"],
  ["POST", "/api/compliance/sync", "sync.compliance"],
  ["POST", "/api/compliance/import", "compliance.import"],
  ["POST", "/api/compliance/map", "compliance.map"],
  ["POST", "/api/webhook/compliance", "webhook.compliance"],
  ["POST", "/api/clients", "client.create", "client"],
  ["POST", "/api/clients/:id/account-manager", "client.account_manager", "client"],
  ["POST", "/api/clients/:id/id-prefix", "client.id_prefix", "client"],
  ["POST", "/api/clients/:id/contacts", "client.contact_add", "client"],
  ["PATCH", "/api/clients/:id/contacts/:cid", "client.contact_update", "client"],
  ["DELETE", "/api/clients/:id/contacts/:cid", "client.contact_remove", "client"],
  ["POST", "/api/clients/:id/risks", "risk.create", "client"],
  ["POST", "/api/clients/:id/csat", "client.csat", "client"],
  ["POST", "/api/clients/:id/clickup-list", "client.clickup_list", "client"],
  ["PUT", "/api/clients/:id/nxg360", "client.nxg360", "client"],
  ["PATCH", "/api/risks/:id", "risk.update", "risk"],
  ["POST", "/api/inbound-inquiries/:id/link", "inquiry.link", "inquiry"],
  ["POST", "/api/inbound-inquiries/:id/dismiss", "inquiry.dismiss", "inquiry"],
  ["POST", "/api/inbound-inquiries/:id/ignore-sender", "inquiry.ignore_sender", "inquiry"],
  ["POST", "/api/ignored-senders/remove", "inquiry.unignore_sender"],
  ["POST", "/api/action-items", "item.create", "item"],
  ["POST", "/api/action-items/dismiss", "item.dismiss"],
  ["POST", "/api/action-items/:id/approve", "item.approve", "item"],
  ["PATCH", "/api/action-items/:id", "item.update", "item"],
  ["POST", "/api/action-items/:id/resolution", "item.resolution", "item"],
  ["POST", "/api/kb", "kb.create"],
  ["PATCH", "/api/kb/:id", "kb.update", "kb"],
  ["POST", "/api/action-items/:id/comments", "item.comment", "item"],
  ["POST", "/api/meetings", "meeting.create", "meeting"],
  ["POST", "/api/meetings/:id/suggest-agenda", "meeting.suggest_agenda", "meeting"],
  ["POST", "/api/meetings/:id/generate-mom", "meeting.generate_mom", "meeting"],
  ["POST", "/api/meetings/:id/send-mom", "meeting.send_mom", "meeting"],
  ["POST", "/api/meetings/:id/link", "meeting.link", "meeting"],
  ["POST", "/api/meetings/:id/join-live", "meeting.join_live", "meeting"],
  ["DELETE", "/api/meetings/:id", "meeting.delete", "meeting"],
  ["POST", "/api/meetings/:id/schedule-teams", "meeting.schedule_teams", "meeting"],
  ["POST", "/api/meetings/:id/reschedule", "meeting.reschedule", "meeting"],
  ["POST", "/api/meetings/:id/complete", "meeting.complete", "meeting"],
  ["POST", "/api/meetings/:id/reopen", "meeting.reopen", "meeting"],
  ["POST", "/api/engagements", "engagement.create", "engagement"],
  ["PATCH", "/api/engagements/:id", "engagement.update", "engagement"],
  ["DELETE", "/api/engagements/:id", "engagement.delete", "engagement"],
  ["POST", "/api/engagements/:id/sync-utilisation", "engagement.sync_utilisation", "engagement"],
  ["PUT", "/api/engagements/:id/scope", "engagement.scope", "engagement"],
  ["PUT", "/api/engagements/:id/milestones", "engagement.milestones", "engagement"],
  ["POST", "/api/engagements/:id/log", "engagement.log", "engagement"],
  ["POST", "/api/engagements/:id/start-demo", "engagement.start_demo", "engagement"],
  ["POST", "/api/engagements/:id/create-customer", "engagement.create_customer", "engagement"],
  ["POST", "/api/engagements/:id/tracker/preview", "tracker.preview", "engagement"],
  ["POST", "/api/engagements/:id/tracker/create", "tracker.create", "engagement"],
  ["POST", "/api/engagements/:id/tracker/link-existing", "tracker.link_existing", "engagement"],
  ["POST", "/api/engagements/:id/acceptance/prepare", "acceptance.prepare", "engagement"],
  ["PATCH", "/api/acceptances/:id", "acceptance.update", "acceptance"],
  ["POST", "/api/acceptances/:id/share", "acceptance.share", "acceptance"],
  ["POST", "/api/acceptances/:id/withdraw", "acceptance.withdraw", "acceptance"]
];
// Read-only calls that are never worth a log line (preview just builds a draft).
const AUDIT_SKIP_ACTIONS = new Set(["tracker.preview", "meeting.suggest_agenda"]);
const AUDIT_ROUTES = AUDIT_ROUTE_DEFS.map(([method, pattern, action, type, redact]) => ({
  method, pattern, action, type: type || null, redact: redact || null,
  re: new RegExp("^" + pattern.replace(/:[A-Za-z]+/g, "([^/]+)") + "/?$"),
  hasId: pattern.includes(":id")
}));
function auditMatchRoute(method, urlPath) {
  for (const r of AUDIT_ROUTES) {
    if (r.method !== method) continue;
    const m = r.re.exec(urlPath);
    if (m) return { ...r, id: r.hasId ? decodeURIComponent(m[1]) : null };
  }
  return null;
}

function auditActorFields(req) {
  if (req && req.user) return { actor: req.user.email, actorRole: req.user.role, actorId: req.user.id };
  return { actor: "system", actorRole: "system" };
}
// For explicit call sites. `f` may include: type, targetId, label, clientId,
// clientName, changes, detail, result, status — and actor/actorRole to
// override who is shown (customers on the public link, failed sign-ins).
function audit(req, action, f = {}) {
  const who = f.actor ? { actor: f.actor, actorRole: f.actorRole || "external" } : auditActorFields(req);
  auditWrite({
    ...who, ip: req && req.ip ? req.ip : undefined, action,
    type: f.type, targetId: f.targetId, label: f.label ? auditClip(f.label, 140) : undefined,
    clientId: f.clientId, clientName: f.clientName,
    changes: f.changes, detail: f.detail, result: f.result, status: f.status
  });
}

// Middleware: snapshots the record a request is about to touch, then — once
// the response is sent — records the action together with what changed.
function auditMiddleware(req, res, next) {
  if (!["POST", "PUT", "PATCH", "DELETE"].includes(req.method)) return next();
  const urlPath = req.baseUrl + req.path;
  if (urlPath === "/api/data" || urlPath === "/api/auth/login") return next(); // audited explicitly
  const route = auditMatchRoute(req.method, urlPath);
  let before = null;
  try {
    if (route && route.type && route.id) {
      ensureDb();
      const rec = auditFindRecord(JSON.parse(fs.readFileSync(DB_FILE, "utf8")), route.type, route.id);
      before = rec ? { snap: auditSnapshot(rec), label: AUDIT_TYPES[route.type].label(rec), clientId: AUDIT_TYPES[route.type].client(rec) } : null;
    }
  } catch { /* auditing must never break the request */ }
  let respBody;
  const origJson = res.json.bind(res);
  res.json = b => { respBody = b; return origJson(b); };
  res.on("finish", () => {
    try {
      const status = res.statusCode;
      if (status === 401 || (status >= 400 && status !== 403) || status >= 500) return;
      const action = route ? route.action : `${req.method} ${urlPath}`;
      if (AUDIT_SKIP_ACTIONS.has(action)) return;
      const entry = { type: route && route.type || undefined, targetId: route && route.id || undefined };
      const out = {};
      if (status === 403) {
        out.status = 403;
        out.detail = auditSafeBody(req.body, route && route.redact);
        audit(req, "denied." + action, { ...entry, detail: out.detail, status: 403 });
        return;
      }
      let after = null, db = null;
      if (route && route.type) {
        ensureDb();
        db = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
        let id = route.id;
        if (!id && respBody && typeof respBody === "object") {
          id = respBody.id || Object.values(respBody).map(v => v && typeof v === "object" && !Array.isArray(v) && v.id).find(Boolean);
          if (id) entry.targetId = id;
        }
        const rec = auditFindRecord(db, route.type, id);
        if (rec) after = { snap: auditSnapshot(rec), label: AUDIT_TYPES[route.type].label(rec), clientId: AUDIT_TYPES[route.type].client(rec) };
      }
      const known = after || before;
      if (known) { entry.label = known.label; entry.clientId = known.clientId || undefined; }
      if (entry.clientId && db) { const c = (db.clients || []).find(x => x.id === entry.clientId); if (c) entry.clientName = c.name; }
      let changes;
      if (before && after) { changes = auditDiff(before.snap, after.snap); if (!Object.keys(changes).length) changes = undefined; }
      const created = !before && after && !route.id;
      const detail = (changes && !created) ? undefined : auditSafeBody(req.body, route && route.redact);
      // A short, flat summary of what the server reported back (counts etc.).
      let result;
      if (respBody && typeof respBody === "object") {
        result = {};
        for (const [k, v] of Object.entries(respBody)) {
          if (Object.keys(result).length >= 12) break;
          if (typeof v === "number") result[k] = v;
          else if (Array.isArray(v) && !/^(backups|lines)$/.test(k)) result[k + "Count"] = v.length;
        }
        if (!Object.keys(result).length) result = undefined;
      }
      let who;
      if (!req.user && urlPath.startsWith("/api/webhook/")) who = { actor: "webhook:" + urlPath.split("/").pop(), actorRole: "webhook" };
      audit(req, action, { ...entry, ...(who || {}), changes, detail: detail && Object.keys(detail).length ? detail : undefined, result });
    } catch (e) { console.error("[audit] middleware error:", e.message); }
  });
  next();
}

// What a blanket browser save (POST /api/data) actually changed, for the
// collections people edit from the UI. Compared record by record on the
// fields that matter; capped so a bulk save is summarised rather than flooding.
const AUDIT_DATA_COLLECTIONS = {
  actionItems: { type: "item",    noun: "item",    fields: ["status", "owner", "due", "title", "tool", "priority", "blocked", "clientId"], label: r => r.title, client: r => r.clientId },
  clients:     { type: "client",  noun: "client",  fields: ["name", "domain", "sector", "accountManager", "clickupListId"],                label: r => r.name,  client: r => r.id },
  meetings:    { type: "meeting", noun: "meeting", fields: ["title", "date", "scheduledTime"],                                              label: r => r.title, client: r => r.clientId }
};
function auditDataMaps(db) {
  const maps = {};
  for (const [coll, def] of Object.entries(AUDIT_DATA_COLLECTIONS)) {
    maps[coll] = new Map((db[coll] || []).filter(r => r && r.id).map(r => {
      const snap = {};
      for (const f of def.fields) snap[f] = r[f];
      return [r.id, { snap, label: def.label(r), clientId: def.client(r) }];
    }));
  }
  return maps;
}
function auditDataDiff(beforeMaps, afterMaps, req) {
  const events = [];
  const clientNames = new Map();
  for (const m of [beforeMaps.clients, afterMaps.clients]) for (const [id, r] of m) clientNames.set(id, r.label);
  for (const [coll, def] of Object.entries(AUDIT_DATA_COLLECTIONS)) {
    const b = beforeMaps[coll], a = afterMaps[coll];
    for (const [id, rec] of a) {
      const prev = b.get(id);
      const base = { type: def.type, targetId: id, label: rec.label, clientId: rec.clientId || undefined, clientName: clientNames.get(rec.clientId) };
      if (!prev) { events.push({ action: `${def.noun}.created`, ...base, detail: { via: "autosave" } }); continue; }
      const changes = auditDiff(prev.snap, rec.snap);
      if (Object.keys(changes).length) events.push({ action: coll === "actionItems" && changes.status ? "item.status_changed" : `${def.noun}.updated`, ...base, changes });
    }
    for (const [id, rec] of b) {
      if (!a.has(id)) events.push({ action: `${def.noun}.deleted`, type: def.type, targetId: id, label: rec.label, clientId: rec.clientId || undefined, clientName: clientNames.get(rec.clientId), detail: { via: "autosave" } });
    }
  }
  const MAX = 60;
  events.slice(0, MAX).forEach(ev => { const { action, ...rest } = ev; audit(req, action, rest); });
  if (events.length > MAX) audit(req, "data.bulk_change", { detail: { note: "Saved changes beyond the first " + MAX + " are not itemised", totalChanges: events.length } });
}

class WebhookError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

// Checks a shared-secret bearer token against the given env var. If the env
// var isn't set, requests are allowed through (so this works out of the box
// on localhost) but a warning is logged — set the secret before exposing
// this server beyond localhost.
function requireWebhookSecret(envVar) {
  return (req, res, next) => {
    const expected = process.env[envVar];
    if (!expected) {
      // On a real server (NODE_ENV=production) a webhook with no secret configured is refused, so
      // forgetting to set one can never leave an open door. Local development still lets it through.
      if (process.env.NODE_ENV === "production") {
        console.warn(`[webhook] ${envVar} is not set — refusing the request (NODE_ENV=production).`);
        return res.status(503).json({ error: "This webhook is not configured on the server" });
      }
      console.warn(`[webhook] ${envVar} is not set — accepting request unauthenticated. Set this env var before exposing Cadence beyond localhost.`);
      return next();
    }
    const header = req.get("Authorization") || "";
    const token = header.startsWith("Bearer ") ? header.slice(7) : "";
    const a = Buffer.from(token);
    const b = Buffer.from(expected);
    const valid = a.length === b.length && crypto.timingSafeEqual(a, b);
    if (!valid) return res.status(401).json({ error: "Invalid or missing webhook secret" });
    next();
  };
}

// Reads the first present, non-empty value for any of `keys` on `obj`.
function pick(obj, keys) {
  for (const k of keys) {
    if (obj[k] !== undefined && obj[k] !== null && obj[k] !== "") return obj[k];
  }
  return undefined;
}

// Normalizes an inbound finding/action-item from an external tool into the
// shape actionItems expect. Field names are kept loose (title/description/
// summary/text, due/dueDate/due_date, ...) since the real nxg360 and
// notetaker payload shapes aren't finalized yet — tighten this once they are.
function normalizeExternalItem(raw) {
  if (!raw || typeof raw !== "object") return null;
  const title = pick(raw, ["title", "description", "summary", "text"]);
  if (!title) return null;
  return {
    title: String(title),
    tool: String(pick(raw, ["tool", "product", "source_tool"]) || "General"),
    owner: String(pick(raw, ["owner", "assignee", "suggestedOwner"]) || ""),
    due: String(pick(raw, ["due", "dueDate", "due_date"]) || "")
  };
}

// Fathom's action_items entries look like:
// { description, completed, assignee: { name, email, team }, ... } — no due
// date field, which is fine since Cadence assigns that at approval time.
function normalizeFathomActionItem(raw) {
  if (!raw || typeof raw !== "object" || !raw.description) return null;
  const assignee = raw.assignee || {};
  return {
    title: String(raw.description),
    tool: "General",
    owner: String(assignee.name || assignee.email || ""),
    due: ""
  };
}

// Cadence's stated scope: the notetaker syncs should only ever pick up
// meetings Cadence actually knows about as real, deliberately-tracked
// engagements — not just anything a notetaker happened to record that
// matches a tenant's domain — a call scheduled outside Cadence (or one
// that just happens to include the right people) shouldn't land in the
// approval queue. That means either scheduled through Cadence's own
// "Schedule via Teams" flow (graphEventId set), OR a meeting an admin
// manually attached an external meeting link to (externalLink set) — for
// the case where the Account Manager or client scheduled the call
// themselves and Cadence is just being pointed at it after the fact. A
// notetaker meeting is matched by the same title + date either flow
// recorded it under. No match means skip — there's no domain-based
// fallback.
function findScheduledMeeting(db, { title, date }) {
  return db.meetings.find(m => (m.graphEventId || m.externalLink) && m.title === title && m.date === date) || null;
}

// Shared by every notetaker-style ingestion path: finds or creates the
// meeting, then drops each item into the pending-approval queue.
function ingestNotetakerItems(db, { clientId, meetingTitle, meetingDate, items }) {
  const client = db.clients.find(c => c.id === clientId);
  if (!client) throw new WebhookError(404, `Unknown clientId: ${clientId}`);

  let meeting = db.meetings.find(m => m.clientId === clientId && m.date === meetingDate && m.title === meetingTitle);
  if (!meeting) {
    meeting = { id: uid("m"), clientId, date: meetingDate, title: meetingTitle };
    db.meetings.push(meeting);
  }

  // Idempotency guard: this same meeting can legitimately get reprocessed
  // more than once (a sync cursor boundary re-including it, a manual
  // re-sync, the automatic sync that runs immediately on every server
  // restart) — without this, each reprocessing silently duplicated every
  // item. Dedupe by meetingId + exact title against whatever's already on
  // this meeting, regardless of status.
  const existingTitles = new Set(db.actionItems.filter(i => i.meetingId === meeting.id).map(i => i.title));
  items = items.filter(f => !existingTitles.has(f.title));

  const created = items.map(f => ({
    id: uid("a"), clientId, meetingId: meeting.id,
    title: f.title, tool: f.tool, owner: f.owner, due: f.due,
    status: "pending_approval", source: "ai",
    createdAt: new Date().toISOString(), closedAt: null,
    ...(f.confidence ? { confidence: f.confidence } : {})
  }));
  db.actionItems.push(...created);
  return { meeting, created };
}

// Baseline browser protections for the whole app: no clickjacking via iframes,
// no MIME sniffing, no referrer leakage, and API responses (which carry
// tenant data) are never cached. A Content-Security-Policy isn't set here
// because the single-page UI relies on inline scripts and handlers; the
// public acceptance pages set their own stricter policy.
app.use((req, res, next) => {
  res.setHeader("X-Frame-Options", "SAMEORIGIN");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "same-origin");
  if (req.secure) res.setHeader("Strict-Transport-Security", "max-age=31536000");   // only ever sent over HTTPS
  if (req.path.startsWith("/api/")) res.setHeader("Cache-Control", "no-store");
  next();
});
// Liveness check for uptime monitors and the proxy: no sign-in, nothing sensitive. 200 when the data
// file is readable and writable, 503 when it isn't.
app.get("/healthz", (req, res) => {
  let ok = false;
  try { fs.accessSync(DB_FILE, fs.constants.R_OK | fs.constants.W_OK); ok = true; } catch { /* reported below */ }
  res.setHeader("Cache-Control", "no-store");
  res.status(ok ? 200 : 503).json({ ok, uptimeSec: Math.round(process.uptime()) });
});
app.use(express.json({ limit: "2mb" }));
app.use(express.static(path.join(__dirname, "public")));

// Every /api/* route requires a logged-in session except the login call
// itself and the inbound webhooks (those use their own shared-secret
// bearer auth, not a user session — see requireWebhookSecret above).
app.use("/api", (req, res, next) => {
  if (req.path === "/auth/login") return next();
  if (req.path.startsWith("/webhook/")) return next();
  return requireAuth(req, res, next);
});
// After auth so req.user is known; records every data-changing call.
app.use("/api", auditMiddleware);

// Brute-force protection for the login form. Failures are counted per
// (client address + email) — LOGIN_MAX_FAILS wrong passwords locks that pair
// for LOGIN_LOCK_MS, so an attacker can't lock the real user out from the
// user's own machine — and, more loosely, per address alone to slow down
// someone trying many different emails. In memory only: a restart clears it,
// which is fine for a lock that lasts 15 minutes.
const LOGIN_MAX_FAILS = 5;
const LOGIN_IP_MAX_FAILS = 30;
const LOGIN_LOCK_MS = 15 * 60 * 1000;
const loginFailures = new Map(); // key -> { count, lockedUntil, lastAt }
function loginKeys(req, email) {
  const ip = req.ip || (req.socket && req.socket.remoteAddress) || "unknown";
  return { pair: `${ip}|${String(email).trim().toLowerCase()}`, ip: `${ip}|*` };
}
function loginLockRemainingMs(keys) {
  const now = Date.now();
  let remaining = 0;
  for (const k of [keys.pair, keys.ip]) {
    const rec = loginFailures.get(k);
    if (rec && rec.lockedUntil > now) remaining = Math.max(remaining, rec.lockedUntil - now);
  }
  return remaining;
}
function recordLoginFailure(keys) {
  const now = Date.now();
  let newlyLocked = null;
  for (const [k, limit] of [[keys.pair, LOGIN_MAX_FAILS], [keys.ip, LOGIN_IP_MAX_FAILS]]) {
    let rec = loginFailures.get(k);
    // A lock that has expired, or old failures that were never followed up,
    // start the count over.
    if (!rec || (rec.lockedUntil && rec.lockedUntil <= now) || now - rec.lastAt > LOGIN_LOCK_MS) rec = { count: 0, lockedUntil: 0, lastAt: now };
    rec.count += 1;
    rec.lastAt = now;
    if (rec.count >= limit) {
      if (rec.count === limit) newlyLocked = k === keys.pair ? "address + email" : "address";
      rec.lockedUntil = now + LOGIN_LOCK_MS;
    }
    loginFailures.set(k, rec);
  }
  if (loginFailures.size > 2000) {
    for (const [k, rec] of loginFailures) if (now - rec.lastAt > LOGIN_LOCK_MS) loginFailures.delete(k);
  }
  return newlyLocked;
}

app.post("/api/auth/login", async (req, res) => {
  try {
    const { email, password } = req.body || {};
    if (!email || !password) return res.status(400).json({ error: "email and password are required" });
    const keys = loginKeys(req, email);
    const lockedMs = loginLockRemainingMs(keys);
    if (lockedMs > 0) {
      const mins = Math.ceil(lockedMs / 60000);
      res.setHeader("Retry-After", String(Math.ceil(lockedMs / 1000)));
      return res.status(429).json({ error: `Too many failed sign-in attempts. Try again in ${mins} minute${mins === 1 ? "" : "s"}.` });
    }
    ensureDb();
    const db = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    const user = findUserByEmail(db, email);
    if (!user || !verifyPassword(password, user.passwordHash)) {
      const locked = recordLoginFailure(keys);
      console.log(`[auth] failed sign-in for "${String(email).slice(0, 80)}" from ${req.ip}`);
      audit(req, "auth.login_failed", { actor: String(email).trim().slice(0, 80), actorRole: "unknown", detail: { reason: user ? "wrong password" : "no such user" }, status: 401 });
      if (locked) audit(req, "auth.locked", { actor: String(email).trim().slice(0, 80), actorRole: "unknown", detail: { lockedFor: locked, minutes: LOGIN_LOCK_MS / 60000 } });
      return res.status(401).json({ error: "Invalid email or password" });
    }
    loginFailures.delete(keys.pair);
    audit(req, "auth.login", { actor: user.email, actorRole: user.role, type: "user", targetId: user.id, label: user.email });
    setSessionCookie(res, createSessionToken(user.id), cookieSecure(req));
    res.json({ ok: true, user: publicUser(user) });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Login failed" });
  }
});

app.post("/api/auth/logout", (req, res) => {
  clearSessionCookie(res, cookieSecure(req));
  res.json({ ok: true });
});

app.get("/api/auth/me", (req, res) => {
  res.json({ ok: true, user: req.user });
});

app.post("/api/auth/change-password", async (req, res) => {
  try {
    const { currentPassword, newPassword } = req.body || {};
    if (!newPassword || newPassword.length < 8) return res.status(400).json({ error: "New password must be at least 8 characters" });
    await withDb(db => {
      const user = findUserById(db, req.user.id);
      if (!user) throw new WebhookError(404, "User not found");
      if (!verifyPassword(currentPassword || "", user.passwordHash)) throw new WebhookError(401, "Current password is incorrect");
      user.passwordHash = hashPassword(newPassword);
    });
    res.json({ ok: true });
  } catch (e) {
    if (e instanceof WebhookError) return res.status(e.status).json({ error: e.message });
    console.error(e);
    res.status(500).json({ error: "Could not change password" });
  }
});

// User management — admin only. Tenant assignment for account_manager
// users happens here (assignedTenantIds); admins always see everything so
// their assignedTenantIds is ignored/cleared.
app.get("/api/users", requireAdmin, (req, res) => {
  ensureDb();
  const db = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
  res.json({ ok: true, users: (db.users || []).map(publicUser) });
});

app.post("/api/users", requireAdmin, async (req, res) => {
  try {
    const { email, password, role, assignedTenantIds, displayName } = req.body || {};
    if (!email || !String(email).trim()) return res.status(400).json({ error: "email is required" });
    if (!password || password.length < 8) return res.status(400).json({ error: "Password must be at least 8 characters" });
    if (!["admin", "account_manager", "team_member"].includes(role)) return res.status(400).json({ error: "role must be admin, account_manager, or team_member" });
    const user = await withDb(db => {
      if (!Array.isArray(db.users)) db.users = [];
      if (findUserByEmail(db, email)) throw new WebhookError(400, "A user with this email already exists");
      const u = {
        id: uid("u"), email: email.trim().toLowerCase(),
        passwordHash: hashPassword(password), role,
        assignedTenantIds: role === "admin" ? [] : (Array.isArray(assignedTenantIds) ? assignedTenantIds : []),
        displayName: String(displayName || "").trim().slice(0, 120),
        createdAt: new Date().toISOString()
      };
      db.users.push(u);
      return u;
    });
    res.json({ ok: true, user: publicUser(user) });
  } catch (e) {
    if (e instanceof WebhookError) return res.status(e.status).json({ error: e.message });
    console.error(e);
    res.status(500).json({ error: "Could not create user" });
  }
});

app.patch("/api/users/:id", requireAdmin, async (req, res) => {
  try {
    const { role, assignedTenantIds, password, displayName } = req.body || {};
    const user = await withDb(db => {
      const u = findUserById(db, req.params.id);
      if (!u) throw new WebhookError(404, "User not found");
      if (role) {
        if (!["admin", "account_manager", "team_member"].includes(role)) throw new WebhookError(400, "role must be admin, account_manager, or team_member");
        if (u.role === "superadmin") throw new WebhookError(400, "Can't change the super admin's role directly — transfer that to someone else first");
        u.role = role;
      }
      if (Array.isArray(assignedTenantIds)) u.assignedTenantIds = assignedTenantIds;
      if (u.role === "admin") u.assignedTenantIds = [];
      if (displayName !== undefined) u.displayName = String(displayName || "").trim().slice(0, 120);
      if (password) {
        if (password.length < 8) throw new WebhookError(400, "Password must be at least 8 characters");
        u.passwordHash = hashPassword(password);
      }
      return u;
    });
    res.json({ ok: true, user: publicUser(user) });
  } catch (e) {
    if (e instanceof WebhookError) return res.status(e.status).json({ error: e.message });
    console.error(e);
    res.status(500).json({ error: "Could not update user" });
  }
});

app.delete("/api/users/:id", requireAdmin, async (req, res) => {
  try {
    await withDb(db => {
      const target = findUserById(db, req.params.id);
      if (!target) throw new WebhookError(404, "User not found");
      if (target.role === "superadmin") throw new WebhookError(400, "Can't delete the super admin — transfer that to someone else first");
      const admins = (db.users || []).filter(u => u.role === "admin");
      if (target.role === "admin" && admins.length <= 1) throw new WebhookError(400, "Cannot delete the last admin");
      if (target.id === req.user.id) throw new WebhookError(400, "You can't delete your own account while logged in as it");
      db.users = db.users.filter(u => u.id !== req.params.id);
    });
    res.json({ ok: true });
  } catch (e) {
    if (e instanceof WebhookError) return res.status(e.status).json({ error: e.message });
    console.error(e);
    res.status(500).json({ error: "Could not delete user" });
  }
});

// Hands the single "superadmin" tier to a different admin — the only way
// that role ever moves, so exactly one superadmin always exists.
// Superadmin-only: even another admin can't grant themselves this tier.
app.post("/api/users/:id/make-superadmin", requireSuperAdmin, async (req, res) => {
  try {
    const updated = await withDb(db => {
      const target = findUserById(db, req.params.id);
      if (!target) throw new WebhookError(404, "User not found");
      if (target.role !== "admin") throw new WebhookError(400, "Only an existing admin can become super admin");
      const current = findUserById(db, req.user.id);
      if (current) current.role = "admin";
      target.role = "superadmin";
      return target;
    });
    res.json({ ok: true, user: publicUser(updated) });
  } catch (e) {
    if (e instanceof WebhookError) return res.status(e.status).json({ error: e.message });
    console.error(e);
    res.status(500).json({ error: "Could not transfer super admin" });
  }
});

// Full state for an admin; scoped to assignedTenantIds for an account
// manager (clients/meetings/actionItems filtered down). Never includes
// `users` — password hashes must never reach the browser; user management
// goes exclusively through /api/users above.
app.get("/api/data", (req, res) => {
  ensureDb();
  try {
    const raw = fs.readFileSync(DB_FILE, "utf8");
    // engagements/customProducts are server-owned (served via
    // /api/engagements) so the browser's blanket autosave can never
    // overwrite them with a stale copy.
    const { users, authSecret, engagements, customProducts, acceptances, dismissedExternalIds, trackerTemplates, mailClassifiedIds, notetakerJoins, knowledgeBase, kbSeq, complianceActivities, complianceCustomerMap, ...rest } = JSON.parse(raw);
    // Admins see the ignore list (to restore from it); nobody gets it back
    // in a blanket save — see POST /api/data, which drops it.
    if (!(req.user.role === "admin" || req.user.role === "superadmin")) delete rest.ignoredSenderDomains;
    if (req.user.role === "team_member") {
      // Two kinds of visibility, not one: full tenant data for the accounts
      // this person is the Account Manager on (assignedTenantIds, same as
      // account_manager below), PLUS just their own individual tasks on any
      // other tenant — never that other tenant's meetings, risks, or full
      // client record. A minimal {id, name} client stub is still included
      // for a task-only tenant so the task can show "which customer" it's
      // for without exposing anything else about that account.
      const allowedFull = new Set(req.user.assignedTenantIds || []);
      const myName = (req.user.displayName || "").trim().toLowerCase();
      const isMine = i => myName && (i.owner || "").trim().toLowerCase() === myName;
      rest.actionItems = (rest.actionItems || []).filter(i => allowedFull.has(i.clientId) || isMine(i));
      const taskOnlyIds = new Set(rest.actionItems.filter(i => !allowedFull.has(i.clientId)).map(i => i.clientId));
      rest.clients = (rest.clients || [])
        .filter(c => allowedFull.has(c.id) || taskOnlyIds.has(c.id))
        .map(c => allowedFull.has(c.id) ? c : { id: c.id, name: c.name });
      rest.meetings = (rest.meetings || []).filter(m => allowedFull.has(m.clientId));
      rest.risks = (rest.risks || []).filter(r => allowedFull.has(r.clientId));
      rest.inboundInquiries = [];
    } else if (req.user.role !== "admin" && req.user.role !== "superadmin") {
      const allowed = new Set(req.user.assignedTenantIds || []);
      rest.clients = (rest.clients || []).filter(c => allowed.has(c.id));
      rest.meetings = (rest.meetings || []).filter(m => allowed.has(m.clientId));
      rest.actionItems = (rest.actionItems || []).filter(i => allowed.has(i.clientId));
      rest.risks = (rest.risks || []).filter(r => allowed.has(r.clientId));
      rest.inboundInquiries = []; // admin-only — not yet tied to any tenant, so scoping by assignedTenantIds doesn't apply
    } else {
      rest.inboundInquiries = (rest.inboundInquiries || []).filter(i => i.status === "pending");
    }
    rest.currentUser = req.user;
    res.json(rest);
  } catch (e) {
    res.status(500).json({ error: "Could not read data file" });
  }
});

// Read-only transparency view for the Settings tab: which platform each
// integration talks to, which AI model handles which step, and whether
// each is currently configured — never the secret values themselves.
// Changing any of this is still done via .env (see .env.example), same
// as this portal's own security policy of never taking secrets through
// a form field.
app.get("/api/settings/integrations", (req, res) => {
  res.json({
    integrations: [
      {
        id: "clickup",
        name: "ClickUp",
        purpose: "Task tracking — one Folder per tenant, one List per engagement/workstream. Approved action items become ClickUp tasks; task status/comments sync back into Cadence.",
        api: "ClickUp REST API v2 (api.clickup.com)",
        envVars: ["CLICKUP_API_TOKEN", "CLICKUP_SPACE_ID", "CLICKUP_TEAM_ID"],
        configured: !!(process.env.CLICKUP_API_TOKEN && process.env.CLICKUP_SPACE_ID)
      },
      {
        id: "fireflies",
        name: "Fireflies.ai",
        purpose: "Meeting notetaker — joins Teams calls, transcribes, and extracts a first-pass action item list. Free plan, Hindi + English multi-language support.",
        api: "Fireflies GraphQL API (api.fireflies.ai/graphql)",
        envVars: ["FIREFLIES_API_KEY"],
        configured: !!process.env.FIREFLIES_API_KEY
      },
      {
        id: "fathom",
        name: "Fathom",
        purpose: "Secondary/legacy notetaker integration (not the primary path — Fireflies is). Requires a paid Fathom plan for recording/joining.",
        api: "Fathom REST API",
        envVars: ["FATHOM_API_KEY"],
        configured: !!process.env.FATHOM_API_KEY
      },
      {
        id: "graph",
        name: "Microsoft 365 / Teams",
        purpose: "Meeting scheduling — creates, reschedules, and cancels the Teams calendar invite when a meeting is scheduled via Cadence.",
        api: "Microsoft Graph API (graph.microsoft.com) via Azure AD app registration",
        envVars: ["AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET", "ORGANIZER_EMAIL"],
        configured: !!(process.env.AZURE_TENANT_ID && process.env.AZURE_CLIENT_ID && process.env.AZURE_CLIENT_SECRET)
      },
      {
        id: "groq",
        name: "Groq",
        purpose: "AI backend — agenda drafting, independent action-item extraction, and cross-verification/reconciliation. Free tier, no card required.",
        api: "Groq Chat Completions API (api.groq.com/openai/v1) — OpenAI-compatible",
        envVars: ["GROQ_API_KEY"],
        configured: !!process.env.GROQ_API_KEY
      },
      {
        id: "zoho",
        name: "Zoho Desk",
        purpose: "Ticket import (Agent 1 of 3) — support@nxgsecure.com already turns incoming email into Zoho Desk tickets; this reads those tickets, matches the requester's email domain to a tenant, and stages a candidate action item in Approvals (duplicate-checked against everything that tenant already has).",
        api: "Zoho Desk REST API (desk.zoho.<dc>) via a Zoho OAuth Self Client",
        envVars: ["ZOHO_CLIENT_ID", "ZOHO_CLIENT_SECRET", "ZOHO_REFRESH_TOKEN", "ZOHO_ORG_ID", "ZOHO_DC"],
        configured: !!(process.env.ZOHO_CLIENT_ID && process.env.ZOHO_CLIENT_SECRET && process.env.ZOHO_REFRESH_TOKEN && process.env.ZOHO_ORG_ID),
        setup: [
          "Go to api-console.zoho.com and create a Self Client (not a Server-based/Web client).",
          "Generate a Grant Token with scope Desk.tickets.READ,Desk.basic.READ — grant tokens expire in minutes, so do the next step right away.",
          "Exchange that grant token for a refresh token by POSTing it to https://accounts.zoho.<dc>/oauth/v2/token (grant_type=authorization_code) — the refresh token is the long-lived credential that actually gets stored here; access tokens are refreshed from it automatically and expire hourly.",
          "In Zoho Desk itself, find your Org ID under Setup → Developer Space → API, and confirm your data center — nxgsecure.com is most likely zoho.in, but check the URL you log into Zoho Desk with (zoho.in / zoho.com / zoho.eu) and enter just that suffix as ZOHO_DC.",
          "Paste the Client ID, Client Secret, Refresh Token, Org ID, and DC suffix into the 5 fields below and Save — then restart the server."
        ]
      },
      {
        id: "m365mail",
        name: "Microsoft 365 mail scan",
        purpose: "Inbound-email task detection (Agent 2 of 3) — scans every Cadence user's inbox for messages from a customer domain, and if Groq judges it a genuine ask (an issue, a proposal request, something requiring NxgSecure to act — not FYI/thanks/small talk), stages a candidate action item. A sender domain that matches no tenant lands in the Admin Console's “New Inquiries” instead, for an admin to create the tenant or link it manually.",
        api: "Microsoft Graph API (graph.microsoft.com) — reuses the same Azure AD app registration as Teams scheduling below, just with one more permission",
        envVars: ["AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET", "MS_MAIL_SCAN_ENABLED"],
        configured: !!(process.env.AZURE_TENANT_ID && process.env.AZURE_CLIENT_ID && process.env.AZURE_CLIENT_SECRET && process.env.MS_MAIL_SCAN_ENABLED),
        setup: [
          "No new Azure app needed — this reuses the exact Client ID/Secret/Tenant already set for Microsoft 365 / Teams below.",
          "In Azure Portal, open that same app registration → API Permissions → Add a permission → Microsoft Graph → Application permissions → add Mail.Read.",
          "Click “Grant admin consent” for your organization (needs a Global Admin) — Application permission, not Delegated, since this reads every user's mailbox, not just one signed-in person's.",
          "Set MS_MAIL_SCAN_ENABLED to 1 in the field below (same popup, just scroll down) to turn the scan on once the permission is granted — it runs its own 2-hour timer, separate from the 30-minute auto-sync cycle."
        ]
      },
      {
        id: "compliance",
        name: "Compliance portal calendar",
        purpose: "Mirrors each customer's compliance activities for the month on the Compliance Calendar page — dates and statuses are Compliance's, refreshed every sync. Each activity that isn't done yet becomes a task in Finalize Tasks so it can be assigned and tracked; if Compliance moves or completes it, the task is told.",
        api: "The Compliance portal's activities endpoint (URL and token set below), or a CSV/JSON export imported from the Compliance Calendar page",
        envVars: ["COMPLIANCE_ACTIVITIES_URL", "COMPLIANCE_API_TOKEN", "COMPLIANCE_PORTAL_URL"],
        configured: !!process.env.COMPLIANCE_ACTIVITIES_URL,
        setup: [
          "COMPLIANCE_ACTIVITIES_URL: the full address of the portal's endpoint that lists activities (it is asked for last month through two months ahead, as ?from=YYYY-MM-DD&to=YYYY-MM-DD).",
          "COMPLIANCE_API_TOKEN: the API key or token for it, sent as 'Authorization: Bearer <token>'. A different header name or no 'Bearer' prefix can be set in .env with COMPLIANCE_AUTH_HEADER and COMPLIANCE_AUTH_SCHEME.",
          "COMPLIANCE_PORTAL_URL (optional): the portal's web address, so each calendar entry can link back to it.",
          "If the portal names its fields differently, map them in .env with COMPLIANCE_FIELD_MAP, e.g. {\"title\":\"activity_name\",\"date\":\"scheduled_on\",\"customer\":\"org.name\"} — no code change needed.",
          "A customer that matches no tenant by domain or name shows up on the Compliance Calendar page for an admin to link once; after that its activities follow automatically.",
          "Save, restart the server, then use “Sync from Compliance” in the Background sync box. Until the API is connected, the same page can import a CSV/JSON export."
        ]
      }
    ],
    models: [
      {
        step: "Meeting transcription & first-pass action items",
        provider: "Fireflies.ai (own AI, not Groq)",
        model: "Fireflies built-in summarization",
        role: "Primary extraction"
      },
      {
        step: "Independent action-item extraction",
        provider: "Groq",
        model: "openai/gpt-oss-120b",
        role: "Second, independent read of the full transcript — never shown Fireflies' answer"
      },
      {
        step: "Reconciliation / cross-verification",
        provider: "Groq",
        model: "qwen/qwen3.8-27b",
        role: "Different model/lab — merges genuine matches into \"Cross-verified\", keeps the rest as \"Single-source\""
      },
      {
        step: "Meeting agenda suggestion",
        provider: "Groq",
        model: "openai/gpt-oss-120b",
        role: "Drafts agenda from a tenant's open items + previous meeting follow-ups"
      },
      {
        step: "Inbound email classification (Agent 2 of 3)",
        provider: "Groq",
        model: "openai/gpt-oss-120b",
        role: "Decides whether an inbound email is actually a task (issue/proposal request/ask) before anything gets created — FYI/thanks/small talk never reaches Approvals"
      },
      {
        step: "Duplicate / quality check (Agent 3 of 3)",
        provider: "Groq",
        model: "qwen/qwen3.8-27b",
        role: "Checks every Zoho/email candidate against everything that tenant already has (any status) — catches reworded duplicates, not just exact title matches"
      }
    ],
    autoSync: (() => {
      const minutes = Number.isFinite(AUTO_SYNC_MINUTES) ? AUTO_SYNC_MINUTES : 30;
      let lastRunAt = null;
      try { lastRunAt = JSON.parse(fs.readFileSync(DB_FILE, "utf8")).autoSyncLastRunAt || null; } catch (e) {}
      return { enabled: minutes > 0, everyMinutes: minutes, lastRunAt };
    })()
  });
});

// Every env var the "Connected tools" panel above lists as belonging to
// one of these 5 integrations — the only ones the super admin is allowed to
// write through POST /api/settings/secrets below. Anything else (session
// secrets, ADMIN_EMAIL/PASSWORD, webhook secrets) stays .env-file-only,
// on purpose — this list is deliberately narrow, not "any env var name
// the client feels like sending."
const EDITABLE_ENV_VARS = new Set([
  "CLICKUP_API_TOKEN", "CLICKUP_SPACE_ID", "CLICKUP_TEAM_ID",
  "FIREFLIES_API_KEY", "FATHOM_API_KEY",
  "AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET", "ORGANIZER_EMAIL",
  "GROQ_API_KEY",
  "ZOHO_CLIENT_ID", "ZOHO_CLIENT_SECRET", "ZOHO_REFRESH_TOKEN", "ZOHO_ORG_ID", "ZOHO_DC",
  "MS_MAIL_SCAN_ENABLED",
  "COMPLIANCE_ACTIVITIES_URL", "COMPLIANCE_API_TOKEN", "COMPLIANCE_PORTAL_URL"
]);

// Rewrites a single KEY=value line in .env, in place, preserving every
// other line (comments, blank lines, unrelated vars) exactly as-is. If the
// key already appears more than once (this file has some accumulated
// duplicates from past manual edits), every occurrence is updated to the
// same new value rather than picking one arbitrarily — keeps the file from
// drifting further out of sync with itself. Appends a new line at the end
// if the key isn't present at all yet.
function updateEnvFile(key, value) {
  const envPath = path.join(__dirname, ".env");
  let lines = [];
  try { lines = fs.readFileSync(envPath, "utf8").split(/\r?\n/); } catch (e) { /* no .env yet — start fresh */ }
  const pattern = new RegExp(`^${key}=`);
  let found = false;
  lines = lines.map(line => {
    if (pattern.test(line)) { found = true; return `${key}=${value}`; }
    return line;
  });
  if (!found) {
    if (lines.length && lines[lines.length - 1].trim() !== "") lines.push("");
    lines.push(`${key}=${value}`);
  }
  fs.writeFileSync(envPath, lines.join("\n"));
}

// Super-admin-only, write-only: the browser can set a new value for one of the 5
// integrations' env vars, but a stored value is never read back out to any
// client — the "configured: true/false" flag above is the only visibility
// anyone gets into whether a key is set. Written straight to .env, same
// place every other secret in this app lives; takes effect on next
// restart, same as editing the file by hand always has.
app.post("/api/settings/secrets", requireSuperAdmin, (req, res) => {
  try {
    const { key, value } = req.body || {};
    if (!key || !EDITABLE_ENV_VARS.has(key)) return res.status(400).json({ error: "Unknown or non-editable key" });
    if (typeof value !== "string" || !value.trim()) return res.status(400).json({ error: "value is required" });
    updateEnvFile(key, value.trim());
    console.log(`[settings] ${req.user.email} updated ${key} in .env`);
    res.json({ ok: true, restartRequired: true });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Could not save — check the server has write access to .env" });
  }
});

// Backs the Settings -> System Log panel — the same file every
// console.log/console.error in this app already writes to (see the
// logging wrapper near the top of this file), just readable from inside
// the portal instead of needing shell access to data/cadence.log. Returns
// the most recent lines only, newest last, so the log can never make a
// request slow no matter how long the file grows. Admin-only: this can
// surface real operational detail (sync errors, auth activity).
// Audit log viewer. Super admin only: admins are among the people being
// audited, so they can't be the ones who read (or judge) the record.
function auditFilterEntries(entries, q) {
  const actor = String(q.actor || "").trim().toLowerCase();
  const action = String(q.action || "").trim().toLowerCase();
  const clientId = String(q.clientId || "").trim();
  const text = String(q.q || "").trim().toLowerCase();
  const from = String(q.from || ""), to = String(q.to || "");
  return entries.filter(e => {
    if (actor && !String(e.actor || "").toLowerCase().includes(actor)) return false;
    if (action) { const a = String(e.action || "").toLowerCase(); if (a !== action && !a.startsWith(action + ".")) return false; }
    if (clientId && e.clientId !== clientId) return false;
    if (from && e.ts < from) return false;
    if (to && e.ts > to) return false;
    if (text) {
      const hay = [e.actor, e.action, e.label, e.clientName, e.ip, e.changes && JSON.stringify(e.changes), e.detail && JSON.stringify(e.detail)].filter(Boolean).join(" ").toLowerCase();
      if (!hay.includes(text)) return false;
    }
    return true;
  });
}

app.get("/api/audit", requireSuperAdmin, (req, res) => {
  try {
    const { entries } = auditReadAll();
    const matched = auditFilterEntries(entries, req.query).reverse(); // newest first
    const limit = Math.min(Math.max(Number(req.query.limit) || 100, 1), 500);
    const before = Number(req.query.before) || Infinity;
    const page = matched.filter(e => e.seq < before).slice(0, limit);
    const hasMore = page.length === limit && matched.some(e => e.seq < page[page.length - 1].seq);
    const clients = new Map();
    for (const e of entries) if (e.clientId && e.clientName) clients.set(e.clientId, e.clientName);
    const head = entries.length ? { seq: entries[entries.length - 1].seq, hash: entries[entries.length - 1].hash } : { seq: 0, hash: null };
    res.json({
      ok: true, total: matched.length, entries: page, hasMore, nextBefore: hasMore ? page[page.length - 1].seq : null, head,
      totalAll: entries.length,
      actors: [...new Set(entries.map(e => e.actor).filter(Boolean))].sort(),
      actions: [...new Set(entries.map(e => String(e.action || "").split(".")[0]).filter(Boolean))].sort(),
      clients: [...clients].map(([id, name]) => ({ id, name })).sort((a, b) => a.name.localeCompare(b.name))
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Could not read the audit log" });
  }
});

app.get("/api/audit/verify", requireSuperAdmin, (req, res) => {
  try { res.json({ ok: true, verification: auditVerify() }); }
  catch (e) { console.error(e); res.status(500).json({ error: "Could not verify the audit log" }); }
});

app.get("/api/audit/export.csv", requireSuperAdmin, (req, res) => {
  try {
    const { entries } = auditReadAll();
    const rows = auditFilterEntries(entries, req.query).reverse().slice(0, 50000);
    // A cell that starts with = + - @ would run as a formula when opened in Excel.
    const cell = v => {
      let s = v == null ? "" : String(v);
      if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
      return `"${s.replace(/"/g, '""')}"`;
    };
    const changesText = c => c ? Object.entries(c).map(([k, [a, b]]) => `${k}: ${a === "" || a == null ? "(empty)" : a} -> ${b === "" || b == null ? "(empty)" : b}`).join("; ") : "";
    const header = ["Seq", "Time (IST)", "Time (UTC)", "Actor", "Role", "IP", "Action", "Type", "Target", "Tenant", "Changes", "Details", "Result"];
    const lines = [header.map(cell).join(",")];
    for (const e of rows) {
      lines.push([e.seq, istDateTimeSec(e.ts), e.ts, e.actor, e.actorRole, e.ip, e.action, e.type, e.label, e.clientName, changesText(e.changes), e.detail ? JSON.stringify(e.detail) : "", e.result ? JSON.stringify(e.result) : ""].map(cell).join(","));
    }
    audit(req, "audit.export", { detail: { rows: rows.length, filters: auditSafeBody(req.query) } });
    res.setHeader("Content-Type", "text/csv; charset=utf-8");
    res.setHeader("Content-Disposition", `attachment; filename="cadence-audit-${istDate(new Date())}.csv"`);
    res.send("﻿" + lines.join("\r\n"));
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Could not export the audit log" });
  }
});

app.get("/api/backups", requireAdmin, (req, res) => {
  res.json({ ok: true, dir: BACKUP_DIR, keep: BACKUP_KEEP, everyHours: BACKUP_INTERVAL_HOURS, backups: listBackups() });
});

app.post("/api/backups/run", requireAdmin, async (req, res) => {
  try {
    const made = await createBackup(`manual (${req.user.email})`);
    res.json({ ok: true, ...made, backups: listBackups() });
  } catch (e) {
    console.error("[backup] manual backup failed:", e.message);
    res.status(500).json({ error: "Backup failed: " + e.message });
  }
});

app.get("/api/settings/logs", requireAdmin, (req, res) => {
  const maxLines = Math.min(Number(req.query.lines) || 300, 1000);
  try {
    const raw = fs.readFileSync(LOG_FILE, "utf8");
    const allLines = raw.split("\n").filter(Boolean);
    // The file stores UTC (what the audit and other tools expect); show IST here.
    const lines = allLines.slice(-maxLines).map(l => l.replace(/^\[(\d{4}-\d{2}-\d{2}T[\d:.]+Z)\]/, (m, ts) => `[${istDateTimeSec(ts)} IST]`));
    res.json({ ok: true, lines, totalLines: allLines.length });
  } catch (e) {
    res.json({ ok: true, lines: [], totalLines: 0 });
  }
});

// Real ClickUp members for the UI to build a picker from — so "who is
// this owner/assignee" is a scroll-and-select instead of a typed guess
// against 15-20 names. Returns an empty list rather than an error if
// ClickUp isn't configured yet, so the rest of the app keeps working.
app.get("/api/clickup/members", async (req, res) => {
  try {
    const members = await fetchClickUpMembers();
    res.json({ ok: true, members: members.map(m => ({ id: m.id, username: m.username, email: m.email })) });
  } catch (e) {
    console.error("[clickup] could not load members:", describeError(e));
    res.json({ ok: true, members: [], error: describeError(e) });
  }
});

// Full replace for an admin (unchanged behavior — admins see the whole
// state, so a blanket overwrite is safe). For an account manager, whose
// GET /api/data was already filtered to their own tenants, a blanket
// overwrite of the SAME shape would silently wipe out every other tenant's
// data — so their save only replaces records within clients/meetings/
// actionItems that belong to their assignedTenantIds; everything outside
// their scope (including `users`) is left untouched no matter what the
// request body contains.
app.post("/api/data", async (req, res) => {
  try {
    const incoming = req.body || {};
    await serialize(async () => {
      ensureDb();
      const db = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
      const auditBefore = auditDataMaps(db);
      const prevItems = new Map((db.actionItems || []).map(i => [i.id, i]));
      const prevClients = new Map((db.clients || []).map(c => [c.id, c]));
      const prevMeetings = new Map((db.meetings || []).map(m => [m.id, m]));
      if (req.user.role === "admin" || req.user.role === "superadmin") {
        // users/authSecret are server-owned — never accepted from a client
        // body, regardless of role. Everything else is a full replace.
        // Also server-owned (changed only through their own endpoints, so a
        // stale browser copy must never overwrite them): inbound inquiries
        // (the browser only holds the pending ones — saving that back used
        // to erase every dismissed/linked inquiry and its "already seen"
        // id), risks, tracker templates, and the ignore/dismissed lists.
        // The sync "scanned up to" markers and the already-classified email
        // list are the server's own bookkeeping too: a stale browser copy
        // would wind them back (undoing a deliberate rewind, or re-reading
        // mail that was already handled).
        const { users, authSecret, engagements, customProducts, acceptances,
                inboundInquiries, risks, trackerTemplates, dismissedExternalIds, ignoredSenderDomains,
                mailScanLastRunAt, zohoLastImportAt, fathomLastSyncedAt, firefliesLastSyncedAt, autoSyncLastRunAt, mailClassifiedIds,
                notetakerJoins, dueTrackingStartedAt, knowledgeBase, kbSeq,
                complianceActivities, complianceCustomerMap, complianceLastSyncAt, complianceLastResult, ...rest } = incoming;
        Object.assign(db, rest);
      } else {
        const allowed = new Set(req.user.assignedTenantIds || []);
        for (const key of ["clients", "meetings", "actionItems"]) {
          const incomingArr = Array.isArray(incoming[key]) ? incoming[key] : [];
          const idOf = key === "clients" ? (r => r.id) : (r => r.clientId);
          const outsideScope = (db[key] || []).filter(rec => !allowed.has(idOf(rec)));
          const withinScopeIncoming = incomingArr.filter(rec => allowed.has(idOf(rec)));
          db[key] = [...outsideScope, ...withinScopeIncoming];
        }
      }
      restoreServerOwned(db, prevItems, prevClients, prevMeetings);
      // No due-date diff here: real edits go through PATCH /api/action-items/:id, so a difference in a blanket save is just a stale browser copy, not an extension.
      applyTaskMeta(db, null);
      writeDbFile(db);
      try { auditDataDiff(auditBefore, auditDataMaps(db), req); }
      catch (e) { console.error("[audit] could not diff autosave:", e.message); }
    });
    res.json({ ok: true });
  } catch (e) {
    res.status(500).json({ error: "Could not write data file" });
  }
});

// nxg360 posture-tool findings land here as pending-approval action items.
// Expected body: { clientId, findings: [{ title, tool?, owner?, due? }, ...] }
// (or a single finding's fields at the top level instead of `findings`).
app.post("/api/webhook/nxg360", requireWebhookSecret("NXG360_WEBHOOK_SECRET"), async (req, res) => {
  try {
    const body = req.body || {};
    const clientId = body.clientId;
    if (!clientId) return res.status(400).json({ error: "clientId is required" });

    const rawFindings = Array.isArray(body.findings) ? body.findings
      : (pick(body, ["title", "description", "summary", "text"]) ? [body] : []);
    const findings = rawFindings.map(normalizeExternalItem).filter(Boolean);
    if (!findings.length) {
      return res.status(400).json({ error: "No valid findings in payload (each needs at least a title/description)" });
    }

    const created = await withDb(db => {
      const client = db.clients.find(c => c.id === clientId);
      if (!client) throw new WebhookError(404, `Unknown clientId: ${clientId}`);
      const items = findings.map(f => ({
        id: uid("a"), clientId, meetingId: null,
        title: f.title, tool: f.tool, owner: f.owner, due: f.due,
        status: "pending_approval", source: "ai",
        createdAt: new Date().toISOString(), closedAt: null
      }));
      db.actionItems.push(...items);
      return items;
    });

    res.json({ ok: true, created });
  } catch (e) {
    if (e instanceof WebhookError) return res.status(e.status).json({ error: e.message });
    console.error(e);
    res.status(500).json({ error: "Could not process nxg360 webhook" });
  }
});

// Dev/testing only — runs hand-written mock "findings" (stand-ins for real
// Zoho Desk tickets or M365 emails) through the exact same staging +
// duplicate-check pipeline runZohoDeskImport/runM365MailScan will use once
// wired to real credentials, so that whole flow — including duplicate
// detection against this tenant's real existing action items — can be
// verified end to end in the actual Approvals screen before either
// external API is touched. Admin-only since it writes real data.
app.post("/api/dev/simulate-agent", requireAdmin, async (req, res) => {
  try {
    const { clientId, source, findings } = req.body || {};
    if (!clientId) return res.status(400).json({ error: "clientId is required" });
    if (!Array.isArray(findings) || !findings.length) return res.status(400).json({ error: "findings[] is required — each needs at least a title" });
    ensureDb();
    const snapshot = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    if (!snapshot.clients.find(c => c.id === clientId)) return res.status(404).json({ error: "Unknown clientId" });
    const src = source === "email" ? "email" : "zoho";
    const items = [];
    const clickupCache = new Map();
    for (const f of findings) {
      if (!f || !String(f.title || "").trim()) continue;
      items.push(await buildExternalFindingItem(snapshot, {
        clientId, title: f.title, tool: f.tool, owner: f.owner, due: f.due, notes: f.notes, source: src
      }, clickupCache));
    }
    if (!items.length) return res.status(400).json({ error: "No finding had a usable title" });
    const created = await withDb(db => { db.actionItems.push(...items); return items; });
    res.json({ ok: true, created });
  } catch (e) {
    console.error("[dev] simulate-agent failed:", describeError(e));
    res.status(500).json({ error: e.message || "Simulation failed" });
  }
});

// Meeting-notetaker (Fireflies/Otter/Fathom) detected action items land here.
// Expected body: { clientId, meetingTitle?, meetingDate?, items: [{ title, owner?, due?, tool? }, ...] }
// Attaches to an existing meeting (matched on clientId + date + title) or
// creates one if no match is found.
app.post("/api/webhook/notetaker", requireWebhookSecret("NOTETAKER_WEBHOOK_SECRET"), async (req, res) => {
  try {
    const body = req.body || {};
    const clientId = body.clientId;
    if (!clientId) return res.status(400).json({ error: "clientId is required" });

    const rawItems = Array.isArray(body.items) ? body.items
      : Array.isArray(body.actionItems) ? body.actionItems : [];
    const items = rawItems.map(normalizeExternalItem).filter(Boolean);
    if (!items.length) {
      return res.status(400).json({ error: "No valid action items in payload" });
    }

    const meetingTitle = pick(body, ["meetingTitle", "title"]) || "Notetaker sync";
    const meetingDate = pick(body, ["meetingDate", "date"]) || today();

    const result = await withDb(db => ingestNotetakerItems(db, { clientId, meetingTitle, meetingDate, items }));

    res.json({ ok: true, meetingId: result.meeting.id, created: result.created });
  } catch (e) {
    if (e instanceof WebhookError) return res.status(e.status).json({ error: e.message });
    console.error(e);
    res.status(500).json({ error: "Could not process notetaker webhook" });
  }
});

// Shared by the webhook and the polling sync below — a Fathom "Meeting"
// object (same schema either way) reduced to what Cadence needs: the
// extracted items, the external attendee domain(s) to resolve a tenant
// from, and a meeting title/date to file them under.
function parseFathomMeeting(body) {
  const rawItems = Array.isArray(body.action_items) ? body.action_items : [];
  const items = rawItems.map(normalizeFathomActionItem).filter(Boolean);

  const invitees = Array.isArray(body.calendar_invitees) ? body.calendar_invitees : [];
  const externalDomains = [...new Set(
    invitees.map(inv => inv && inv.domain).filter(d => d && d.toLowerCase() !== INTERNAL_DOMAIN.toLowerCase())
  )];

  const meetingTitle = pick(body, ["meeting_title", "title"]) || "Fathom sync";
  const meetingDate = istDate(pick(body, ["scheduled_start_time", "recording_start_time"]) || new Date());

  return { items, externalDomains, meetingTitle, meetingDate };
}

// Fathom's "new meeting content ready" webhook lands here directly — no
// bridge script needed, since Fathom can include extracted action items
// right in the payload (set include_action_items: true when registering
// the webhook in Fathom's settings). Only reachable once Cadence is hosted
// somewhere Fathom's servers can reach — see /api/fathom/sync-meetings for
// the localhost-safe alternative used until then.
// Client is resolved automatically: Cadence looks at calendar_invitees,
// finds the attendee domain that isn't INTERNAL_DOMAIN, and matches it
// against each tenant's `domain` field. Ambiguous or unmatched meetings
// are rejected rather than guessed at.
app.post("/api/webhook/fathom", requireWebhookSecret("FATHOM_WEBHOOK_SECRET"), async (req, res) => {
  try {
    const { items, externalDomains, meetingTitle, meetingDate } = parseFathomMeeting(req.body || {});
    if (!items.length) {
      return res.json({ ok: true, skipped: "No action items on this meeting" });
    }
    if (externalDomains.length !== 1) {
      return res.status(400).json({
        error: externalDomains.length === 0
          ? "Could not identify the client — no external attendee domain found on this meeting"
          : `Could not identify the client — multiple external domains on this meeting: ${externalDomains.join(", ")}`
      });
    }
    const domain = externalDomains[0];

    const result = await withDb(db => {
      const client = db.clients.find(c => (c.domain || "").toLowerCase() === domain.toLowerCase());
      if (!client) throw new WebhookError(404, `No tenant matches attendee domain: ${domain}`);
      return ingestNotetakerItems(db, { clientId: client.id, meetingTitle, meetingDate, items });
    });

    res.json({ ok: true, meetingId: result.meeting.id, created: result.created });
  } catch (e) {
    if (e instanceof WebhookError) return res.status(e.status).json({ error: e.message });
    console.error(e);
    res.status(500).json({ error: "Could not process Fathom webhook" });
  }
});

// Fetches meetings created after `createdAfter` (or all of them, the first
// time) with action items included in the same call — Fathom's API
// supports this directly, no per-meeting follow-up request needed.
async function fetchFathomMeetings(createdAfter) {
  const key = process.env.FATHOM_API_KEY;
  if (!key) throw new Error("FATHOM_API_KEY is not set");
  const params = new URLSearchParams({ include_action_items: "true" });
  if (createdAfter) params.set("created_after", createdAfter);
  const res = await fetch(`https://api.fathom.ai/external/v1/meetings?${params}`, {
    headers: { "X-Api-Key": key }
  });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(`Fathom API ${res.status}: ${text.slice(0, 200)}`);
  }
  const data = await res.json();
  return Array.isArray(data.items) ? data.items : [];
}

// The "Sync from Fathom" button. Cadence pulls new meetings itself instead
// of waiting for Fathom's webhook — same reasoning as the ClickUp sync:
// this is an outbound call, so it works from localhost with no hosting or
// auth changes needed. Remembers the newest meeting it's seen
// (fathomLastSyncedAt) so repeat syncs only look at what's new.
// Core logic behind the "Sync from Fathom" button — pulled out so both the
// route handler and the automatic background cycle (see runAutoSyncCycle
// near the bottom of this file) can call it without duplicating anything.
async function runFathomSync() {
  ensureDb();
  const snapshot = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
  const since = snapshot.fathomLastSyncedAt || null;

  const meetings = await fetchFathomMeetings(since);
  let latestSeen = since;
  let created = 0;
  const skipped = [];

  for (const raw of meetings) {
    const parsed = parseFathomMeeting(raw);
    if (raw.created_at && (!latestSeen || raw.created_at > latestSeen)) latestSeen = raw.created_at;

    if (!parsed.items.length) { skipped.push({ meeting: parsed.meetingTitle, reason: "no action items" }); continue; }

    await withDb(db => {
      const scheduled = findScheduledMeeting(db, { title: parsed.meetingTitle, date: parsed.meetingDate });
      if (!scheduled) { skipped.push({ meeting: parsed.meetingTitle, reason: "not a meeting scheduled via Cadence" }); return; }
      const r = ingestNotetakerItems(db, {
        clientId: scheduled.clientId, meetingTitle: parsed.meetingTitle, meetingDate: parsed.meetingDate, items: parsed.items
      });
      created += r.created.length;
    });
  }

  await withDb(db => { db.fathomLastSyncedAt = latestSeen || new Date().toISOString(); });

  return { meetingsChecked: meetings.length, created, skipped };
}

app.post("/api/fathom/sync-meetings", requireAdmin, async (req, res) => {
  try {
    const result = await runFathomSync();
    res.json({ ok: true, ...result });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: e.message || "Could not sync from Fathom" });
  }
});

// Fireflies' summary.action_items comes back as a single formatted string,
// not a structured array like Fathom's — verified against real transcripts
// pulled from the account (including Hindi-language meetings). The actual
// shape is: a bold name alone on its own line ("**Sachin Kumar**"), which
// owns every following line until the next bold-name line or a blank line;
// each item line ends with a "(MM:SS)" timestamp reference that's stripped
// off. No bullet markers are used.
function parseFirefliesActionItemsText(text) {
  if (!text || typeof text !== "string") return [];
  const lines = text.split("\n").map(l => l.trim()).filter(Boolean);
  const items = [];
  let currentOwner = "";
  for (const line of lines) {
    const headerMatch = line.match(/^\*\*(.+?)\*\*$/);
    if (headerMatch) {
      currentOwner = headerMatch[1].trim();
      continue;
    }
    const title = line.replace(/\s*\(\d{1,2}:\d{2}(?::\d{2})?\)\s*$/, "").trim();
    if (!title) continue;
    items.push({ title, tool: "General", owner: currentOwner, due: "" });
  }
  return items;
}

// Shared by the polling sync — a Fireflies "Transcript" object reduced to
// what Cadence needs. Attendee domains come from meeting_attendees' emails,
// falling back to the plain participants email list if that's empty.
function parseFirefliesMeeting(raw) {
  const items = parseFirefliesActionItemsText(raw.summary && raw.summary.action_items);

  const attendeeEmails = Array.isArray(raw.meeting_attendees) && raw.meeting_attendees.length
    ? raw.meeting_attendees.map(a => a.email).filter(Boolean)
    : (Array.isArray(raw.participants) ? raw.participants.filter(Boolean) : []);
  const externalDomains = [...new Set(
    attendeeEmails
      .map(e => (String(e).split("@")[1] || "").toLowerCase())
      .filter(d => d && d !== INTERNAL_DOMAIN.toLowerCase())
  )];

  const meetingTitle = raw.title || "Fireflies sync";
  const meetingDate = istDate(typeof raw.date === "number" ? new Date(raw.date) : new Date());

  return { items, externalDomains, meetingTitle, meetingDate };
}

// Flattens Fireflies' per-sentence transcript into plain "Speaker: text"
// lines for the independent-extraction prompt below.
function formatTranscriptSentences(sentences) {
  if (!Array.isArray(sentences) || !sentences.length) return "";
  return sentences.map(s => `${s.speaker_name || "Unknown"}: ${s.text}`).join("\n");
}

// Pulls a JSON object out of a model response even if it's wrapped in
// markdown fences or has stray text around it — models don't always honor
// "JSON only" instructions exactly.
function extractJsonObject(text) {
  let t = (text || "").trim().replace(/^```(?:json)?\s*/i, "").replace(/```\s*$/, "").trim();
  const start = t.indexOf("{");
  const end = t.lastIndexOf("}");
  if (start === -1 || end === -1 || end < start) throw new Error("No JSON object found in model response");
  return JSON.parse(t.slice(start, end + 1));
}

// reasoning_effort matters a lot here — Groq's reasoning models (gpt-oss,
// Qwen3) spend completion tokens on internal chain-of-thought before
// writing the final answer; at default/"low" effort a real reconciliation
// prompt burned most of the 900-token budget on reasoning and got cut off
// mid-JSON (finish_reason "length"). Confirmed live per model:
// - openai/gpt-oss-* only accepts low/medium/high (rejects "none" with a
//   400) — "low" is the minimum, and was enough to leave room for output.
// - qwen/qwen3.8-27b accepts "none", which fully disables reasoning
//   tokens and reliably leaves the whole budget for the JSON itself.
// 900, not 1200 — this account's free-tier output-tokens-per-minute cap
// for at least qwen/qwen3.8-27b rejects any single request whose
// max_completion_tokens exceeds 1000, confirmed live ("Request too
// large... OTPM Limit 1000, Requested 1200").
const GROQ_REASONING_EFFORT = { "openai/gpt-oss-120b": "low", "qwen/qwen3.8-27b": "none" };

// Groq's free tier meters tokens and requests PER MINUTE across the whole
// organisation, and everything in Cadence shares that one budget — the
// post-meeting transcript check, minutes of meeting, agenda suggestions, the
// duplicate check and the email classifier. A 429 is therefore normal, not a
// failure: Groq says how long to wait ("retry-after" header, or "try again in
// 4.5s" in the message), so callGroq waits that long and tries again instead
// of giving up. A wait that is too long to be worth holding the request open
// for (a daily limit, say) raises a plain-English error instead.
// At most GROQ_MAX_CONCURRENT calls are in flight at once so a burst — eight
// emails classified together — doesn't blow through the per-minute request
// cap by itself; a call a person is waiting on (interactive) goes first.
const GROQ_MAX_CONCURRENT = 2;
let groqActive = 0;
const groqWaiters = [];
async function groqSlot(fn, interactive) {
  if (groqActive >= GROQ_MAX_CONCURRENT) {
    await new Promise(resolve => { if (interactive) groqWaiters.unshift(resolve); else groqWaiters.push(resolve); });
  }
  groqActive++;
  try { return await fn(); }
  finally { groqActive--; const next = groqWaiters.shift(); if (next) next(); }
}
function groqRetryDelayMs(res, bodyText) {
  const header = Number(res.headers.get("retry-after"));
  if (Number.isFinite(header) && header > 0) return Math.ceil(header * 1000) + 250;
  const m = /try again in ([0-9.]+(?:ms|[hms])(?:[0-9.]+(?:ms|[hms]))*)/i.exec(bodyText || "");
  if (m) {
    const unit = { ms: 1, s: 1000, m: 60000, h: 3600000 };
    let ms = 0;
    for (const [, n, u] of m[1].matchAll(/([0-9.]+)(ms|h|m|s)/gi)) ms += parseFloat(n) * unit[u.toLowerCase()];
    if (ms > 0) return Math.ceil(ms) + 250;
  }
  return 5000;
}

async function callGroq(prompt, model, { interactive = false } = {}) {
  const key = process.env.GROQ_API_KEY;
  if (!key) throw new Error("GROQ_API_KEY is not set");
  const reasoningEffort = GROQ_REASONING_EFFORT[model] || "low";
  const maxWaitMs = interactive ? 60000 : 45000;
  // The wait budget counts from when this call is actually sent, not from
  // when it joined the queue — otherwise a call stuck behind others in a big
  // batch would have no budget left for its own retry.
  let startedAt = 0;
  for (let attempt = 0; ; attempt++) {
    const res = await groqSlot(() => {
      if (!startedAt) startedAt = Date.now();
      return fetch("https://api.groq.com/openai/v1/chat/completions", {
        method: "POST",
        headers: { "Authorization": `Bearer ${key}`, "Content-Type": "application/json" },
        body: JSON.stringify({ model, max_completion_tokens: 900, reasoning_effort: reasoningEffort, messages: [{ role: "user", content: prompt }] })
      });
    }, interactive);
    if (res.ok) {
      const data = await res.json();
      const text = (data.choices && data.choices[0] && data.choices[0].message && data.choices[0].message.content || "").trim();
      if (!text) throw new Error("Empty response from Groq");
      return text;
    }
    const body = await res.text().catch(() => "");
    if (res.status === 429 || res.status >= 500) {
      const waitMs = res.status === 429 ? groqRetryDelayMs(res, body) : 2000 * (attempt + 1);
      if (attempt < 3 && Date.now() - startedAt + waitMs <= maxWaitMs) {
        console.log(`[groq] ${res.status} on ${model} — waiting ${(waitMs / 1000).toFixed(1)}s, then retrying (attempt ${attempt + 2})`);
        await sleepMs(waitMs);
        continue;
      }
      if (res.status === 429) {
        const kind = (/\((ITPM|OTPM|TPM|RPM|TPD|RPD)\)/.exec(body) || [])[1] || "rate";
        const secs = Math.ceil(waitMs / 1000);
        const when = secs >= 90 ? `about ${Math.ceil(secs / 60)} minutes` : `about ${secs} seconds`;
        const err = new Error(`Groq's free-tier ${kind} limit is used up right now — wait ${when} and try again. (Groq API 429, ${model})`);
        err.groqRateLimited = true;
        err.retryAfterSec = secs;
        throw err;
      }
    }
    throw new Error(`Groq API ${res.status}: ${body.slice(0, 200)}`);
  }
}

// Stage 2 of the verification pipeline: an independent action-item pass
// straight off the raw transcript — deliberately never shown Fireflies'
// own list, so it's a genuine second opinion rather than a rubber stamp.
// The whole point of an "independent verifier" is that it actually reads
// everything Fireflies read, but openai/gpt-oss-120b's free tier here caps
// at 8,000 tokens/minute total (prompt + response combined) — not a
// context-window limit, a real per-minute budget. Two live data points on
// real Hindi/English business-call transcripts: 18,360 chars needed ~7,585
// tokens (~0.41 tokens/char), and 24,000 chars needed 9,018 (~0.38) — both
// well above the ~0.25 tokens/char a plain-English estimate would predict,
// because Devanagari script and code-switched text just tokenize less
// efficiently. 15,000 chars, with ~500 reserved for the prompt itself and
// 900 for the response, stays safely under 8,000 even at the denser
// observed ratio; a transcript longer than that still gets truncated
// rather than reliably 413/429-ing the whole extraction.
async function extractActionItemsWithGroq(transcriptText) {
  const prompt = `You are analysing a raw meeting transcript to independently extract concrete action items — things someone specifically committed to doing, not general discussion or small talk.

This is machine speech-to-text from a real business call between Indian colleagues, and it very often mixes Hindi and English in the same sentence (Hinglish) — words may be transliterated, phrasing can be fragmented or grammatically broken, and the speech-to-text engine sometimes mangles individual words entirely. Read past the transcription noise and code-switching to understand the underlying business meaning in either language, the way a bilingual Hindi-English listener would — do not require clean English grammar or discard something just because the phrasing is fragmented or partly in Hindi. For example "Hamari promote karo pending front office key list" and "promote/follow up on the pending front office key list" mean the same thing — extract the real intent behind it, not a literal transcription. A short imperative fragment ("verify the report," "schedule the training session") is still a real commitment even without a full grammatical sentence around it.

Still only extract genuine commitments actually present in the transcript — never invent one, and don't pad the list with greetings or small talk. If there truly are no action items, respond {"items":[]}.

Respond with ONLY a JSON object of this exact shape: {"items":[{"title":"...","owner":"..."}]}. Write each "title" as a clean, concise English phrase regardless of what language it was spoken in. "owner" is the person's name if the transcript clearly assigns the item to them, otherwise an empty string. No text outside the JSON.

Transcript:
${transcriptText.slice(0, 15000)}`;
  const parsed = extractJsonObject(await callGroq(prompt, "openai/gpt-oss-120b"));
  const items = Array.isArray(parsed.items) ? parsed.items : [];
  return items
    .filter(i => i && typeof i.title === "string" && i.title.trim())
    .map(i => ({ title: i.title.trim(), owner: (i.owner || "").trim() }));
}

// Stage 3: an independent verifier — deliberately a different model than
// the extraction step — cross-checks Fireflies' list against Groq's
// independent one and produces the final list that actually reaches the
// approval queue. Items both sources agree on are marked "high"
// confidence; items only one source caught are kept but marked
// "single-source" rather than silently dropped or silently trusted.
async function reconcileActionItems(firefliesItems, groqItems) {
  const listA = firefliesItems.map(i => ({ title: i.title, owner: i.owner || "" }));
  const listB = groqItems;
  if (!listA.length && !listB.length) return [];

  const prompt = `You are reconciling two independent extractions of action items from the same meeting transcript, produced by different methods.

List A (source: Fireflies notetaker, ${listA.length} items): ${JSON.stringify(listA)}
List B (source: independent transcript analysis, ${listB.length} items): ${JSON.stringify(listB)}

Your only job is cross-referencing A against B — you are NOT summarizing or editorially cleaning up either list. Rules:
1. Every single item in List A must appear in your output, either merged with a matching List B item (confidence "high") or on its own (confidence "single-source"). Do not merge two List A items together with each other, even if they seem related — each stays a separate output item unless it has a genuine List B counterpart.
2. Any List B item with no List A counterpart is also included on its own, confidence "single-source".
3. "Merge" means: the SAME output item represents one A item + one B item that describe the same real-world task. Pick ONE final title for it — whichever of the two original titles is clearer/more complete — never concatenate or combine both titles together. It does not mean combining multiple A items into a broader summary.
4. Do not invent any item not present in either list. Preserve each item's original meaning and specificity as closely as possible — do not rewrite into broader/vaguer language, and do not add detail that wasn't there.
5. List A's titles may be in Hindi, Hinglish, or mixed language (Fireflies' own extraction doesn't normalize this) — List B's are already plain English. Every title in your output must be plain English regardless of which list it came from: translate a Hindi/Hinglish List A title into a clean, concise English phrase that preserves its exact original meaning. This is translation, not summarization — don't lose specificity in the process, just change the language it's written in.
6. Your output must never contain fewer than List A's own ${listA.length} items, since every A item is kept one way or another (merged ones just count once).

Respond with ONLY a JSON object of this exact shape: {"items":[{"title":"...","owner":"...","confidence":"high"|"single-source"}]}. Every "title" must be in English. No text outside the JSON.`;
  const parsed = extractJsonObject(await callGroq(prompt, "qwen/qwen3.8-27b"));
  const items = Array.isArray(parsed.items) ? parsed.items : [];
  return items
    .filter(i => i && typeof i.title === "string" && i.title.trim())
    .map(i => ({
      title: i.title.trim(), tool: "General", owner: (i.owner || "").trim(), due: "",
      confidence: i.confidence === "high" ? "high" : "single-source"
    }));
}

// Safety net for Approvals staying English even when the full pipeline
// couldn't run: reconcileActionItems already translates whenever it runs,
// but the fallback to Fireflies' own raw items (Groq unavailable, the
// transcript not ready yet, or the pipeline call itself failing) skips
// that translation entirely — Fireflies' own extraction is never
// English-normalized on its own. Only called on that fallback path (see
// the reference-equality check at the call site), so this never spends an
// extra Groq call on the common case where reconciliation already
// produced English titles.
async function ensureItemsInEnglish(items) {
  if (!items.length || !process.env.GROQ_API_KEY) return items;
  try {
    const prompt = `The following is a JSON list of action item titles extracted from a business meeting transcript. Some may already be in English; others may be in Hindi, Hinglish, or mixed language. Translate every title into a clean, concise English phrase that preserves its exact original meaning — this is translation, not summarization, so keep the same specificity. A title already in English should come back unchanged (only trivial cleanup, never rewritten). Return the exact same number of items, in the exact same order, as given.

Items: ${JSON.stringify(items.map(i => ({ title: i.title, owner: i.owner || "" })))}

Respond with ONLY a JSON object of this exact shape: {"items":[{"title":"...","owner":"..."}]}, the same length and order as given. No text outside the JSON.`;
    const parsed = extractJsonObject(await callGroq(prompt, "openai/gpt-oss-120b"));
    const translated = Array.isArray(parsed.items) ? parsed.items : [];
    if (translated.length !== items.length) return items; // mismatched shape — don't risk misapplying it
    return items.map((orig, idx) => ({
      ...orig,
      title: (translated[idx] && typeof translated[idx].title === "string" && translated[idx].title.trim()) || orig.title
    }));
  } catch (e) {
    console.error("[groq] title-translation safety net failed, keeping original titles:", e.message);
    return items;
  }
}

// Stage 4 of the verification pipeline, and the one piece of the 3-agent
// plan (Zoho Desk import / M365 mail scan / dedup-quality-check) that
// needs no external credentials at all — so it's built and real today,
// not mocked. A candidate item can duplicate something this tenant already
// has regardless of where either one came from: a task a customer already
// asked for and got approved, then mentions again in a separate email —
// that's still the same real task, just a second signal for it, not a new
// one. Checked against every action item for the tenant, any status
// (pending, open, done), not just what's on one meeting. A cheap exact-
// title match short-circuits before spending a Groq call; the fuzzy check
// (different phrasing, same real task) only runs when that's inconclusive.
async function findPossibleDuplicate(db, clientId, candidateTitle) {
  const title = String(candidateTitle || "").trim();
  if (!title) return null;
  const existing = (db.actionItems || []).filter(i => i.clientId === clientId && i.title && i.title.trim());
  if (!existing.length) return null;
  const exact = existing.find(i => i.title.trim().toLowerCase() === title.toLowerCase());
  if (exact) return { id: exact.id, title: exact.title, reason: "identical title" };
  if (!process.env.GROQ_API_KEY) return null;
  const pool = existing.slice(-60); // most-recent 60 is plenty for one tenant and keeps the prompt small
  const list = pool.map((i, idx) => `${idx + 1}. ${i.title}`).join("\n");
  const prompt = `You are checking whether a NEW action item is really the same real-world task as one already tracked for this customer, just described differently — for example "reset the SSO config" and "SSO configuration reset" are the same task; "renew the Zscaler licence" and "over-utilised Zscaler licence" are NOT (related, but different tasks).

New item: "${title}"

Already-tracked items for this customer:
${list}

If the new item is genuinely the same real task as one of these, respond with ONLY {"duplicateOf": <its number>, "reason": "a short phrase why"}. If it's different — even if related, about the same tool, or a natural follow-up — respond with ONLY {"duplicateOf": null}. No text outside the JSON.`;
  try {
    const parsed = extractJsonObject(await callGroq(prompt, "qwen/qwen3.8-27b"));
    const n = Number(parsed.duplicateOf);
    if (Number.isInteger(n) && n >= 1 && n <= pool.length) {
      const match = pool[n - 1];
      return { id: match.id, title: match.title, reason: (parsed.reason || "").trim() || "means the same thing" };
    }
  } catch (e) {
    console.error("[dedup] Groq duplicate check failed:", describeError(e));
  }
  return null;
}

// Every real task in a tenant's ClickUp Folder right now, across every List
// in it — fetched once per sync run and cached (by folderId) in the Map the
// caller passes in, since a busy cycle can route dozens of Zoho/M365
// findings for the same tenant and this would otherwise be one ClickUp call
// per finding. Failures are cached too (as an empty array) so one bad call
// doesn't get retried for every remaining finding in the same run.
async function getClickUpFolderTasksCached(folderId, cache) {
  if (!folderId || !cache) return [];
  if (cache.has(folderId)) return cache.get(folderId);
  try {
    const lists = await fetchClickUpFolderLists(folderId);
    const all = [];
    for (const l of lists) {
      const tasks = await fetchClickUpListTasks(l.id);
      tasks.forEach(t => all.push({ id: t.id, name: t.name, url: t.url }));
    }
    cache.set(folderId, all);
    return all;
  } catch (e) {
    console.error("[dedup] live ClickUp fetch failed:", describeError(e));
    cache.set(folderId, []);
    return [];
  }
}
function normalizeTitle(s) {
  return String(s || "").toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
}
// A cheap, no-LLM existence check against real ClickUp task titles —
// deliberately NOT another Groq call. This runs on top of the Groq-based
// local-duplicate check in findPossibleDuplicate (which only sees Cadence's
// own actionItems mirror); this one catches the case that check can't: a
// task already created directly in ClickUp — by a human, or by Cadence
// itself with a since-broken link — that has no matching local record at
// all. Normalized exact-or-containment match is enough for "does this
// already exist," which is a different, coarser question than "is this a
// soft duplicate."
function findExistingClickUpTask(liveTasks, candidateTitle) {
  const norm = normalizeTitle(candidateTitle);
  if (!norm || !liveTasks || !liveTasks.length) return null;
  for (const t of liveTasks) {
    const tn = normalizeTitle(t.name);
    if (!tn) continue;
    if (tn === norm || (tn.length > 8 && norm.includes(tn)) || (norm.length > 8 && tn.includes(norm))) {
      return { id: t.id, name: t.name, url: t.url };
    }
  }
  return null;
}

// Turns one external finding (a Zoho Desk ticket, a customer email, a
// manually-simulated one for testing) into a ready-to-push pending-
// approval action item, already duplicate-checked. Read-only against `db`
// — a snapshot is fine — the caller still does the actual push inside its
// own withDb, same split used elsewhere (e.g. loadTrackerContext).
// `clickupCache` is the per-run Map from getClickUpFolderTasksCached — only
// passed (and only checked) for Zoho/M365-sourced findings, since a
// meeting-sourced or manually-logged item was never at risk of already
// existing in ClickUp under a different, disconnected record.
async function buildExternalFindingItem(db, { clientId, title, tool, owner, due, notes, source, meetingId, engagementId, externalId }, clickupCache) {
  const dup = await findPossibleDuplicate(db, clientId, title);
  let clickupExisting = null;
  if (clickupCache && (source === "zoho" || source === "email")) {
    const client = (db.clients || []).find(c => c.id === clientId);
    if (client && client.clickupFolderId) {
      const liveTasks = await getClickUpFolderTasksCached(client.clickupFolderId, clickupCache);
      clickupExisting = findExistingClickUpTask(liveTasks, title);
    }
  }
  return {
    id: uid("a"), clientId, meetingId: meetingId || null, engagementId: engagementId || null,
    title: String(title).trim(), tool: tool || "General", owner: owner || "", due: due || "",
    status: "pending_approval", source: source || "ai",
    createdAt: new Date().toISOString(), closedAt: null, notes: notes || "",
    ...(externalId ? { externalId } : {}),
    ...(dup ? { possibleDuplicateOf: dup.id, possibleDuplicateReason: dup.reason } : {}),
    ...(clickupExisting ? { existsInClickUp: true, existingClickUpTaskId: clickupExisting.id, existingClickUpTaskName: clickupExisting.name, existingClickUpTaskUrl: clickupExisting.url } : {})
  };
}

// A finding whose sender domain matches a known tenant is staged straight
// into that tenant's Approvals (dedup-checked); one that matches nobody —
// a genuinely new prospect, or an existing customer emailing from a domain
// Cadence doesn't have on file — lands in db.inboundInquiries instead, for
// an admin to either create the tenant or link it to an existing one from
// the Admin Console's "New Inquiries" page. Nothing is ever silently
// dropped just because the domain wasn't recognized. `db` is a snapshot —
// read-only in here, same split as buildExternalFindingItem; the caller
// does the actual push inside its own withDb.
function isVendorNoiseDomain(domain) {
  for (const noise of VENDOR_NOISE_DOMAINS) { if (domain === noise || domain.endsWith("." + noise)) return true; }
  return false;
}
// Domains an admin chose to ignore from the Inbound page ("Dismiss & ignore
// this sender") — stored in the db, unlike the hardcoded vendor list above,
// so they can be added and restored without a code change.
function isIgnoredDomain(db, domain) {
  return (db.ignoredSenderDomains || []).some(d => domain === d.domain || domain.endsWith("." + d.domain));
}
// A deleted pending item's externalId is remembered here so the next sync
// doesn't import the very same Zoho ticket again (the sync's own "already
// seen" check only looked at items still present).
function dismissedExternalIdSet(db) { return (db.dismissedExternalIds || []).map(d => d.externalId); }
function dismissPendingItems(db, ids, user) {
  const idSet = new Set(ids);
  const removed = (db.actionItems || []).filter(i => idSet.has(i.id) && i.status === "pending_approval");
  if (!removed.length) return [];
  const removedIds = new Set(removed.map(i => i.id));
  db.actionItems = db.actionItems.filter(i => !removedIds.has(i.id));
  if (!Array.isArray(db.dismissedExternalIds)) db.dismissedExternalIds = [];
  removed.filter(i => i.externalId).forEach(i => db.dismissedExternalIds.push({
    externalId: i.externalId, source: i.source, clientId: i.clientId, title: i.title,
    at: new Date().toISOString(), by: (user && user.email) || "system"
  }));
  if (db.dismissedExternalIds.length > 5000) db.dismissedExternalIds = db.dismissedExternalIds.slice(-5000);
  return removed.map(i => i.id);
}
async function routeInboundFinding(db, { senderEmail, title, notes, owner, source, externalId }, clickupCache) {
  const domain = (String(senderEmail || "").split("@")[1] || "").trim().toLowerCase();
  if (!domain || domain === INTERNAL_DOMAIN.toLowerCase() || isVendorNoiseDomain(domain) || isIgnoredDomain(db, domain) || !String(title || "").trim()) return null;
  const client = (db.clients || []).find(c => c.domain && c.domain.trim().toLowerCase() === domain);
  if (client) {
    const item = await buildExternalFindingItem(db, { clientId: client.id, title, notes, owner, source, externalId }, clickupCache);
    return { kind: "matched", item };
  }
  return { kind: "unmatched", inquiry: {
    id: uid("iq"), senderEmail: String(senderEmail || "").trim().toLowerCase(), senderDomain: domain,
    title: String(title).trim(), notes: notes || "", owner: owner || "", source: source || "email",
    externalId: externalId || null, status: "pending", createdAt: new Date().toISOString()
  } };
}

// ---- Zoho Desk ticket import (Agent 1 of 3) ----------------------------
// support@nxgsecure.com already turns incoming email into Zoho Desk
// tickets (existing Zoho automation, not Cadence's concern) — this just
// reads them. Zoho access tokens expire hourly; the refresh token (from a
// one-time Self Client grant-token exchange, see Settings for the exact
// steps) is the long-lived credential actually stored, same caching shape
// as getGraphToken above.
let zohoTokenCache = { token: null, expiresAt: 0 };
async function getZohoAccessToken() {
  if (zohoTokenCache.token && Date.now() < zohoTokenCache.expiresAt - 60000) return zohoTokenCache.token;
  const clientId = process.env.ZOHO_CLIENT_ID, clientSecret = process.env.ZOHO_CLIENT_SECRET, refreshToken = process.env.ZOHO_REFRESH_TOKEN;
  const dc = process.env.ZOHO_DC || "in";
  if (!clientId || !clientSecret || !refreshToken) throw new Error("ZOHO_CLIENT_ID, ZOHO_CLIENT_SECRET, and ZOHO_REFRESH_TOKEN must all be set");
  const params = new URLSearchParams({ refresh_token: refreshToken, client_id: clientId, client_secret: clientSecret, grant_type: "refresh_token" });
  const res = await fetch(`https://accounts.zoho.${dc}/oauth/v2/token`, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: params });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.access_token) throw new Error(`Zoho OAuth token refresh failed: ${JSON.stringify(data).slice(0, 200)}`);
  zohoTokenCache = { token: data.access_token, expiresAt: Date.now() + (data.expires_in || 3600) * 1000 };
  return zohoTokenCache.token;
}
async function fetchZohoDeskTickets() {
  const token = await getZohoAccessToken();
  const orgId = process.env.ZOHO_ORG_ID;
  const dc = process.env.ZOHO_DC || "in";
  // Zoho Desk's ticket list response has no modifiedTime field at all (only
  // createdTime, dueDate, closedTime, ...) despite sortBy=-modifiedTime
  // being accepted as a sort key — so "only fetch what changed since last
  // run" can't be done by filtering a returned field. createdTime sort +
  // the externalId dedup guard in runZohoDeskImport (every ticket already
  // routed is skipped there) gets the same effect without depending on a
  // field the API doesn't actually give back.
  const res = await fetch(`https://desk.zoho.${dc}/api/v1/tickets?sortBy=-createdTime&limit=100`, {
    headers: { "Authorization": `Zoho-oauthtoken ${token}`, "orgId": orgId }
  });
  if (!res.ok) { const t = await res.text().catch(() => ""); throw new Error(`Zoho Desk API ${res.status}: ${t.slice(0, 200)}`); }
  const data = await res.json();
  return Array.isArray(data.data) ? data.data : [];
}
// A single ticket by id — for items whose ticket has fallen out of the 100
// most recent returned by the list call, so a long-pending item still gets
// its status refreshed. null when Zoho no longer returns it.
async function fetchZohoTicketById(id) {
  const token = await getZohoAccessToken();
  const dc = process.env.ZOHO_DC || "in";
  const res = await fetch(`https://desk.zoho.${dc}/api/v1/tickets/${encodeURIComponent(id)}`, {
    headers: { "Authorization": `Zoho-oauthtoken ${token}`, "orgId": process.env.ZOHO_ORG_ID }
  });
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`Zoho Desk API ${res.status} on ticket ${id}`);
  return res.json().catch(() => null);
}
const zohoTicketClosed = t => /^closed$/i.test(String(t.statusType || "")) || /^closed$/i.test(String(t.status || ""));

// Keeps every Zoho-sourced item that isn't finished (pending approval or an
// open task) in step with its ticket: the current Zoho status is stored on
// the item, and when the ticket gets closed — usually by someone in Zoho
// Desk while the item still sits in Approvals — a remark says so and the
// item is flagged, so nobody approves work that's already been resolved.
// Never deletes or completes anything itself: a closed ticket can still
// need a task, that's a person's call. Looks up at most 25 tickets
// individually per cycle (oldest-checked first) to stay inside Zoho's limits.
async function syncZohoTicketStatuses(ticketMap) {
  ensureDb();
  const snapshot = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
  // Unfinished items are tracked on every run. A finished (done) item is
  // checked exactly once, so tasks that existed before this tracking was
  // added get their Zoho status too, without re-polling completed work.
  // Items checked before created/due dates were stored get one more look
  // (zohoDatesTried stops a deleted ticket being retried forever).
  const needsDates = i => !i.zohoCreatedAt && !i.zohoDatesTried;
  const watch = (snapshot.actionItems || []).filter(i => i.source === "zoho" && i.externalId && (i.status !== "done" || !i.zohoCheckedAt || needsDates(i)));
  if (!watch.length) return { checked: 0, closedNoticed: 0 };
  const found = new Map();
  const missing = [];
  for (const i of watch) {
    const t = ticketMap.get(String(i.externalId));
    if (t) found.set(i.id, t); else if (!i.zohoClosed || needsDates(i)) missing.push(i);
  }
  // Never-checked items first (that's the one-off catch-up for older
  // tasks, up to 100 a run), then the longest-unchecked refreshes (25).
  missing.sort((a, b) => String(a.zohoCheckedAt || "").localeCompare(String(b.zohoCheckedAt || "")));
  const fresh = missing.filter(i => !i.zohoCheckedAt || needsDates(i)).slice(0, 100);
  const refresh = missing.filter(i => i.zohoCheckedAt && !needsDates(i)).slice(0, 25);
  const attempted = [...fresh, ...refresh];
  // A failed lookup (expired token, rate limit, network) is retried next run;
  // only a ticket Zoho says no longer exists (404) is marked as tried.
  const failedLookup = new Set();
  for (const i of attempted) {
    try { const t = await fetchZohoTicketById(i.externalId); if (t && t.id) found.set(i.id, t); }
    catch (e) { failedLookup.add(i.id); console.error("[zoho] ticket lookup failed:", describeError(e)); }
    await sleepMs(200);
  }
  const notFound = attempted.filter(i => !found.has(i.id) && !failedLookup.has(i.id)).map(i => i.id);
  if (!found.size && !notFound.length) return { checked: 0, closedNoticed: 0 };
  let closedNoticed = 0;
  await withDb(db => {
    const nowIso = new Date().toISOString();
    for (const id of notFound) {
      const i = db.actionItems.find(x => x.id === id);
      if (i) i.zohoDatesTried = true;
    }
    for (const [itemId, t] of found) {
      const i = db.actionItems.find(x => x.id === itemId);
      if (!i) continue;
      const closed = zohoTicketClosed(t);
      i.zohoStatus = t.status || ""; i.zohoStatusType = t.statusType || "";
      i.zohoTicketNumber = t.ticketNumber || i.zohoTicketNumber || ""; i.zohoUrl = t.webUrl || i.zohoUrl || "";
      i.zohoCheckedAt = nowIso;
      i.zohoDatesTried = true;
      if (t.createdTime) i.zohoCreatedAt = t.createdTime;
      i.zohoDueAt = t.dueDate || null;
      // A remark is only worth leaving on work still in play — on a task
      // that's already done, a closed ticket is just the expected end state.
      const inPlay = i.status !== "done";
      if (closed && !i.zohoClosed) {
        i.zohoClosed = true; i.zohoClosedAt = t.closedTime || nowIso;
        if (inPlay) {
          if (!Array.isArray(i.comments)) i.comments = [];
          i.comments.push({
            id: uid("m"), author: "Cadence", assignTo: null, source: "zoho", createdAt: nowIso,
            text: `Zoho Desk ticket${i.zohoTicketNumber ? " #" + i.zohoTicketNumber : ""} was closed on ${istDate(i.zohoClosedAt)}.`
          });
          closedNoticed++;
        }
      } else if (!closed && i.zohoClosed) {
        i.zohoClosed = false; i.zohoClosedAt = null;
        if (inPlay) {
          if (!Array.isArray(i.comments)) i.comments = [];
          i.comments.push({
            id: uid("m"), author: "Cadence", assignTo: null, source: "zoho", createdAt: nowIso,
            text: `Zoho Desk ticket${i.zohoTicketNumber ? " #" + i.zohoTicketNumber : ""} was re-opened (now ${i.zohoStatus || "open"}).`
          });
        }
      }
    }
  });
  return { checked: found.size, closedNoticed };
}

async function runZohoDeskImport() {
  if (!(process.env.ZOHO_CLIENT_ID && process.env.ZOHO_CLIENT_SECRET && process.env.ZOHO_REFRESH_TOKEN && process.env.ZOHO_ORG_ID)) {
    return { skipped: "not configured" };
  }
  ensureDb();
  const snapshot = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
  let fresh;
  try { fresh = await fetchZohoDeskTickets(); }
  catch (e) { console.error("[zoho] ticket fetch failed:", describeError(e)); return { error: describeError(e) }; }

  const knownExternalIds = new Set([
    ...(snapshot.actionItems || []).map(i => i.externalId).filter(Boolean),
    ...(snapshot.inboundInquiries || []).map(i => i.externalId).filter(Boolean),
    ...dismissedExternalIdSet(snapshot)
  ]);
  const results = [];
  const clickupCache = new Map();
  for (const ticket of fresh) {
    const externalId = String(ticket.id);
    if (knownExternalIds.has(externalId)) continue;
    const email = (ticket.email || "").trim();
    const title = (ticket.subject || "").trim();
    if (!email || !title) continue;
    const routed = await routeInboundFinding(snapshot, {
      senderEmail: email, title, notes: (ticket.description || "").slice(0, 2000),
      owner: ticket.assigneeName || "", source: "zoho", externalId
    }, clickupCache);
    if (routed) results.push(routed);
  }

  const created = results.filter(r => r.kind === "matched").map(r => r.item);
  const unmatched = results.filter(r => r.kind === "unmatched").map(r => r.inquiry);
  await withDb(db => {
    if (created.length) db.actionItems.push(...created);
    if (unmatched.length) { if (!Array.isArray(db.inboundInquiries)) db.inboundInquiries = []; db.inboundInquiries.push(...unmatched); }
    db.zohoLastImportAt = new Date().toISOString();
  });
  let statusSync = { checked: 0, closedNoticed: 0 };
  try { statusSync = await syncZohoTicketStatuses(new Map(fresh.map(t => [String(t.id), t]))); }
  catch (e) { console.error("[zoho] status sync failed:", describeError(e)); }
  return { created: created.length, unmatched: unmatched.length, ticketsSeen: fresh.length, statusesChecked: statusSync.checked, closedNoticed: statusSync.closedNoticed };
}

// ---- M365 mailbox scan (Agent 2 of 3) -----------------------------------
// Scans every Cadence user's own inbox (db.users — the real login accounts,
// grows automatically as the team does) via Microsoft Graph application
// permissions — reuses getGraphToken/AZURE_* as-is, just needs Mail.Read
// added to that same app registration (see Settings). A message from
// INTERNAL_DOMAIN is skipped outright; everything else goes through a
// single Groq pass that decides "is this actually a task" before anything
// gets created — an FYI or a thank-you email never reaches Approvals.
async function classifyInboundEmail(subject, bodyPreview) {
  if (!process.env.GROQ_API_KEY) return null;
  const prompt = `You are triaging one inbound email to a cybersecurity MSSP (NxgSecure) from a customer, to decide whether it's a genuine actionable request — an issue/problem report, a request for a proposal or quote, or something specifically asking NxgSecure's team to do something new.

NOT actionable — respond false for all of these:
- FYI, a thank-you, small talk, a reply that doesn't ask for anything new.
- Automated ticket-system notifications about a case that ALREADY EXISTS and is just changing state: "Your Case has been Closed", "A [vendor] agent has responded to Case #...", "You have a new comment on Case #...", "Case Created: #...", "You've been added as a participant to Case #...". These are status pings about existing work, not new asks — even if the underlying case is a real issue, the notification itself isn't a new task.
- Outlook/email-system "Recall:" messages.

Subject: ${subject}
Body: ${(bodyPreview || "").slice(0, 1500)}

If it IS a genuine actionable request, respond with ONLY {"actionable": true, "title": "a clean, concise English task title describing what's being asked"}. If it is NOT, respond with ONLY {"actionable": false}. No text outside the JSON.`;
  try {
    const parsed = extractJsonObject(await callGroq(prompt, "openai/gpt-oss-120b"));
    if (parsed.actionable && typeof parsed.title === "string" && parsed.title.trim()) return { title: parsed.title.trim() };
    return null;
  } catch (e) {
    // "Couldn't classify" is not the same as "not actionable": the scan must
    // be able to tell them apart, or a rate-limited email is silently lost.
    console.error("[m365-mail] classification failed:", describeError(e));
    return { failed: true };
  }
}
// Everything in the inbox since the last scan, oldest first, following Graph's
// paging. It used to take a single page of 50 and stop, so in a mailbox that
// gets more than 50 messages between scans (internal mail counts too) the rest
// was never read — and the scan then moved its marker forward as if it had
// been. If a backlog is bigger than MAIL_PAGE_SIZE * MAIL_MAX_PAGES, it says
// where it stopped (truncatedAt) so the next scan carries on from there.
// With no marker at all (the very first scan) it reads just the newest 50, as
// before, rather than walking an entire old inbox.
const MAIL_PAGE_SIZE = 100;
const MAIL_MAX_PAGES = 10;
async function fetchInboxSince(userEmail, sinceIso) {
  const token = await getGraphToken();
  const select = "$select=id,subject,bodyPreview,from,receivedDateTime";
  const base = `https://graph.microsoft.com/v1.0/users/${encodeURIComponent(userEmail)}/mailFolders/inbox/messages`;
  let url = sinceIso
    ? `${base}?$filter=receivedDateTime ge ${sinceIso}&$orderby=receivedDateTime asc&$top=${MAIL_PAGE_SIZE}&${select}`
    : `${base}?$top=50&${select}`;
  const messages = [];
  let pages = 0;
  while (url) {
    const res = await fetch(url, { headers: { "Authorization": `Bearer ${token}` } });
    if (!res.ok) { const t = await res.text().catch(() => ""); throw new Error(`Graph mail API ${res.status}: ${t.slice(0, 200)}`); }
    const data = await res.json();
    if (Array.isArray(data.value)) messages.push(...data.value);
    url = sinceIso ? (data["@odata.nextLink"] || null) : null;
    if (url && ++pages >= MAIL_MAX_PAGES) {
      const last = messages[messages.length - 1];
      return { messages, truncatedAt: last && last.receivedDateTime || null };
    }
  }
  return { messages, truncatedAt: null };
}
async function runM365MailScan() {
  if (!(process.env.AZURE_TENANT_ID && process.env.AZURE_CLIENT_ID && process.env.AZURE_CLIENT_SECRET && process.env.MS_MAIL_SCAN_ENABLED)) {
    return { skipped: "not configured" };
  }
  ensureDb();
  const snapshot = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
  const lastRunAt = snapshot.mailScanLastRunAt || null;
  const users = (snapshot.users || []).map(u => u.email).filter(Boolean);
  // Emails already judged "not actionable" are remembered (id -> when), so a
  // rewound or held-back scan window never pays to classify them a second time.
  const classifiedIds = snapshot.mailClassifiedIds || {};
  const knownIds = new Set([
    ...(snapshot.actionItems || []).map(i => i.externalId).filter(Boolean),
    ...(snapshot.inboundInquiries || []).map(i => i.externalId).filter(Boolean),
    ...dismissedExternalIdSet(snapshot),
    ...Object.keys(classifiedIds)
  ]);

  const results = [];
  const errors = [];
  const notActionable = [];
  const clickupCache = new Map();
  // Oldest message that couldn't be classified this run (Groq rate limit or
  // outage). The "scanned up to" marker is held back to just before it, so the
  // next sync looks at it again instead of treating it as read and moving on.
  let earliestUnclassified = null;
  let unclassifiedCount = 0;
  let truncatedAt = null;     // a mailbox with a backlog bigger than one scan can read: resume from here
  let messagesScanned = 0;
  for (const userEmail of users) {
    let messages;
    try {
      const fetched = await fetchInboxSince(userEmail, lastRunAt);
      messages = fetched.messages;
      if (fetched.truncatedAt && (!truncatedAt || fetched.truncatedAt < truncatedAt)) truncatedAt = fetched.truncatedAt;
    }
    catch (e) { errors.push({ user: userEmail, reason: describeError(e) }); continue; }
    messagesScanned += messages.length;
    for (const m of messages) {
      if (knownIds.has(m.id)) continue;
      const senderEmail = (m.from && m.from.emailAddress && m.from.emailAddress.address || "").trim();
      const domain = (senderEmail.split("@")[1] || "").toLowerCase();
      // Skip internal and known-vendor senders before spending a Groq call
      // on them at all — they were never going anywhere (routeInboundFinding
      // rejects both anyway), and this is also what was driving the 429
      // rate-limit errors: most of the classification volume was noise.
      if (!domain || domain === INTERNAL_DOMAIN.toLowerCase() || isVendorNoiseDomain(domain) || isIgnoredDomain(snapshot, domain)) continue;
      const classified = await classifyInboundEmail(m.subject || "", m.bodyPreview || "");
      if (classified && classified.failed) {
        unclassifiedCount++;
        if (m.receivedDateTime && (!earliestUnclassified || m.receivedDateTime < earliestUnclassified)) earliestUnclassified = m.receivedDateTime;
        continue;
      }
      if (!classified) { notActionable.push(m.id); continue; }
      const routed = await routeInboundFinding(snapshot, {
        senderEmail, title: classified.title, notes: (m.bodyPreview || "").slice(0, 2000),
        source: "email", externalId: m.id
      }, clickupCache);
      if (routed) results.push(routed);
      else notActionable.push(m.id); // classified fine, but routing declined it — handled, don't redo
    }
  }

  const created = results.filter(r => r.kind === "matched").map(r => r.item);
  const unmatched = results.filter(r => r.kind === "unmatched").map(r => r.inquiry);
  await withDb(db => {
    if (created.length) db.actionItems.push(...created);
    if (unmatched.length) { if (!Array.isArray(db.inboundInquiries)) db.inboundInquiries = []; db.inboundInquiries.push(...unmatched); }
    if (notActionable.length) {
      const seen = db.mailClassifiedIds && typeof db.mailClassifiedIds === "object" ? db.mailClassifiedIds : {};
      const stamp = new Date().toISOString();
      notActionable.forEach(id => { seen[id] = stamp; });
      // Only the recent past can ever be re-scanned, so older entries go.
      const cutoff = new Date(Date.now() - 45 * 86400000).toISOString();
      for (const [id, at] of Object.entries(seen)) if (at < cutoff) delete seen[id];
      db.mailClassifiedIds = seen;
    }
    // Normally "now". Held back instead when (a) some emails couldn't be
    // classified — stay just before the oldest, so it's picked up again — or
    // (b) a mailbox had more mail than one scan reads — resume where it
    // stopped. Anything already turned into an item (or already judged) is
    // skipped by its message id, so nothing doubles up.
    const holds = [];
    if (earliestUnclassified) holds.push(Date.parse(earliestUnclassified) - 1000);
    if (truncatedAt) holds.push(Date.parse(truncatedAt) - 1000);
    db.mailScanLastRunAt = holds.length ? new Date(Math.min(...holds)).toISOString() : new Date().toISOString();
  });
  if (unclassifiedCount) console.log(`[m365-mail] ${unclassifiedCount} email(s) couldn't be classified (Groq busy) — they'll be retried on the next sync`);
  if (truncatedAt) console.log(`[m365-mail] a mailbox had more mail than one scan reads — will continue from ${truncatedAt} on the next sync`);
  console.log(`[m365-mail] read ${messagesScanned} message(s) across ${users.length} mailbox(es) since ${lastRunAt || "the start"}`);
  return { created: created.length, unmatched: unmatched.length, mailboxesScanned: users.length, messagesScanned, errors, retryLater: unclassifiedCount, moreToRead: !!truncatedAt };
}

// Fireflies is a single GraphQL endpoint (POST, Bearer auth) — no separate
// REST routes per resource. fromDate is the same ISO cursor style as
// Fathom's created_after. Not paginated (50-per-call cap): fine for a
// periodic sync, would need a skip-loop if meeting volume ever exceeds that
// between syncs.
async function fetchFirefliesTranscripts(fromDate) {
  const key = process.env.FIREFLIES_API_KEY;
  if (!key) throw new Error("FIREFLIES_API_KEY is not set");
  const query = `query Transcripts($fromDate: DateTime, $limit: Int) {
    transcripts(fromDate: $fromDate, limit: $limit) {
      id
      title
      date
      participants
      meeting_attendees { email displayName }
      summary { action_items }
      sentences { speaker_name text }
    }
  }`;
  const res = await fetch("https://api.fireflies.ai/graphql", {
    method: "POST",
    headers: { "Authorization": `Bearer ${key}`, "Content-Type": "application/json" },
    body: JSON.stringify({ query, variables: { fromDate: fromDate || null, limit: 50 } })
  });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(`Fireflies API ${res.status}: ${text.slice(0, 200)}`);
  }
  const data = await res.json();
  if (data.errors && data.errors.length) {
    throw new Error(`Fireflies API: ${data.errors.map(e => e.message).join("; ").slice(0, 200)}`);
  }
  return (data.data && Array.isArray(data.data.transcripts)) ? data.data.transcripts : [];
}

// For a meeting the Account Manager or client scheduled outside Cadence —
// tells Fireflies' bot to join it live, given just the meeting link. Real
// Fireflies API (confirmed against their docs): addToLiveMeeting, rate
// limited to 3 requests per 20 minutes on their side, so this is only ever
// called on an explicit "Join meeting now" click, never from a background
// loop. Only works on a meeting that's actually starting/ongoing — there's
// no "join later at a scheduled time" for this call, that's what the
// calendar-integration side of Fireflies is for.
async function addFirefliesToLiveMeeting({ meetingLink, title, password, durationMinutes }) {
  const key = process.env.FIREFLIES_API_KEY;
  if (!key) throw new Error("FIREFLIES_API_KEY is not set");
  const query = `mutation AddToLiveMeeting($meetingLink: String!, $title: String, $password: String, $duration: Int) {
    addToLiveMeeting(meeting_link: $meetingLink, title: $title, meeting_password: $password, duration: $duration) {
      success
    }
  }`;
  const variables = { meetingLink, title: title || undefined, password: password || undefined, duration: durationMinutes || undefined };
  const res = await fetch("https://api.fireflies.ai/graphql", {
    method: "POST",
    headers: { "Authorization": `Bearer ${key}`, "Content-Type": "application/json" },
    body: JSON.stringify({ query, variables })
  });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(`Fireflies API ${res.status}: ${text.slice(0, 200)}`);
  }
  const data = await res.json();
  if (data.errors && data.errors.length) {
    throw new Error(`Fireflies API: ${data.errors.map(e => e.message).join("; ").slice(0, 200)}`);
  }
  return data.data && data.data.addToLiveMeeting;
}

// ---- One notetaker per meeting link ---------------------------------------
// Three different things can send Fireflies' bot into a call — the automatic
// join, the "Join meeting now" button and "Start demo" — and each used to
// decide on its own whether a bot had already gone. They only looked at the
// one meeting record in front of them, so a meeting re-created or entered
// twice with the same link (or a manual click on top of an auto-join) put two
// bots in the room. Now every request goes through requestNotetakerJoin,
// which keeps a short-lived ledger keyed on the MEETING LINK itself, stored
// apart from the meeting records so it survives deleting and re-creating one.
const NOTETAKER_DUPLICATE_WINDOW_MS = (Number(process.env.NOTETAKER_DUPLICATE_WINDOW_MINUTES) || 180) * 60 * 1000;

// Boils a join URL down to the identity of the meeting itself, so two links to
// the same call compare equal however they were pasted (extra query
// parameters, tracking, different casing, encoded or not).
function meetingLinkKey(link) {
  const raw = String(link || "").trim();
  if (!raw) return "";
  let u;
  try { u = new URL(raw); } catch { return raw.toLowerCase(); }
  const host = u.hostname.toLowerCase().replace(/^www\./, "");
  let path = u.pathname;
  try { path = decodeURIComponent(path); } catch { /* keep as is */ }
  let m;
  if ((m = /(19:[^/]+?@thread\.(?:v2|skype|tacv2))/i.exec(path))) return "teams:" + m[1].toLowerCase();
  if (/teams\.(microsoft|live)\.com$/.test(host) && (m = /\/meet\/([^/?#]+)/i.exec(path))) return "teams-meet:" + m[1].toLowerCase();
  if (/zoom\.(us|com)$/.test(host) || host.endsWith(".zoom.us")) { if ((m = /\/(?:j|wc\/join|s)\/(\d+)/i.exec(path))) return "zoom:" + m[1]; }
  if (host === "meet.google.com" && (m = /^\/([a-z]{3}-[a-z]{4}-[a-z]{3})/i.exec(path))) return "gmeet:" + m[1].toLowerCase();
  return host + path.replace(/\/+$/, "").toLowerCase();
}

// Sends the notetaker unless one was already requested for this same link in
// the last NOTETAKER_DUPLICATE_WINDOW_MS (3 hours by default — long enough to
// cover a meeting, short enough that next month's recurring call, which reuses
// the link, still gets its bot). The slot is claimed BEFORE Fireflies is
// called, inside the serialized database write, so two requests arriving at
// once can't both pass the check. A request Fireflies rejects gives its slot
// back so it can be retried. Returns { ok, result } or { skipped, previous }.
// `force` skips the check, for a person who knows the first bot didn't make it.
async function requestNotetakerJoin({ meetingLink, title, password, durationMinutes, via, force }) {
  const key = meetingLinkKey(meetingLink);
  const claimedAt = new Date().toISOString();
  let previous = null;
  if (key) {
    await withDb(db => {
      const nowMs = Date.parse(claimedAt);
      const ledger = (db.notetakerJoins || []).filter(j => nowMs - Date.parse(j.at) < 24 * 3600 * 1000);
      const hit = ledger.find(j => j.key === key && nowMs - Date.parse(j.at) < NOTETAKER_DUPLICATE_WINDOW_MS);
      if (hit && !force) previous = hit;
      else ledger.push({ key, at: claimedAt, via: via || "unknown", title: title || "" });
      db.notetakerJoins = ledger;
    });
    if (previous) return { skipped: true, previous };
  }
  try {
    const result = await addFirefliesToLiveMeeting({ meetingLink, title, password, durationMinutes });
    return { ok: true, result };
  } catch (e) {
    if (key) await withDb(db => { db.notetakerJoins = (db.notetakerJoins || []).filter(j => !(j.key === key && j.at === claimedAt)); });
    throw e;
  }
}

// The "Sync from Fireflies" button — same reasoning and shape as
// /api/fathom/sync-meetings: an outbound poll instead of waiting for a
// webhook, so it works from localhost. Remembers the newest meeting seen
// (firefliesLastSyncedAt) so repeat syncs only look at what's new.
// Core logic behind the "Sync from Fireflies" button — see runFathomSync
// above for why this is pulled out of the route handler.
async function runFirefliesSync() {
  ensureDb();
  const snapshot = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
  const since = snapshot.firefliesLastSyncedAt || null;

  const transcripts = await fetchFirefliesTranscripts(since);
  let latestSeen = since;
  let created = 0;
  const skipped = [];

  // Two notetakers in one call (a bot sent twice) leave two transcripts of the
  // same meeting, and both can arrive in the same sync. The "already
  // processed" check below reads the snapshot taken before the loop, so it
  // can't see the first one being imported — both used to go through the AI
  // pipeline and both added their action items to the meeting, two lists for
  // one conversation. Decide up front which transcript represents each
  // meeting (the one with the most spoken lines) and set the others aside.
  const bestTranscriptFor = new Map(); // meeting id -> { raw, size }
  for (const raw of transcripts) {
    const p = parseFirefliesMeeting(raw);
    const sched = findScheduledMeeting(snapshot, { title: p.meetingTitle, date: p.meetingDate });
    if (!sched || sched.transcriptSyncedAt) continue;
    const size = Array.isArray(raw.sentences) ? raw.sentences.length : 0;
    const cur = bestTranscriptFor.get(sched.id);
    if (!cur || size > cur.size) bestTranscriptFor.set(sched.id, { raw, size });
  }

  for (const raw of transcripts) {
    const parsed = parseFirefliesMeeting(raw);
    const rawDateIso = typeof raw.date === "number" ? new Date(raw.date).toISOString() : null;
    if (rawDateIso && (!latestSeen || rawDateIso > latestSeen)) latestSeen = rawDateIso;

    // Cheap pre-check against the snapshot taken above, before spending any
    // Groq calls on a meeting that isn't even eligible — the authoritative
    // check happens again inside withDb below.
    const scheduledPrecheck = findScheduledMeeting(snapshot, { title: parsed.meetingTitle, date: parsed.meetingDate });
    if (!scheduledPrecheck) {
      skipped.push({ meeting: parsed.meetingTitle, reason: "not a meeting scheduled via Cadence" });
      continue;
    }
    // A meeting only ever gets extracted/reconciled ONCE — transcriptSyncedAt
    // is set the first (and only) time this runs for it. Without this, every
    // 30-min auto-sync cycle re-fetches the same already-processed transcript
    // and re-runs the whole AI pipeline on it again; since Groq's output
    // isn't perfectly deterministic between runs, each re-run produces
    // slightly-reworded titles ("Guide on application management" vs "Guide
    // application management") that don't exact-match what's already there,
    // so they piled up as near-duplicates instead of being caught as repeats
    // — confirmed live: one real meeting reached 50 items this way that
    // should have stayed at its original ~14. This also means a meeting's
    // items are only ever generated from one AI pass, not silently
    // regenerated later — if it's ever genuinely necessary to reprocess one,
    // that's a deliberate one-off action (clear its actionItems and
    // transcriptSyncedAt), not something the background sync should do on
    // its own.
    if (scheduledPrecheck.transcriptSyncedAt) {
      skipped.push({ meeting: parsed.meetingTitle, reason: "already processed" });
      continue;
    }
    const chosen = bestTranscriptFor.get(scheduledPrecheck.id);
    if (chosen && chosen.raw !== raw) {
      skipped.push({ meeting: parsed.meetingTitle, reason: "second transcript of the same meeting (a duplicate notetaker) — the fuller one was used" });
      console.log(`[fireflies] "${parsed.meetingTitle}" has more than one transcript in this sync (two notetakers in the call?) — importing only the fuller one (${chosen.size} spoken lines)`);
      continue;
    }

    // Three-stage verification, mirroring the compliance portal's
    // generate -> independent-verify pattern: Fireflies' own extraction is
    // stage 1; stage 2 independently re-extracts straight from the raw
    // transcript (never shown Fireflies' answer) — deliberately runs even
    // when Fireflies itself found nothing, since that's exactly when a
    // genuinely independent second read matters most — and stage 3 (a
    // different model) reconciles the two into the final list. Any
    // failure here falls back to Fireflies' list alone rather than
    // blocking the sync.
    const transcriptText = formatTranscriptSentences(raw.sentences);
    let finalItems = parsed.items;
    let groqItems = null;
    if (process.env.GROQ_API_KEY && transcriptText) {
      try {
        groqItems = await extractActionItemsWithGroq(transcriptText);
        const reconciled = await reconcileActionItems(parsed.items, groqItems);
        if (reconciled.length) finalItems = reconciled;
      } catch (e) {
        console.error("[groq] verification pipeline failed, falling back to Fireflies items only:", e.message);
      }
    }
    // finalItems is still exactly parsed.items (Fireflies' own, possibly
    // Hindi/Hinglish) whenever reconciliation didn't run or didn't produce
    // anything — reconciliation is the only stage that normalizes to
    // English, so that fallback needs its own translation pass. Approvals
    // must never show non-English titles just because the transcript
    // wasn't ready yet or Groq had a transient failure.
    if (finalItems === parsed.items) {
      finalItems = await ensureItemsInEnglish(finalItems);
    }

    await withDb(db => {
      const scheduled = findScheduledMeeting(db, { title: parsed.meetingTitle, date: parsed.meetingDate });
      if (!scheduled) { skipped.push({ meeting: parsed.meetingTitle, reason: "not a meeting scheduled via Cadence" }); return; }
      // The authoritative "already processed" check — the one above reads a
      // snapshot, which is stale if another sync (the 30-minute cycle and the
      // Sync button can overlap) imported this meeting while Groq was working.
      if (scheduled.transcriptSyncedAt) { skipped.push({ meeting: parsed.meetingTitle, reason: "already processed" }); return; }

      // Kept on the meeting record itself — a permanent record of exactly
      // what each stage produced at sync time (Groq's calls aren't
      // deterministic, so re-running it later wouldn't necessarily show
      // what actually informed the approval), backing the Transcript tab.
      if (transcriptText) scheduled.transcriptText = transcriptText;
      scheduled.firefliesActionItemsText = (raw.summary && raw.summary.action_items) || "";
      if (groqItems !== null) scheduled.groqIndependentItems = groqItems;
      scheduled.transcriptSyncedAt = new Date().toISOString();

      if (finalItems.length) {
        const r = ingestNotetakerItems(db, {
          clientId: scheduled.clientId, meetingTitle: parsed.meetingTitle, meetingDate: parsed.meetingDate, items: finalItems
        });
        created += r.created.length;
      } else {
        skipped.push({ meeting: parsed.meetingTitle, reason: "no action items from either source" });
      }

      try { archiveMeetingToDisk(db, scheduled); }
      catch (err) { console.error("[archive] could not write meeting archive:", err.message); }
    });
  }

  await withDb(db => { db.firefliesLastSyncedAt = latestSeen || new Date().toISOString(); });

  return { meetingsChecked: transcripts.length, created, skipped };
}

app.post("/api/fireflies/sync-meetings", requireAdmin, async (req, res) => {
  try {
    const result = await runFirefliesSync();
    res.json({ ok: true, ...result });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: e.message || "Could not sync from Fireflies" });
  }
});

// Downloads the standalone archive — for a meeting synced before this
// feature existed (no file on disk yet), it's generated on the spot from
// what's already stored on the meeting record, same content either way.
app.get("/api/meetings/:id/archive", (req, res) => {
  try {
    ensureDb();
    const db = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    const m = (db.meetings || []).find(x => x.id === req.params.id);
    if (!m) return res.status(404).json({ error: `Unknown meeting: ${req.params.id}` });
    if (!assertClientAccess(req, res, m.clientId)) return;
    if (!m.transcriptText && !m.firefliesActionItemsText && !Array.isArray(m.groqIndependentItems)) {
      return res.status(404).json({ error: "Nothing synced yet for this meeting — there's nothing to archive." });
    }
    const filePath = archiveFilePath(m.id);
    const content = fs.existsSync(filePath) ? fs.readFileSync(filePath, "utf8") : meetingArchiveMarkdown(db, m);
    const slug = String(m.title || "meeting").replace(/[^a-z0-9\-]+/gi, "_").slice(0, 60);
    res.setHeader("Content-Type", "text/markdown; charset=utf-8");
    res.setHeader("Content-Disposition", `attachment; filename="${slug}-${m.date}.md"`);
    const dlClient = (db.clients || []).find(c => c.id === m.clientId);
    audit(req, "meeting.transcript_download", { type: "meeting", targetId: m.id, label: m.title, clientId: m.clientId, clientName: dlClient && dlClient.name });
    res.send(content);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Could not build the archive" });
  }
});

// Every member of the CLICKUP_TEAM_ID workspace, as { id, username, email }.
// ClickUp hands dates back as instants that land on 22:30 UTC — which is
// 04:00 IST on the day actually shown in ClickUp — so reading them with a
// plain UTC slice puts every date one day early. Read them in IST, the
// zone the team (and every Teams invite Cadence sends) works in.
function clickupMsToDate(ms) {
  return new Date(Number(ms) + 330 * 60 * 1000).toISOString().slice(0, 10);
}

// Cached briefly: a bulk operation (e.g. a tracker upload creating dozens of
// tasks) resolves an owner per task, and one live lookup each would burn
// through ClickUp's rate limit on member lookups alone.
let clickupMembersCache = { at: 0, members: null };
async function fetchClickUpMembers() {
  const token = process.env.CLICKUP_API_TOKEN;
  const teamId = process.env.CLICKUP_TEAM_ID;
  if (!token) throw new Error("CLICKUP_API_TOKEN is not set");
  if (!teamId) throw new Error("CLICKUP_TEAM_ID is not set");
  if (clickupMembersCache.members && Date.now() - clickupMembersCache.at < 5 * 60 * 1000) {
    return clickupMembersCache.members;
  }
  const res = await fetch(`https://api.clickup.com/api/v2/team/${teamId}`, {
    headers: { "Authorization": token }
  });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(`ClickUp API ${res.status}: ${text.slice(0, 200)}`);
  }
  const data = await res.json();
  const members = (data.team && data.team.members) || [];
  const list = members.map(m => m.user).filter(Boolean);
  clickupMembersCache = { at: Date.now(), members: list };
  return list;
}

// Matches Cadence's free-text owner against real ClickUp members. Only
// resolves when the match is unambiguous — a single exact match on full
// username or email local-part, or (for a bare first name) exactly one
// member whose username starts with it. Anything less certain is left
// unassigned rather than guessed at.
function resolveClickUpAssignee(members, ownerName) {
  const name = (ownerName || "").trim().toLowerCase();
  if (!name) return null;

  const exact = members.filter(m =>
    (m.username || "").trim().toLowerCase() === name ||
    (m.email || "").split("@")[0].trim().toLowerCase() === name
  );
  if (exact.length === 1) return exact[0].id;
  if (exact.length > 1) return null;

  const byFirstName = members.filter(m =>
    (m.username || "").trim().toLowerCase().split(/\s+/)[0] === name
  );
  return byFirstName.length === 1 ? byFirstName[0].id : null;
}

// Creates a task in a ClickUp List. Sets an assignee only when the owner
// name resolves to exactly one workspace member (see resolveClickUpAssignee)
// — otherwise the task is created unassigned rather than guessed at.
async function createClickUpTask(listId, { title, due, startDate, owner, notes, accountManager, estimateMs }) {
  const token = process.env.CLICKUP_API_TOKEN;
  if (!token) throw new Error("CLICKUP_API_TOKEN is not set");
  const body = { name: title };
  if (notes) body.description = notes;
  if (estimateMs > 0) body.time_estimate = Math.round(estimateMs);
  if (due) {
    const ms = Date.parse(`${due}T00:00:00Z`);
    if (!Number.isNaN(ms)) body.due_date = ms;
  }
  if (startDate) {
    const ms = Date.parse(`${startDate}T00:00:00Z`);
    if (!Number.isNaN(ms)) body.start_date = ms;
  }
  // The tool-specialist owner does the work; the account manager is
  // accountable for it getting done regardless — both go on as assignees
  // when each resolves to a real (and different) workspace member.
  if (owner || accountManager) {
    try {
      const members = await fetchClickUpMembers();
      const assigneeIds = new Set();
      if (owner) {
        const id = resolveClickUpAssignee(members, owner);
        if (id) assigneeIds.add(id);
      }
      if (accountManager) {
        const id = resolveClickUpAssignee(members, accountManager);
        if (id) assigneeIds.add(id);
      }
      if (assigneeIds.size) body.assignees = [...assigneeIds];
    } catch (e) {
      console.error("[clickup] assignee lookup failed, creating task unassigned:", e.message);
    }
  }
  const res = await fetch(`https://api.clickup.com/api/v2/list/${listId}/task`, {
    method: "POST",
    headers: { "Authorization": token, "Content-Type": "application/json" },
    body: JSON.stringify(body)
  });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(`ClickUp API ${res.status}: ${text.slice(0, 200)}`);
  }
  return res.json();
}

// Edits an existing ClickUp task in place — the "Edit" button on an
// already-approved item. Assignee changes use ClickUp's add/remove diff
// format (its PUT endpoint doesn't take a flat replacement list the way
// task creation does), so the caller resolves old-owner/new-owner names
// to member ids itself and passes the diff. due/startDate of `null`
// explicitly clears that date in ClickUp; `undefined` leaves it untouched.
async function updateClickUpTask(taskId, { title, due, startDate, addAssigneeIds, removeAssigneeIds, status }) {
  const token = process.env.CLICKUP_API_TOKEN;
  if (!token) throw new Error("CLICKUP_API_TOKEN is not set");
  const body = {};
  if (title !== undefined) body.name = title;
  if (status !== undefined) body.status = status;
  if (due !== undefined) {
    body.due_date = due ? (Number.isNaN(Date.parse(`${due}T00:00:00Z`)) ? null : Date.parse(`${due}T00:00:00Z`)) : null;
  }
  if (startDate !== undefined) {
    body.start_date = startDate ? (Number.isNaN(Date.parse(`${startDate}T00:00:00Z`)) ? null : Date.parse(`${startDate}T00:00:00Z`)) : null;
  }
  if ((addAssigneeIds && addAssigneeIds.length) || (removeAssigneeIds && removeAssigneeIds.length)) {
    body.assignees = { add: addAssigneeIds || [], rem: removeAssigneeIds || [] };
  }
  const res = await fetch(`https://api.clickup.com/api/v2/task/${taskId}`, {
    method: "PUT",
    headers: { "Authorization": token, "Content-Type": "application/json" },
    body: JSON.stringify(body)
  });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(`ClickUp API ${res.status}: ${text.slice(0, 200)}`);
  }
  return res.json();
}

// Creates a new List directly under CLICKUP_SPACE_ID, named after the
// tenant. Mirrors createClickUpTask's error style — throws with a message
// worth showing the operator, doesn't swallow anything.
async function createClickUpList(spaceId, name) {
  const token = process.env.CLICKUP_API_TOKEN;
  if (!token) throw new Error("CLICKUP_API_TOKEN is not set");
  const res = await fetch(`https://api.clickup.com/api/v2/space/${spaceId}/list`, {
    method: "POST",
    headers: { "Authorization": token, "Content-Type": "application/json" },
    body: JSON.stringify({ name })
  });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(`ClickUp API ${res.status}: ${text.slice(0, 200)}`);
  }
  return res.json();
}

// Creates a Folder under CLICKUP_SPACE_ID, named after the tenant — matches
// the structure your older clients already use (a Folder per client, with
// one or more topic Lists inside), rather than a single flat List.
async function createClickUpFolder(spaceId, name) {
  const token = process.env.CLICKUP_API_TOKEN;
  if (!token) throw new Error("CLICKUP_API_TOKEN is not set");
  const res = await fetch(`https://api.clickup.com/api/v2/space/${spaceId}/folder`, {
    method: "POST",
    headers: { "Authorization": token, "Content-Type": "application/json" },
    body: JSON.stringify({ name })
  });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(`ClickUp API ${res.status}: ${text.slice(0, 200)}`);
  }
  return res.json();
}

// Creates a List inside an existing Folder — used both for a tenant's
// default "Action Items" list at creation time, and for "+ Create new
// list…" at approval time when the admin wants a fresh topic list.
async function createClickUpListInFolder(folderId, name) {
  const token = process.env.CLICKUP_API_TOKEN;
  if (!token) throw new Error("CLICKUP_API_TOKEN is not set");
  const res = await fetch(`https://api.clickup.com/api/v2/folder/${folderId}/list`, {
    method: "POST",
    headers: { "Authorization": token, "Content-Type": "application/json" },
    body: JSON.stringify({ name })
  });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(`ClickUp API ${res.status}: ${text.slice(0, 200)}`);
  }
  return res.json();
}

// Deletes a whole List — and with it every task inside, which is exactly
// what "delete the meeting/tool that owns this dedicated List" is supposed
// to mean in ClickUp too. Never call this on a tenant's *shared* default
// List (callers check trackerListName !== "the customer's default list"
// first) — that one holds other, unrelated work. A 404 (already gone) is
// treated as success, same reasoning as cancelGraphMeeting.
async function deleteClickUpList(listId) {
  const token = process.env.CLICKUP_API_TOKEN;
  if (!token) throw new Error("CLICKUP_API_TOKEN is not set");
  const res = await fetch(`https://api.clickup.com/api/v2/list/${listId}`, {
    method: "DELETE", headers: { "Authorization": token }
  });
  if (!res.ok && res.status !== 404) {
    const text = await res.text().catch(() => "");
    throw new Error(`ClickUp API ${res.status}: ${text.slice(0, 200)}`);
  }
}

// Deletes one task — used when the engagement being removed only ever used
// the tenant's *shared* default List (so the whole List must stay), meaning
// its own tracker tasks have to be cleaned up individually instead.
async function deleteClickUpTask(taskId) {
  const token = process.env.CLICKUP_API_TOKEN;
  if (!token) throw new Error("CLICKUP_API_TOKEN is not set");
  const res = await fetch(`https://api.clickup.com/api/v2/task/${taskId}`, {
    method: "DELETE", headers: { "Authorization": token }
  });
  if (!res.ok && res.status !== 404) {
    const text = await res.text().catch(() => "");
    throw new Error(`ClickUp API ${res.status}: ${text.slice(0, 200)}`);
  }
}

// Every List inside a Folder — used for the approval-time "which list?"
// picker, and to aggregate tasks across a tenant's whole Folder on sync.
async function fetchClickUpFolderLists(folderId) {
  const token = process.env.CLICKUP_API_TOKEN;
  if (!token) throw new Error("CLICKUP_API_TOKEN is not set");
  const res = await fetch(`https://api.clickup.com/api/v2/folder/${folderId}/list`, {
    headers: { "Authorization": token }
  });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(`ClickUp API ${res.status}: ${text.slice(0, 200)}`);
  }
  const data = await res.json();
  return Array.isArray(data.lists) ? data.lists : [];
}

// Creates a Folder for the tenant plus a default "Action Items" List inside
// it — matches the structure your older clients already use, and gives
// approvals somewhere to land immediately while still leaving room for
// more topic Lists later (created ad hoc at approval time). Throws rather
// than swallowing — caller decides how to report the failure.
async function createClickUpTenantFolder(spaceId, name) {
  const folder = await createClickUpFolder(spaceId, name);
  const list = await createClickUpListInFolder(folder.id, "Action Items");
  return { folderId: String(folder.id), listId: String(list.id) };
}

// The real server-side hook for adding a tenant — like approve, this used
// to be pure client-state-plus-blanket-save. When no existing ClickUp List
// is linked, this creates a Folder + default List under CLICKUP_SPACE_ID
// named after the tenant, so every tenant gets a place to land tasks
// without a manual ClickUp step. If ClickUp isn't configured, or creation
// fails, the tenant is still created locally — the failure comes back in
// the response (clickupError) rather than blocking tenant creation.
app.post("/api/clients", requireAdmin, async (req, res) => {
  try {
    const { name, sector, domain, clickupListId, clickupFolderId, accountManager } = req.body || {};
    if (!name || !String(name).trim()) return res.status(400).json({ error: "name is required" });

    let finalListId = (clickupListId || "").trim();
    // Links an existing Folder that already has its own Lists set up in
    // ClickUp (e.g. a tenant whose ClickUp structure was created by hand
    // before the portal knew about it) — distinct from the auto-create
    // path below, which is only reached when no List/Folder is given at all.
    let finalFolderId = (clickupFolderId || "").trim();
    let clickupError = null;
    if (!finalListId && !finalFolderId && process.env.CLICKUP_SPACE_ID) {
      try {
        const { folderId, listId } = await createClickUpTenantFolder(process.env.CLICKUP_SPACE_ID, name.trim());
        finalFolderId = folderId;
        finalListId = listId;
      } catch (e) {
        clickupError = e.message;
        console.error("[clickup] folder/list creation failed:", e.message);
      }
    }

    const client = await withDb(db => {
      const c = {
        id: uid("c"), name: name.trim(),
        sector: (sector || "").trim() || "General",
        domain: (domain || "").trim(),
        accountManager: (accountManager || "").trim(),
        clickupFolderId: finalFolderId,
        clickupListId: finalListId
      };
      db.clients.push(c);
      return c;
    });

    res.json({ ok: true, client, clickupError });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Could not create tenant" });
  }
});

// ---- Inbound inquiries (Zoho/email findings from a domain Cadence -----
// doesn't recognize) — the Admin Console's "New Inquiries" page. Creating
// the tenant itself reuses POST /api/clients as-is (the frontend calls
// that first, then link below with the new client's id) rather than
// duplicating the folder-creation logic here.
app.get("/api/inbound-inquiries", requireAdmin, (req, res) => {
  ensureDb();
  const db = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
  const all = (db.inboundInquiries || []).slice().sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  res.json({ inquiries: all });
});

app.post("/api/inbound-inquiries/:id/link", requireAdmin, async (req, res) => {
  try {
    const { clientId } = req.body || {};
    if (!clientId) return res.status(400).json({ error: "clientId is required" });
    ensureDb();
    const snapshot = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    const inquiry = (snapshot.inboundInquiries || []).find(i => i.id === req.params.id);
    if (!inquiry) return res.status(404).json({ error: "Not found" });
    if (inquiry.status !== "pending") return res.status(400).json({ error: "Already handled" });
    const client = snapshot.clients.find(c => c.id === clientId);
    if (!client) return res.status(404).json({ error: "Unknown clientId" });

    const item = await buildExternalFindingItem(snapshot, {
      clientId, title: inquiry.title, notes: inquiry.notes, owner: inquiry.owner, source: inquiry.source, externalId: inquiry.externalId
    });
    const saved = await withDb(db => {
      db.actionItems.push(item);
      const iq = (db.inboundInquiries || []).find(i => i.id === req.params.id);
      if (iq) { iq.status = "routed"; iq.routedToClientId = clientId; iq.routedAt = new Date().toISOString(); }
      return item;
    });
    res.json({ ok: true, item: saved });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: e.message || "Could not link this inquiry" });
  }
});

app.post("/api/inbound-inquiries/:id/dismiss", requireAdmin, async (req, res) => {
  try {
    const updated = await withDb(db => {
      const iq = (db.inboundInquiries || []).find(i => i.id === req.params.id);
      if (!iq) return null;
      iq.status = "dismissed"; iq.dismissedAt = new Date().toISOString();
      return iq;
    });
    if (!updated) return res.status(404).json({ error: "Not found" });
    res.json({ ok: true });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Could not dismiss this inquiry" });
  }
});

// "Dismiss & ignore this sender" — for noise like an API-key expiry notice
// from a vendor. Ignores the whole domain from now on and clears every
// pending inquiry already waiting from it. Refused for a domain that
// belongs to a real tenant, since ignoring that would silence a customer.
app.post("/api/inbound-inquiries/:id/ignore-sender", requireAdmin, async (req, res) => {
  try {
    const result = await withDb(db => {
      const iq = (db.inboundInquiries || []).find(i => i.id === req.params.id);
      if (!iq) throw new WebhookError(404, "Not found");
      const domain = String(iq.senderDomain || "").trim().toLowerCase();
      if (!domain) throw new WebhookError(400, "This inquiry has no sender domain to ignore");
      if ((db.clients || []).some(c => c.domain && c.domain.trim().toLowerCase() === domain)) {
        throw new WebhookError(400, "That domain belongs to a tenant — link the inquiry to it instead of ignoring it");
      }
      if (!Array.isArray(db.ignoredSenderDomains)) db.ignoredSenderDomains = [];
      if (!db.ignoredSenderDomains.some(d => d.domain === domain)) {
        db.ignoredSenderDomains.push({ domain, addedBy: req.user.email, addedAt: new Date().toISOString(), example: iq.title });
      }
      const dismissedIds = [];
      (db.inboundInquiries || []).forEach(q => {
        if (q.status === "pending" && String(q.senderDomain || "").toLowerCase() === domain) {
          q.status = "dismissed"; q.dismissedAt = new Date().toISOString(); q.dismissedReason = "sender domain ignored";
          dismissedIds.push(q.id);
        }
      });
      return { domain, dismissedIds, ignored: db.ignoredSenderDomains };
    });
    res.json({ ok: true, ...result });
  } catch (e) {
    if (e instanceof WebhookError) return res.status(e.status).json({ error: e.message });
    console.error(e);
    res.status(500).json({ error: "Could not ignore this sender" });
  }
});

app.post("/api/ignored-senders/remove", requireAdmin, async (req, res) => {
  try {
    const domain = String((req.body && req.body.domain) || "").trim().toLowerCase();
    const ignored = await withDb(db => {
      db.ignoredSenderDomains = (db.ignoredSenderDomains || []).filter(d => d.domain !== domain);
      return db.ignoredSenderDomains;
    });
    res.json({ ok: true, ignored });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Could not restore this sender" });
  }
});

// Deleting pending approvals — one, or a batch from the Inbound page. Goes
// through the server (not the browser's blanket save) so each deleted
// Zoho/mail item's externalId is remembered and the next sync can't
// re-import it. Only pending items, only in tenants the caller can access.
app.post("/api/action-items/dismiss", async (req, res) => {
  try {
    const ids = (Array.isArray(req.body && req.body.ids) ? req.body.ids : []).map(String).slice(0, 500);
    if (!ids.length) return res.status(400).json({ error: "ids is required" });
    ensureDb();
    const snapshot = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    const allowed = ids.filter(id => {
      const it = snapshot.actionItems.find(i => i.id === id);
      return it && it.status === "pending_approval" && userCanAccessClient(req.user, it.clientId);
    });
    const dismissed = allowed.length ? await withDb(db => dismissPendingItems(db, allowed, req.user)) : [];
    res.json({ ok: true, dismissed });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Could not delete these items" });
  }
});

// The real server-side hook for "Log a new meeting" — like tenant creation,
// this used to be pure client-state-plus-blanket-save. Every meeting Cadence
// schedules — Monthly Review, Follow-up, General, or one scheduled directly
// from a discussion/POC row — gets its own dedicated ClickUp List inside the
// tenant's Folder at the moment it's logged, named after the meeting itself,
// so that meeting's approved tasks land somewhere specific to it rather than
// piling into one running list forever. If ClickUp isn't configured, or list
// creation fails, the meeting is still logged locally — the failure comes
// back as clickupError rather than blocking the log.
app.post("/api/meetings", async (req, res) => {
  try {
    const { clientId, title, date, type, parentMeetingId, engagementId } = req.body || {};
    if (!clientId) return res.status(400).json({ error: "clientId is required" });
    if (!title || !String(title).trim()) return res.status(400).json({ error: "title is required" });
    if (!date) return res.status(400).json({ error: "date is required" });
    if (!assertClientAccess(req, res, clientId)) return;

    ensureDb();
    const snapshot = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    const client = snapshot.clients.find(c => c.id === clientId);
    if (!client) return res.status(404).json({ error: `Unknown tenant: ${clientId}` });
    if (type === "followup" && !parentMeetingId) return res.status(400).json({ error: "Choose the meeting this follows up on" });
    if (parentMeetingId && !snapshot.meetings.some(x => x.id === parentMeetingId && x.clientId === clientId)) {
      return res.status(400).json({ error: "The meeting this follows up on wasn't found for this tenant" });
    }
    // Only a Review meeting gets a ClickUp list of its own. A Follow-up works in its
    // parent's list; a General meeting's tasks go wherever they're sent at approval.
    const wantsOwnList = !parentMeetingId && type !== "general" && type !== "followup";
    // Links this meeting back to the discussion/POC/etc. it was scheduled
    // from, so that row can show its own meeting history rather than the
    // scheduling happening somewhere disconnected from why it was needed.
    let engagement = null;
    if (engagementId) {
      engagement = (snapshot.engagements || []).find(x => x.id === engagementId && x.clientId === clientId);
      if (!engagement) return res.status(400).json({ error: "That engagement wasn't found for this tenant" });
    }

    let clickupListId = "";
    let clickupError = null;
    if (wantsOwnList) try {
      // Same as the tracker path — a tenant with no Folder yet gets one
      // created now, so this meeting's dedicated list lands properly
      // nested instead of never being created at all.
      let folderId = client.clickupFolderId;
      if (!folderId && process.env.CLICKUP_SPACE_ID) {
        const folder = await createClickUpFolder(process.env.CLICKUP_SPACE_ID, client.name);
        folderId = String(folder.id);
        await withDb(db => {
          const c = db.clients.find(x => x.id === clientId);
          if (c) c.clickupFolderId = folderId;
        });
      }
      if (folderId) {
        const list = await createClickUpListInFolder(folderId, `${title.trim()} (${date})`);
        clickupListId = String(list.id);
      }
    } catch (e) {
      clickupError = describeError(e);
      console.error("[clickup] monthly meeting list creation failed:", describeError(e));
    }

    const meeting = await withDb(db => {
      const m = {
        id: uid("m"), clientId, title: title.trim(), date,
        type: type || "general", parentMeetingId: parentMeetingId || null
      };
      if (clickupListId) m.clickupListId = clickupListId;
      if (engagement) {
        m.engagementId = engagement.id;
        // Look the engagement up fresh in `db` (the live document about to be
        // written) rather than mutating the outer `snapshot` read, which
        // withDb never persists.
        const eng = (db.engagements || []).find(x => x.id === engagement.id);
        if (eng) pushHistory(eng, req.user, `Meeting scheduled: ${m.title} (${date})`);
      }
      db.meetings.push(m);
      return m;
    });

    res.json({ ok: true, meeting, clickupError });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Could not log meeting" });
  }
});

// Sets (or clears) a tenant's Account Manager — the person accountable for
// getting every task on this account done, regardless of which tool
// specialist actually does the work. Free-text against the same
// clickupMembers datalist every other owner field uses, resolved to a real
// ClickUp assignee the same way (see resolveClickUpAssignee) whenever a
// task is created or approved.
app.post("/api/clients/:id/account-manager", async (req, res) => {
  try {
    const { accountManager } = req.body || {};
    const updated = await withDb(db => {
      const c = db.clients.find(x => x.id === req.params.id);
      if (!c) throw new WebhookError(404, `Unknown tenant: ${req.params.id}`);
      if (!userCanAccessClient(req.user, c.id)) throw new WebhookError(403, "You don't have access to this tenant");
      c.accountManager = (accountManager || "").trim();
      return c;
    });
    res.json({ ok: true, client: updated });
  } catch (e) {
    if (e instanceof WebhookError) return res.status(e.status).json({ error: e.message });
    console.error(e);
    res.status(500).json({ error: "Could not update account manager" });
  }
});

// Changes the prefix used for this tenant's FUTURE task IDs; IDs already
// issued (BIZ-045) are never rewritten, since they may already be quoted in
// ClickUp titles and messages.
app.post("/api/clients/:id/id-prefix", requireAdmin, async (req, res) => {
  try {
    const prefix = String((req.body && req.body.idPrefix) || "").trim().toUpperCase();
    if (!/^[A-Z][A-Z0-9]{1,5}$/.test(prefix)) return res.status(400).json({ error: "Prefix must be 2-6 letters or digits, starting with a letter" });
    const updated = await withDb(db => {
      const c = db.clients.find(x => x.id === req.params.id);
      if (!c) throw new WebhookError(404, `Unknown tenant: ${req.params.id}`);
      if (db.clients.some(x => x.id !== c.id && x.idPrefix === prefix)) throw new WebhookError(400, `Prefix ${prefix} is already used by another tenant`);
      c.idPrefix = prefix;
      return c;
    });
    res.json({ ok: true, client: updated });
  } catch (e) {
    if (e instanceof WebhookError) return res.status(e.status).json({ error: e.message });
    console.error(e);
    res.status(500).json({ error: "Could not update the task ID prefix" });
  }
});

// Customer contacts — the people to invite to meetings. Kept on the client
// record; the meeting forms suggest them by name so their email fills in.
const CONTACT_EMAIL_RE = /^[^\s@,;]+@[^\s@,;]+\.[^\s@,;]+$/;
function contactFields(b) {
  return { name: clipText(b.name, 120), email: clipText(b.email, 200).toLowerCase(), role: clipText(b.role, 80) };
}
async function changeContacts(req, res, apply) {
  try {
    const client = await withDb(db => {
      const c = db.clients.find(x => x.id === req.params.id);
      if (!c) throw new WebhookError(404, `Unknown tenant: ${req.params.id}`);
      if (!userCanAccessClient(req.user, c.id)) throw new WebhookError(403, "You don't have access to this tenant");
      if (!Array.isArray(c.contacts)) c.contacts = [];
      apply(c.contacts);
      return c;
    });
    res.json({ ok: true, client });
  } catch (e) {
    if (e instanceof WebhookError) return res.status(e.status).json({ error: e.message });
    console.error(e);
    res.status(500).json({ error: "Could not update contacts" });
  }
}
app.post("/api/clients/:id/contacts", (req, res) => {
  const f = contactFields(req.body || {});
  changeContacts(req, res, list => {
    if (!f.name) throw new WebhookError(400, "Enter the person's name");
    if (!CONTACT_EMAIL_RE.test(f.email)) throw new WebhookError(400, "Enter a valid email address");
    if (list.length >= 50) throw new WebhookError(400, "A customer can have at most 50 contacts");
    if (list.some(x => x.email === f.email)) throw new WebhookError(400, "That email is already a contact");
    list.push({ id: uid("ct"), ...f });
  });
});
app.patch("/api/clients/:id/contacts/:cid", (req, res) => {
  const f = contactFields(req.body || {});
  changeContacts(req, res, list => {
    const ct = list.find(x => x.id === req.params.cid);
    if (!ct) throw new WebhookError(404, "Unknown contact");
    if (!f.name) throw new WebhookError(400, "Enter the person's name");
    if (!CONTACT_EMAIL_RE.test(f.email)) throw new WebhookError(400, "Enter a valid email address");
    if (list.some(x => x.id !== ct.id && x.email === f.email)) throw new WebhookError(400, "That email is already a contact");
    Object.assign(ct, f);
  });
});
app.delete("/api/clients/:id/contacts/:cid", (req, res) => {
  changeContacts(req, res, list => {
    const i = list.findIndex(x => x.id === req.params.cid);
    if (i === -1) throw new WebhookError(404, "Unknown contact");
    list.splice(i, 1);
  });
});

const RISK_SEVERITIES = ["High", "Medium", "Low"];
const RISK_CATEGORIES = ["Risk", "Issue", "Assumption", "Dependency"];
const ACTION_PRIORITIES = ["P1", "P2", "P3", "P4"];

// RAID log — one flat collection, each entry tied to a tenant and
// optionally a specific engagement. Deliberately just open/closed (no
// workflow states beyond that) since the point is leadership visibility,
// not another approval queue.
app.get("/api/risks", (req, res) => {
  ensureDb();
  const db = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
  let risks = db.risks || [];
  if (req.user.role !== "admin" && req.user.role !== "superadmin") {
    const allowed = new Set(req.user.assignedTenantIds || []);
    risks = risks.filter(r => allowed.has(r.clientId));
  }
  res.json({ risks });
});

app.post("/api/clients/:id/risks", async (req, res) => {
  try {
    const b = req.body || {};
    const title = String(b.title || "").trim().slice(0, 200);
    if (!title) return res.status(400).json({ error: "title is required" });
    ensureDb();
    const snapshot = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    const client = snapshot.clients.find(c => c.id === req.params.id);
    if (!client) return res.status(404).json({ error: `Unknown tenant: ${req.params.id}` });
    if (!assertClientAccess(req, res, client.id)) return;
    const engagementId = (snapshot.engagements || []).find(e => e.id === b.engagementId && e.clientId === client.id) ? b.engagementId : null;
    const severity = RISK_SEVERITIES.includes(b.severity) ? b.severity : "Medium";
    const category = RISK_CATEGORIES.includes(b.category) ? b.category : "Risk";
    const risk = {
      id: uid("r"), clientId: client.id, engagementId,
      category, severity, title,
      description: String(b.description || "").trim().slice(0, 2000),
      owner: String(b.owner || "").trim().slice(0, 120),
      targetDate: isDateStr(String(b.targetDate || "")) ? b.targetDate : "",
      status: "open", createdAt: new Date().toISOString(), createdBy: req.user.email,
      closedAt: null, closedBy: null
    };
    await withDb(db => { if (!db.risks) db.risks = []; db.risks.push(risk); });
    res.json({ ok: true, risk });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Could not add risk" });
  }
});

app.patch("/api/risks/:id", async (req, res) => {
  try {
    const b = req.body || {};
    ensureDb();
    const snapshot = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    const risk = (snapshot.risks || []).find(r => r.id === req.params.id);
    if (!risk) return res.status(404).json({ error: "Not found" });
    if (!assertClientAccess(req, res, risk.clientId)) return;
    const updated = await withDb(db => {
      const r = db.risks.find(x => x.id === req.params.id);
      if (b.severity !== undefined && RISK_SEVERITIES.includes(b.severity)) r.severity = b.severity;
      if (b.category !== undefined && RISK_CATEGORIES.includes(b.category)) r.category = b.category;
      if (b.title !== undefined && String(b.title).trim()) r.title = String(b.title).trim().slice(0, 200);
      if (b.description !== undefined) r.description = String(b.description).trim().slice(0, 2000);
      if (b.owner !== undefined) r.owner = String(b.owner).trim().slice(0, 120);
      if (b.targetDate !== undefined) r.targetDate = isDateStr(String(b.targetDate || "")) ? b.targetDate : "";
      if (b.status === "closed" && r.status !== "closed") {
        r.status = "closed"; r.closedAt = new Date().toISOString(); r.closedBy = req.user.email;
      } else if (b.status === "open" && r.status !== "open") {
        r.status = "open"; r.closedAt = null; r.closedBy = null;
      }
      return r;
    });
    res.json({ ok: true, risk: updated });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Could not update risk" });
  }
});

// Customer-satisfaction pulse — append-only history rather than a single
// field, so a trend is visible ("last 3: 4, 5, 4") instead of only the
// latest snapshot.
app.post("/api/clients/:id/csat", async (req, res) => {
  try {
    const b = req.body || {};
    const score = Number(b.score);
    if (!Number.isFinite(score) || score < 1 || score > 5) return res.status(400).json({ error: "score must be 1-5" });
    ensureDb();
    const snapshot = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    const client = snapshot.clients.find(c => c.id === req.params.id);
    if (!client) return res.status(404).json({ error: `Unknown tenant: ${req.params.id}` });
    if (!assertClientAccess(req, res, client.id)) return;
    const entry = { score, note: String(b.note || "").trim().slice(0, 500), at: new Date().toISOString(), by: req.user.email };
    const updated = await withDb(db => {
      const c = db.clients.find(x => x.id === req.params.id);
      if (!Array.isArray(c.csatHistory)) c.csatHistory = [];
      c.csatHistory.push(entry);
      if (c.csatHistory.length > 50) c.csatHistory = c.csatHistory.slice(-50);
      return c;
    });
    res.json({ ok: true, client: updated });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Could not save rating" });
  }
});

// Every List available to a tenant, for the "which List?" picker on
// approval cards. A folder-based tenant gets every List in its Folder; a
// legacy flat-list tenant just gets its one List. Empty for a tenant with
// no ClickUp presence at all.
app.get("/api/clients/:id/clickup-lists", async (req, res) => {
  try {
    ensureDb();
    const db = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    const client = db.clients.find(c => c.id === req.params.id);
    if (!client) return res.status(404).json({ error: `Unknown tenant: ${req.params.id}` });
    if (!assertClientAccess(req, res, client.id)) return;

    if (client.clickupFolderId) {
      const lists = await fetchClickUpFolderLists(client.clickupFolderId);
      const result = lists.map(l => ({ id: String(l.id), name: l.name }));
      const knownIds = new Set(result.map(l => l.id));
      // Extra Lists (tracked separately because ClickUp has no "move list"
      // API — see the comment on extraClickupListIds elsewhere), and a
      // tenant's own default List left over from before it had a Folder,
      // aren't necessarily *inside* the Folder fetchClickUpFolderLists just
      // returned — so a task filed in either one, without this, has no
      // matching name here and the filter falls back to showing the raw
      // ClickUp id instead of the List's actual name.
      const extraIds = [
        ...(Array.isArray(client.extraClickupListIds) ? client.extraClickupListIds : []),
        ...(client.clickupListId ? [client.clickupListId] : [])
      ].filter(id => !knownIds.has(String(id)));
      if (extraIds.length) {
        const token = process.env.CLICKUP_API_TOKEN;
        const extra = await Promise.all(extraIds.map(async id => {
          try {
            const r = await fetch(`https://api.clickup.com/api/v2/list/${id}`, { headers: { "Authorization": token } });
            if (!r.ok) return { id: String(id), name: `List ${id}` };
            const d = await r.json();
            return { id: String(id), name: d.name || `List ${id}` };
          } catch (e) { return { id: String(id), name: `List ${id}` }; }
        }));
        result.push(...extra);
      }
      return res.json({ ok: true, lists: result });
    }
    if (client.clickupListId) {
      return res.json({ ok: true, lists: [{ id: client.clickupListId, name: client.name }] });
    }
    res.json({ ok: true, lists: [] });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: e.message || "Could not fetch ClickUp lists" });
  }
});

// Backfills a ClickUp List for a tenant that predates the auto-create-on-add
// behavior (or had list creation fail at the time). Pass listId to link an
// existing List instead of creating a new one. Refuses to touch a tenant
// that's already linked — use the ClickUp side (or edit data/db.json) to
// relink one, this is only for filling the gap.
app.post("/api/clients/:id/clickup-list", async (req, res) => {
  try {
    const id = req.params.id;
    ensureDb();
    const snapshot = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    const client = snapshot.clients.find(c => c.id === id);
    if (!client) return res.status(404).json({ error: `Unknown tenant: ${id}` });
    if (!assertClientAccess(req, res, client.id)) return;
    if (client.clickupListId) return res.status(400).json({ error: "Tenant already has a linked ClickUp List" });

    const { listId } = req.body || {};
    let finalListId = (listId || "").trim();
    let finalFolderId = "";
    if (!finalListId) {
      if (!process.env.CLICKUP_SPACE_ID) return res.status(400).json({ error: "CLICKUP_SPACE_ID is not set" });
      const created = await createClickUpTenantFolder(process.env.CLICKUP_SPACE_ID, client.name);
      finalFolderId = created.folderId;
      finalListId = created.listId;
    }

    const updated = await withDb(db => {
      const c = db.clients.find(x => x.id === id);
      if (!c) throw new WebhookError(404, `Unknown tenant: ${id}`);
      if (finalFolderId) c.clickupFolderId = finalFolderId;
      c.clickupListId = finalListId;
      return c;
    });

    res.json({ ok: true, client: updated });
  } catch (e) {
    if (e instanceof WebhookError) return res.status(e.status).json({ error: e.message });
    console.error(e);
    res.status(500).json({ error: e.message || "Could not link ClickUp List" });
  }
});

// What kind of meeting this is. Mirrors the label the portal shows: anything with a
// parent is a Follow-up, "general" is General, everything else is a Review.
function meetingKind(m) {
  if (m && m.parentMeetingId) return "followup";
  return m && m.type === "general" ? "general" : "review";
}

// How many Review meetings a still-open task has been on: the review it was raised in
// (or, for a task with no meeting, the first one after it was created) plus every later
// review that was actually held. A review counts as held once it has a transcript or is
// marked complete, so a planned or test meeting doesn't inflate it.
function reviewsPending(db, item) {
  if (item.status !== "open") return 0;
  const own = item.meetingId ? db.meetings.find(m => m.id === item.meetingId) : null;
  const origin = own ? own.date : istDate(item.createdAt);
  if (!origin) return 0;
  return db.meetings.filter(m => m.clientId === item.clientId && meetingKind(m) === "review"
    && (m.completedAt || m.transcriptSyncedAt) && m.date >= origin).length;
}

// The ClickUp list tasks from a meeting land in by default: its own list when it has
// one (Review meetings), otherwise the nearest ancestor's (a Follow-up works in its
// parent's list), otherwise nothing, and the tenant's default applies.
function meetingListIdFor(meetings, m) {
  const seen = new Set();
  let cur = m;
  while (cur && !seen.has(cur.id)) {
    if (cur.clickupListId) return cur.clickupListId;
    seen.add(cur.id);
    cur = cur.parentMeetingId ? meetings.find(x => x.id === cur.parentMeetingId) : null;
  }
  return "";
}

// Shared by approve and manual task creation — both need to turn a title
// into a real ClickUp task, on whichever List the operator picked, or (for
// an item tied to a monthly meeting that got its own dedicated List — see
// POST /api/meetings) that meeting's List, or finally the tenant's general
// default. "+ Create new list…" only makes sense for a folder-based
// tenant, since a flat legacy List has nowhere to create a sibling List
// under. Never throws — a failure here shouldn't block the local action
// item from being created, so it's reported back as clickupError instead.
async function createClickUpTaskForClient(client, { title, due, startDate, owner, notes, listId, newListName, meetingListId, taskKey }) {
  if (!client) return { clickupTaskId: null, clickupListId: null, clickupError: null };
  try {
    let targetListId = (listId || "").trim() || meetingListId || client.clickupListId;
    if (newListName && newListName.trim()) {
      if (!client.clickupFolderId) throw new Error("This tenant has no ClickUp Folder to create a new list in");
      const newList = await createClickUpListInFolder(client.clickupFolderId, newListName.trim());
      targetListId = String(newList.id);
    }
    if (!targetListId) return { clickupTaskId: null, clickupListId: null, clickupError: null };
    const task = await createClickUpTask(targetListId, { title: clickupTitle(taskKey, title), due, startDate, owner, notes, accountManager: client.accountManager });
    // ClickUp assigns whatever its own first-orderindex status is on
    // creation — never assumed to be "to do", since some Lists override
    // their status set entirely (see fetchClickUpListStatuses).
    const clickupStatus = (task.status && task.status.status || "").toLowerCase();
    return { clickupTaskId: String(task.id), clickupListId: targetListId, clickupStatus, clickupError: null };
  } catch (e) {
    console.error("[clickup] task creation failed:", e.message);
    return { clickupTaskId: null, clickupListId: null, clickupError: e.message };
  }
}

// The server-side hook for "Create a manual task" (Action Items tab) — a
// human already deciding on real work right now, filed straight as "open"
// rather than through the approval queue, but it still needs the same
// ClickUp side effect approve() gets below. Used to be pure
// client-state-plus-blanket-save, same gap approve() had before its hook
// existed — a task logged here never reached ClickUp at all.
app.post("/api/action-items", async (req, res) => {
  try {
    const { clientId, meetingId, title, tool, owner, due, startDate, notes, listId, newListName, priority } = req.body || {};
    if (!clientId) return res.status(400).json({ error: "clientId is required" });
    if (!title || !String(title).trim()) return res.status(400).json({ error: "title is required" });

    ensureDb();
    const snapshot = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    const client = snapshot.clients.find(c => c.id === clientId);
    if (!client) return res.status(404).json({ error: `Unknown tenant: ${clientId}` });
    if (!assertClientAccess(req, res, client.id)) return;

    const linkedMeeting = meetingId ? snapshot.meetings.find(m => m.id === meetingId) : null;
    const taskKey = await reserveTenantTaskKey(clientId);
    const { clickupTaskId, clickupListId, clickupStatus, clickupError } = await createClickUpTaskForClient(client, {
      title: title.trim(), due, startDate, owner, notes, listId, newListName, taskKey,
      meetingListId: linkedMeeting && meetingListIdFor(snapshot.meetings, linkedMeeting)
    });

    const item = await withDb(db => {
      const i = {
        id: uid("a"), clientId, meetingId: meetingId || null, taskKey,
        title: title.trim(), tool: tool || "General", owner: owner || "", due: due || "", startDate: startDate || "",
        status: "open", source: "manual",
        priority: ACTION_PRIORITIES.includes(priority) ? priority : "P3", blocked: false, blockedReason: "",
        createdAt: new Date().toISOString(), closedAt: null,
        notes: notes || ""
      };
      if (clickupTaskId) { i.clickupTaskId = clickupTaskId; i.clickupListId = clickupListId; i.clickupStatus = clickupStatus || ""; i.clickupKeyed = true; }
      db.actionItems.push(i);
      return i;
    });

    res.json({ ok: true, item, clickupTaskId, clickupError });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Could not create action item" });
  }
});

// The one place "approve" actually happens on the server, so it's the one
// place a ClickUp task can be created as a side effect. The browser used to
// just mutate its own state and do a blanket save — this is the real hook.
// If the tenant has no clickupListId configured, or the ClickUp call fails,
// the approval still goes through locally; the failure is reported back
// rather than silently swallowed or blocking the approval.
app.post("/api/action-items/:id/approve", async (req, res) => {
  try {
    const id = req.params.id;
    const { title, owner, due, startDate, tool, notes, listId, newListName } = req.body || {};

    ensureDb();
    const snapshot = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    const item = snapshot.actionItems.find(i => i.id === id);
    if (!item) return res.status(404).json({ error: `Unknown action item: ${id}` });
    if (item.status !== "pending_approval") {
      return res.status(400).json({ error: "Item is not pending approval" });
    }
    // Approving is an account-relationship decision (does this suggested
    // item become a real, committed task) — always full tenant access, even
    // for a team_member who'd otherwise get item-level access once a task
    // is actually assigned to them. That assignment is what this step does.
    if (!assertClientAccess(req, res, item.clientId)) return;
    const client = snapshot.clients.find(c => c.id === item.clientId);
    const finalTitle = (title && title.trim()) || item.title;

    const linkedMeeting = item.meetingId ? snapshot.meetings.find(m => m.id === item.meetingId) : null;
    const taskKey = await reserveTaskKey(id);
    const { clickupTaskId, clickupListId, clickupStatus, clickupError } = await createClickUpTaskForClient(client, {
      title: finalTitle, due, startDate, owner, notes, listId, newListName, taskKey,
      meetingListId: linkedMeeting && meetingListIdFor(snapshot.meetings, linkedMeeting)
    });

    const updated = await withDb(db => {
      const i = db.actionItems.find(x => x.id === id);
      if (!i) throw new WebhookError(404, `Unknown action item: ${id}`);
      i.title = finalTitle;
      i.owner = owner || i.owner;
      i.due = due || i.due;
      i.startDate = startDate || i.startDate || "";
      i.tool = tool || i.tool;
      i.notes = notes || i.notes || "";
      i.status = "open";
      if (clickupTaskId) { i.clickupTaskId = clickupTaskId; i.clickupListId = clickupListId; i.clickupStatus = clickupStatus || ""; i.clickupKeyed = !!taskKey; }
      return i;
    });

    res.json({ ok: true, item: updated, clickupTaskId, clickupError });
  } catch (e) {
    if (e instanceof WebhookError) return res.status(e.status).json({ error: e.message });
    console.error(e);
    res.status(500).json({ error: "Could not approve action item" });
  }
});

// The "Edit" button on an already-approved item — assignee, due date, start
// date, or title needing to change after the fact (a specialist got
// reassigned, a deadline moved). If the item already has a real ClickUp
// task, the same edit pushes there too: an owner change is resolved to a
// real member add/remove diff (never guessed at if ambiguous), and
// due/start dates are set to exactly what's requested, including clearing
// one by sending an empty string. Falls back gracefully — a ClickUp failure
// is reported back as clickupError but never blocks the local edit.
app.patch("/api/action-items/:id", async (req, res) => {
  try {
    const id = req.params.id;
    const { title, owner, due, startDate, tool, notes, status, clickupStatus, priority, blocked, blockedReason, resolution, createKb } = req.body || {};

    ensureDb();
    const snapshot = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    const item = snapshot.actionItems.find(i => i.id === id);
    if (!item) return res.status(404).json({ error: `Unknown action item: ${id}` });
    if (!assertItemAccess(req, res, item)) return;
    const cleanedRes = cleanResolution(resolution);
    let createdKb = null;

    // The item's own List's status catalog — never assumed shared across
    // Lists (see fetchClickUpListStatuses) — resolved here (outside withDb,
    // since it's async) so the mutator below can derive Cadence's own
    // open/done bucket from ClickUp's status "type" rather than guessing
    // off the name alone.
    let statusCatalog = null;
    if (clickupStatus !== undefined && item.clickupTaskId && item.clickupListId) {
      try { statusCatalog = await fetchClickUpListStatuses(item.clickupListId); } catch (e) { /* falls back to name-based guess below */ }
    }

    // Would this edit close the task? Decided here, before anything is pushed to
    // ClickUp, so a missing required resolution can't leave the two out of step.
    let wantsClose = false;
    if (clickupStatus !== undefined && item.clickupTaskId) {
      const wanted = String(clickupStatus).toLowerCase();
      const match = statusCatalog && statusCatalog.find(s => s.status.toLowerCase() === wanted);
      wantsClose = match ? match.type === "closed" : (wanted === "completed" || wanted === "closed");
    } else if (status !== undefined && !item.clickupTaskId) {
      wantsClose = status === "done";
    }
    if (wantsClose && item.status !== "done" && resolutionRequired(item) && !cleanedRes && !(item.resolution && item.resolution.steps)) {
      return res.status(400).json({ error: "Describe how this was resolved (at least a sentence) before closing a P1/P2 or Zoho Desk task.", code: "resolution_required" });
    }

    let clickupError = null;
    if (item.clickupTaskId) {
      try {
        const clickupUpdate = {};
        if (title !== undefined && title.trim() && title.trim() !== item.title) clickupUpdate.title = clickupTitle(item.clickupKeyed ? item.taskKey : null, title.trim());
        if (due !== undefined && due !== item.due) clickupUpdate.due = due;
        if (startDate !== undefined && startDate !== item.startDate) clickupUpdate.startDate = startDate;
        if (clickupStatus !== undefined && clickupStatus !== item.clickupStatus) clickupUpdate.status = clickupStatus;
        if (owner !== undefined && owner !== item.owner) {
          const members = await fetchClickUpMembers();
          const addAssigneeIds = [], removeAssigneeIds = [];
          if (item.owner) { const oldId = resolveClickUpAssignee(members, item.owner); if (oldId) removeAssigneeIds.push(oldId); }
          if (owner) { const newId = resolveClickUpAssignee(members, owner); if (newId) addAssigneeIds.push(newId); }
          if (addAssigneeIds.length || removeAssigneeIds.length) {
            clickupUpdate.addAssigneeIds = addAssigneeIds;
            clickupUpdate.removeAssigneeIds = removeAssigneeIds;
          }
        }
        if (Object.keys(clickupUpdate).length) await updateClickUpTask(item.clickupTaskId, clickupUpdate);
      } catch (e) {
        clickupError = e.message;
        console.error("[clickup] task edit failed:", e.message);
      }
    }

    const updated = await withDb(db => {
      const i = db.actionItems.find(x => x.id === id);
      if (!i) throw new WebhookError(404, `Unknown action item: ${id}`);
      if (title !== undefined && title.trim()) i.title = title.trim();
      if (owner !== undefined) i.owner = owner;
      if (due !== undefined) i.due = due;
      if (startDate !== undefined) i.startDate = startDate;
      if (tool !== undefined) i.tool = tool;
      if (notes !== undefined) i.notes = notes;
      if (priority !== undefined) i.priority = ACTION_PRIORITIES.includes(priority) ? priority : "P3";
      if (blocked !== undefined) {
        i.blocked = !!blocked;
        i.blockedReason = i.blocked ? String(blockedReason || "").trim().slice(0, 300) : "";
      }
      if (clickupStatus !== undefined && i.clickupTaskId) {
        const normalized = clickupStatus.toLowerCase();
        i.clickupStatus = normalized;
        const match = statusCatalog && statusCatalog.find(s => s.status.toLowerCase() === normalized);
        const isClosed = match ? match.type === "closed" : (normalized === "completed" || normalized === "closed");
        if (isClosed && i.status !== "done") { i.status = "done"; i.closedAt = new Date().toISOString(); }
        else if (!isClosed && i.status === "done") { i.status = "open"; i.closedAt = null; }
      } else if (status !== undefined && !i.clickupTaskId) {
        // No linked ClickUp task at all — nothing to sync to, so just
        // track the simple open/done state locally, same as before.
        i.status = status === "done" ? "done" : "open";
        i.closedAt = i.status === "done" ? new Date().toISOString() : null;
      }
      if (cleanedRes && i.status === "done") {
        i.resolution = { ...cleanedRes, by: req.user.email, at: new Date().toISOString() };
        if (createKb && !i.kbId) createdKb = createKbDraftFromItem(db, i, req.user);
      }
      return i;
    });

    res.json({ ok: true, item: updated, clickupError, kb: createdKb });
  } catch (e) {
    if (e instanceof WebhookError) return res.status(e.status).json({ error: e.message });
    console.error(e);
    res.status(500).json({ error: "Could not update action item" });
  }
});

// Add or edit how a closed task was resolved after the fact — the path for
// tasks closed in ClickUp (which never saw the closing prompt) and for
// improving a resolution later. Optionally spawns a knowledge-base draft.
app.post("/api/action-items/:id/resolution", async (req, res) => {
  try {
    const cleaned = cleanResolution(req.body);
    if (!cleaned) return res.status(400).json({ error: "Describe the steps taken (at least a sentence)." });
    ensureDb();
    const snapshot = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    const item = snapshot.actionItems.find(i => i.id === req.params.id);
    if (!item) return res.status(404).json({ error: `Unknown action item: ${req.params.id}` });
    if (!assertItemAccess(req, res, item)) return;
    if (item.status !== "done") return res.status(400).json({ error: "A resolution can only be recorded on a closed task." });
    let createdKb = null;
    const updated = await withDb(db => {
      const i = db.actionItems.find(x => x.id === req.params.id);
      if (!i) throw new WebhookError(404, `Unknown action item: ${req.params.id}`);
      i.resolution = { ...cleaned, by: req.user.email, at: new Date().toISOString() };
      if (req.body.createKb && !i.kbId) createdKb = createKbDraftFromItem(db, i, req.user);
      return i;
    });
    res.json({ ok: true, item: updated, kb: createdKb });
  } catch (e) {
    if (e instanceof WebhookError) return res.status(e.status).json({ error: e.message });
    console.error(e);
    res.status(500).json({ error: "Could not save the resolution" });
  }
});

// ---- Knowledge base ----
// Everyone signed in can read published articles; reviewers (admin, account
// manager) also see drafts and archived ones, and the creator sees their own
// drafts. Source-task links are only returned for tenants the caller can open.
app.get("/api/kb", (req, res) => {
  try {
    ensureDb();
    const db = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    const reviewer = isKbReviewer(req.user);
    const articles = (db.knowledgeBase || [])
      .filter(a => a.status === "published" || reviewer || a.createdBy === req.user.email)
      .map(a => ({ ...a, sourceCount: (a.sources || []).length, sources: (a.sources || []).filter(s => userCanAccessClient(req.user, s.clientId)) }))
      .sort((a, b) => String(b.updatedAt).localeCompare(String(a.updatedAt)));
    res.json({ ok: true, articles, canReview: reviewer });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Could not load the knowledge base" });
  }
});

app.post("/api/kb", async (req, res) => {
  try {
    const fields = cleanKbFields(req.body || {});
    if (!fields.title) return res.status(400).json({ error: "A title is required" });
    const sourceItemId = req.body && req.body.sourceItemId;
    const article = await withDb(db => {
      if (!Array.isArray(db.knowledgeBase)) db.knowledgeBase = [];
      const now = new Date().toISOString();
      const src = sourceItemId ? db.actionItems.find(i => i.id === sourceItemId) : null;
      if (src && !userCanAccessItem(req.user, src)) throw new WebhookError(403, "You don't have access to that task");
      const a = { id: nextKbId(db), ...fields, status: "draft",
        sources: src ? [{ itemId: src.id, taskKey: src.taskKey || "", clientId: src.clientId }] : [],
        createdBy: req.user.email, createdAt: now, updatedAt: now, version: 1 };
      db.knowledgeBase.push(a);
      if (src && !src.kbId) src.kbId = a.id;
      return a;
    });
    res.json({ ok: true, article });
  } catch (e) {
    if (e instanceof WebhookError) return res.status(e.status).json({ error: e.message });
    console.error(e);
    res.status(500).json({ error: "Could not create the article" });
  }
});

app.patch("/api/kb/:id", async (req, res) => {
  try {
    const body = req.body || {};
    const reviewer = isKbReviewer(req.user);
    const article = await withDb(db => {
      const a = (db.knowledgeBase || []).find(x => x.id === req.params.id);
      if (!a) throw new WebhookError(404, `Unknown article: ${req.params.id}`);
      const ownDraft = a.status === "draft" && a.createdBy === req.user.email;
      if (!reviewer && !ownDraft) throw new WebhookError(403, "Only a reviewer can edit this article");
      const f = cleanKbFields({ ...a, ...body });
      if (!f.title) throw new WebhookError(400, "A title is required");
      const changed = ["title", "tool", "problem", "rootCause", "steps", "verification", "risks", "prevention"].some(k => f[k] !== a[k])
        || JSON.stringify(f.tags) !== JSON.stringify(a.tags || []);
      Object.assign(a, f);
      if (body.status !== undefined) {
        if (!reviewer) throw new WebhookError(403, "Only a reviewer can publish or archive articles");
        if (!KB_STATUSES.includes(body.status)) throw new WebhookError(400, "Unknown status");
        if (body.status === "published" && a.steps.length < 10) throw new WebhookError(400, "Add the resolution steps before publishing");
        if (a.status !== body.status && body.status === "published") { a.reviewedBy = req.user.email; a.reviewedAt = new Date().toISOString(); }
        a.status = body.status;
      }
      if (changed) a.version = (a.version || 1) + 1;
      a.updatedAt = new Date().toISOString();
      return a;
    });
    res.json({ ok: true, article });
  } catch (e) {
    if (e instanceof WebhookError) return res.status(e.status).json({ error: e.message });
    console.error(e);
    res.status(500).json({ error: "Could not update the article" });
  }
});

// Posts a comment on a ClickUp task. The comment always shows up as
// posted by whoever owns CLICKUP_API_TOKEN — ClickUp has no concept of
// "posted on behalf of" — so the author name (if given) is folded into
// the comment text itself rather than lost. assigneeId, when given,
// makes this a real ClickUp "assigned comment" — an actionable item that
// shows up in that person's Assigned Comments list, not just a note.
async function postClickUpComment(taskId, text, author, assigneeId) {
  const token = process.env.CLICKUP_API_TOKEN;
  if (!token) throw new Error("CLICKUP_API_TOKEN is not set");
  const commentText = author ? `${author}: ${text}` : text;
  const body = { comment_text: commentText, notify_all: false };
  if (assigneeId) body.assignee = assigneeId;
  const res = await fetch(`https://api.clickup.com/api/v2/task/${taskId}/comment`, {
    method: "POST",
    headers: { "Authorization": token, "Content-Type": "application/json" },
    body: JSON.stringify(body)
  });
  if (!res.ok) {
    const text2 = await res.text().catch(() => "");
    throw new Error(`ClickUp API ${res.status}: ${text2.slice(0, 200)}`);
  }
  return res.json();
}

// A single ClickUp task's current state — used right before a reminder
// goes out, to catch a due date, start date, or status change that
// happened after the last general sync (which only runs every 30 minutes,
// or whenever "Sync ClickUp Tasks" is clicked) but before this specific
// reminder decision. Reminders should never fire on data that's gone
// stale in that gap.
async function fetchClickUpTaskFresh(taskId) {
  const token = process.env.CLICKUP_API_TOKEN;
  if (!token) throw new Error("CLICKUP_API_TOKEN is not set");
  const res = await fetch(`https://api.clickup.com/api/v2/task/${taskId}`, {
    headers: { "Authorization": token }
  });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(`ClickUp API ${res.status}: ${text.slice(0, 200)}`);
  }
  return res.json();
}

// Every comment on a ClickUp task, newest-last as ClickUp returns them —
// used by the task sync to pull remarks posted directly in ClickUp (e.g.
// by the client or the tool specialist) back into Cadence, the other half
// of the two-way sync postClickUpComment above only covers one direction of.
async function fetchClickUpTaskComments(taskId) {
  const token = process.env.CLICKUP_API_TOKEN;
  if (!token) throw new Error("CLICKUP_API_TOKEN is not set");
  const res = await fetch(`https://api.clickup.com/api/v2/task/${taskId}/comment`, {
    headers: { "Authorization": token }
  });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(`ClickUp API ${res.status}: ${text.slice(0, 200)}`);
  }
  const data = await res.json();
  return Array.isArray(data.comments) ? data.comments : [];
}

// Adds a remark to an action item — meant for right during the client
// call: pull up the item in Cadence, type what was discussed, and it
// lands as a comment on the linked ClickUp task too (when one exists),
// so whoever picks up the task later has the context without anyone
// needing ClickUp open on the call. If there's no linked task, or the
// ClickUp call fails, the remark still saves in Cadence either way.
// assignTo (optional) resolves against real ClickUp members the same
// conservative way owner does for task assignment — an unmatched or
// ambiguous name just posts the comment unassigned rather than guessing.
app.post("/api/action-items/:id/comments", async (req, res) => {
  try {
    const id = req.params.id;
    const text = (req.body && req.body.text || "").trim();
    const author = (req.body && req.body.author || "").trim();
    const assignTo = (req.body && req.body.assignTo || "").trim();
    if (!text) return res.status(400).json({ error: "Remark text is required" });

    ensureDb();
    const snapshot = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    const item = snapshot.actionItems.find(i => i.id === id);
    if (!item) return res.status(404).json({ error: `Unknown action item: ${id}` });
    if (!assertItemAccess(req, res, item)) return;

    let clickupError = null;
    let assignedTo = null;
    let clickupCommentId = null;
    if (item.clickupTaskId) {
      try {
        let assigneeId = null;
        if (assignTo) {
          const members = await fetchClickUpMembers();
          assigneeId = resolveClickUpAssignee(members, assignTo);
          if (assigneeId) assignedTo = assignTo;
        }
        const posted = await postClickUpComment(item.clickupTaskId, text, author, assigneeId);
        // Remembering the ClickUp comment this created means the next
        // "Sync ClickUp Tasks" run recognizes it as already-known and
        // doesn't pull it back in as if it were a new remark from ClickUp.
        if (posted && posted.id !== undefined) clickupCommentId = String(posted.id);
      } catch (e) {
        clickupError = e.message;
        console.error("[clickup] comment post failed:", e.message);
      }
    }

    const comment = {
      id: uid("m"), text, author, assignTo: assignedTo, createdAt: new Date().toISOString(),
      ...(clickupCommentId ? { clickupCommentId } : {})
    };
    const updated = await withDb(db => {
      const i = db.actionItems.find(x => x.id === id);
      if (!i) throw new WebhookError(404, `Unknown action item: ${id}`);
      if (!Array.isArray(i.comments)) i.comments = [];
      i.comments.push(comment);
      return i;
    });

    res.json({ ok: true, item: updated, clickupError });
  } catch (e) {
    if (e instanceof WebhookError) return res.status(e.status).json({ error: e.message });
    console.error(e);
    res.status(500).json({ error: "Could not add remark" });
  }
});

// Every folderless List directly under the CLICKUP_SPACE_ID space (the
// "NxgSecure 2" space) — one per tenant, created by hand in ClickUp. Lists
// inside Folders within the space aren't included; add folder support here
// if that structure is ever used instead.
async function fetchClickUpLists(spaceId) {
  const token = process.env.CLICKUP_API_TOKEN;
  if (!token) throw new Error("CLICKUP_API_TOKEN is not set");
  const res = await fetch(`https://api.clickup.com/api/v2/space/${spaceId}/list`, {
    headers: { "Authorization": token }
  });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(`ClickUp API ${res.status}: ${text.slice(0, 200)}`);
  }
  const data = await res.json();
  return Array.isArray(data.lists) ? data.lists : [];
}

// Pulls in any ClickUp List under CLICKUP_SPACE_ID that isn't already
// linked to a tenant, and creates one for it. This is the "sync" button —
// ClickUp stays the place you actually create a new client's List; Cadence
// just notices and picks it up. Existing tenants are never touched.
// Core logic behind "Sync ClickUp Tenants" — see runFathomSync above for
// why this is pulled out of the route handler. Throws if CLICKUP_SPACE_ID
// isn't set, same as every other fetch* helper in this file — the caller
// (route handler or auto-sync cycle) decides how to report that.
async function runClickUpTenantSync() {
  const spaceId = process.env.CLICKUP_SPACE_ID;
  if (!spaceId) throw new Error("CLICKUP_SPACE_ID is not set");

  const lists = await fetchClickUpLists(spaceId);

  const created = await withDb(db => {
    const known = new Set(db.clients.map(c => c.clickupListId).filter(Boolean));
    const additions = lists
      .filter(l => !known.has(String(l.id)))
      .map(l => ({
        id: uid("c"), name: l.name, sector: "General", domain: "",
        clickupListId: String(l.id)
      }));
    db.clients.push(...additions);
    return additions;
  });

  return { created, totalListsSeen: lists.length };
}

app.post("/api/clickup/sync-tenants", requireAdmin, async (req, res) => {
  try {
    const result = await runClickUpTenantSync();
    res.json({ ok: true, ...result });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: e.message || "Could not sync tenants from ClickUp" });
  }
});

// Every task in a ClickUp List, open and closed — closed ones are needed
// too, to notice when a task Cadence already knows about got completed.
async function fetchClickUpListTasks(listId) {
  const token = process.env.CLICKUP_API_TOKEN;
  if (!token) throw new Error("CLICKUP_API_TOKEN is not set");
  const res = await fetch(`https://api.clickup.com/api/v2/list/${listId}/task?include_closed=true`, {
    headers: { "Authorization": token }
  });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(`ClickUp API ${res.status}: ${text.slice(0, 200)}`);
  }
  const data = await res.json();
  return Array.isArray(data.tasks) ? data.tasks : [];
}

// Most Lists in this workspace share one Space-wide set of 6 statuses (to
// do / in progress / waiting for customer input / waiting for oem input /
// blocked / completed) — but ClickUp lets any individual List override
// that with its own custom set, and at least one List here actually does
// (a plain Open/Closed pair). Confirmed the hard way: a status name that
// doesn't exist on a task's List gets silently ignored by ClickUp's API —
// no error, 200 OK, task just doesn't move — so this has to be fetched
// per-List rather than assumed identical everywhere. Cached per listId
// rather than a live round trip on every status-dropdown render.
const clickupListStatusCache = new Map(); // listId -> { statuses, at }
const CLICKUP_STATUS_CATALOG_TTL_MS = 10 * 60 * 1000;
async function fetchClickUpListStatuses(listId) {
  const cached = clickupListStatusCache.get(listId);
  if (cached && (Date.now() - cached.at) < CLICKUP_STATUS_CATALOG_TTL_MS) {
    return cached.statuses;
  }
  const token = process.env.CLICKUP_API_TOKEN;
  if (!token) throw new Error("CLICKUP_API_TOKEN is not set");
  const res = await fetch(`https://api.clickup.com/api/v2/list/${listId}`, {
    headers: { "Authorization": token }
  });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(`ClickUp API ${res.status}: ${text.slice(0, 200)}`);
  }
  const data = await res.json();
  const statuses = Array.isArray(data.statuses)
    ? data.statuses.map(s => ({ status: s.status, type: s.type, color: s.color, orderindex: s.orderindex }))
    : [];
  clickupListStatusCache.set(listId, { statuses, at: Date.now() });
  return statuses;
}

app.get("/api/settings/clickup-statuses", async (req, res) => {
  try {
    const listId = (req.query.listId || "").trim();
    if (!listId) return res.status(400).json({ error: "listId is required" });
    const statuses = await fetchClickUpListStatuses(listId);
    res.json({ ok: true, statuses });
  } catch (e) {
    res.status(500).json({ error: e.message || "Could not fetch ClickUp statuses" });
  }
});

// The "Sync ClickUp Tasks" button — the other half of two-way sync. For
// every tenant with any ClickUp presence: a task Cadence has never seen
// (matched by clickupTaskId) becomes a new action item — status "open,"
// since a human already decided in ClickUp this is real work, no second
// approval needed. A task Cadence already knows about has its done/open
// status reconciled against ClickUp's, in either direction — this is what
// makes closing a task in ClickUp actually show up back in Cadence. A
// folder-based tenant is synced across every List in its Folder, not just
// the default one — a task in any topic list still counts.
// Core logic behind "Sync ClickUp Tasks" — see runFathomSync above for why
// this is pulled out of the route handler.
async function runClickUpTaskSync() {
    ensureDb();
    const snapshot = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    const tenants = snapshot.clients.filter(c => c.clickupListId || c.clickupFolderId);

    let created = 0;
    let statusUpdated = 0;
    let commentsImported = 0;
    let commentsRateLimited = false;
    let removedFromClickUp = 0;
    const errors = [];

    for (const tenant of tenants) {
      let tasks;
      // Every List actually queried this cycle — a task-deletion check
      // below only ever runs against a List that's in here, confirmed
      // fetched successfully just now. A List that failed to fetch, or one
      // Cadence doesn't currently know about for this tenant, is simply
      // left alone: never treated as "everything in it was deleted".
      const fetchedListIds = new Set();
      try {
        if (tenant.clickupFolderId) {
          const lists = await fetchClickUpFolderLists(tenant.clickupFolderId);
          const perList = await Promise.all(lists.map(l => fetchClickUpListTasks(String(l.id))));
          tasks = perList.flat();
          lists.forEach(l => fetchedListIds.add(String(l.id)));
        } else {
          tasks = await fetchClickUpListTasks(tenant.clickupListId);
          fetchedListIds.add(String(tenant.clickupListId));
        }
        // A List that ClickUp itself can't move into the tenant's Folder
        // (no "move list" API exists) but that's still real work for this
        // tenant — e.g. a legacy List left over from before the tenant's
        // Folder was set up. Tracked separately rather than forcing every
        // List to physically live under one Folder.
        if (Array.isArray(tenant.extraClickupListIds) && tenant.extraClickupListIds.length) {
          const extra = await Promise.all(tenant.extraClickupListIds.map(id => fetchClickUpListTasks(String(id))));
          tasks = tasks.concat(extra.flat());
          tenant.extraClickupListIds.forEach(id => fetchedListIds.add(String(id)));
        }
      } catch (e) {
        errors.push({ tenant: tenant.name, reason: describeError(e) });
        continue;
      }

      // Pull comments for every task Cadence already tracks, before the
      // synchronous db mutation below — ClickUp's API is async and withDb's
      // mutator isn't, so this has to happen out here first, keyed by
      // clickupTaskId for the mutation step to just look up.
      //
      // Only tasks ClickUp says have changed since their comments were last
      // read are fetched (adding a comment bumps the task's date_updated), so
      // a quiet workspace costs no comment calls at all. That keeps a
      // 100+ task sync under ClickUp's rate limit. A task whose fetch failed
      // keeps no marker and is simply retried next cycle.
      const commentsByTaskId = {};
      for (const task of tasks) {
        if (commentsRateLimited) break;
        const taskId = String(task.id);
        const tracked = snapshot.actionItems.find(i => i.clickupTaskId === taskId);
        if (!tracked) continue;
        if (tracked.clickupCommentsSeen && tracked.clickupCommentsSeen === String(task.date_updated || "")) continue;
        try {
          commentsByTaskId[taskId] = await fetchClickUpTaskComments(taskId);
          await new Promise(r => setTimeout(r, 120));
        } catch (e) {
          if (/\b429\b/.test(e.message)) {
            // Stop for this cycle instead of hammering an API that already said no.
            commentsRateLimited = true;
            errors.push({ tenant: tenant.name, reason: "ClickUp rate limit reached while reading comments; the rest will be read next cycle" });
          } else {
            errors.push({ tenant: tenant.name, reason: `comments for task ${taskId}: ${e.message}` });
          }
        }
      }

      await withDb(db => {
        for (const task of tasks) {
          const taskId = String(task.id);
          const isClosed = !!(task.status && task.status.type === "closed");
          const existing = db.actionItems.find(i => i.clickupTaskId === taskId);

          if (existing) {
            if (isClosed && existing.status !== "done") {
              existing.status = "done";
              existing.closedAt = task.date_closed ? new Date(Number(task.date_closed)).toISOString() : new Date().toISOString();
              statusUpdated++;
            } else if (!isClosed && existing.status === "done") {
              existing.status = "open";
              existing.closedAt = null;
              statusUpdated++;
            }

            // ClickUp's own granular status (to do / in progress / waiting
            // for customer input / waiting for oem input / blocked /
            // completed) — Cadence's own status field only ever tracks
            // open/done/pending_approval, which collapses all of ClickUp's
            // workflow states into one "open" bucket. Reminders (below)
            // need the real one to know whether a task is actually being
            // worked or just sitting untouched.
            const clickupStatusName = (task.status && task.status.status || "").toLowerCase();
            if (clickupStatusName && clickupStatusName !== existing.clickupStatus) {
              existing.clickupStatus = clickupStatusName;
            }

            // ClickUp's own "last touched" timestamp — reminders (below)
            // need this, not item.createdAt. A task can be months old in
            // ClickUp but updated yesterday; using createdAt as the "last
            // activity" proxy made every newly-imported task with real
            // history look instantly stale the moment Cadence first saw it.
            if (task.date_updated) {
              existing.clickupUpdatedAt = new Date(Number(task.date_updated)).toISOString();
            }

            // Which List the task actually lives in right now — lets the
            // portal offer a "filter by list" view that matches ClickUp's
            // own List-based grouping, and stays correct even if a task
            // gets moved to a different List directly in ClickUp.
            const clickupListId = task.list && task.list.id ? String(task.list.id) : "";
            if (clickupListId && clickupListId !== existing.clickupListId) {
              existing.clickupListId = clickupListId;
            }

            // Due/start date, the other direction: ClickUp is the source of
            // truth once a task exists there, so a date changed directly in
            // ClickUp (not through Cadence) flows back here rather than
            // getting silently overwritten by the next sync.
            const clickupDue = task.due_date ? clickupMsToDate(task.due_date) : "";
            const clickupStart = task.start_date ? clickupMsToDate(task.start_date) : "";
            if (clickupDue && clickupDue !== existing.due) { existing.due = clickupDue; statusUpdated++; }
            if (clickupStart && clickupStart !== existing.startDate) { existing.startDate = clickupStart; statusUpdated++; }

            // The other half of two-way remark sync: any ClickUp comment
            // not already known (by clickupCommentId — including ones
            // Cadence itself posted, tagged at creation time) lands here
            // as a comment authored by whoever actually typed it in
            // ClickUp, tagged source:"clickup" so it's never mistaken for
            // one still needing to be pushed back out.
            const clickupComments = commentsByTaskId[taskId];
            if (Array.isArray(clickupComments)) existing.clickupCommentsSeen = String(task.date_updated || "");
            if (Array.isArray(clickupComments) && clickupComments.length) {
              if (!Array.isArray(existing.comments)) existing.comments = [];
              const known = new Set(existing.comments.map(c => c.clickupCommentId).filter(Boolean));
              for (const c of clickupComments) {
                const cid = String(c.id);
                if (known.has(cid)) continue;
                const text = c.comment_text || (Array.isArray(c.comment) ? c.comment.map(t => t.text || "").join("") : "");
                if (!text.trim()) continue;
                existing.comments.push({
                  id: uid("m"), text: text.trim(),
                  author: (c.user && c.user.username) || "ClickUp",
                  assignTo: null, clickupCommentId: cid, source: "clickup",
                  createdAt: c.date ? new Date(Number(c.date)).toISOString() : new Date().toISOString()
                });
                commentsImported++;
              }
            }
            continue;
          }

          const assignee = Array.isArray(task.assignees) && task.assignees[0] ? task.assignees[0].username : "";
          const due = task.due_date ? clickupMsToDate(task.due_date) : "";
          const createdAt = task.date_created ? new Date(Number(task.date_created)).toISOString() : new Date().toISOString();
          const closedAt = isClosed
            ? (task.date_closed ? new Date(Number(task.date_closed)).toISOString() : createdAt)
            : null;

          const keyInName = (String(task.name || "").match(/^\[([A-Z][A-Z0-9]*-\d+)\]\s/) || [])[1];
          const keyTaken = keyInName && db.actionItems.some(x => x.taskKey === keyInName);
          db.actionItems.push({
            id: uid("a"), clientId: tenant.id, meetingId: null,
            ...(keyInName && !keyTaken ? { taskKey: keyInName, clickupKeyed: true } : {}),
            title: stripTaskKeyPrefix(task.name), tool: "General", owner: assignee, due,
            status: isClosed ? "done" : "open", source: "manual",
            createdAt, closedAt, clickupTaskId: taskId,
            clickupStatus: (task.status && task.status.status || "").toLowerCase(),
            clickupListId: task.list && task.list.id ? String(task.list.id) : "",
            clickupUpdatedAt: task.date_updated ? new Date(Number(task.date_updated)).toISOString() : createdAt
          });
          created++;
        }
      });

      // ClickUp -> Cadence, mirrored: a Cadence-tracked task that has
      // vanished from every List just successfully fetched for this tenant
      // (deleted in ClickUp, not merely moved or closed — `include_closed`
      // above already covers "closed") is removed here too, so a delete
      // never has to be done twice by hand.
      const seenTaskIds = new Set(tasks.map(t => String(t.id)));
      const goneIds = snapshot.actionItems
        .filter(i => i.clientId === tenant.id && i.clickupTaskId && fetchedListIds.has(i.clickupListId) && !seenTaskIds.has(i.clickupTaskId))
        .map(i => i.id);
      if (goneIds.length) {
        await withDb(db => {
          const goneSet = new Set(goneIds);
          const removed = db.actionItems.filter(i => goneSet.has(i.id));
          db.actionItems = db.actionItems.filter(i => !goneSet.has(i.id));
          removed.forEach(i => console.log(`[clickup-sync] "${i.title}" (${tenant.name}) removed — its ClickUp task no longer exists`));
        });
        removedFromClickUp += goneIds.length;
      }

      // ClickUp -> Cadence, mirrored, one level up: a whole List Cadence
      // owns (an engagement's own tracker List, or a meeting's own List) is
      // gone from what the folder just successfully returned — not merely
      // one task inside it, the List itself. Mirrors the forward direction
      // exactly: deleting the engagement/meeting in Cadence deletes its own
      // List in ClickUp, so a List deleted in ClickUp deletes the
      // engagement/meeting that owned it back here, taking its action items
      // with it. The tenant's own *shared* default List is never eligible —
      // excluded below — so this can never cascade into wiping a tenant's
      // whole shared work list from one missing List.
      const knownListIds = new Set();
      (snapshot.engagements || []).filter(x => x.clientId === tenant.id && x.trackerListId && x.trackerListId !== tenant.clickupListId).forEach(x => knownListIds.add(String(x.trackerListId)));
      (snapshot.meetings || []).filter(x => x.clientId === tenant.id && x.clickupListId && x.clickupListId !== tenant.clickupListId).forEach(x => knownListIds.add(String(x.clickupListId)));
      const goneListIds = [...knownListIds].filter(id => !fetchedListIds.has(id));
      if (goneListIds.length) {
        await withDb(db => {
          const goneListSet = new Set(goneListIds);
          const goneEngagements = (db.engagements || []).filter(x => goneListSet.has(String(x.trackerListId)));
          const goneMeetings = (db.meetings || []).filter(x => goneListSet.has(String(x.clickupListId)));
          const goneEngIds = new Set(goneEngagements.map(x => x.id));
          const goneMeetIds = new Set(goneMeetings.map(x => x.id));
          db.actionItems = (db.actionItems || []).filter(i => !goneListSet.has(i.clickupListId));
          db.engagements = (db.engagements || []).filter(x => !goneEngIds.has(x.id));
          db.meetings = (db.meetings || []).filter(x => !goneMeetIds.has(x.id));
          goneEngagements.forEach(x => console.log(`[clickup-sync] "${x.product}" (${tenant.name}) removed — its ClickUp list no longer exists`));
          goneMeetings.forEach(x => console.log(`[clickup-sync] meeting "${x.title}" (${tenant.name}) removed — its ClickUp list no longer exists`));
          removedFromClickUp += goneEngagements.length + goneMeetings.length;
        });
      }
    }

    return { created, statusUpdated, commentsImported, removedFromClickUp, tenantsChecked: tenants.length, errors };
}

app.post("/api/clickup/sync-tasks", requireAdmin, async (req, res) => {
  try {
    const result = await runClickUpTaskSync();
    res.json({ ok: true, ...result });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: e.message || "Could not sync tasks from ClickUp" });
  }
});

// Microsoft Graph (client-credentials flow — no signed-in user, matches
// the Application permissions granted on the Azure AD app). Token is
// cached in memory and reused until shortly before it expires.
let graphTokenCache = { token: null, expiresAt: 0 };
async function getGraphToken() {
  if (graphTokenCache.token && Date.now() < graphTokenCache.expiresAt - 60000) {
    return graphTokenCache.token;
  }
  const tenantId = process.env.AZURE_TENANT_ID;
  const clientId = process.env.AZURE_CLIENT_ID;
  const clientSecret = process.env.AZURE_CLIENT_SECRET;
  if (!tenantId || !clientId || !clientSecret) {
    throw new Error("AZURE_TENANT_ID, AZURE_CLIENT_ID, and AZURE_CLIENT_SECRET must all be set");
  }
  const body = new URLSearchParams({
    client_id: clientId, client_secret: clientSecret,
    scope: "https://graph.microsoft.com/.default", grant_type: "client_credentials"
  });
  const res = await fetch(`https://login.microsoftonline.com/${tenantId}/oauth2/v2.0/token`, {
    method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body
  });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(`Microsoft login ${res.status}: ${text.slice(0, 200)}`);
  }
  const data = await res.json();
  graphTokenCache = { token: data.access_token, expiresAt: Date.now() + data.expires_in * 1000 };
  return graphTokenCache.token;
}

// Creates an Outlook event with an auto-generated Teams meeting link, on
// ORGANIZER_EMAIL's own calendar (no shared mailbox — Cadence is
// single-operator, see the setup guide). date/time are taken as literal
// wall-clock values paired with an explicit timeZone, deliberately never
// converted to UTC here — that avoids the server's own timezone leaking
// into the calculation. End time is start + durationMinutes, computed by
// plain minute arithmetic on the clock time, not by parsing into a Date.
// Shared by create and reschedule — date/time are literal wall-clock values
// paired with an explicit timeZone, deliberately never converted to UTC
// here (see the comment on the function below for why).
function buildGraphEventBody({ subject, date, time, durationMinutes, attendees, agenda }) {
  const [h, m] = time.split(":").map(Number);
  const totalMin = h * 60 + m + (Number(durationMinutes) || 60);
  const endTime = `${String(Math.floor((totalMin % 1440) / 60)).padStart(2, "0")}:${String(totalMin % 60).padStart(2, "0")}`;
  const timeZone = "India Standard Time";
  return {
    subject,
    start: { dateTime: `${date}T${time}:00`, timeZone },
    end: { dateTime: `${date}T${endTime}:00`, timeZone },
    isOnlineMeeting: true,
    onlineMeetingProvider: "teamsForBusiness",
    attendees: (attendees || []).map(email => ({ emailAddress: { address: email }, type: "required" })),
    // Plain "text" content type — the agenda is whatever the user typed,
    // not markup, so there's nothing to escape and nothing that could be
    // interpreted as HTML.
    body: { contentType: "text", content: agenda || "" }
  };
}

async function createGraphMeeting(opts) {
  const organizer = process.env.ORGANIZER_EMAIL;
  if (!organizer) throw new Error("ORGANIZER_EMAIL is not set");
  const token = await getGraphToken();
  const res = await fetch(`https://graph.microsoft.com/v1.0/users/${encodeURIComponent(organizer)}/events`, {
    method: "POST",
    headers: { "Authorization": `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify(buildGraphEventBody(opts))
  });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(`Microsoft Graph ${res.status}: ${text.slice(0, 200)}`);
  }
  return res.json();
}

// Updates the SAME Outlook event in place (PATCH, not a new event) — used
// by reschedule, so the Teams link and everyone's calendar entry stay put
// rather than a duplicate showing up.
async function updateGraphMeeting(eventId, opts) {
  const organizer = process.env.ORGANIZER_EMAIL;
  if (!organizer) throw new Error("ORGANIZER_EMAIL is not set");
  const token = await getGraphToken();
  const res = await fetch(`https://graph.microsoft.com/v1.0/users/${encodeURIComponent(organizer)}/events/${encodeURIComponent(eventId)}`, {
    method: "PATCH",
    headers: { "Authorization": `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify(buildGraphEventBody(opts))
  });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(`Microsoft Graph ${res.status}: ${text.slice(0, 200)}`);
  }
  return res.json();
}

// Cancels the Outlook/Teams event — Graph sends the cancellation email to
// every attendee automatically, the same as clicking "Cancel meeting" in
// Outlook. Used whenever a meeting or demo that was scheduled via Teams is
// deleted from Cadence, so it doesn't linger on everyone's calendar with no
// record of why. A 404 (already gone/cancelled on the Graph side) is treated
// as success — nothing left to cancel.
async function cancelGraphMeeting(eventId) {
  const organizer = process.env.ORGANIZER_EMAIL;
  if (!organizer) throw new Error("ORGANIZER_EMAIL is not set");
  const token = await getGraphToken();
  const res = await fetch(`https://graph.microsoft.com/v1.0/users/${encodeURIComponent(organizer)}/events/${encodeURIComponent(eventId)}`, {
    method: "DELETE",
    headers: { "Authorization": `Bearer ${token}` }
  });
  if (!res.ok && res.status !== 404) {
    const text = await res.text().catch(() => "");
    throw new Error(`Microsoft Graph ${res.status}: ${text.slice(0, 200)}`);
  }
}

// Drafts a suggested meeting agenda — a Review meeting gets the tenant's complete
// posture, a Follow-up gets its parent meeting's action points. "Suggest agenda" next to the Agenda field when scheduling or
// rescheduling. A starting point the operator edits before sending, never
// sent as-is without being shown to them first. Told explicitly not to
// invent items beyond what's actually open, since a hallucinated agenda
// item would be worse than an empty one.
async function suggestAgenda(client, meeting, db) {
  const key = process.env.GROQ_API_KEY;
  if (!key) throw new Error("GROQ_API_KEY is not set");

  const todayStr = today();
  const kind = meetingKind(meeting);
  const decided = i => i.status !== "pending_approval";
  const isOver = i => i.status === "open" && i.due && i.due < todayStr;
  const describe = i => `- ${i.title} (owner: ${i.owner || "unassigned"}${i.due ? ", due " + i.due : ""})`;
  const cap = (list, n) => list.slice(0, n).concat(list.length > n ? [`- ...and ${list.length - n} more`] : []);

  let scorecard, lines, intro;
  if (kind === "followup") {
    const parent = db.meetings.find(m => m.id === meeting.parentMeetingId);
    const items = db.actionItems.filter(i => parent && i.meetingId === parent.id && decided(i));
    if (!items.length) {
      return `Follow up on "${parent ? parent.title : "the previous meeting"}". No action points were recorded from it — use this slot for any new topics.`;
    }
    const done = items.filter(i => i.status === "done");
    const open = items.filter(i => i.status === "open");
    const over = open.filter(isOver);
    scorecard = `Follow-up on "${parent.title}" (${parent.date}): ${items.length} action points — ${done.length} completed, ${open.length} still open (${over.length} overdue).`;
    lines = [];
    if (over.length) lines.push("Overdue:", ...cap(over.map(describe), 25));
    if (open.length - over.length) lines.push("Still open:", ...cap(open.filter(i => !isOver(i)).map(describe), 25));
    if (done.length) lines.push("Completed:", ...cap(done.map(i => `- ${i.title}`), 15));
    intro = `You are drafting a short agenda for a follow-up call with a client called "${client.name}". It follows the meeting "${parent.title}". Below are the action points from that meeting and where each stands. Write a concise agenda as 4-6 short plain-text bullet points (no markdown headers, no preamble) that walks through the overdue items first, then the still-open ones, briefly acknowledges what was completed, and leaves room for new topics at the end. Do not invent items that aren't listed.`;
  } else {
    // Review: the tenant's complete posture, not just the last cycle — anything the
    // previous review missed is still open and so is back on this agenda.
    const items = db.actionItems.filter(i => i.clientId === client.id && decided(i));
    const done = items.filter(i => i.status === "done");
    const open = items.filter(i => i.status === "open");
    const over = open.filter(isOver);
    if (!open.length) {
      return `Review current security posture for ${client.name}. ${items.length ? `${items.length} tasks created so far, ${done.length} completed, none pending.` : "No tasks recorded yet."} Use this slot for any new findings or priorities.`;
    }
    const reviewsOf = new Map(open.map(i => [i.id, reviewsPending(db, i)]));
    const stuck = open.filter(i => reviewsOf.get(i.id) >= 2).sort((x, y) => reviewsOf.get(y.id) - reviewsOf.get(x.id) || (x.due || "9999").localeCompare(y.due || "9999"));
    const stuck3 = stuck.filter(i => reviewsOf.get(i.id) >= 3).length;
    const rest = open.filter(i => !(reviewsOf.get(i.id) >= 2));
    const restOver = rest.filter(isOver);
    scorecard = `Posture scorecard: ${items.length} tasks created · ${done.length} completed · ${open.length} pending (${over.length} overdue).${stuck.length ? ` ${stuck.length} pending across 2+ reviews (${stuck3} across 3+).` : ""}`;
    lines = [];
    if (stuck.length) lines.push("Pending across multiple reviews (already on earlier review agendas and still not done):", ...cap(stuck.map(i => `${describe(i)}, on ${reviewsOf.get(i.id)} reviews`), 25));
    if (restOver.length) lines.push("Overdue items:", ...cap(restOver.sort((x, y) => x.due.localeCompare(y.due)).map(i => `${describe(i)}, was due ${i.due}`), 40));
    if (rest.length - restOver.length) lines.push("Other pending items:", ...cap(rest.filter(i => !isOver(i)).map(describe), 30));
    intro = `You are drafting a short agenda for a monthly cybersecurity posture review call with a client called "${client.name}". Below is the complete list of their pending action items, whenever they were raised. Write a concise agenda as 4-6 short plain-text bullet points (no markdown headers, no preamble) that opens with the items pending across multiple reviews (say plainly that they keep carrying over), then confirms status on the overdue items, then the other pending ones, and leaves room for new topics at the end. Group related items by theme or tool and summarise them; keep each bullet under 30 words and never list every item in one bullet. Do not invent items that aren't listed, and do not state any counts — they are added separately.`;
  }

  // The counts are worked out here, never by the model, so they can't be misstated;
  // the model only words the bullets around the items.
  const bullets = await callGroq(`${intro}\n\n${lines.join("\n")}`, "openai/gpt-oss-120b", { interactive: true });
  return `${scorecard}\n${String(bullets).trim()}`;
}

app.post("/api/meetings/:id/suggest-agenda", async (req, res) => {
  try {
    ensureDb();
    const db = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    const meeting = db.meetings.find(m => m.id === req.params.id);
    if (!meeting) return res.status(404).json({ error: `Unknown meeting: ${req.params.id}` });
    if (!assertClientAccess(req, res, meeting.clientId)) return;
    const client = db.clients.find(c => c.id === meeting.clientId);
    if (!client) return res.status(404).json({ error: "Unknown tenant for this meeting" });
    if (meetingKind(meeting) === "general") return res.status(400).json({ error: "General meetings don't have a suggested agenda" });

    const agenda = await suggestAgenda(client, meeting, db);
    res.json({ ok: true, agenda });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: e.message || "Could not suggest an agenda" });
  }
});

// Drafts formal Minutes of Meeting once a meeting's action items have been
// through approval — grounded in the real transcript plus exactly the
// items that survived review (never the raw pending/AI-suggested list, so
// a MoM never states something as decided that a human hasn't actually
// approved yet). Told explicitly not to invent attendees or decisions
// beyond what's evidenced, same discipline as suggestAgenda above.
async function generateMinutesOfMeeting(meeting, client, items) {
  const key = process.env.GROQ_API_KEY;
  if (!key) throw new Error("GROQ_API_KEY is not set");

  const itemLines = items.length
    ? items.map(i => `- ${i.title} (owner: ${i.owner || "unassigned"}${i.due ? ", due " + i.due : ""}, status: ${i.status})`).join("\n")
    : "(no finalized action items on this meeting yet)";
  // Same Groq free-tier budget as extractActionItemsWithGroq (8,000
  // tokens/minute, real Hindi/English transcripts running ~0.4 tokens per
  // char) — but this prompt already carries more of its own text (item
  // lines, section instructions) before the transcript is even added, so
  // the transcript itself gets a smaller slice than that stage's 15,000
  // chars to leave the same real safety margin.
  const transcriptExcerpt = (meeting.transcriptText || "").slice(0, 13000);

  const prompt = `Draft formal Minutes of Meeting for a cybersecurity posture review call with a client called "${client.name}".

Meeting: "${meeting.title}", ${meeting.date}

Finalized action items from this meeting — every one of these has already been reviewed and approved by a human, and this is the ONLY list of action items you may state as committed:
${itemLines}
${transcriptExcerpt ? `\nRaw transcript for context (machine speech-to-text, may mix Hindi and English):\n${transcriptExcerpt}` : ""}

Write clean, professional Minutes of Meeting as plain text with exactly these section titles, each followed by short bullet points: "Attendees" (names actually mentioned in the transcript, if any are identifiable — otherwise write "Not captured"), "Summary of Discussion" (3-6 concise, neutral points on what was actually discussed, grounded in the transcript — describe topics raised, not outcomes or commitments, since the transcript may cover things that were discussed but never became an approved action item), "Decisions Made" (only if the transcript clearly evidences a decision that is ALSO reflected in the action items list above — otherwise omit this section entirely), and "Action Items" (restate the finalized list above exactly, word for word, with owner and due date — never add, drop, reword, or infer one from the transcript). The Action Items section must contain precisely the items given above, nothing more and nothing less. Do not invent attendees, decisions, or items beyond what's given above. No markdown formatting, no asterisks — plain section titles and plain-text bullets only.`;

  return callGroq(prompt, "openai/gpt-oss-120b", { interactive: true });
}

app.post("/api/meetings/:id/generate-mom", async (req, res) => {
  try {
    const id = req.params.id;
    ensureDb();
    const db = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    const meeting = db.meetings.find(m => m.id === id);
    if (!meeting) return res.status(404).json({ error: `Unknown meeting: ${id}` });
    if (!assertClientAccess(req, res, meeting.clientId)) return;
    const client = db.clients.find(c => c.id === meeting.clientId);
    if (!client) return res.status(404).json({ error: "Unknown tenant for this meeting" });

    // Only items that have actually cleared approval — a MoM should never
    // state a still-pending AI suggestion as if it were a real commitment.
    const items = db.actionItems.filter(i => i.meetingId === id && i.status !== "pending_approval");
    const mom = await generateMinutesOfMeeting(meeting, client, items);

    const updated = await withDb(dbw => {
      const m = dbw.meetings.find(x => x.id === id);
      if (!m) throw new WebhookError(404, `Unknown meeting: ${id}`);
      m.minutesOfMeeting = mom;
      m.momGeneratedAt = new Date().toISOString();
      return m;
    });

    res.json({ ok: true, meeting: updated });
  } catch (e) {
    if (e instanceof WebhookError) return res.status(e.status).json({ error: e.message });
    console.error(e);
    res.status(500).json({ error: e.message || "Could not generate Minutes of Meeting" });
  }
});

// Sends mail as ORGANIZER_EMAIL via the same Graph app registration already
// used for Teams scheduling — no new integration or credentials, but it
// does require the Azure AD app to have Mail.Send (Application permission)
// granted and admin-consented. If that hasn't been granted, this fails
// with a 403 from Graph, surfaced as-is rather than swallowed, since only
// an Azure AD admin can grant it — not something this app can self-serve.
async function sendGraphMail({ to, subject, body }) {
  const organizer = process.env.ORGANIZER_EMAIL;
  if (!organizer) throw new Error("ORGANIZER_EMAIL is not set");
  const token = await getGraphToken();
  const res = await fetch(`https://graph.microsoft.com/v1.0/users/${encodeURIComponent(organizer)}/sendMail`, {
    method: "POST",
    headers: { "Authorization": `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      message: {
        subject,
        body: { contentType: "text", content: body },
        toRecipients: to.map(email => ({ emailAddress: { address: email } }))
      },
      saveToSentItems: true
    })
  });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(`Microsoft Graph ${res.status}: ${text.slice(0, 300)}`);
  }
}

// "Send Minutes of Meeting" — admin-only, since this sends real mail on
// the organizer's behalf. Recipients are always explicit on the request
// (pre-filled client-side from the meeting's stored attendees when
// available, but never assumed server-side) — nothing gets emailed
// automatically just because a MoM exists.
app.post("/api/meetings/:id/send-mom", requireAdmin, async (req, res) => {
  try {
    const id = req.params.id;
    const { recipients } = req.body || {};
    const toList = Array.isArray(recipients) ? recipients
      : String(recipients || "").split(",").map(s => s.trim()).filter(Boolean);
    if (!toList.length) return res.status(400).json({ error: "At least one recipient email is required" });

    ensureDb();
    const db = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    const meeting = db.meetings.find(m => m.id === id);
    if (!meeting) return res.status(404).json({ error: `Unknown meeting: ${id}` });
    if (!meeting.minutesOfMeeting) return res.status(400).json({ error: "Generate the Minutes of Meeting first" });
    const client = db.clients.find(c => c.id === meeting.clientId);

    await sendGraphMail({
      to: toList,
      subject: `Minutes of Meeting — ${meeting.title} (${client ? client.name : ""}, ${meeting.date})`,
      body: meeting.minutesOfMeeting
    });

    const updated = await withDb(dbw => {
      const m = dbw.meetings.find(x => x.id === id);
      if (!m) throw new WebhookError(404, `Unknown meeting: ${id}`);
      if (!Array.isArray(m.momSentLog)) m.momSentLog = [];
      m.momSentLog.push({ to: toList, sentAt: new Date().toISOString() });
      return m;
    });

    res.json({ ok: true, meeting: updated });
  } catch (e) {
    if (e instanceof WebhookError) return res.status(e.status).json({ error: e.message });
    console.error(e);
    res.status(500).json({ error: e.message || "Could not send the Minutes of Meeting" });
  }
});

// Attaches (or edits) a meeting link + optional start time on a Cadence
// meeting record for a call scheduled outside Cadence — the Account
// Manager or client set it up themselves, and an admin is just pointing
// Cadence at it after the fact. Once a meeting has a link set, it becomes
// eligible for the notetaker sync exactly like a Cadence-scheduled one
// (see findScheduledMeeting) — the rest of the flow (transcript, AI
// extraction, approval, ClickUp) is identical either way. Setting/changing
// scheduledTime also makes it eligible for the auto-join background check
// (see runAutoJoinCheck below) — editing either field resets any previous
// join request, so auto-join (or a fresh manual click) re-evaluates
// against the new details rather than staying silent because of a stale
// join that happened under the old time.
app.post("/api/meetings/:id/link", requireAdmin, async (req, res) => {
  try {
    const { externalLink, scheduledTime } = req.body || {};
    if (!externalLink || !String(externalLink).trim()) return res.status(400).json({ error: "externalLink is required" });
    const updated = await withDb(db => {
      const m = db.meetings.find(x => x.id === req.params.id);
      if (!m) throw new WebhookError(404, `Unknown meeting: ${req.params.id}`);
      m.externalLink = String(externalLink).trim();
      m.scheduledTime = scheduledTime ? String(scheduledTime).trim() : (m.scheduledTime || "");
      m.notetakerJoinRequestedAt = null;
      m.notetakerJoinedVia = null;
      return m;
    });
    res.json({ ok: true, meeting: updated });
  } catch (e) {
    if (e instanceof WebhookError) return res.status(e.status).json({ error: e.message });
    console.error(e);
    res.status(500).json({ error: "Could not save the meeting link" });
  }
});

// "Join meeting now" — tells Fireflies' bot to join the meeting right now,
// for a call happening live. Works off externalLink (the manual link flow)
// or teamsJoinUrl (a real Cadence-scheduled Teams meeting) — whichever the
// meeting actually has — so this is also the manual fallback for a
// Teams-scheduled meeting whose auto-join window was missed. Only
// meaningful once the meeting has actually started; there's no
// scheduled-join for later via this API. Admin-only since it burns one of
// Fireflies' 3-per-20-min live-join requests.
app.post("/api/meetings/:id/join-live", requireAdmin, async (req, res) => {
  try {
    const id = req.params.id;
    ensureDb();
    const snapshot = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    const meeting = snapshot.meetings.find(m => m.id === id);
    if (!meeting) return res.status(404).json({ error: `Unknown meeting: ${id}` });
    const meetingLink = meeting.externalLink || meeting.teamsJoinUrl;
    if (!meetingLink) return res.status(400).json({ error: "This meeting has no meeting link set yet" });

    const { password, durationMinutes, force } = req.body || {};
    // Already asked for this link (by any meeting record, by auto-join or by
    // an earlier click)? Say so instead of silently sending a second bot; the
    // browser asks the person to confirm and resends with force.
    // The meeting's own flag is checked too, for joins recorded before the
    // per-link ledger existed.
    const ownAt = meeting.notetakerJoinRequestedAt;
    const ownRecent = ownAt && (Date.now() - Date.parse(ownAt) < NOTETAKER_DUPLICATE_WINDOW_MS);
    if (!force && ownRecent) {
      return res.status(409).json({ error: "A notetaker was already requested for this meeting.", alreadyRequested: true, at: ownAt, via: meeting.notetakerJoinedVia || "manual", title: meeting.title });
    }
    const sent = await requestNotetakerJoin({ meetingLink, title: meeting.title, password, durationMinutes, via: "manual", force: !!force });
    if (sent.skipped) {
      return res.status(409).json({ error: "A notetaker was already requested for this meeting link.", alreadyRequested: true, at: sent.previous.at, via: sent.previous.via, title: sent.previous.title });
    }
    const result = sent.result;

    const updated = await withDb(db => {
      const m = db.meetings.find(x => x.id === id);
      if (!m) throw new WebhookError(404, `Unknown meeting: ${id}`);
      m.notetakerJoinRequestedAt = new Date().toISOString();
      m.notetakerJoinedVia = "manual";
      return m;
    });

    res.json({ ok: true, meeting: updated, fireflies: result });
  } catch (e) {
    if (e instanceof WebhookError) return res.status(e.status).json({ error: e.message });
    console.error(e);
    res.status(500).json({ error: e.message || "Could not add the notetaker to this meeting" });
  }
});

// Deletes a meeting record entirely — for one logged by mistake, a
// duplicate, or one that turned out not to matter. Cascades to its action
// items too (an item pointing at a deleted meeting would just be a dangling
// reference), so the caller is told how many were removed along with it —
// the UI confirms with the operator before calling this when that count is
// non-zero, since that part isn't reversible.
app.delete("/api/meetings/:id", async (req, res) => {
  try {
    const id = req.params.id;
    ensureDb();
    const snapshot = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    const meeting = snapshot.meetings.find(m => m.id === id);
    if (!meeting) return res.status(404).json({ error: `Unknown meeting: ${id}` });
    if (!assertClientAccess(req, res, meeting.clientId)) return;

    let graphCancelError = null;
    if (meeting.graphEventId) {
      try { await cancelGraphMeeting(meeting.graphEventId); }
      catch (e) { graphCancelError = e.message; }
    }

    // Cadence -> ClickUp, mirrored: deleting a meeting here deletes its own
    // dedicated ClickUp List too (which takes every task in it with it),
    // plus — belt and braces — any of its action items' individual tasks
    // that ended up filed in a *different* List at approval time.
    const removedItems = snapshot.actionItems.filter(i => i.meetingId === id);
    const clickupErrors = [];
    if (meeting.clickupListId) {
      try { await deleteClickUpList(meeting.clickupListId); }
      catch (e) { clickupErrors.push(e.message); }
    }
    for (const item of removedItems) {
      if (!item.clickupTaskId || item.clickupListId === meeting.clickupListId) continue;
      try { await deleteClickUpTask(item.clickupTaskId); }
      catch (e) { clickupErrors.push(`"${item.title}": ${e.message}`); }
    }

    const removedItemCount = await withDb(db => {
      const before = db.actionItems.length;
      db.actionItems = db.actionItems.filter(i => i.meetingId !== id);
      db.meetings = db.meetings.filter(m => m.id !== id);
      return before - db.actionItems.length;
    });

    res.json({ ok: true, removedItemCount, graphCancelError, clickupError: clickupErrors.length ? clickupErrors.join("; ") : null });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Could not delete meeting" });
  }
});

// Schedules a Teams meeting for a Cadence meeting record that already
// exists (created via "Log a new meeting"). Stores the resulting Teams
// join link and Graph event id back on it.
app.post("/api/meetings/:id/schedule-teams", async (req, res) => {
  try {
    const id = req.params.id;
    const { time, durationMinutes, attendees, agenda } = req.body || {};
    if (!time) return res.status(400).json({ error: "time is required (HH:MM, 24h)" });

    ensureDb();
    const snapshot = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    const meeting = snapshot.meetings.find(m => m.id === id);
    if (!meeting) return res.status(404).json({ error: `Unknown meeting: ${id}` });
    if (!assertClientAccess(req, res, meeting.clientId)) return;

    const attendeeList = Array.isArray(attendees) ? attendees
      : (attendees || "").split(",").map(s => s.trim()).filter(Boolean);

    const event = await createGraphMeeting({
      subject: meeting.title, date: meeting.date, time, durationMinutes, attendees: attendeeList, agenda
    });
    const joinUrl = event.onlineMeeting && event.onlineMeeting.joinUrl;

    const updated = await withDb(db => {
      const m = db.meetings.find(x => x.id === id);
      if (!m) throw new WebhookError(404, `Unknown meeting: ${id}`);
      m.graphEventId = event.id;
      m.teamsJoinUrl = joinUrl || null;
      m.scheduledTime = time;
      m.agenda = agenda || "";
      m.attendees = attendeeList;
      return m;
    });

    res.json({ ok: true, meeting: updated });
  } catch (e) {
    if (e instanceof WebhookError) return res.status(e.status).json({ error: e.message });
    console.error(e);
    res.status(500).json({ error: e.message || "Could not schedule the Teams meeting" });
  }
});

// Moves an already-scheduled meeting to a new date/time — updates the SAME
// Outlook event in place (see updateGraphMeeting above) rather than
// creating a second one. A reason is mandatory: rescheduling a client
// meeting is the kind of thing that needs a paper trail (why, and by
// whom's judgment), not a silent drag-and-drop. Every reschedule is kept
// in rescheduleHistory rather than overwriting the last one, so the full
// trail survives multiple reschedules.
app.post("/api/meetings/:id/reschedule", async (req, res) => {
  try {
    const id = req.params.id;
    const { date, time, durationMinutes, attendees, agenda, reason } = req.body || {};
    if (!time) return res.status(400).json({ error: "time is required (HH:MM, 24h)" });
    if (!date) return res.status(400).json({ error: "date is required (YYYY-MM-DD)" });
    if (!reason || !reason.trim()) return res.status(400).json({ error: "A reason for rescheduling is required" });

    ensureDb();
    const snapshot = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    const meeting = snapshot.meetings.find(m => m.id === id);
    if (!meeting) return res.status(404).json({ error: `Unknown meeting: ${id}` });
    if (!assertClientAccess(req, res, meeting.clientId)) return;
    if (!meeting.graphEventId) return res.status(400).json({ error: "This meeting hasn't been scheduled via Teams yet — use Schedule via Teams instead" });

    const attendeeList = Array.isArray(attendees) ? attendees
      : (attendees || "").split(",").map(s => s.trim()).filter(Boolean);
    const previousDate = meeting.date, previousTime = meeting.scheduledTime;

    const event = await updateGraphMeeting(meeting.graphEventId, {
      subject: meeting.title, date, time, durationMinutes, attendees: attendeeList, agenda: agenda !== undefined ? agenda : meeting.agenda
    });
    const joinUrl = event.onlineMeeting && event.onlineMeeting.joinUrl;

    const updated = await withDb(db => {
      const m = db.meetings.find(x => x.id === id);
      if (!m) throw new WebhookError(404, `Unknown meeting: ${id}`);
      m.date = date;
      m.scheduledTime = time;
      if (joinUrl) m.teamsJoinUrl = joinUrl;
      if (agenda !== undefined) m.agenda = agenda;
      if (attendeeList.length) m.attendees = attendeeList;
      if (!Array.isArray(m.rescheduleHistory)) m.rescheduleHistory = [];
      m.rescheduleHistory.push({
        reason: reason.trim(), previousDate, previousTime,
        newDate: date, newTime: time, changedAt: new Date().toISOString()
      });
      return m;
    });

    res.json({ ok: true, meeting: updated });
  } catch (e) {
    if (e instanceof WebhookError) return res.status(e.status).json({ error: e.message });
    console.error(e);
    res.status(500).json({ error: e.message || "Could not reschedule the meeting" });
  }
});

// Marks a meeting as completed/reopened — either the admin or whoever
// hosted the call can close it out from Cadence once it's actually over,
// separate from whether it was ever scheduled via Teams. Purely a status
// flag right now: it doesn't gate scheduling the next meeting, just
// records that this one is done.
app.post("/api/meetings/:id/complete", async (req, res) => {
  try {
    const id = req.params.id;
    const updated = await withDb(db => {
      const m = db.meetings.find(x => x.id === id);
      if (!m) throw new WebhookError(404, `Unknown meeting: ${id}`);
      if (!userCanAccessClient(req.user, m.clientId)) throw new WebhookError(403, "You don't have access to this tenant");
      m.completedAt = new Date().toISOString();
      m.completionSource = "manual";
      delete m.completionOverride;
      return m;
    });
    res.json({ ok: true, meeting: updated });
  } catch (e) {
    if (e instanceof WebhookError) return res.status(e.status).json({ error: e.message });
    console.error(e);
    res.status(500).json({ error: "Could not complete meeting" });
  }
});

app.post("/api/meetings/:id/reopen", async (req, res) => {
  try {
    const id = req.params.id;
    const updated = await withDb(db => {
      const m = db.meetings.find(x => x.id === id);
      if (!m) throw new WebhookError(404, `Unknown meeting: ${id}`);
      if (!userCanAccessClient(req.user, m.clientId)) throw new WebhookError(403, "You don't have access to this tenant");
      m.completedAt = null;
      m.completionSource = null;
      m.completionOverride = true;
      return m;
    });
    res.json({ ok: true, meeting: updated });
  } catch (e) {
    if (e instanceof WebhookError) return res.status(e.status).json({ error: e.message });
    console.error(e);
    res.status(500).json({ error: "Could not reopen meeting" });
  }
});

// How many days of silence before a task gets nudged, for the two
// week-scale rules below (Rule B and the status-unknown fallback).
const REMINDER_STALE_DAYS = Number(process.env.REMINDER_STALE_DAYS) || 7;
// The tighter cadence for anything actually overdue, or not-yet-started
// past its own start date — both are more urgent than plain staleness, so
// they escalate every 3 days instead of waiting a full week.
const REMINDER_URGENT_DAYS = Number(process.env.REMINDER_URGENT_DAYS) || 3;
const MS_PER_DAY = 1000 * 60 * 60 * 24;
function daysSince(iso) {
  return (Date.now() - new Date(iso).getTime()) / MS_PER_DAY;
}

const REMINDER_WAITING_STATUSES = new Set(["waiting for customer input", "waiting for oem input"]);

// Three distinct rules, evaluated per item in priority order — an item
// only ever matches one:
//
//   Rule C (overdue) — due date has passed. Applies regardless of status
//   (except Blocked/Completed, excluded outright below) since a blown due
//   date is the most urgent signal there is. Nudges every REMINDER_URGENT_DAYS,
//   and the clock resets on EITHER a fresh reminder OR real activity
//   (a comment, or the due date itself being moved) — so answering or
//   rescheduling buys quiet time even while still technically overdue.
//
//   Rule A (not started) — status is "to do" but its own start date has
//   already passed. Same REMINDER_URGENT_DAYS cadence as overdue, since an
//   unstarted task past its start date is just as time-sensitive.
//
//   Rule B (stalled) — status is "in progress" or "waiting for
//   customer/oem input" with no activity in REMINDER_STALE_DAYS+. The
//   nudge text differs for the "waiting for X input" statuses — asking
//   whether the customer/OEM has actually been checked with, rather than
//   the generic "share a status update" (which doesn't fit a task that's
//   blocked on someone else's response).
//
// Blocked and Completed are both settled states a reminder can't move
// forward — blocked needs whatever's blocking it resolved, completed
// needs nothing — so both are excluded outright, before any rule applies.
function evaluateReminder(item, todayStr) {
  if (item.status !== "open" || !item.clickupTaskId) return null;
  if (item.clickupStatus === "blocked" || item.clickupStatus === "completed") return null;

  // "Last activity" is the most recent of: a comment (local or synced from
  // ClickUp), ClickUp's own last-touched timestamp, or finally
  // item.createdAt as a last resort. createdAt alone is wrong for any task
  // imported from a long-running ClickUp project — it reflects when the
  // task was ORIGINALLY created there (months ago, easily), not whether
  // it's actually been sitting untouched.
  // Max by actual timestamp, not "last array element" — comments merged
  // in from a fresh ClickUp fetch aren't guaranteed to land in order
  // relative to ones already stored locally, and getting this wrong means
  // missing the one remark that should have held a reminder back.
  const lastCommentAt = (item.comments && item.comments.length)
    ? item.comments.map(c => c.createdAt).filter(Boolean).sort().pop()
    : null;
  const lastActivity = [lastCommentAt, item.clickupUpdatedAt, item.createdAt]
    .filter(Boolean).sort().pop();

  const overdue = item.due && item.due < todayStr;
  if (overdue) {
    const lastNudge = [item.lastReminderAt, lastActivity].filter(Boolean).sort().pop();
    if (lastNudge && daysSince(lastNudge) < REMINDER_URGENT_DAYS) return null;
    return {
      reason: `overdue since ${item.due}`,
      text: `Reminder: this task is overdue since ${item.due} — please share a status update or update the due date.`
    };
  }

  if (item.clickupStatus === "to do") {
    if (!item.startDate || item.startDate >= todayStr) return null;
    const lastNudge = [item.lastReminderAt, lastActivity].filter(Boolean).sort().pop();
    if (lastNudge && daysSince(lastNudge) < REMINDER_URGENT_DAYS) return null;
    return {
      reason: `start date ${item.startDate} has passed, still To Do`,
      text: `Reminder: this task's start date (${item.startDate}) has passed and it's still in To Do — please begin work or update the dates.`
    };
  }

  const isWaiting = REMINDER_WAITING_STATUSES.has(item.clickupStatus);
  if (item.clickupStatus === "in progress" || isWaiting || !item.clickupStatus) {
    const stale = lastActivity && daysSince(lastActivity) >= REMINDER_STALE_DAYS;
    if (!stale) return null;
    if (item.lastReminderAt && daysSince(item.lastReminderAt) < REMINDER_STALE_DAYS) return null;
    const text = isWaiting
      ? `Reminder: no update in ${REMINDER_STALE_DAYS}+ days — have you checked with the ${item.clickupStatus === "waiting for customer input" ? "customer" : "OEM"} for the latest update?`
      : `Reminder: this task has had no update in ${REMINDER_STALE_DAYS}+ days — please share a status update.`;
    return { reason: `no update in ${REMINDER_STALE_DAYS}+ days`, text };
  }

  return null;
}

// The "Check Reminders" button. Rather than standing up email/Slack,
// reminders reuse the ClickUp Assigned Comment pipeline already built for
// remarks — a task matching one of the three rules above gets an assigned
// comment nudging its owner right where they already work.
// Core logic behind "Check Reminders" — see runFathomSync above for why
// this is pulled out of the route handler.
async function runRemindersCheck() {
    ensureDb();
    const snapshot = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    const todayStr = today();

    // Cheap first pass against whatever's currently cached, just to avoid
    // a live ClickUp round trip for the (usually large) majority of items
    // that are nowhere close to eligible.
    const initialCandidates = snapshot.actionItems
      .map(item => ({ item, match: evaluateReminder(item, todayStr) }))
      .filter(x => x.match);

    const reminded = [];
    const skipped = [];
    const errors = [];
    const freshened = []; // { itemId, due, startDate, clickupStatus, clickupUpdatedAt, newComments }

    for (const { item } of initialCandidates) {
      // Before actually sending, re-pull this one task's live due date,
      // start date, status, and comments — a general sync only runs every
      // 30 minutes (or on demand), so something as simple as someone
      // pushing the due date out an hour ago must not be missed. Only
      // after re-checking eligibility against this fresh data does a
      // reminder actually go out.
      let freshTask, freshComments;
      try {
        [freshTask, freshComments] = await Promise.all([
          fetchClickUpTaskFresh(item.clickupTaskId),
          fetchClickUpTaskComments(item.clickupTaskId)
        ]);
      } catch (e) {
        errors.push({ item: item.title, reason: `refresh failed: ${e.message}` });
        continue;
      }

      const known = new Set((item.comments || []).map(c => c.clickupCommentId).filter(Boolean));
      const newComments = freshComments
        .filter(c => !known.has(String(c.id)))
        .map(c => {
          const text = c.comment_text || (Array.isArray(c.comment) ? c.comment.map(t => t.text || "").join("") : "");
          return {
            id: uid("m"), text: text.trim(),
            author: (c.user && c.user.username) || "ClickUp",
            assignTo: null, clickupCommentId: String(c.id), source: "clickup",
            createdAt: c.date ? new Date(Number(c.date)).toISOString() : new Date().toISOString()
          };
        })
        .filter(c => c.text);

      const refreshedItem = {
        ...item,
        due: freshTask.due_date ? clickupMsToDate(freshTask.due_date) : item.due,
        startDate: freshTask.start_date ? clickupMsToDate(freshTask.start_date) : item.startDate,
        clickupStatus: (freshTask.status && freshTask.status.status || item.clickupStatus || "").toLowerCase(),
        clickupUpdatedAt: freshTask.date_updated ? new Date(Number(freshTask.date_updated)).toISOString() : item.clickupUpdatedAt,
        comments: [...(item.comments || []), ...newComments]
      };

      freshened.push({
        itemId: item.id, due: refreshedItem.due, startDate: refreshedItem.startDate,
        clickupStatus: refreshedItem.clickupStatus, clickupUpdatedAt: refreshedItem.clickupUpdatedAt, newComments
      });

      const freshMatch = evaluateReminder(refreshedItem, todayStr);
      if (!freshMatch) {
        skipped.push({ item: item.title, reason: "no longer eligible after refresh (date moved or new remark)" });
        continue;
      }

      try {
        let assigneeId = null;
        if (item.owner) {
          const members = await fetchClickUpMembers();
          assigneeId = resolveClickUpAssignee(members, item.owner);
        }
        await postClickUpComment(item.clickupTaskId, freshMatch.text, "Cadence", assigneeId);
        reminded.push({ id: item.id, title: item.title, owner: item.owner, reason: freshMatch.reason });
      } catch (e) {
        errors.push({ item: item.title, reason: describeError(e) });
      }
    }

    const reminderById = new Map(reminded.map(r => [r.id, r]));
    const freshenedById = new Map(freshened.map(f => [f.itemId, f]));
    await withDb(db => {
      const nowIso = new Date().toISOString();
      for (const item of db.actionItems) {
        const f = freshenedById.get(item.id);
        if (f) {
          item.due = f.due; item.startDate = f.startDate;
          item.clickupStatus = f.clickupStatus; item.clickupUpdatedAt = f.clickupUpdatedAt;
          if (f.newComments.length) {
            if (!Array.isArray(item.comments)) item.comments = [];
            item.comments.push(...f.newComments);
          }
        }
        const r = reminderById.get(item.id);
        if (!r) continue;
        item.lastReminderAt = nowIso;
        if (!Array.isArray(item.comments)) item.comments = [];
        item.comments.push({
          id: uid("m"), text: `Reminder sent (${r.reason}).`,
          author: "Cadence", assignTo: item.owner || null, createdAt: nowIso
        });
      }
    });

    return { reminded, skipped, errors, checked: snapshot.actionItems.filter(i => i.status === "open").length };
}

app.post("/api/reminders/check", requireAdmin, async (req, res) => {
  try {
    const result = await runRemindersCheck();
    res.json({ ok: true, ...result });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: e.message || "Could not check reminders" });
  }
});

app.post("/api/zoho/sync-tickets", requireAdmin, async (req, res) => {
  try {
    const result = await runZohoDeskImport();
    res.json({ ok: true, ...result });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: e.message || "Could not sync from Zoho Desk" });
  }
});

app.post("/api/m365/scan-mail", requireAdmin, async (req, res) => {
  try {
    const result = await runM365MailScan();
    res.json({ ok: true, ...result });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: e.message || "Could not scan Microsoft 365 mail" });
  }
});

// Runs all five polling/housekeeping jobs in sequence, on a timer, so the
// Overview page's buttons stop being the only way any of this happens.
// Each step is independently wrapped — a job whose integration isn't
// configured (no API key, etc.) just gets skipped rather than blocking the
// others or crashing the interval. Set AUTO_SYNC_MINUTES=0 to disable and
// go back to purely manual syncing.
// A POC sitting at "Planned" moves itself to "Running" once its own
// planned start date (pocStart) actually arrives — same transition the
// tracker/create endpoint already makes when real tracker work begins,
// just triggered by the calendar instead of by an admin action, so status
// reflects reality even for a POC nobody's touched since it was scheduled.
async function runPocStatusCheck() {
  const todayStr = today();
  const started = [];
  await withDb(db => {
    (db.engagements || []).forEach(e => {
      if (e.type === "poc" && e.status === "Planned" && e.pocStart && e.pocStart <= todayStr) {
        e.status = "Running";
        pushHistory(e, null, "Status moved to Running (planned start date arrived)");
        started.push(e.product);
      }
    });
  });
  return { started };
}
// ---------------------------------------------------------------------------
// Compliance portal calendar.
//
// The Compliance portal (compliance.nxgsecure.com) is where each customer's
// recurring compliance activities are scheduled. Cadence mirrors that calendar:
// the DATES AND STATUSES are Compliance's — Cadence never edits them, every
// sync overwrites them — and each not-yet-done activity for a known tenant also
// becomes a task waiting in Finalize Tasks, so it can be assigned and tracked
// like any other work. When Compliance moves an activity or marks it done, the
// calendar follows and the linked task gets a remark saying so.
//
// Three ways in, all through the same normaliser:
//   - the connector: COMPLIANCE_ACTIVITIES_URL (+ token) is polled every sync;
//   - a file: CSV or JSON exported from Compliance, via the Import button;
//   - a push: POST /api/webhook/compliance with COMPLIANCE_WEBHOOK_SECRET.
// The shape of Compliance's API isn't pinned down yet, so the normaliser is
// deliberately tolerant (many common field names, nested customer objects,
// several date formats) and COMPLIANCE_FIELD_MAP lets the real field names be
// supplied as configuration, with no code change, once they're known.
// ---------------------------------------------------------------------------
const CMP_ALIASES = {
  externalId: ["id", "uuid", "activity_id", "activityid", "_id", "reference", "ref", "event_id", "task_id", "record_id"],
  title: ["title", "name", "activity", "activity_name", "activity_title", "task", "task_name", "control_name", "summary", "subject", "event"],
  date: ["date", "due_date", "duedate", "due", "scheduled_date", "scheduled_for", "scheduled_on", "start_date", "startdate", "start", "planned_date", "target_date", "deadline", "due_on", "event_date", "activity_date"],
  endDate: ["end_date", "enddate", "end", "until", "completion_date"],
  status: ["status", "state", "progress", "completion_status"],
  owner: ["owner", "assignee", "assigned_to", "assignedto", "responsible", "owner_name", "assignee_name", "assigned_user"],
  customer: ["customer", "customer_name", "organization", "organisation", "org", "org_name", "tenant", "tenant_name", "company", "company_name", "client", "client_name", "account", "account_name"],
  customerDomain: ["customer_domain", "domain", "company_domain", "org_domain", "email_domain", "website"],
  customerId: ["customer_id", "customerid", "org_id", "organization_id", "tenant_id", "company_id", "client_id", "account_id"],
  category: ["category", "type", "activity_type", "kind"],
  framework: ["framework", "standard", "regulation", "policy"],
  control: ["control", "control_id", "control_ref", "clause", "requirement"],
  url: ["url", "link", "href", "permalink", "web_url", "portal_url"],
  notes: ["description", "notes", "details", "comment", "comments", "remarks"]
};
const cmpKey = k => String(k == null ? "" : k).toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "");
const cmpEmpty = v => v === undefined || v === null || v === "" || (Array.isArray(v) && !v.length);
function cmpDeep(obj, pathStr) {
  let cur = obj;
  for (const part of String(pathStr).split(".")) { if (cur == null || typeof cur !== "object") return undefined; cur = cur[part]; }
  return cur;
}
function cmpFieldMap() {
  try { const m = JSON.parse(process.env.COMPLIANCE_FIELD_MAP || "{}"); return m && typeof m === "object" ? m : {}; }
  catch { console.error("[compliance] COMPLIANCE_FIELD_MAP is not valid JSON — ignoring it"); return {}; }
}
// Reads one logical field from a raw record: an explicit COMPLIANCE_FIELD_MAP
// entry first (dot paths allowed, e.g. "customer.name"), then the aliases.
function cmpGet(raw, name, fieldMap, index) {
  const mapped = fieldMap && fieldMap[name];
  if (mapped) { const v = cmpDeep(raw, mapped); if (!cmpEmpty(v)) return v; }
  for (const alias of CMP_ALIASES[name] || []) { const v = index[alias]; if (!cmpEmpty(v)) return v; }
  return undefined;
}
function cmpText(v) {
  if (v == null) return "";
  if (Array.isArray(v)) return cmpText(v[0]);
  if (typeof v === "object") return cmpText(v.name || v.title || v.display_name || v.label || v.email || "");
  return String(v).trim();
}
function cmpDomain(v) {
  let s = cmpText(v).toLowerCase();
  if (!s) return "";
  if (s.includes("@")) s = s.split("@").pop();
  s = s.replace(/^[a-z]+:\/\//, "").replace(/^www\./, "").split(/[/?#\s]/)[0];
  return /^[a-z0-9.-]+\.[a-z]{2,}$/.test(s) ? s : "";
}
const CMP_MONTHS = { jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6, jul: 7, aug: 8, sep: 9, sept: 9, oct: 10, nov: 11, dec: 12 };
function cmpValidDate(y, m, d) {
  const dt = new Date(Date.UTC(y, m - 1, d));
  return dt.getUTCFullYear() === y && dt.getUTCMonth() === m - 1 && dt.getUTCDate() === d
    ? `${y}-${String(m).padStart(2, "0")}-${String(d).padStart(2, "0")}` : "";
}
// A calendar day as YYYY-MM-DD in IST. A bare date or a wall-clock time with no
// zone is taken as written (it IS the IST day); an instant with a zone (Z or
// +hh:mm) or a number (epoch) is converted to IST. Day-first for 12/11/2026 —
// the way dates are written in India — unless the second number can only be a day.
function cmpParseDate(v) {
  if (cmpEmpty(v)) return "";
  if (typeof v === "number") return istDate(new Date(v < 1e12 ? v * 1000 : v));
  const s = String(v).trim();
  let m;
  if ((m = /^(\d{4})-(\d{1,2})-(\d{1,2})(?:$|[T ])/.exec(s))) {
    if (/[T ]\d{1,2}:\d{2}.*(Z|[+-]\d{2}:?\d{2})$/i.test(s)) { const d = new Date(s.replace(" ", "T")); if (!isNaN(d)) return istDate(d); }
    return cmpValidDate(+m[1], +m[2], +m[3]);
  }
  if ((m = /^(\d{1,2})[/.-](\d{1,2})[/.-](\d{4})/.exec(s))) {
    const a = +m[1], b = +m[2], y = +m[3];
    return b > 12 && a <= 12 ? cmpValidDate(y, a, b) : cmpValidDate(y, b, a);
  }
  const mon = w => CMP_MONTHS[String(w).slice(0, 4).toLowerCase()] || CMP_MONTHS[String(w).slice(0, 3).toLowerCase()] || 0;
  if ((m = /^(\d{1,2})[ -]([A-Za-z]{3,9})\.?[ ,-]+(\d{4})/.exec(s)) && mon(m[2])) return cmpValidDate(+m[3], mon(m[2]), +m[1]);   // 27 Oct 2026, 27-Oct-2026
  if ((m = /^([A-Za-z]{3,9})\.? (\d{1,2}),? (\d{4})/.exec(s)) && mon(m[1])) return cmpValidDate(+m[3], mon(m[1]), +m[2]);          // Oct 27, 2026
  return "";
}
function cmpStatus(v, raw) {
  if (raw && (raw.completed === true || raw.done === true || raw.is_completed === true)) return "done";
  const s = cmpText(v).toLowerCase();
  if (!s) return "planned";
  if (/cancel|not applicable|n\/a|waived|skipped|void/.test(s)) return "cancelled";
  if (/done|complete|closed|finish|submit|approved|passed|resolved|compliant|^yes$|^true$/.test(s)) return "done";
  if (/progress|ongoing|started|working|review|wip|doing/.test(s)) return "in_progress";
  return "planned";
}
// One raw record -> the shape Cadence stores, or { error } saying why not.
function normalizeComplianceActivity(raw, fieldMap) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return { error: "not an object" };
  const index = {};
  for (const [k, v] of Object.entries(raw)) index[cmpKey(k)] = v;
  const get = name => cmpGet(raw, name, fieldMap, index);
  const title = cmpText(get("title")).slice(0, 300);
  if (!title) return { error: "no title" };
  const date = cmpParseDate(get("date"));
  if (!date) return { error: `no usable date for "${title.slice(0, 60)}"` };
  const endDate = cmpParseDate(get("endDate"));
  const custRaw = get("customer");
  const custObj = custRaw && typeof custRaw === "object" && !Array.isArray(custRaw) ? custRaw : null;
  const customerName = cmpText(custRaw).slice(0, 200);
  const customerDomain = cmpDomain(get("customerDomain")) || cmpDomain(custObj && (custObj.domain || custObj.website || custObj.email)) || cmpDomain(customerName);
  const customerExtId = cmpText(get("customerId") || (custObj && custObj.id));
  const customerKey = customerDomain || cmpKey(customerName) || cmpKey(customerExtId);
  let url = cmpText(get("url"));
  if (url && !/^https?:\/\//i.test(url)) url = process.env.COMPLIANCE_PORTAL_URL ? process.env.COMPLIANCE_PORTAL_URL.replace(/\/+$/, "") + "/" + url.replace(/^\/+/, "") : "";
  const status = cmpStatus(get("status"), raw);
  const externalId = cmpText(get("externalId")) || crypto.createHash("sha1").update([customerKey, title.toLowerCase(), date].join("|")).digest("hex").slice(0, 24);
  return {
    externalId: externalId.slice(0, 120), title, date, endDate: endDate && endDate >= date ? endDate : "",
    status, rawStatus: cmpText(get("status")).slice(0, 60),
    owner: cmpText(get("owner")).slice(0, 120),
    customerName, customerDomain, customerKey,
    category: cmpText(get("category")).slice(0, 80), framework: cmpText(get("framework")).slice(0, 80), control: cmpText(get("control")).slice(0, 80),
    url: /^https?:\/\//i.test(url) ? url.slice(0, 500) : "",
    notes: cmpText(get("notes")).slice(0, 2000)
  };
}
function cmpExtractList(data) {
  if (Array.isArray(data)) return data;
  if (!data || typeof data !== "object") return [];
  for (const k of ["data", "items", "activities", "results", "records", "events", "calendar", "tasks"]) {
    if (Array.isArray(data[k])) return data[k];
    if (data[k] && typeof data[k] === "object") { const inner = cmpExtractList(data[k]); if (inner.length) return inner; }
  }
  const firstArray = Object.values(data).find(v => Array.isArray(v));
  return firstArray || [];
}
function cmpNextUrl(data, res, base) {
  let next = data && !Array.isArray(data) ? (data.next || data.next_page_url || data.nextPage || (data.links && data.links.next) || (data.pagination && data.pagination.next) || (data.meta && data.meta.next)) : null;
  if (!next) { const link = res.headers.get("link") || ""; const m = /<([^>]+)>\s*;\s*rel="?next"?/i.exec(link); if (m) next = m[1]; }
  if (!next || typeof next !== "string") return null;
  try { return new URL(next, base).toString(); } catch { return null; }
}
// Minimal CSV reader (quotes, embedded commas/newlines, BOM; comma, semicolon or tab).
function parseCsvRows(text) {
  const s = String(text || "").replace(/^﻿/, "");
  const firstLine = s.split(/\r?\n/, 1)[0] || "";
  const delim = [",", ";", "\t"].map(d => [d, firstLine.split(d).length]).sort((a, b) => b[1] - a[1])[0][0];
  const rows = []; let row = [], field = "", inQ = false;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (inQ) {
      if (ch === '"') { if (s[i + 1] === '"') { field += '"'; i++; } else inQ = false; } else field += ch;
    } else if (ch === '"') inQ = true;
    else if (ch === delim) { row.push(field); field = ""; }
    else if (ch === "\n" || ch === "\r") { if (ch === "\r" && s[i + 1] === "\n") i++; row.push(field); field = ""; if (row.some(c => c.trim() !== "")) rows.push(row); row = []; }
    else field += ch;
  }
  row.push(field); if (row.some(c => c.trim() !== "")) rows.push(row);
  if (rows.length < 2) return [];
  const headers = rows[0].map(h => h.trim());
  return rows.slice(1).map(r => Object.fromEntries(headers.map((h, i) => [h, (r[i] || "").trim()])));
}

const cmpNormName = s => String(s || "").toLowerCase()
  .replace(/\b(pvt|private|ltd|limited|llp|inc|corp|corporation|co|company|technologies|technology|solutions|services|india)\b/g, "")
  .replace(/[^a-z0-9]+/g, "");
// Which Cadence tenant an activity belongs to: an admin's saved link first, then
// the customer's domain, then an exact (suffix-insensitive) name match.
function matchComplianceTenant(db, a) {
  const map = db.complianceCustomerMap || {};
  if (a.customerKey && map[a.customerKey] && (db.clients || []).some(c => c.id === map[a.customerKey])) return map[a.customerKey];
  const clients = db.clients || [];
  if (a.customerDomain) {
    const c = clients.find(x => x.domain && x.domain.trim().toLowerCase().replace(/^www\./, "") === a.customerDomain);
    if (c) return c.id;
  }
  const n = cmpNormName(a.customerName);
  if (n) { const c = clients.find(x => cmpNormName(x.name) === n); if (c) return c.id; }
  return null;
}
function cmpRemark(item, text) {
  if (!Array.isArray(item.comments)) item.comments = [];
  item.comments.push({ id: uid("m"), author: "Cadence", assignTo: null, source: "compliance", createdAt: new Date().toISOString(), text });
}
// Brings one stored activity's tenant link and task up to date. Runs inside a
// db write. The task is created once (never re-created if someone deletes it),
// follows Compliance's date while still waiting in Finalize Tasks, and once
// approved only gets a remark when Compliance reschedules or completes it —
// the approved task's own due date (and its ClickUp copy) stay a person's call.
function reconcileComplianceActivity(db, a, ctx) {
  const prevClient = a.clientId || null;
  a.clientId = matchComplianceTenant(db, a);
  if (!a.clientId) return;
  let item = a.itemId ? (db.actionItems || []).find(i => i.id === a.itemId) : null;
  if (!item && !a.itemId) item = (db.actionItems || []).find(i => i.externalId === "compliance:" + a.externalId) || null;
  if (item) {
    a.itemId = item.id;
    if (a.itemPrevDate && a.itemPrevDate !== a.date && item.status !== "done") {
      if (item.status === "pending_approval") item.due = a.date;
      else { cmpRemark(item, `Compliance moved this activity from ${a.itemPrevDate} to ${a.date}. The task's due date (${item.due || "none"}) was left as is — update it if it should follow.`); item.complianceDateChanged = true; }
      ctx.rescheduled++;
    }
    a.itemPrevDate = a.date;
    item.complianceActivityId = a.id; if (a.url) item.complianceUrl = a.url;
    if (a.status === "done" && !item.complianceDone) {
      item.complianceDone = true; item.complianceDoneAt = ctx.now;
      if (item.status !== "done" && item.status !== "pending_approval") cmpRemark(item, `Marked completed in the Compliance portal${a.rawStatus ? ` (${a.rawStatus})` : ""}.`);
      ctx.completed++;
    } else if (a.status !== "done" && item.complianceDone) { item.complianceDone = false; item.complianceDoneAt = null; }
    return;
  }
  if (a.itemId) { a.itemMissing = true; return; }                       // had a task once, it's gone: don't recreate
  if (a.status === "done" || a.status === "cancelled" || a.itemDismissed) return;
  if (ctx.dismissed.has("compliance:" + a.externalId)) { a.itemDismissed = true; return; }
  const noteParts = [[a.category, a.framework, a.control].filter(Boolean).join(" · "), a.notes, a.url ? `Compliance portal: ${a.url}` : ""].filter(Boolean);
  const created = {
    id: uid("a"), clientId: a.clientId, meetingId: null, title: a.title, tool: "Compliance", owner: a.owner || "", due: a.date,
    status: "pending_approval", source: "compliance", externalId: "compliance:" + a.externalId,
    createdAt: ctx.now, closedAt: null, notes: noteParts.join("\n"), complianceActivityId: a.id, ...(a.url ? { complianceUrl: a.url } : {})
  };
  db.actionItems.push(created);
  a.itemId = created.id; a.itemPrevDate = a.date;
  ctx.tasksCreated++;
}
// Stores normalised activities (Compliance's values overwrite what's here) and
// reconciles tenants and tasks — for these rows and for any earlier ones still
// waiting on a tenant link.
function applyComplianceActivities(db, rows) {
  const now = new Date().toISOString();
  if (!Array.isArray(db.complianceActivities)) db.complianceActivities = [];
  const byExt = new Map(db.complianceActivities.map(a => [a.externalId, a]));
  const ctx = { now, rescheduled: 0, completed: 0, tasksCreated: 0, dismissed: new Set(dismissedExternalIdSet(db)) };
  const res = { received: rows.length, added: 0, changed: 0 };
  const touched = new Set();
  const WATCH = ["title", "date", "endDate", "status", "owner", "category", "framework", "control", "url", "notes", "customerName"];
  for (const n of rows) {
    let a = byExt.get(n.externalId);
    if (!a) {
      a = { id: "cmp" + crypto.createHash("sha1").update(n.externalId).digest("hex").slice(0, 12), externalId: n.externalId, firstSeenAt: now };
      db.complianceActivities.push(a); byExt.set(n.externalId, a); res.added++;
    } else if (WATCH.some(k => String(a[k] || "") !== String(n[k] || ""))) res.changed++;
    Object.assign(a, n, { syncedAt: now });
    touched.add(a);
  }
  for (const a of db.complianceActivities) if (!a.clientId) touched.add(a);
  for (const a of touched) reconcileComplianceActivity(db, a, ctx);
  if (db.complianceActivities.length > 20000) db.complianceActivities = db.complianceActivities.slice(-20000);
  const unmatched = db.complianceActivities.filter(a => !a.clientId).length;
  return { ...res, tasksCreated: ctx.tasksCreated, rescheduled: ctx.rescheduled, completed: ctx.completed, unmatched };
}
async function ingestComplianceRows(rawRows) {
  const fieldMap = cmpFieldMap();
  const rows = [], skipped = [];
  for (const raw of (rawRows || []).slice(0, 5000)) {
    const n = normalizeComplianceActivity(raw, fieldMap);
    if (n.error) skipped.push(n.error); else rows.push(n);
  }
  const result = await withDb(db => applyComplianceActivities(db, rows));
  return { ...result, skipped: skipped.length, skippedWhy: [...new Set(skipped)].slice(0, 5) };
}
async function fetchComplianceActivities() {
  const base = process.env.COMPLIANCE_ACTIVITIES_URL;
  if (!base) throw new Error("COMPLIANCE_ACTIVITIES_URL is not set");
  const token = process.env.COMPLIANCE_API_TOKEN || "";
  const headerName = process.env.COMPLIANCE_AUTH_HEADER || "Authorization";
  const scheme = process.env.COMPLIANCE_AUTH_SCHEME === undefined ? "Bearer" : process.env.COMPLIANCE_AUTH_SCHEME;
  const headers = { "Accept": "application/json" };
  if (token) headers[headerName] = scheme ? `${scheme} ${token}` : token;
  // Last month through two months ahead, so the calendar has a month either side of now.
  const [y, m] = today().split("-").map(Number);
  const from = istDate(new Date(Date.UTC(y, m - 2, 1)));
  const to = istDate(new Date(Date.UTC(y, m + 2, 0)));
  const u = new URL(base);
  const fromParam = process.env.COMPLIANCE_FROM_PARAM || "from", toParam = process.env.COMPLIANCE_TO_PARAM || "to";
  if (fromParam !== "none" && !u.searchParams.has(fromParam)) u.searchParams.set(fromParam, from);
  if (toParam !== "none" && !u.searchParams.has(toParam)) u.searchParams.set(toParam, to);
  const all = [];
  let url = u.toString();
  for (let page = 0; url && page < 20; page++) {
    const res = await fetch(url, { headers, signal: AbortSignal.timeout(30000) });
    if (!res.ok) { const t = await res.text().catch(() => ""); throw new Error(`Compliance API ${res.status}: ${t.slice(0, 200)}`); }
    let data;
    try { data = await res.json(); } catch { throw new Error("The Compliance API did not return JSON — check COMPLIANCE_ACTIVITIES_URL (a login page usually means the token is wrong or missing)"); }
    all.push(...cmpExtractList(data));
    url = cmpNextUrl(data, res, url);
  }
  return all;
}
async function runComplianceSync() {
  if (!process.env.COMPLIANCE_ACTIVITIES_URL) return { skipped: "not configured" };
  const raw = await fetchComplianceActivities();
  const result = await ingestComplianceRows(raw);
  await withDb(db => { db.complianceLastSyncAt = new Date().toISOString(); db.complianceLastResult = { ...result, via: "api" }; });
  return result;
}

app.get("/api/compliance/activities", (req, res) => {
  try {
    ensureDb();
    const db = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    const from = String(req.query.from || ""), to = String(req.query.to || ""), clientId = String(req.query.clientId || "");
    const itemsById = new Map((db.actionItems || []).map(i => [i.id, i]));
    const visible = (db.complianceActivities || []).filter(a => userCanAccessClient(req.user, a.clientId));
    const activities = visible
      .filter(a => (!from || a.date >= from) && (!to || a.date <= to) && (!clientId || a.clientId === clientId))
      .sort((a, b) => a.date.localeCompare(b.date) || a.title.localeCompare(b.title))
      .map(a => {
        const it = a.itemId ? itemsById.get(a.itemId) : null;
        return { ...a, task: it ? { id: it.id, key: it.taskKey || "", status: it.status, clickupStatus: it.clickupStatus || "", due: it.due || "", owner: it.owner || "" } : null };
      });
    let unmatched = [];
    if (req.user.role === "admin" || req.user.role === "superadmin") {
      const groups = new Map();
      for (const a of db.complianceActivities || []) {
        if (a.clientId) continue;
        const g = groups.get(a.customerKey || "(none)") || { key: a.customerKey || "", name: a.customerName || "(no customer given)", domain: a.customerDomain || "", count: 0 };
        g.count++; groups.set(g.key || "(none)", g);
      }
      unmatched = [...groups.values()].sort((a, b) => b.count - a.count);
    }
    res.json({
      ok: true, activities, unmatched,
      configured: !!process.env.COMPLIANCE_ACTIVITIES_URL, portalUrl: process.env.COMPLIANCE_PORTAL_URL || "",
      lastSyncAt: db.complianceLastSyncAt || null, lastResult: db.complianceLastResult || null,
      totalStored: visible.length
    });
  } catch (e) { console.error(e); res.status(500).json({ error: "Could not load compliance activities" }); }
});

app.post("/api/compliance/sync", requireAdmin, async (req, res) => {
  try {
    const result = await runComplianceSync();
    res.json({ ok: true, ...result });
  } catch (e) { console.error("[compliance] sync failed:", describeError(e)); res.status(502).json({ error: e.message || "Compliance sync failed" }); }
});

// File import (CSV or JSON exported from Compliance). Sent as text so no upload library is needed.
app.post("/api/compliance/import", requireAdmin, async (req, res) => {
  try {
    const { format, text } = req.body || {};
    const body = String(text || "");
    if (!body.trim()) return res.status(400).json({ error: "The file is empty" });
    let rawRows;
    const asJson = format === "json" || (format !== "csv" && /^\s*[\[{]/.test(body));
    if (asJson) {
      try { rawRows = cmpExtractList(JSON.parse(body)); } catch { return res.status(400).json({ error: "That isn't valid JSON" }); }
    } else rawRows = parseCsvRows(body);
    if (!rawRows.length) return res.status(400).json({ error: "No rows found. A CSV needs a header row (e.g. Customer, Activity, Due Date, Status) and at least one activity." });
    const result = await ingestComplianceRows(rawRows);
    await withDb(db => { db.complianceLastResult = { ...result, via: "import", at: new Date().toISOString() }; });
    res.json({ ok: true, ...result });
  } catch (e) { console.error(e); res.status(500).json({ error: "Could not import" }); }
});

// Link a Compliance customer that matched no tenant to the right one; every
// activity of that customer (now and in later syncs) then follows.
app.post("/api/compliance/map", requireAdmin, async (req, res) => {
  try {
    const { customerKey, clientId } = req.body || {};
    if (!customerKey) return res.status(400).json({ error: "customerKey is required" });
    const result = await withDb(db => {
      if (!(db.clients || []).some(c => c.id === clientId)) throw new WebhookError(404, "Unknown tenant");
      if (!db.complianceCustomerMap || typeof db.complianceCustomerMap !== "object") db.complianceCustomerMap = {};
      db.complianceCustomerMap[String(customerKey)] = clientId;
      return applyComplianceActivities(db, []);
    });
    res.json({ ok: true, ...result });
  } catch (e) {
    if (e instanceof WebhookError) return res.status(e.status).json({ error: e.message });
    console.error(e); res.status(500).json({ error: "Could not link that customer" });
  }
});

// Push instead of pull: Compliance (or anything in front of it) can POST its calendar here.
app.post("/api/webhook/compliance", requireWebhookSecret("COMPLIANCE_WEBHOOK_SECRET"), async (req, res) => {
  try {
    const body = req.body || {};
    const rows = cmpExtractList(body);
    const list = rows.length ? rows : (body.title || body.name || body.activity ? [body] : []);
    if (!list.length) return res.status(400).json({ error: "No activities in payload" });
    res.json({ ok: true, ...(await ingestComplianceRows(list)) });
  } catch (e) { console.error(e); res.status(500).json({ error: "Could not process the compliance webhook" }); }
});

const AUTO_SYNC_MINUTES = Number(process.env.AUTO_SYNC_MINUTES);
const AUTO_SYNC_STEPS = [
  ["fathom", runFathomSync, () => !!process.env.FATHOM_API_KEY],
  ["fireflies", runFirefliesSync, () => !!process.env.FIREFLIES_API_KEY],
  ["clickupTenants", runClickUpTenantSync, () => !!process.env.CLICKUP_SPACE_ID],
  ["clickupTasks", runClickUpTaskSync, () => !!(process.env.CLICKUP_API_TOKEN)],
  ["reminders", runRemindersCheck, () => !!process.env.CLICKUP_API_TOKEN],
  ["pocStatus", runPocStatusCheck, () => true],
  // Agents 1 & 2 of the 3-agent plan — both no-op ({skipped:...}) until
  // their real credentials exist, exactly like every other step here when
  // its integration isn't configured. M365 mail is specced to run on its
  // own 2-hour timer once real, not this 30-minute cycle — left here for
  // now since a stub has nothing to rate-limit.
  ["zohoDeskImport", runZohoDeskImport, () => true],
  ["complianceCalendar", runComplianceSync, () => !!process.env.COMPLIANCE_ACTIVITIES_URL],
  ["m365MailScan", runM365MailScan, () => true]
];

async function runAutoSyncCycle() {
  const results = {};
  for (const [name, fn, isConfigured] of AUTO_SYNC_STEPS) {
    if (!isConfigured()) { results[name] = { skipped: "not configured" }; continue; }
    try {
      results[name] = await fn();
    } catch (e) {
      results[name] = { error: describeError(e) };
      console.error(`[auto-sync] ${name} failed:`, describeError(e));
    }
  }
  await withDb(db => { db.autoSyncLastRunAt = new Date().toISOString(); });
  console.log("[auto-sync] cycle finished:", JSON.stringify(results));
  // Only cycles that actually changed something get an audit line (the
  // "seen/checked/scanned" counters don't count), so a quiet half hour adds
  // nothing; the full result of every cycle is still in cadence.log.
  const changed = {};
  for (const [step, r] of Object.entries(results)) {
    if (!r || typeof r !== "object") continue;
    const nums = {};
    for (const [k, v] of Object.entries(r)) {
      const n = typeof v === "number" ? v : (Array.isArray(v) ? v.length : 0);
      if (n > 0 && !/seen|checked|scanned|total|examined|skipped|errors/i.test(k)) nums[k] = n;
    }
    if (Object.keys(nums).length) changed[step] = nums;
    else if (r.error) changed[step] = { error: auditClip(String(r.error), 120) };
  }
  if (Object.keys(changed).length) audit(null, "system.autosync", { detail: changed });
  return results;
}

// Real automation for "Join meeting now": a meeting with both externalLink
// and scheduledTime set gets auto-joined by Fireflies once its scheduled
// moment arrives, with nobody needing to click anything. date+scheduledTime
// are treated as India Standard Time wall-clock (matching how Cadence's
// own Teams scheduling already treats them — see buildGraphEventBody
// above), converted to a real instant via the +05:30 offset so this is
// correct regardless of what timezone the server process itself runs in.
// Runs every minute (needs finer granularity than the 30-min sync cycle to
// actually catch a meeting near its start time) but only calls Fireflies
// at all when a meeting is genuinely due — this is a cheap timestamp scan
// otherwise. A 15-minute join window after the scheduled time means a
// brief server outage right at meeting time doesn't cause a silent miss;
// notetakerJoinRequestedAt guards against ever double-joining the same
// meeting once it's fired (by this or a manual click).
//
// Covers BOTH ways a meeting gets a real join link — externalLink (the
// manual "Add meeting link" flow) and teamsJoinUrl (Cadence's own
// "Schedule via Teams"). Originally this only covered externalLink, on the
// assumption that a Teams-scheduled meeting would get picked up by
// Fireflies' own calendar integration instead — confirmed live, twice
// (Zimyo, then a Bajaj Capital call that ran with zero transcript), that
// this assumption doesn't hold: Fireflies' calendar-based auto-join is
// not reliable. This is the fix — every meeting with a real join link now
// goes through Cadence's own join mechanism, which has been reliable every
// time it's been checked, rather than depending on Fireflies' calendar
// connection at all.
const AUTO_JOIN_WINDOW_MINUTES = 15;

async function runAutoJoinCheck() {
  if (!process.env.FIREFLIES_API_KEY) return { skipped: "not configured" };
  ensureDb();
  const snapshot = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
  const nowMs = Date.now();

  const candidates = snapshot.meetings.filter(m => {
    const link = m.externalLink || m.teamsJoinUrl;
    if (!link || !m.scheduledTime || m.notetakerJoinRequestedAt || m.completedAt) return false;
    const scheduledMs = Date.parse(`${m.date}T${m.scheduledTime}:00+05:30`);
    if (Number.isNaN(scheduledMs)) return false;
    return nowMs >= scheduledMs && nowMs <= scheduledMs + AUTO_JOIN_WINDOW_MINUTES * 60 * 1000;
  });

  const joined = [];
  const skipped = [];
  const errors = [];
  for (const m of candidates) {
    const link = m.externalLink || m.teamsJoinUrl;
    const client = (snapshot.clients || []).find(c => c.id === m.clientId);
    const auditBase = { type: "meeting", targetId: m.id, label: m.title, clientId: m.clientId, clientName: client && client.name };
    try {
      const sent = await requestNotetakerJoin({ meetingLink: link, title: m.title, via: "auto" });
      if (sent.skipped) {
        // Same link already has a notetaker (another meeting record, an
        // earlier click, a record that was since deleted). Mark this record
        // as covered so it isn't re-checked every minute, and say why.
        await withDb(db => {
          const mm = db.meetings.find(x => x.id === m.id);
          if (mm) { mm.notetakerJoinRequestedAt = sent.previous.at; mm.notetakerJoinedVia = "shared"; }
        });
        skipped.push({ id: m.id, title: m.title, previousAt: sent.previous.at });
        console.log(`[auto-join] not sending a second notetaker for "${m.title}" — one was already requested for this link at ${sent.previous.at} (${sent.previous.via}${sent.previous.title ? `, "${sent.previous.title}"` : ""})`);
        audit(null, "meeting.notetaker_skipped", { ...auditBase, detail: { reason: "already requested for this link", previousAt: sent.previous.at, previousVia: sent.previous.via, previousTitle: sent.previous.title } });
        continue;
      }
      await withDb(db => {
        const mm = db.meetings.find(x => x.id === m.id);
        if (mm) { mm.notetakerJoinRequestedAt = new Date().toISOString(); mm.notetakerJoinedVia = "auto"; }
      });
      joined.push({ id: m.id, title: m.title });
      console.log(`[auto-join] Fireflies asked to join "${m.title}" automatically`);
      audit(null, "meeting.notetaker_join", { ...auditBase, detail: { via: "auto", scheduledTime: m.scheduledTime } });
    } catch (e) {
      errors.push({ id: m.id, title: m.title, reason: describeError(e) });
      console.error(`[auto-join] failed for "${m.title}":`, e.message);
    }
  }
  return { checked: candidates.length, joined, skipped, errors };
}

// ---------------------------------------------------------------------
// Tools, licenses, POCs and demos ("engagements")
//
// One record per tool per customer, whose `type` moves demo -> poc ->
// license. A demo can also be for a customer that isn't a tenant yet
// (clientId null + prospectName), until it's turned into one. Stored in
// db.engagements and served only through the endpoints below — deliberately
// kept out of the browser's blanket /api/data autosave (see /api/data).
// ---------------------------------------------------------------------
const BUILTIN_PRODUCTS = [
  "JumpCloud", "Checkpoint EDR", "Checkpoint Email", "CrowdStrike EDR", "Trend One Email",
  "Action1", "Zscaler", "Seceon", "Microsoft 365", "Google", "PowerDMARC", "Nxg360",
  "Compliance", "EASM", "VAPT", "Phishing", "Security Training", "General"
];
const ENGAGEMENT_STATUSES = {
  license: ["Onboarding", "Active", "Expired"],
  service: ["Planned", "Active", "Completed", "Expired"],
  poc: ["Planned", "Running", "Completed"],
  demo: ["Scheduled", "Started", "Completed", "Cancelled"],
  discussion: ["Exploring", "Proposal shared", "Awaiting customer", "Awaiting OEM", "Agreed", "On hold", "Dropped"]
};
const ENGAGEMENT_DEFAULT_STATUS = { license: "Active", service: "Active", poc: "Planned", demo: "Scheduled", discussion: "Exploring" };
const ENGAGEMENT_TRANSITIONS = { discussion: ["demo", "poc", "license"], demo: ["poc", "license"], poc: ["license"], license: [], service: [] };
// Types a customer that isn't a tenant yet can have (see create-customer).
const PROSPECT_TYPES = new Set(["demo", "discussion"]);
const sleepMs = ms => new Promise(r => setTimeout(r, ms));
const isAdminRole = u => !!u && (u.role === "admin" || u.role === "superadmin");
const isDateStr = s => /^\d{4}-\d{2}-\d{2}$/.test(s || "") && !Number.isNaN(Date.parse(`${s}T00:00:00Z`));

function allProducts(db) { return [...BUILTIN_PRODUCTS, ...(db.customProducts || [])]; }
function canonicalProduct(db, name) {
  const clean = String(name || "").replace(/\s+/g, " ").trim().slice(0, 80);
  if (!clean) return "";
  return allProducts(db).find(p => p.toLowerCase() === clean.toLowerCase()) || clean;
}
function rememberProduct(db, product) {
  if (allProducts(db).includes(product)) return;
  if (!Array.isArray(db.customProducts)) db.customProducts = [];
  db.customProducts.push(product);
}
function canAccessEngagement(user, e) {
  return e.clientId ? userCanAccessClient(user, e.clientId) : isAdminRole(user);
}
function pushHistory(e, user, text) {
  if (!Array.isArray(e.history)) e.history = [];
  e.history.push({ at: new Date().toISOString(), by: (user && user.email) || "system", text });
  if (e.history.length > 100) e.history = e.history.slice(-100);
}
function engagementCustomerName(db, e) {
  if (e.clientId) { const c = db.clients.find(x => x.id === e.clientId); return c ? c.name : "customer"; }
  return e.prospectName || "prospect";
}
// Adds derived tracker progress (never stored — recomputed from the action
// items the tracker created) so the UI can show "18 of 38 done".
function withTrackerProgress(db, e) {
  const items = (db.actionItems || []).filter(i => i.engagementId === e.id);
  // Per-milestone done/total, keyed by the same milestone tag a tracker row
  // carries — lets a scope item (below) show real delivery progress instead
  // of only the human-set Planned/Delivered/Partial label.
  const milestoneProgress = {};
  items.forEach(i => {
    const key = i.milestone || "Unplanned";
    if (!milestoneProgress[key]) milestoneProgress[key] = { done: 0, total: 0 };
    milestoneProgress[key].total++;
    if (i.status === "done") milestoneProgress[key].done++;
  });
  return { ...e, trackerTotal: items.length, trackerDone: items.filter(i => i.status === "done").length, milestoneProgress };
}

// Reads/validates the editable fields shared by create and update. Only
// keys present in the body are touched, so a PATCH can change one field.
// Nxg360 will supply licence *utilisation* (the "In use" number) only; the
// licensed count and dates stay manual. Not integrated yet, so this stays
// false and the UI offers Nxg360 as a disabled source. When the integration
// lands, this becomes a real check and the sync fills `used` + `usedSyncedAt`.
function nxg360Connected() { return false; }

function readEngagementFields(b, out) {
  const errors = [];
  const text = (k, max) => { if (b[k] !== undefined) out[k] = String(b[k] || "").trim().slice(0, max); };
  text("unit", 60); text("prospectContact", 200); text("phaseLabel", 120); text("nextStep", 500);
  ["notes", "successCriteria", "agenda", "demoOutcome"].forEach(k => text(k, 2000));
  text("scope", 3000);
  if (b.waitingOn !== undefined) {
    const w = String(b.waitingOn || "").trim();
    out.waitingOn = ["Us", "Customer", "OEM"].includes(w) ? w : "";
  }
  if (b.renewalStatus !== undefined) {
    const r = String(b.renewalStatus || "").trim();
    out.renewalStatus = ["Not started", "In discussion", "Quote sent", "Renewed", "Not renewing"].includes(r) ? r : "Not started";
  }
  if (b.usedSource !== undefined) {
    if (b.usedSource === "nxg360") {
      if (!nxg360Connected()) errors.push("Nxg360 isn't connected yet. Keep the source as Manual for now.");
      else out.usedSource = "nxg360";
    } else out.usedSource = "manual";
  }
  ["licensed", "used", "expectedQty"].forEach(k => {
    if (b[k] === undefined) return;
    if (b[k] === "" || b[k] === null) { out[k] = null; return; }
    const n = Number(b[k]);
    if (!Number.isFinite(n) || n < 0) errors.push(`${k} must be a positive number`); else out[k] = n;
  });
  ["activeDate", "renewalDate", "pocStart", "pocEnd", "demoDate", "targetStartDate", "decisionDate", "followUpDate"].forEach(k => {
    if (b[k] === undefined) return;
    const v = String(b[k] || "").trim();
    if (v && !isDateStr(v)) errors.push(`${k} must be a date`); else out[k] = v;
  });
  if (b.demoTime !== undefined) {
    const v = String(b.demoTime || "").trim();
    if (v && !/^\d{2}:\d{2}$/.test(v)) errors.push("demoTime must be HH:MM"); else out.demoTime = v;
  }
  if (b.durationMinutes !== undefined) {
    const n = Number(b.durationMinutes);
    out.durationMinutes = Number.isFinite(n) && n > 0 ? Math.min(n, 480) : 60;
  }
  if (b.attendees !== undefined) {
    out.attendees = (Array.isArray(b.attendees) ? b.attendees : String(b.attendees || "").split(/[,;\s]+/))
      .map(s => String(s).trim()).filter(s => s.includes("@")).slice(0, 50);
  }
  return errors;
}

app.get("/api/engagements", (req, res) => {
  ensureDb();
  const db = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
  const list = (db.engagements || []).filter(e => canAccessEngagement(req.user, e)).map(e => withTrackerProgress(db, e));
  res.json({ ok: true, engagements: list, products: allProducts(db), trackerTemplates: db.trackerTemplates || {} });
});

app.post("/api/engagements", async (req, res) => {
  try {
    const b = req.body || {};
    if (!ENGAGEMENT_STATUSES[b.type]) return res.status(400).json({ error: "type must be license, service, poc, demo or discussion" });
    ensureDb();
    const snapshot = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    const product = canonicalProduct(snapshot, b.product);
    if (!product) return res.status(400).json({ error: "Choose a product, or name a new one" });

    const clientId = b.clientId || null;
    const prospectName = String(b.prospectName || "").replace(/\s+/g, " ").trim().slice(0, 120);
    if (clientId) {
      if (!snapshot.clients.some(c => c.id === clientId)) return res.status(404).json({ error: "Unknown customer" });
      if (!assertClientAccess(req, res, clientId)) return;
    } else {
      if (!PROSPECT_TYPES.has(b.type)) return res.status(400).json({ error: "Only a demo or a discussion can be logged for a customer that isn't set up yet" });
      if (!isAdminRole(req.user)) return res.status(403).json({ error: "Only an admin can log this for a new customer" });
      if (!prospectName) return res.status(400).json({ error: "Name the new customer" });
    }

    const e = {
      id: uid("e"), clientId, product, type: b.type, status: ENGAGEMENT_DEFAULT_STATUS[b.type],
      createdAt: new Date().toISOString(), history: []
    };
    if (!clientId) e.prospectName = prospectName;
    const errors = readEngagementFields(b, e);
    if (errors.length) return res.status(400).json({ error: errors[0] });
    if (b.status && ENGAGEMENT_STATUSES[b.type].includes(b.status)) e.status = b.status;
    if (e.used != null) { e.usedUpdatedAt = new Date().toISOString(); e.usedUpdatedBy = req.user.email; }
    if (b.type === "demo" && !e.demoDate) return res.status(400).json({ error: "Pick a demo date" });
    pushHistory(e, req.user, { demo: "Demo scheduled", poc: "POC added", license: "License added", service: "Service added", discussion: "Discussion started" }[b.type]);
    // Scope asked for at onboarding time (admins only, one item per line).
    const onboarding = (b.type === "license" && e.status === "Onboarding") || b.type === "poc";
    if (onboarding && ["admin", "superadmin"].includes(req.user.role) && (b.scopeText || b.outOfScope)) {
      e.scopeItems = String(b.scopeText || "").split(/\r?\n/).map(t => t.trim().slice(0, 500)).filter(Boolean).slice(0, 100)
        .map(text => ({ id: uid("s"), text, status: "Planned" }));
      e.outOfScope = String(b.outOfScope || "").trim().slice(0, 3000);
      e.scopeSetBy = req.user.email; e.scopeSetAt = new Date().toISOString();
      if (e.scopeItems.length) pushHistory(e, req.user, `Scope set (${e.scopeItems.length} item${e.scopeItems.length === 1 ? "" : "s"})`);
    }

    let teamsError = null;
    if (b.type === "demo" && b.createTeams) {
      if (!e.demoTime) teamsError = "Add a start time to create a Teams invite";
      else {
        try {
          const ev = await createGraphMeeting({
            subject: `${product} demo — ${clientId ? engagementCustomerName(snapshot, e) : prospectName}`,
            date: e.demoDate, time: e.demoTime, durationMinutes: e.durationMinutes || 60,
            attendees: e.attendees || [], agenda: e.agenda || ""
          });
          e.graphEventId = ev.id;
          e.teamsJoinUrl = (ev.onlineMeeting && ev.onlineMeeting.joinUrl) || null;
        } catch (err) { teamsError = err.message; }
      }
    }

    const saved = await withDb(db => {
      const canon = canonicalProduct(db, product);
      rememberProduct(db, canon);
      if (!Array.isArray(db.engagements)) db.engagements = [];
      db.engagements.push(e);
      return { engagement: withTrackerProgress(db, e), products: allProducts(db) };
    });
    res.json({ ok: true, ...saved, teamsError });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: err.message || "Could not save" });
  }
});

app.patch("/api/engagements/:id", async (req, res) => {
  try {
    const b = req.body || {};
    ensureDb();
    const snapshot = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    const current = (snapshot.engagements || []).find(x => x.id === req.params.id);
    if (!current) return res.status(404).json({ error: "Not found" });
    if (!canAccessEngagement(req.user, current)) return res.status(403).json({ error: "You don't have access to this" });

    const patch = {};
    const errors = readEngagementFields(b, patch);
    if (errors.length) return res.status(400).json({ error: errors[0] });
    if (patch.used !== undefined && patch.used !== (current.used == null ? null : current.used)) {
      patch.usedUpdatedAt = new Date().toISOString(); patch.usedUpdatedBy = req.user.email;
    }
    if (b.product !== undefined) {
      const p = canonicalProduct(snapshot, b.product);
      if (!p) return res.status(400).json({ error: "Choose a product" });
      patch.product = p;
    }
    const newType = b.type && b.type !== current.type ? b.type : null;
    if (newType) {
      if (!(ENGAGEMENT_TRANSITIONS[current.type] || []).includes(newType)) {
        return res.status(400).json({ error: `A ${current.type} can't be changed to a ${newType}` });
      }
      if (!current.clientId) {
        return res.status(400).json({ error: "Create the customer first, then convert this", code: "needs_customer" });
      }
      patch.type = newType;
      patch.status = ENGAGEMENT_DEFAULT_STATUS[newType];
      if (current.type === "discussion" && newType === "license" && patch.licensed === undefined && current.expectedQty != null) {
        patch.licensed = current.expectedQty;
      }
    } else if (b.status !== undefined) {
      if (!ENGAGEMENT_STATUSES[current.type].includes(b.status)) return res.status(400).json({ error: "Unknown status" });
      patch.status = b.status;
    }

    let teamsError = null;
    const merged = { ...current, ...patch };
    const scheduleTouched = ["demoDate", "demoTime", "durationMinutes", "attendees", "agenda", "product"].some(k => patch[k] !== undefined);
    if (merged.type === "demo" && current.graphEventId && scheduleTouched && merged.demoDate && merged.demoTime) {
      try {
        await updateGraphMeeting(current.graphEventId, {
          subject: `${merged.product} demo — ${engagementCustomerName(snapshot, merged)}`,
          date: merged.demoDate, time: merged.demoTime, durationMinutes: merged.durationMinutes || 60,
          attendees: merged.attendees || [], agenda: merged.agenda || ""
        });
      } catch (err) { teamsError = err.message; }
    }

    const saved = await withDb(db => {
      const e = (db.engagements || []).find(x => x.id === req.params.id);
      if (!e) throw new WebhookError(404, "Not found");
      Object.assign(e, patch);
      if (patch.product) rememberProduct(db, patch.product);
      if (newType) pushHistory(e, req.user, `Converted from ${current.type} to ${newType}`);
      else if (patch.status && patch.status !== current.status) pushHistory(e, req.user, `Status: ${current.status} → ${patch.status}`);
      e.updatedAt = new Date().toISOString();
      return { engagement: withTrackerProgress(db, e), products: allProducts(db) };
    });
    res.json({ ok: true, ...saved, teamsError });
  } catch (err) {
    if (err instanceof WebhookError) return res.status(err.status).json({ error: err.message });
    console.error(err);
    res.status(500).json({ error: err.message || "Could not update" });
  }
});

app.delete("/api/engagements/:id", async (req, res) => {
  try {
    ensureDb();
    const snapshot = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    const e = (snapshot.engagements || []).find(x => x.id === req.params.id);
    if (!e) return res.status(404).json({ error: "Not found" });
    if (!canAccessEngagement(req.user, e)) return res.status(403).json({ error: "You don't have access to this" });

    let graphCancelError = null;
    if (e.graphEventId) {
      try { await cancelGraphMeeting(e.graphEventId); }
      catch (err) { graphCancelError = err.message; }
    }

    // Cadence -> ClickUp, mirrored: a dedicated tracker List (one this
    // engagement's own upload created) is deleted whole, taking its tasks
    // with it. The tenant's *shared* default List is never deleted — only
    // this engagement's own tasks are removed from it individually.
    const removedItems = (snapshot.actionItems || []).filter(i => i.engagementId === e.id);
    const clickupErrors = [];
    const ownList = e.trackerListId && e.trackerListName !== "the customer's default list" ? e.trackerListId : null;
    if (ownList) {
      try { await deleteClickUpList(ownList); }
      catch (err) { clickupErrors.push(err.message); }
    }
    for (const item of removedItems) {
      if (!item.clickupTaskId || item.clickupListId === ownList) continue;
      try { await deleteClickUpTask(item.clickupTaskId); }
      catch (err) { clickupErrors.push(`"${item.title}": ${err.message}`); }
    }

    await withDb(db => {
      db.engagements = (db.engagements || []).filter(x => x.id !== req.params.id);
      // These were orphaned before (kept pointing at a now-deleted
      // engagement) — removed here so nothing lingers on either side.
      db.actionItems = (db.actionItems || []).filter(i => i.engagementId !== e.id);
    });
    res.json({ ok: true, graphCancelError, clickupError: clickupErrors.length ? clickupErrors.join("; ") : null });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Could not delete" });
  }
});

// Running record of what's been said — one dated entry at a time, never
// edited over, so a discussion keeps its own history.
// Agreed scope, set by an admin while a tool is being onboarded. Items that end
// up Partial / Not delivered become exceptions in the completion document, so
// they need a reason before the link can be shared.
// Nxg360 groundwork: which Nxg360 account each Cadence customer maps to.
// No data is fetched yet — see nxg360Connected().
app.put("/api/clients/:id/nxg360", requireAdmin, async (req, res) => {
  try {
    const accountId = String((req.body && req.body.accountId) || "").trim().slice(0, 120);
    const saved = await withDb(db => {
      const c = (db.clients || []).find(x => x.id === req.params.id);
      if (!c) throw new WebhookError(404, "Customer not found");
      c.nxg360AccountId = accountId;
      return c.nxg360AccountId;
    });
    res.json({ ok: true, accountId: saved });
  } catch (err) {
    if (err instanceof WebhookError) return res.status(err.status).json({ error: err.message });
    console.error(err);
    res.status(500).json({ error: "Could not save the mapping" });
  }
});

app.post("/api/engagements/:id/sync-utilisation", (req, res) => {
  if (!nxg360Connected()) return res.status(409).json({ error: "Nxg360 isn't connected yet." });
  res.status(501).json({ error: "Not implemented" });
});

const SCOPE_STATUSES = ["Planned", "Delivered", "Partial", "Not delivered"];
app.put("/api/engagements/:id/scope", requireAdmin, async (req, res) => {
  try {
    const b = req.body || {};
    if (!Array.isArray(b.items)) return res.status(400).json({ error: "Send the scope items as a list" });
    if (b.items.length > 100) return res.status(400).json({ error: "Keep the scope to 100 items or fewer" });
    ensureDb();
    const snapshot = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    const cur = (snapshot.engagements || []).find(x => x.id === req.params.id);
    if (!cur) return res.status(404).json({ error: "Not found" });
    if (cur.type !== "license" && cur.type !== "poc") return res.status(400).json({ error: "Scope applies to licences and POCs" });
    const items = [];
    for (const it of b.items) {
      const text = String((it && it.text) || "").trim().slice(0, 500);
      if (!text) continue;
      const status = SCOPE_STATUSES.includes(it.status) ? it.status : "Planned";
      const id = /^s[a-z0-9_]{3,40}$/i.test(String(it.id || "")) ? it.id : uid("s");
      const linkedMilestone = String((it && it.linkedMilestone) || "").trim().slice(0, 100);
      items.push({ id, text, status, linkedMilestone });
    }
    const outOfScope = String(b.outOfScope || "").trim().slice(0, 3000);
    const saved = await withDb(db => {
      const e = db.engagements.find(x => x.id === req.params.id);
      e.scopeItems = items; e.outOfScope = outOfScope;
      e.scopeSetBy = req.user.email; e.scopeSetAt = new Date().toISOString();
      e.updatedAt = e.scopeSetAt;
      pushHistory(e, req.user, `Scope updated (${items.length} item${items.length === 1 ? "" : "s"})`);
      return withTrackerProgress(db, e);
    });
    res.json({ ok: true, engagement: saved });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: err.message || "Could not save the scope" });
  }
});

// The milestone plan — named phases with a target date, set by an admin
// independently of the tracker upload. A tracker row can tag itself with a
// milestone name (free text, matched case-insensitively against this plan)
// so the tasks it creates roll up under the right phase; a name that
// doesn't match anything here just becomes its own "Unplanned" group rather
// than being rejected, so the tracker never blocks on a typo.
app.put("/api/engagements/:id/milestones", requireAdmin, async (req, res) => {
  try {
    const b = req.body || {};
    if (!Array.isArray(b.items)) return res.status(400).json({ error: "Send the milestones as a list" });
    if (b.items.length > 40) return res.status(400).json({ error: "Keep it to 40 milestones or fewer" });
    ensureDb();
    const snapshot = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    const cur = (snapshot.engagements || []).find(x => x.id === req.params.id);
    if (!cur) return res.status(404).json({ error: "Not found" });
    if (cur.type !== "license" && cur.type !== "poc") return res.status(400).json({ error: "Milestones apply to licences and POCs" });
    const items = [];
    for (const it of b.items) {
      const name = String((it && it.name) || "").trim().slice(0, 100);
      if (!name) continue;
      const targetDate = isDateStr(String((it && it.targetDate) || "")) ? it.targetDate : "";
      const id = /^ms[a-z0-9_]{3,40}$/i.test(String(it.id || "")) ? it.id : uid("ms");
      items.push({ id, name, targetDate });
    }
    const saved = await withDb(db => {
      const e = db.engagements.find(x => x.id === req.params.id);
      e.milestonePlan = items;
      e.milestonesSetBy = req.user.email; e.milestonesSetAt = new Date().toISOString();
      e.updatedAt = e.milestonesSetAt;
      pushHistory(e, req.user, `Milestones updated (${items.length} phase${items.length === 1 ? "" : "s"})`);
      return withTrackerProgress(db, e);
    });
    res.json({ ok: true, engagement: saved });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: err.message || "Could not save the milestones" });
  }
});

app.post("/api/engagements/:id/log", async (req, res) => {
  try {
    const text = String((req.body && req.body.text) || "").trim().slice(0, 2000);
    if (!text) return res.status(400).json({ error: "Write something to add" });
    ensureDb();
    const snapshot = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    const e = (snapshot.engagements || []).find(x => x.id === req.params.id);
    if (!e) return res.status(404).json({ error: "Not found" });
    if (!canAccessEngagement(req.user, e)) return res.status(403).json({ error: "You don't have access to this" });
    const saved = await withDb(db => {
      const x = db.engagements.find(y => y.id === req.params.id);
      if (!Array.isArray(x.log)) x.log = [];
      x.log.push({ id: uid("l"), at: new Date().toISOString(), by: req.user.email, text });
      if (x.log.length > 200) x.log = x.log.slice(-200);
      x.updatedAt = new Date().toISOString();
      return withTrackerProgress(db, x);
    });
    res.json({ ok: true, engagement: saved });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: err.message || "Could not add the note" });
  }
});

// "Start demo" — marks it started and hands back the join link (the browser
// opens it). Optionally asks the Fireflies notetaker to join too; opt-in
// because Fireflies allows only 3 live-join requests per 20 minutes.
app.post("/api/engagements/:id/start-demo", async (req, res) => {
  try {
    ensureDb();
    const snapshot = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    const e = (snapshot.engagements || []).find(x => x.id === req.params.id);
    if (!e || e.type !== "demo") return res.status(404).json({ error: "Demo not found" });
    if (!canAccessEngagement(req.user, e)) return res.status(403).json({ error: "You don't have access to this" });

    let notetakerError = null, notetakerAsked = false;
    if (req.body && req.body.joinNotetaker) {
      if (!e.teamsJoinUrl) notetakerError = "This demo has no meeting link for the notetaker to join";
      else if (!process.env.FIREFLIES_API_KEY) notetakerError = "Fireflies isn't configured";
      else {
        try {
          const sent = await requestNotetakerJoin({
            meetingLink: e.teamsJoinUrl,
            title: `${e.product} demo — ${engagementCustomerName(snapshot, e)}`,
            durationMinutes: e.durationMinutes || 60,
            via: "demo"
          });
          if (sent.skipped) notetakerError = `A notetaker was already requested for this meeting link at ${istDateTime(sent.previous.at).slice(11)} IST, so a second one wasn't sent. If it didn't join, open the link and add it from Fireflies directly.`;
          else notetakerAsked = true;
        } catch (err) { notetakerError = err.message; }
      }
    }
    const saved = await withDb(db => {
      const x = (db.engagements || []).find(y => y.id === req.params.id);
      x.status = "Started"; x.startedAt = new Date().toISOString();
      pushHistory(x, req.user, notetakerAsked ? "Demo started (notetaker asked to join)" : "Demo started");
      return withTrackerProgress(db, x);
    });
    res.json({ ok: true, engagement: saved, joinUrl: e.teamsJoinUrl || null, notetakerError });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: err.message || "Could not start the demo" });
  }
});

// Turns a new-customer demo into a real tenant (with its ClickUp folder,
// same as "+ Add tenant"), so it can then be converted to a POC/license
// and get a project tracker. If a tenant with that name already exists,
// the demo is simply linked to it rather than creating a duplicate.
app.post("/api/engagements/:id/create-customer", requireAdmin, async (req, res) => {
  try {
    ensureDb();
    const snapshot = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    const e = (snapshot.engagements || []).find(x => x.id === req.params.id);
    if (!e) return res.status(404).json({ error: "Not found" });
    if (e.clientId) return res.status(400).json({ error: "This is already linked to a customer" });
    const name = e.prospectName;
    let client = snapshot.clients.find(c => c.name.trim().toLowerCase() === name.trim().toLowerCase());
    let clickupError = null, isNew = false;
    if (!client) {
      let folderId = "", listId = "";
      if (process.env.CLICKUP_SPACE_ID) {
        try {
          const r = await createClickUpTenantFolder(process.env.CLICKUP_SPACE_ID, name);
          folderId = r.folderId; listId = r.listId;
        } catch (err) { clickupError = err.message; }
      }
      client = { id: uid("c"), name, sector: "General", domain: "", accountManager: "", clickupFolderId: folderId, clickupListId: listId };
      isNew = true;
    }
    const saved = await withDb(db => {
      if (isNew) db.clients.push(client);
      const x = db.engagements.find(y => y.id === req.params.id);
      x.clientId = client.id; delete x.prospectName;
      pushHistory(x, req.user, isNew ? `Created customer "${client.name}"` : `Linked to existing customer "${client.name}"`);
      return withTrackerProgress(db, x);
    });
    res.json({ ok: true, client, engagement: saved, clickupError });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: err.message || "Could not create the customer" });
  }
});

// ---- Project tracker upload (License / POC only) ---------------------
// The browser parses the .xlsx/.csv and sends plain rows; nothing reaches
// ClickUp until the preview has been reviewed and "Create" is confirmed.
function normalizeTrackerRows(rows) {
  return (Array.isArray(rows) ? rows : []).slice(0, 500).map((r, i) => {
    r = r || {};
    const issues = [];
    const task = String(r.task || "").replace(/\s+/g, " ").trim().slice(0, 250);
    const owner = String(r.owner || "").trim().slice(0, 100);
    let startDate = String(r.startDate || "").trim(), due = String(r.due || "").trim();
    if (startDate && !isDateStr(startDate)) { issues.push("start date not understood, left blank"); startDate = ""; }
    if (due && !isDateStr(due)) { issues.push("due date not understood, left blank"); due = ""; }
    if (startDate && due && startDate > due) issues.push("starts after it's due");
    const est = Number(r.estimateHours);
    return {
      index: i, task, owner, startDate, due,
      estimateHours: Number.isFinite(est) && est > 0 ? est : 0,
      status: String(r.status || "").trim().slice(0, 60),
      notes: String(r.notes || "").trim().slice(0, 4000),
      milestone: String(r.milestone || "").trim().slice(0, 80),
      issues
    };
  });
}
function trackerListName(e) { return `${e.product} ${e.type === "poc" ? "POC" : "Implementation"}`; }
function mapTrackerStatus(text, catalog) {
  const t = String(text || "").trim().toLowerCase();
  if (!t || !catalog.length) return null;
  if (/^(done|complete|completed|closed|finished)$/.test(t)) return (catalog.find(s => s.type === "closed") || {}).status || null;
  if (/^(not started|todo|to do|open|new)$/.test(t)) return (catalog.find(s => s.type === "open") || {}).status || null;
  const exact = catalog.find(s => s.status.toLowerCase() === t);
  if (exact) return exact.status;
  if (/^(wip|ongoing|started|in-progress)$/.test(t)) return (catalog.find(s => s.status.toLowerCase() === "in progress") || {}).status || null;
  return null;
}
async function withClickUpRetry(fn) {
  for (let attempt = 1; ; attempt++) {
    try { return await fn(); }
    catch (err) {
      if (attempt < 3 && /ClickUp API 429/.test(err.message)) { await sleepMs(20000); continue; }
      throw err;
    }
  }
}
function loadTrackerContext(req, res) {
  ensureDb();
  const snapshot = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
  const e = (snapshot.engagements || []).find(x => x.id === req.params.id);
  if (!e) { res.status(404).json({ error: "Not found" }); return null; }
  if (!canAccessEngagement(req.user, e)) { res.status(403).json({ error: "You don't have access to this" }); return null; }
  if (e.type === "demo" || e.type === "discussion") { res.status(400).json({ error: `A ${e.type} has no project yet — convert it to a POC or license first` }); return null; }
  const client = snapshot.clients.find(c => c.id === e.clientId);
  if (!client) { res.status(400).json({ error: "Create the customer first" }); return null; }
  return { snapshot, e, client };
}

app.post("/api/engagements/:id/tracker/preview", async (req, res) => {
  try {
    const ctx = loadTrackerContext(req, res);
    if (!ctx) return;
    const { snapshot, e } = ctx;
    const rows = normalizeTrackerRows(req.body && req.body.rows);
    let members = [];
    try { members = await fetchClickUpMembers(); } catch (err) { /* owners just won't be checked */ }
    const existing = new Set((snapshot.actionItems || [])
      .filter(i => i.engagementId === e.id || (e.trackerListId && i.clickupListId === e.trackerListId))
      .map(i => i.title.trim().toLowerCase()));
    const seen = new Set();
    const out = rows.map(r => {
      const issues = [...r.issues];
      let status = "ok";
      const key = r.task.toLowerCase();
      if (!r.task) { issues.unshift("no task name"); status = "skip"; }
      else if (existing.has(key)) { issues.unshift("already created from an earlier upload"); status = "skip"; }
      else if (seen.has(key)) { issues.unshift("repeated in this file"); status = "warn"; }
      if (r.task) seen.add(key);
      if (r.owner && members.length && !resolveClickUpAssignee(members, r.owner)) {
        issues.push(`"${r.owner}" doesn't match one ClickUp member, so it will be unassigned`);
        if (status === "ok") status = "warn";
      }
      return { ...r, issues, rowStatus: status };
    });
    res.json({ ok: true, rows: out, listName: e.trackerListName || trackerListName(e), reusing: !!e.trackerListId, ownersChecked: members.length > 0 });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: err.message || "Could not check the tracker" });
  }
});

app.post("/api/engagements/:id/tracker/create", async (req, res) => {
  try {
    const ctx = loadTrackerContext(req, res);
    if (!ctx) return;
    const { snapshot, e, client } = ctx;
    if (!process.env.CLICKUP_API_TOKEN) return res.status(400).json({ error: "ClickUp isn't configured" });
    const rows = normalizeTrackerRows(req.body && req.body.rows).filter(r => r.task);
    if (!rows.length) return res.status(400).json({ error: "Nothing to create" });

    let listId = e.trackerListId, listName = e.trackerListName || trackerListName(e);
    if (!listId) {
      const requested = String((req.body && req.body.listName) || "").trim().slice(0, 100);
      if (requested) listName = requested;
      let folderId = client.clickupFolderId;
      // A tenant that's never had a Folder gets one now, the first time a
      // tracker needs its own dedicated list — so new work lands properly
      // nested going forward instead of piling into the tenant's original
      // flat default list. ClickUp's API has no way to retroactively move
      // that existing flat list (or the tasks already in it) into a new
      // Folder, so this only ever affects new lists from this point on.
      if (!folderId && process.env.CLICKUP_SPACE_ID) {
        try {
          const folder = await createClickUpFolder(process.env.CLICKUP_SPACE_ID, client.name);
          folderId = String(folder.id);
          await withDb(db => {
            const c = db.clients.find(x => x.id === client.id);
            if (c) c.clickupFolderId = folderId;
          });
        } catch (err) {
          console.error("[clickup] auto-create tenant folder failed:", describeError(err));
        }
      }
      if (folderId) {
        const list = await withClickUpRetry(() => createClickUpListInFolder(folderId, listName));
        listId = String(list.id);
      } else if (client.clickupListId) {
        listId = client.clickupListId; listName = "the customer's default list";
      } else {
        return res.status(400).json({ error: "This customer has no ClickUp folder or list yet" });
      }
    }

    let catalog = [];
    try { catalog = await fetchClickUpListStatuses(listId); } catch (err) { /* status text just won't be applied */ }
    const existing = new Set((snapshot.actionItems || [])
      .filter(i => i.engagementId === e.id || i.clickupListId === listId)
      .map(i => i.title.trim().toLowerCase()));
    let members = [];
    try { members = await fetchClickUpMembers(); } catch (err) { /* handled per task */ }

    const created = [], skipped = [], failed = [], warnings = [];
    for (const r of rows) {
      const key = r.task.toLowerCase();
      if (existing.has(key)) { skipped.push({ task: r.task, reason: "already exists" }); continue; }
      try {
        if (r.owner && members.length && !resolveClickUpAssignee(members, r.owner)) warnings.push(`"${r.task}": owner "${r.owner}" left unassigned`);
        const task = await withClickUpRetry(() => createClickUpTask(listId, {
          title: r.task, due: r.due, startDate: r.startDate, owner: r.owner, notes: r.notes,
          accountManager: client.accountManager, estimateMs: r.estimateHours * 3600000
        }));
        let statusName = (task.status && task.status.status) || "";
        const wanted = mapTrackerStatus(r.status, catalog);
        if (wanted && wanted.toLowerCase() !== statusName.toLowerCase()) {
          try {
            await withClickUpRetry(() => updateClickUpTask(task.id, { status: wanted }));
            statusName = wanted;
          } catch (err) { warnings.push(`"${r.task}": couldn't set status "${r.status}"`); }
        } else if (r.status && !wanted && catalog.length) {
          warnings.push(`"${r.task}": status "${r.status}" isn't one this list uses`);
        }
        const isClosed = !!(catalog.find(s => s.status.toLowerCase() === statusName.toLowerCase() && s.type === "closed"));
        const nowIso = new Date().toISOString();
        const item = {
          id: uid("a"), clientId: client.id, meetingId: null, title: r.task, tool: e.product,
          owner: r.owner, due: r.due || "", startDate: r.startDate || "", status: isClosed ? "done" : "open",
          source: "tracker", createdAt: nowIso, closedAt: isClosed ? nowIso : null, notes: r.notes || "",
          clickupTaskId: String(task.id), clickupListId: listId, clickupStatus: statusName.toLowerCase(),
          clickupUpdatedAt: nowIso, engagementId: e.id, milestone: r.milestone || ""
        };
        // Saved per task, not at the end, so the background ClickUp sync can
        // never see a just-created task as unknown and import a duplicate.
        await withDb(db => { db.actionItems.push(item); });
        created.push(r.task);
        existing.add(key);
        await sleepMs(450);
      } catch (err) {
        failed.push({ task: r.task, reason: describeError(err) });
        if (/ClickUp API 429/.test(err.message)) break;
      }
    }

    await withDb(db => {
      const x = (db.engagements || []).find(y => y.id === e.id);
      if (!x) return;
      x.trackerListId = listId; x.trackerListName = listName;
      if (created.length) {
        x.trackerUploadedAt = new Date().toISOString();
        pushHistory(x, req.user, `Tracker uploaded: ${created.length} task${created.length === 1 ? "" : "s"} created in ClickUp`);
        // Remembers the shape of this upload (task/duration/milestone only —
        // never owner, dates, or notes, which are specific to this customer)
        // as the reusable tracker for this product, the same way the
        // hardcoded TOOL_TASK_TEMPLATES checklists work — so the next
        // customer onboarding the same tool doesn't start from a blank
        // upload. Each successful upload overwrites the previous save for
        // that product, so it's always whatever was most recently used.
        if (!db.trackerTemplates) db.trackerTemplates = {};
        db.trackerTemplates[x.product] = {
          rows: rows.filter(r => r.task).map(r => ({ task: r.task, days: r.estimateHours > 0 ? Math.round(r.estimateHours / 8) || 1 : 1, milestone: r.milestone || "" })),
          savedAt: new Date().toISOString(), savedBy: req.user.email, sourceEngagementId: x.id
        };
        // A POC sits at "Planned" until real work starts — a tracker with
        // actual tasks in it is exactly that signal, so it advances to
        // "Running" on its own instead of staying "Planned" forever unless
        // someone remembers to flip it by hand (which is what was making
        // the "POCs running" summary count wrong even with real work logged).
        if (x.type === "poc" && x.status === "Planned") {
          x.status = "Running";
          pushHistory(x, req.user, `Status moved to Running (tracker work started)`);
        }
      }
    });
    const notReached = rows.length - created.length - skipped.length - failed.length;
    res.json({ ok: true, listId, listName, created: created.length, skipped, failed, warnings, notReached });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: err.message || "Could not create the tracker" });
  }
});

// Alternative to tracker/create for a customer whose real work already
// lives in a ClickUp list — a tool onboarded outside Cadence, or (as found
// live) a client whose default list pointer was simply wrong. Rather than
// uploading a tracker that would create duplicate tasks, this adopts an
// existing list as-is: every task already in it that isn't already tied to
// a different engagement gets tagged with this one, so project-stage/
// progress reads real, already-existing ClickUp work from this point on.
app.post("/api/engagements/:id/tracker/link-existing", async (req, res) => {
  try {
    const ctx = loadTrackerContext(req, res);
    if (!ctx) return;
    const { e, client } = ctx;
    if (!client.clickupFolderId) return res.status(400).json({ error: "This customer has no ClickUp folder yet" });
    let listId = String((req.body && req.body.listId) || "").trim();
    const newListName = String((req.body && req.body.newListName) || "").trim().slice(0, 100);
    let targetList;
    if (listId) {
      let folderLists;
      try { folderLists = await fetchClickUpFolderLists(client.clickupFolderId); }
      catch (err) { return res.status(502).json({ error: describeError(err) }); }
      targetList = folderLists.find(l => String(l.id) === listId);
      if (!targetList) return res.status(400).json({ error: "That list isn't one of this customer's ClickUp lists" });
    } else if (newListName) {
      // Same "just make a list" ClickUp itself offers — created empty, ready
      // for "Add to tracker" afterward, same as a brand-new tracker upload
      // would have created its own list.
      try { targetList = await createClickUpListInFolder(client.clickupFolderId, newListName); listId = String(targetList.id); }
      catch (err) { return res.status(502).json({ error: describeError(err) }); }
    } else {
      return res.status(400).json({ error: "Pick a list or name a new one" });
    }

    const updated = await withDb(db => {
      const x = db.engagements.find(y => y.id === e.id);
      if (!x) throw new WebhookError(404, "Engagement not found");
      x.trackerListId = listId;
      x.trackerListName = targetList.name;
      x.trackerUploadedAt = new Date().toISOString();
      let linked = 0;
      db.actionItems.forEach(i => {
        if (i.clientId === x.clientId && i.clickupListId === listId && !i.engagementId) {
          i.engagementId = x.id;
          linked++;
        }
      });
      pushHistory(x, req.user, `Linked to existing ClickUp list "${targetList.name}" (${linked} existing task${linked === 1 ? "" : "s"} now tracked here)`);
      if (x.type === "poc" && x.status === "Planned" && linked > 0) {
        x.status = "Running";
        pushHistory(x, req.user, "Status moved to Running (linked to existing work)");
      }
      return withTrackerProgress(db, x);
    });
    res.json({ ok: true, engagement: updated });
  } catch (err) {
    if (err instanceof WebhookError) return res.status(err.status).json({ error: err.message });
    console.error(err);
    res.status(500).json({ error: err.message || "Could not link the existing list" });
  }
});

// ---------------------------------------------------------------------
// Project completion and customer acceptance
//
// When a License/POC implementation finishes, Cadence builds a completion
// and handover report from the data it already holds, an internal user
// reviews it, and a private link is generated for the customer contact to
// open, read, and respond to (accept / accept with comments / request
// changes). The response is written into the same document. The customer
// needs no account: the link's secret is the only credential, so only its
// SHA-256 hash is stored, it expires, and generating a new link
// invalidates the old one. Stored in db.acceptances, server-owned like
// engagements (never part of the browser's autosave).
// ---------------------------------------------------------------------
const sha256Hex = s => crypto.createHash("sha256").update(s).digest("hex");
const escHtml = s => String(s == null ? "" : s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const ACCEPT_DECISIONS = { accepted: "Accepted", accepted_with_comments: "Accepted with comments", changes_requested: "Changes requested" };
const publicBaseUrl = req => (process.env.PUBLIC_BASE_URL || `${req.protocol}://${req.get("host")}`).replace(/\/+$/, "");

function latestAcceptance(db, engagementId) {
  return (db.acceptances || []).filter(a => a.engagementId === engagementId).sort((a, b) => b.version - a.version)[0] || null;
}
function acceptanceSummary(a) {
  return { id: a.id, version: a.version, status: a.status === "responded" ? a.response.decision : a.status, at: a.updatedAt };
}
// Never let the link's hash leave the server.
function clientAcceptance(a) {
  if (!a) return null;
  const { tokenHash, ...rest } = a;
  return { ...rest, hasLink: !!tokenHash };
}
function unresolvedExceptions(a) {
  return (a.snapshot.openItems || []).filter(i => !String((a.content.exceptions || {})[i.id] || "").trim());
}

function buildAcceptanceSnapshot(db, e) {
  const items = (db.actionItems || []).filter(i => i.engagementId === e.id);
  const done = items.filter(i => i.status === "done");
  const open = items.filter(i => i.status !== "done" && i.status !== "pending_approval");
  const sorted = arr => arr.filter(Boolean).sort();
  const starts = sorted(items.map(i => i.startDate));
  const dues = sorted(items.map(i => i.due));
  const closes = sorted(done.map(i => istDate(i.closedAt)));
  const scopeItems = (e.scopeItems || []).map(s => ({ id: s.id, text: s.text, status: s.status }));
  // Scope not fully delivered is treated like an open item: it needs a reason before sharing.
  const scopeGaps = scopeItems.filter(s => s.status !== "Delivered").map(s => ({
    id: `scope_${s.id}`, title: `Scope: ${s.text}`, owner: "", due: "", status: s.status
  }));
  return {
    scopeItems, outOfScope: e.outOfScope || "",
    customerName: engagementCustomerName(db, e), product: e.product,
    kind: e.type === "poc" ? "Proof of concept" : "Implementation",
    scope: e.scope || e.successCriteria || "",
    licensed: e.licensed == null ? null : e.licensed, used: e.used == null ? null : e.used,
    unit: e.unit || "", renewalDate: e.renewalDate || "", pocStart: e.pocStart || "", pocEnd: e.pocEnd || "",
    plannedStart: starts[0] || "", plannedEnd: dues[dues.length - 1] || "", actualEnd: closes[closes.length - 1] || "",
    deliverables: done.map(i => ({ title: i.title, owner: i.owner || "", completedOn: istDate(i.closedAt) })),
    openItems: [...scopeGaps, ...open.map(i => ({ id: i.id, title: i.title, owner: i.owner || "", due: i.due || "", status: i.clickupStatus || i.status }))],
    totals: { tasks: items.length, done: done.length },
    builtAt: new Date().toISOString()
  };
}

// The document itself — one renderer for the customer's page, the
// customer's read-only receipt, and the internal printable copy, so what
// gets signed off is exactly what's stored.
function acceptanceDocumentHtml(a, opts) {
  const s = a.snapshot, c = a.content, r = a.response;
  const row = (k, v) => v ? `<tr><th>${escHtml(k)}</th><td>${escHtml(v)}</td></tr>` : "";
  const fmt = d => d ? escHtml(d) : "&mdash;";
  const deliverables = [...s.deliverables.map(d => ({ title: d.title, owner: d.owner, on: d.completedOn })), ...(c.extraDeliverables || []).map(t => ({ title: t, owner: "", on: "" }))];
  const exceptions = (s.openItems || []).map(i => ({ title: i.title, owner: i.owner, due: i.due, reason: (c.exceptions || {})[i.id] || "" }));
  const licence = (s.licensed != null || s.used != null) ? `${s.used != null ? s.used : "?"} in use of ${s.licensed != null ? s.licensed : "?"} licensed ${s.unit || ""}`.trim() : "";
  const responseBlock = r ? `
    <div class="box ${r.decision === "changes_requested" ? "warn" : "ok"}">
      <h2>Customer response</h2>
      <p class="big">${escHtml(ACCEPT_DECISIONS[r.decision])}</p>
      <table>${row("Name", r.name)}${row("Designation", r.designation)}${row("Email", r.email)}${row("Responded", new Date(r.at).toUTCString())}</table>
      ${r.comments ? `<h3>Comments</h3><p class="pre">${escHtml(r.comments)}</p>` : ""}
      <p class="muted">Recorded from ${escHtml(r.ip || "unknown address")} on version ${a.version} of this report.</p>
    </div>` : "";
  const form = (!r && opts.mode === "customer") ? `
    <form id="f" class="box">
      <h2>Your response</h2>
      <label class="opt"><input type="radio" name="decision" value="accepted" required> Accept. The work matches what was agreed.</label>
      <label class="opt"><input type="radio" name="decision" value="accepted_with_comments"> Accept, with comments.</label>
      <label class="opt"><input type="radio" name="decision" value="changes_requested"> Request changes before acceptance.</label>
      <label>Comments <span class="muted">(required if you add comments or request changes)</span><textarea name="comments" rows="4" maxlength="4000"></textarea></label>
      <div class="grid2">
        <label>Your name<input name="name" required maxlength="120"></label>
        <label>Designation<input name="designation" required maxlength="120"></label>
      </div>
      <label>Email <span class="muted">(optional)</span><input name="email" maxlength="200"></label>
      <label class="opt"><input type="checkbox" name="auth" required> I'm authorised to respond on behalf of ${escHtml(s.customerName)}.</label>
      <p id="err" class="err"></p>
      <button type="submit">Submit response</button>
    </form>
    <script>
    document.getElementById('f').addEventListener('submit', async function(ev){
      ev.preventDefault();
      var fd = new FormData(ev.target), err = document.getElementById('err'), btn = ev.target.querySelector('button');
      var body = { decision: fd.get('decision'), comments: fd.get('comments'), name: fd.get('name'), designation: fd.get('designation'), email: fd.get('email') };
      btn.disabled = true; err.textContent = '';
      try {
        var res = await fetch(${JSON.stringify(`/public/acceptance/${opts.token}/respond`)}, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
        var out = await res.json().catch(function(){ return {}; });
        if (!res.ok) { err.textContent = out.error || 'Something went wrong. Try again.'; btn.disabled = false; return; }
        location.reload();
      } catch (e) { err.textContent = 'Could not reach the server. Try again.'; btn.disabled = false; }
    });
    </script>` : "";
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow"><title>Completion and acceptance &mdash; ${escHtml(s.product)}</title>
<style>
body{margin:0;background:#F4ECE0;color:#1E1A14;font:15px/1.6 system-ui,-apple-system,Segoe UI,sans-serif}
.wrap{max-width:820px;margin:0 auto;padding:28px 20px 60px}
.brand{font-size:12px;letter-spacing:.14em;text-transform:uppercase;color:#B4802A;font-weight:600}
h1{font-size:26px;margin:6px 0 4px}h2{font-size:17px;margin:0 0 8px}h3{font-size:14px;margin:14px 0 4px}
.sub{color:#6B6254;margin-bottom:18px}.box{background:#fff;border:1px solid #E1D6C2;border-radius:10px;padding:16px 18px;margin:14px 0}
.box.ok{border-color:#3B7A57;background:#EEF6F0}.box.warn{border-color:#B5622E;background:#FBF1EA}
table{width:100%;border-collapse:collapse;font-size:14px}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #EEE4D2;vertical-align:top}
th{font-weight:600;color:#6B6254;width:34%}.dl th{width:auto;background:#FAF5EA}
.pre{white-space:pre-wrap}.muted{color:#8A7F6D;font-size:12.5px}.big{font-size:18px;font-weight:600;margin:0 0 8px}
label{display:block;margin:10px 0;font-size:13.5px}input:not([type=radio]):not([type=checkbox]),textarea{width:100%;box-sizing:border-box;margin-top:4px;padding:8px 10px;border:1px solid #CDBFA6;border-radius:7px;font:inherit;background:#FFFDF8}
.opt{display:flex;gap:8px;align-items:flex-start;font-size:14px}.grid2{display:grid;grid-template-columns:1fr 1fr;gap:12px}
button{background:#B4802A;color:#fff;border:0;border-radius:8px;padding:10px 20px;font:inherit;font-weight:600;cursor:pointer}button:disabled{opacity:.6}
.err{color:#A32D2D;min-height:1.2em;margin:8px 0}.noprint{margin-top:10px}
@media print{body{background:#fff}.noprint{display:none}.box{break-inside:avoid}}
@media(max-width:560px){.grid2{grid-template-columns:1fr}}
</style></head><body><div class="wrap">
<div class="brand">NxgSecure</div>
<h1>Project completion and acceptance</h1>
<div class="sub">${escHtml(s.customerName)} &middot; ${escHtml(s.product)} &middot; ${escHtml(s.kind)} &middot; version ${a.version}</div>
${opts.mode === "internal" ? `<div class="noprint"><button onclick="window.print()">Print or save as PDF</button></div>` : ""}
<div class="box"><h2>Summary</h2><p class="pre">${escHtml(c.summary || "The work described below has been completed and is presented for your acceptance.")}</p></div>
${(s.scopeItems || []).length ? `<div class="box"><h2>Agreed scope (${s.scopeItems.length})</h2><table class="dl"><tr><th>Item</th><th>Outcome</th></tr>${s.scopeItems.map(i => `<tr><td>${escHtml(i.text)}</td><td>${escHtml(i.status)}</td></tr>`).join("")}</table>${s.outOfScope ? `<p class="muted">Out of scope: ${escHtml(s.outOfScope)}</p>` : ""}</div>` : ""}
<div class="box"><h2>Scope and timeline</h2><table>
${row("Agreed scope", s.scope)}${row("Scope delivered", c.scopeDelivered)}
<tr><th>Planned</th><td>${fmt(s.plannedStart)} to ${fmt(s.plannedEnd)}</td></tr>
<tr><th>Completed</th><td>${fmt(s.actualEnd)}</td></tr>
${row("Licensing", licence)}${row("Renewal date", s.renewalDate)}${row("POC period", s.pocStart || s.pocEnd ? `${s.pocStart || "?"} to ${s.pocEnd || "?"}` : "")}
</table></div>
<div class="box"><h2>Deliverables (${deliverables.length})</h2>
${deliverables.length ? `<table class="dl"><tr><th>Deliverable</th><th>Owner</th><th>Completed</th></tr>${deliverables.map(d => `<tr><td>${escHtml(d.title)}</td><td>${escHtml(d.owner)}</td><td>${fmt(d.on)}</td></tr>`).join("")}</table>` : `<p class="muted">No deliverables listed.</p>`}</div>
${exceptions.length ? `<div class="box"><h2>Open items and agreed exceptions (${exceptions.length})</h2><table class="dl"><tr><th>Item</th><th>Owner</th><th>Reason it remains open</th></tr>${exceptions.map(x => `<tr><td>${escHtml(x.title)}</td><td>${escHtml(x.owner)}</td><td>${escHtml(x.reason)}</td></tr>`).join("")}</table></div>` : ""}
<div class="box"><h2>Handover</h2><table>${row("Handover notes", c.handoverNotes)}${row("Support contacts", c.supportContacts)}${row("Prepared", new Date(a.sharedAt || a.createdAt).toUTCString())}</table></div>
${responseBlock}${form}
<p class="muted">This document is ${r ? "a record of the customer's response" : "shared privately with you"}. ${a.expiresAt && !r ? `This link expires on ${escHtml(istDate(a.expiresAt))}.` : ""}</p>
</div></body></html>`;
}

function pageMessage(title, body) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>${escHtml(title)}</title>
<style>body{margin:0;background:#F4ECE0;color:#1E1A14;font:15px/1.6 system-ui,sans-serif;display:flex;min-height:100vh;align-items:center;justify-content:center}.b{max-width:460px;background:#fff;border:1px solid #E1D6C2;border-radius:10px;padding:26px}h1{font-size:20px;margin:0 0 8px}</style></head>
<body><div class="b"><h1>${escHtml(title)}</h1><p>${escHtml(body)}</p></div></body></html>`;
}

function loadAcceptanceEngagement(req, res) {
  ensureDb();
  const db = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
  const e = (db.engagements || []).find(x => x.id === req.params.id);
  if (!e) { res.status(404).json({ error: "Not found" }); return null; }
  if (!canAccessEngagement(req.user, e)) { res.status(403).json({ error: "You don't have access to this" }); return null; }
  if (e.type !== "license" && e.type !== "poc") { res.status(400).json({ error: "Only a license or POC has a completion report" }); return null; }
  if (!e.clientId) { res.status(400).json({ error: "Create the customer first" }); return null; }
  return { db, e };
}
function loadAcceptanceById(req, res) {
  ensureDb();
  const db = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
  const a = (db.acceptances || []).find(x => x.id === req.params.id);
  if (!a) { res.status(404).json({ error: "Not found" }); return null; }
  const e = (db.engagements || []).find(x => x.id === a.engagementId);
  if (!e || !canAccessEngagement(req.user, e)) { res.status(403).json({ error: "You don't have access to this" }); return null; }
  return { db, a, e };
}

app.get("/api/engagements/:id/acceptance", (req, res) => {
  const ctx = loadAcceptanceEngagement(req, res);
  if (!ctx) return;
  const all = (ctx.db.acceptances || []).filter(a => a.engagementId === ctx.e.id).sort((a, b) => b.version - a.version);
  const latest = all[0] || null;
  res.json({ ok: true, acceptance: clientAcceptance(latest), unresolved: latest && latest.status === "draft" ? unresolvedExceptions(latest).length : 0,
    versions: all.map(a => ({ id: a.id, version: a.version, status: a.status === "responded" ? a.response.decision : a.status, at: a.updatedAt })) });
});

// Builds (or refreshes) the draft. After a "changes requested" response it
// starts the next version, carrying the previous wording forward. Once
// accepted, that's final.
app.post("/api/engagements/:id/acceptance/prepare", async (req, res) => {
  try {
    const ctx = loadAcceptanceEngagement(req, res);
    if (!ctx) return;
    const latest = latestAcceptance(ctx.db, ctx.e.id);
    if (latest && latest.status === "responded" && latest.response.decision !== "changes_requested") return res.status(400).json({ error: "The customer has already accepted this" });
    if (latest && latest.status === "shared") return res.status(400).json({ error: "Withdraw the shared link first if you need to change the report" });
    const saved = await withDb(db => {
      if (!Array.isArray(db.acceptances)) db.acceptances = [];
      const e = db.engagements.find(x => x.id === ctx.e.id);
      const snapshot = buildAcceptanceSnapshot(db, e);
      const now = new Date().toISOString();
      let a = latest && latest.status === "draft" ? db.acceptances.find(x => x.id === latest.id) : null;
      if (a) {
        a.snapshot = snapshot; a.updatedAt = now;
        const ids = new Set(snapshot.openItems.map(i => i.id));
        Object.keys(a.content.exceptions || {}).forEach(k => { if (!ids.has(k)) delete a.content.exceptions[k]; });
      } else {
        a = {
          id: uid("ac"), engagementId: e.id, clientId: e.clientId, version: (latest ? latest.version : 0) + 1, status: "draft", snapshot,
          content: latest ? JSON.parse(JSON.stringify(latest.content)) : { summary: "", scopeDelivered: "", handoverNotes: "", supportContacts: "", extraDeliverables: [], exceptions: {}, customerContactName: "", customerContactEmail: "" },
          response: null, createdAt: now, createdBy: req.user.email, updatedAt: now
        };
        db.acceptances.push(a);
        pushHistory(e, req.user, `Completion report v${a.version} drafted`);
      }
      e.acceptance = acceptanceSummary(a);
      return { acceptance: clientAcceptance(a), unresolved: unresolvedExceptions(a).length, engagement: withTrackerProgress(db, e) };
    });
    res.json({ ok: true, ...saved });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: err.message || "Could not prepare the report" });
  }
});

app.patch("/api/acceptances/:id", async (req, res) => {
  try {
    const ctx = loadAcceptanceById(req, res);
    if (!ctx) return;
    if (ctx.a.status !== "draft") return res.status(400).json({ error: "Only a draft can be edited. Withdraw the link first." });
    const b = req.body || {};
    const cap = (v, n) => String(v == null ? "" : v).trim().slice(0, n);
    const saved = await withDb(db => {
      const a = db.acceptances.find(x => x.id === req.params.id);
      const c = a.content;
      if (b.summary !== undefined) c.summary = cap(b.summary, 3000);
      if (b.scopeDelivered !== undefined) c.scopeDelivered = cap(b.scopeDelivered, 3000);
      if (b.handoverNotes !== undefined) c.handoverNotes = cap(b.handoverNotes, 3000);
      if (b.supportContacts !== undefined) c.supportContacts = cap(b.supportContacts, 1000);
      if (b.customerContactName !== undefined) c.customerContactName = cap(b.customerContactName, 120);
      if (b.customerContactEmail !== undefined) c.customerContactEmail = cap(b.customerContactEmail, 200);
      if (b.extraDeliverables !== undefined) {
        c.extraDeliverables = (Array.isArray(b.extraDeliverables) ? b.extraDeliverables : String(b.extraDeliverables).split(/\r?\n/)).map(x => cap(x, 200)).filter(Boolean).slice(0, 30);
      }
      if (b.exceptions && typeof b.exceptions === "object") {
        const ids = new Set(a.snapshot.openItems.map(i => i.id));
        Object.keys(b.exceptions).forEach(k => { if (ids.has(k)) c.exceptions[k] = cap(b.exceptions[k], 500); });
      }
      a.updatedAt = new Date().toISOString();
      return { acceptance: clientAcceptance(a), unresolved: unresolvedExceptions(a).length };
    });
    res.json({ ok: true, ...saved });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: err.message || "Could not save" });
  }
});

// Generates the private link. Calling it again replaces the link (the old
// one stops working) — the only way to see a link again, since only its
// hash is kept.
app.post("/api/acceptances/:id/share", async (req, res) => {
  try {
    const ctx = loadAcceptanceById(req, res);
    if (!ctx) return;
    if (ctx.a.status === "responded") return res.status(400).json({ error: "The customer has already responded to this version" });
    const missing = unresolvedExceptions(ctx.a).length;
    if (missing) return res.status(400).json({ error: `${missing} open item${missing === 1 ? " needs" : "s need"} a reason before this can be shared (or finish those tasks first)` });
    const days = Math.min(60, Math.max(1, Number(req.body && req.body.validDays) || 14));
    const token = crypto.randomBytes(32).toString("base64url");
    const saved = await withDb(db => {
      const a = db.acceptances.find(x => x.id === req.params.id);
      const e = db.engagements.find(x => x.id === a.engagementId);
      const now = new Date();
      a.tokenHash = sha256Hex(token);
      a.status = "shared"; a.sharedAt = now.toISOString(); a.sharedBy = req.user.email;
      a.expiresAt = new Date(now.getTime() + days * 86400000).toISOString(); a.updatedAt = now.toISOString();
      e.acceptance = acceptanceSummary(a);
      pushHistory(e, req.user, `Completion report v${a.version} shared with the customer (link valid ${days} days)`);
      return { acceptance: clientAcceptance(a), engagement: withTrackerProgress(db, e) };
    });
    res.json({ ok: true, url: `${publicBaseUrl(req)}/accept/${token}`, ...saved });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: err.message || "Could not create the link" });
  }
});

app.post("/api/acceptances/:id/withdraw", async (req, res) => {
  try {
    const ctx = loadAcceptanceById(req, res);
    if (!ctx) return;
    if (ctx.a.status !== "shared") return res.status(400).json({ error: "This isn't shared" });
    const saved = await withDb(db => {
      const a = db.acceptances.find(x => x.id === req.params.id);
      const e = db.engagements.find(x => x.id === a.engagementId);
      delete a.tokenHash; a.status = "draft"; a.updatedAt = new Date().toISOString();
      e.acceptance = acceptanceSummary(a);
      pushHistory(e, req.user, `Completion report v${a.version} link withdrawn`);
      return { acceptance: clientAcceptance(a), engagement: withTrackerProgress(db, e) };
    });
    res.json({ ok: true, ...saved });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: err.message || "Could not withdraw" });
  }
});

app.get("/api/acceptances/:id/document", (req, res) => {
  const ctx = loadAcceptanceById(req, res);
  if (!ctx) return;
  res.set("Cache-Control", "no-store").type("html").send(acceptanceDocumentHtml(ctx.a, { mode: "internal" }));
});

// ---- Public (no login): the customer's page and response -------------
const publicHits = new Map();
function publicRateLimited(req) {
  const now = Date.now();
  const recent = (publicHits.get(req.ip) || []).filter(t => now - t < 60000);
  recent.push(now);
  publicHits.set(req.ip, recent);
  if (publicHits.size > 5000) for (const [k, v] of publicHits) if (!v.some(t => now - t < 60000)) publicHits.delete(k);
  return recent.length > 40;
}
function acceptanceByToken(token) {
  if (!token || token.length > 100) return null;
  ensureDb();
  const db = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
  const h = sha256Hex(token);
  return (db.acceptances || []).find(a => a.tokenHash === h) || null;
}
function publicHeaders(res) {
  res.set({
    "Cache-Control": "no-store", "X-Robots-Tag": "noindex, nofollow", "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; form-action 'none'; base-uri 'none'"
  });
}

app.get("/accept/:token", (req, res) => {
  publicHeaders(res);
  if (publicRateLimited(req)) return res.status(429).type("html").send(pageMessage("Too many requests", "Please wait a minute and try again."));
  const a = acceptanceByToken(req.params.token);
  if (!a) return res.status(404).type("html").send(pageMessage("This link isn't valid", "It may have been replaced by a newer one. Ask your NxgSecure contact for the current link."));
  if (a.status !== "responded" && a.expiresAt && Date.parse(a.expiresAt) < Date.now()) {
    return res.status(410).type("html").send(pageMessage("This link has expired", "Ask your NxgSecure contact to send a new one."));
  }
  res.type("html").send(acceptanceDocumentHtml(a, { mode: "customer", token: req.params.token }));
});

app.post("/public/acceptance/:token/respond", async (req, res) => {
  try {
    publicHeaders(res);
    if (publicRateLimited(req)) return res.status(429).json({ error: "Too many attempts. Wait a minute and try again." });
    const found = acceptanceByToken(req.params.token);
    if (!found) return res.status(404).json({ error: "This link isn't valid" });
    if (found.status === "responded") return res.status(409).json({ error: "A response has already been recorded" });
    if (found.expiresAt && Date.parse(found.expiresAt) < Date.now()) return res.status(410).json({ error: "This link has expired" });
    const b = req.body || {};
    const cap = (v, n) => String(v == null ? "" : v).trim().slice(0, n);
    const decision = cap(b.decision, 40);
    if (!ACCEPT_DECISIONS[decision]) return res.status(400).json({ error: "Choose how you'd like to respond" });
    const name = cap(b.name, 120), designation = cap(b.designation, 120), comments = cap(b.comments, 4000), email = cap(b.email, 200);
    if (!name || !designation) return res.status(400).json({ error: "Enter your name and designation" });
    if (decision !== "accepted" && !comments) return res.status(400).json({ error: "Add your comments" });
    const at = new Date().toISOString();
    let auditCtx = {};
    await withDb(db => {
      const a = db.acceptances.find(x => x.id === found.id);
      if (a.status === "responded") throw new WebhookError(409, "A response has already been recorded");
      const eng = db.engagements.find(x => x.id === a.engagementId);
      const cl = eng && (db.clients || []).find(x => x.id === eng.clientId);
      auditCtx = { clientId: eng && eng.clientId, clientName: cl && cl.name, label: `${eng ? eng.product : "Engagement"} — completion report v${a.version}` };
      a.status = "responded"; a.updatedAt = at;
      a.response = { decision, name, designation, email, comments, at, ip: req.ip || "", userAgent: cap(req.get("user-agent"), 200) };
      const e = db.engagements.find(x => x.id === a.engagementId);
      e.acceptance = acceptanceSummary(a);
      if (decision !== "changes_requested") {
        e.acceptedAt = at;
        if (e.type === "poc") e.status = "Completed";
        if (e.type === "license" && e.status === "Onboarding") e.status = "Active";
      }
      pushHistory(e, { email: `${name} (customer)` }, `${ACCEPT_DECISIONS[decision]} — completion report v${a.version}`);
    });
    console.log(`[acceptance] ${found.id} v${found.version}: ${decision} by ${name}`);
    audit(req, "acceptance.customer_response", {
      actor: `${name} (customer)`, actorRole: "customer", type: "acceptance", targetId: found.id, ...auditCtx,
      detail: { decision, designation, email: email || undefined, commented: !!comments }
    });
    res.json({ ok: true });
  } catch (err) {
    if (err instanceof WebhookError) return res.status(err.status).json({ error: err.message });
    console.error(err);
    res.status(500).json({ error: "Could not record your response" });
  }
});

restoreFromBackupIfCorrupt();
bootstrapAuth();

// Listens on this machine only unless HOST says otherwise. The README has
// always said Cadence is meant for localhost; without a host argument Node
// binds every network interface, so anyone on the office network could reach
// the login page. To let colleagues in on purpose, set HOST=0.0.0.0 (and put
// HTTPS in front of it first).
const HOST = process.env.HOST || "0.0.0.0:3000";

app.listen(PORT, HOST, () => {
  console.log(`Cadence is running at http://localhost:${PORT}`);
  if (HOST === "0.0.0.0:3000" || HOST === "localhost" || HOST === "::1") {
    console.log(`[network] reachable from this machine only (HOST=${HOST})`);
  } else {
    console.warn(`[network] listening on ${HOST} — reachable from other devices. Make sure this is intended and sits behind HTTPS.`);
  }
  console.log(`Data is stored at ${DB_FILE}`);

  audit(null, "system.start", { detail: { host: HOST, port: Number(PORT) } });
  backupIfDue();
  setInterval(backupIfDue, 60 * 60 * 1000);
  withDb(() => {}).then(
    () => console.log("[tasks] task IDs and due-date baselines are up to date"),
    e => console.error("[tasks] task ID backfill failed:", e.message)
  );

  const minutes = Number.isFinite(AUTO_SYNC_MINUTES) ? AUTO_SYNC_MINUTES : 30;
  if (minutes > 0) {
    console.log(`[auto-sync] running every ${minutes} minute(s) — set AUTO_SYNC_MINUTES=0 to disable`);
    runAutoSyncCycle().catch(e => console.error("[auto-sync] initial run failed:", e.message));
    setInterval(() => {
      runAutoSyncCycle().catch(e => console.error("[auto-sync] cycle failed:", e.message));
    }, minutes * 60 * 1000);
  } else {
    console.log("[auto-sync] disabled (AUTO_SYNC_MINUTES=0)");
  }

  console.log("[auto-join] checking every minute for externally-linked meetings due to start");
  setInterval(() => {
    runAutoJoinCheck().catch(e => console.error("[auto-join] check failed:", e.message));
  }, 60 * 1000);
});
