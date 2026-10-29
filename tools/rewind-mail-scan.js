// Moves the Microsoft 365 mail scan's "scanned up to" marker back in time so
// the next sync re-reads mail received since then. Emails that already became
// tasks or inbound items (or were already judged "not actionable") are skipped
// by their message id, so nothing is created twice — it only picks up mail
// that was missed.
//
//   1. Stop Cadence (Ctrl+C in its window)
//   2. node tools/rewind-mail-scan.js 2026-10-19T05:40:00Z
//   3. Start Cadence again (node server.js)
//
// Refuses to run while Cadence is listening, because the server rewrites
// data/db.json constantly and would overwrite or race this edit.
const fs = require("fs");
const net = require("net");
const path = require("path");
require("dotenv").config({ path: path.join(__dirname, "..", ".env") });

const DB_FILE = path.join(__dirname, "..", "data", "db.json");
const PORT = Number(process.env.PORT) || 3000;
const arg = process.argv[2];

function fail(msg) { console.error("\n" + msg + "\n"); process.exit(1); }

if (!arg) fail("Usage: node tools/rewind-mail-scan.js <date-time>   e.g. 2026-10-19T05:40:00Z");
const target = Date.parse(arg);
if (Number.isNaN(target)) fail(`"${arg}" isn't a valid date-time. Use a form like 2026-10-19T05:40:00Z`);
if (target > Date.now()) fail("That time is in the future.");
if (Date.now() - target > 30 * 86400000) fail("That is more than 30 days back. Mail is only re-read up to 50 messages per mailbox, so going further won't help.");

// Is Cadence still up?
const probe = net.createConnection({ port: PORT, host: "127.0.0.1" });
probe.setTimeout(1500);
probe.on("connect", () => { probe.destroy(); fail(`Cadence is still running on port ${PORT}. Stop it first (Ctrl+C in its window), then run this again.`); });
probe.on("timeout", () => { probe.destroy(); apply(); });
probe.on("error", () => apply()); // nothing listening: safe to go on

function apply() {
  let raw, db;
  try { raw = fs.readFileSync(DB_FILE, "utf8"); db = JSON.parse(raw); }
  catch (e) { fail(`Could not read ${DB_FILE}: ${e.message}`); }

  const before = db.mailScanLastRunAt || null;
  const newMarker = new Date(target).toISOString();
  if (before && Date.parse(before) <= target) fail(`The scan marker is already at ${before}, which is not later than ${newMarker}. Nothing to rewind.`);

  const stamp = new Date().toISOString().replace(/[-:]/g, "").replace("T", "-").slice(0, 15);
  const backup = DB_FILE + ".pre-rewind-" + stamp;
  fs.writeFileSync(backup, raw);

  db.mailScanLastRunAt = newMarker;
  const tmp = DB_FILE + ".tmp";
  const fd = fs.openSync(tmp, "w");
  try { fs.writeSync(fd, JSON.stringify(db, null, 2)); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  fs.renameSync(tmp, DB_FILE);

  console.log(`\nMail scan marker moved back.\n  was: ${before}\n  now: ${newMarker}\n  backup of the data file: ${path.basename(backup)}\n\nStart Cadence now (node server.js). The first sync re-reads mail from ${newMarker}.\n`);
}
