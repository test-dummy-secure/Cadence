# Cadence — NxgSecure customer success portal

Runs the monthly security posture reviews for each customer: meetings and
transcripts, action items and due dates, an approve queue ("Finalize Tasks")
for tasks suggested from meetings, Zoho Desk, email and the Compliance
calendar, project trackers, tools and renewals, risks, an audit trail, and
role-based access (super admin, admin, account manager, team member).

**Putting it on a server (AWS): see [DEPLOY_AWS.md](DEPLOY_AWS.md).** The
`deploy/` folder holds the install script, web-server config, service file,
backup and update scripts it describes. This README is the developer
reference for running it locally and for the integrations.

## Requirements
- Node.js 18 or later (check with `node -v`)

## Run it

```bash
cd cadence-portal
npm install
node server.js
```

Then open **http://localhost:3000** in your browser.

Stop the server anytime with `Ctrl+C` in that terminal.

## Where your data lives

Everything you enter is saved to a plain JSON file at:

```
cadence-portal/data/db.json
```

- It's created automatically the first time you run the server, seeded
  with a few example clients so you can see the layout.
- Delete `data/db.json` and restart the server to reset back to that
  seed data.
- Back it up like any other file — copy it, put it in a private git
  repo, whatever suits you. There's no external database involved.

## What's real vs. simulated right now

- Meetings, manual tasks, due dates, done/overdue tracking, and the
  approve/reject workflow are fully functional and persist locally.
- The "Log an AI-suggested item" form on the Approvals tab is a manual
  stand-in for the two webhook endpoints below. Those are real and wired
  into the same `pending_approval` queue this UI reads from — the form
  just stays around as a manual way to add an item without an external
  tool.

## Webhook endpoints

Both endpoints push new `pending_approval` action items straight into
`data/db.json`, no server restart needed. They accept a loose set of
field names since the real nxg360 and notetaker payload shapes aren't
finalized yet — adjust `normalizeExternalItem()` in `server.js` once you
have real payloads to work from.

**`POST /api/webhook/nxg360`** — for posture-tool findings.

```json
{
  "clientId": "c2",
  "findings": [
    { "title": "2 stale JumpCloud admin accounts", "tool": "JumpCloud", "due": "2026-09-15" }
  ]
}
```

A single finding's fields can also be sent at the top level instead of
wrapping in `findings`. `clientId` must match an existing client's id
(visible in `data/db.json` or the sidebar).

**`POST /api/webhook/notetaker`** — generic manual/testing endpoint for
notetaker-detected action items.

```json
{
  "clientId": "c2",
  "meetingTitle": "September Posture Review",
  "meetingDate": "2026-09-03",
  "items": [
    { "title": "Rotate the Zscaler API key before renewal", "owner": "Network Team" }
  ]
}
```

If a meeting with that client + date + title already exists, items
attach to it; otherwise a new meeting is created automatically.

**`POST /api/webhook/fathom`** — the real integration, for
[Fathom](https://fathom.ai)'s "new meeting content ready" webhook.
Register the webhook in Fathom's settings with `include_action_items:
true`; Cadence expects Fathom's actual payload shape (`action_items`,
`calendar_invitees`, `scheduled_start_time`, ...), not the generic one
above. Unlike the other two endpoints, `clientId` isn't part of the
payload — Cadence figures out the tenant itself by looking at
`calendar_invitees`, finding the attendee domain that isn't
`INTERNAL_DOMAIN` (defaults to `nxgsecure.com`, override via env var),
and matching it against each tenant's `domain` field (set when adding a
tenant, or edit `data/db.json` directly for existing ones). If a meeting
has zero or more than one external domain, or no tenant's `domain`
matches, the webhook is rejected with a clear error rather than guessing.
Meetings with no action items return `200 { ok: true, skipped: ... }`
rather than an error — plenty of calls won't have any.

**Auth**: all three endpoints check a shared-secret bearer token —
`Authorization: Bearer <secret>` — against `NXG360_WEBHOOK_SECRET`,
`NOTETAKER_WEBHOOK_SECRET`, and `FATHOM_WEBHOOK_SECRET` respectively. If
a secret env var isn't set, that endpoint accepts requests
unauthenticated (fine for local dev) and logs a warning on every call.
**Set all three secrets before this server is reachable from anywhere
but your own machine.**

## Sync endpoints (poll instead of webhook)

Cadence is local-only with no login, so nothing on the internet can push
a webhook to it yet. Two endpoints work around that by having Cadence
pull instead — same integrations, just outbound calls instead of
inbound ones, so they work from `localhost` today:

**`POST /api/fathom/sync-meetings`** — the "Sync from Fathom" button on
the Overview page. Asks Fathom's API for meetings created since the last
sync (`fathomLastSyncedAt`, tracked automatically), resolves each one to
a tenant the same way the webhook does, and creates pending-approval
items. Meetings that can't be resolved (no/multiple external domains, or
no tenant's `domain` matches) are reported back as skipped rather than
failing the whole sync. Needs `FATHOM_API_KEY`.

**`POST /api/fireflies/sync-meetings`** — the "Sync from Fireflies"
button, same shape and reasoning as the Fathom one (`firefliesLastSyncedAt`
cursor, same tenant-resolution-by-domain logic, same skip reporting).
Fireflies' API is GraphQL rather than REST, and its `summary.action_items`
comes back as a single formatted string rather than a structured list.
`parseFirefliesActionItemsText()` in server.js parses it — verified
against real transcripts pulled from the account (including Hindi-language
meetings): a bold name alone on its own line owns every following line
until the next bold name or a blank line, and each item line ends with a
`(MM:SS)` timestamp that gets stripped. Needs `FIREFLIES_API_KEY`
(Integrations → search "Fireflies API" → Get API Key — admin/owner-only on
the workspace; available on the Free plan).

**`POST /api/clickup/sync-tenants`** — the "Sync from ClickUp" button.
Asks ClickUp for every List directly under `CLICKUP_SPACE_ID` and creates
a new tenant for any List not already linked (matched by
`clickupListId`) — existing tenants are never touched. Needs
`CLICKUP_API_TOKEN` and `CLICKUP_SPACE_ID`.

## ClickUp task creation (on approval)

Approving a pending item (`POST /api/action-items/:id/approve`) creates
a task in that tenant's ClickUp List, if one is linked via
`clickupListId`. The due date carries over directly; the assignee is set
only when the item's `owner` text matches exactly one real workspace
member (by username or email) — ambiguous or unmatched owners create the
task unassigned rather than guessing. If ClickUp isn't configured, or
the call fails for any reason, the approval still succeeds locally and
the failure comes back in the response (`clickupError`) rather than
blocking the user. Needs `CLICKUP_API_TOKEN` and `CLICKUP_TEAM_ID` (for
assignee lookups).

## Microsoft 365 scheduling

**`POST /api/meetings/:id/schedule-teams`** — the "Schedule via Teams"
button on the Meeting Timeline tab. Takes a meeting already logged in
Cadence and creates a real Outlook calendar event with an auto-generated
Teams meeting link, via Microsoft Graph's client-credentials flow
(Application permissions, no signed-in user — see the setup guide's
Azure AD app registration). The event is created on `ORGANIZER_EMAIL`'s
own calendar; there's no shared mailbox since Cadence is single-operator.

Date comes from the meeting's own `date` field; time and attendee emails
are asked for at scheduling time. Both are treated as literal wall-clock
values paired with an explicit `India Standard Time` zone sent to
Graph — deliberately never converted through UTC on Cadence's side, so
the server's own timezone can't silently shift the meeting time. Needs
`AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`, and
`ORGANIZER_EMAIL`.

**Known limitation**: the browser UI still autosaves by sending its
*entire* in-memory state back to `POST /api/data` on every change. If a
webhook adds an item while a browser tab has been open for a while, and
that tab then saves, the tab's stale snapshot will overwrite the file —
silently dropping the webhook-added item. Low risk for one operator
today, but worth fixing (e.g. moving the UI to per-resource save calls)
before this is relied on for real approval workflows.

## Running it for a team

Cadence has its own sign-in (hashed passwords, lockout after repeated
failures, per-person accounts and roles) and keeps a tamper-evident audit
log, but it has **no multi-factor sign-in yet**. Run it behind HTTPS and
limit who can reach it (office / VPN addresses) — `DEPLOY_AWS.md` sets that
up. It is a single process with a file-based data store: run exactly **one**
copy at a time, because the background jobs (syncs, meeting auto-join,
reminders, mail scan) live inside that process.

Settings that matter on a server: `NODE_ENV=production` (webhooks with no
secret are refused), `HOST` (defaults to `127.0.0.1`), `TRUST_PROXY`
(defaults to `loopback`, for a proxy on the same machine), `PUBLIC_BASE_URL`,
`BACKUP_DIR`. `GET /healthz` answers `{"ok":true}` for uptime checks.
