# Cadence portal on AWS: deployment guide

This guide takes the Cadence (NxgSecure customer success) portal from a laptop to a server on AWS that your
team reaches over HTTPS. Everything in the `deploy/` folder of the bundle is referred to by name below.

**The shape of it:** one small Linux server (EC2) runs one Node.js process. A second small disk holds the data.
A web server (Caddy) in front of it handles HTTPS and decides who may connect. Backups go to snapshots and an
S3 bucket. Only your office and VPN networks can open the portal itself; customers can open their own
completion-report links.

```
 staff (office / VPN) ──┐
                        ├── 443 ──▶ Caddy ──▶ 127.0.0.1:3000 ──▶ Cadence (Node, systemd)
 customer report link ──┘  (80: certificate + redirect only)            │
                                                                        ▼
                                          /srv/cadence/data  (separate disk: db.json, audit.jsonl, archives)
                                                    │  daily snapshot            │  nightly copy
                                                    ▼                            ▼
                                              EBS snapshots                  S3 bucket
```

**Time:** about half a day to build and install, then a 30 minute cutover. **Cost:** roughly US$25–35 a
month (section 8.7).

---

## 1. Every dependency, in one place

### 1.1 On the server

| What | Version | Notes |
|---|---|---|
| Ubuntu Server LTS | 24.04 | Written and checked against this. |
| Node.js | 18 or newer; **24 LTS recommended** (it was developed and tested on 24) | Installed from the NodeSource apt repository by `install.sh`. |
| npm packages | `express` 4.x and `dotenv` 17.x, pinned by `package-lock.json` | Installed with `npm ci --omit=dev`. No build step, no native modules, no compiler. |
| Caddy | 2.x | Web server that gets and renews the HTTPS certificate automatically. Installed from Caddy's apt repository. |
| AWS CLI | v2 | Only for the nightly S3 copy: `sudo snap install aws-cli --classic`. |
| `unattended-upgrades` | any | Automatic security patches. Installed by the script. |

**Not needed:** a database server, Redis, Docker, Python, Java, a build tool. Cadence stores its data in plain
files (`data/db.json` and friends) and does all its own scheduling inside the one process.

### 1.2 Outbound internet (the server calling out, HTTPS 443)

| Address | Used for | Needed when |
|---|---|---|
| `api.clickup.com` | Task sync, task creation, comments | Always (the core of the portal) |
| `api.fireflies.ai` | Meeting transcripts, sending the notetaker | If `FIREFLIES_API_KEY` is set |
| `api.fathom.ai` | Older notetaker integration | Only if `FATHOM_API_KEY` is set |
| `graph.microsoft.com`, `login.microsoftonline.com` | Teams scheduling, mailbox scan | If the Azure settings are set |
| `desk.zoho.<dc>`, `accounts.zoho.<dc>` (`<dc>` = `in`, `com`, `eu`…) | Support tickets | If the Zoho settings are set |
| `api.groq.com` | AI: action-item checks, minutes, agenda | If `GROQ_API_KEY` is set |
| the Compliance portal's host | Compliance calendar | Once its API is connected |
| Let's Encrypt / ZeroSSL | HTTPS certificate (Caddy) | Always |
| `deb.nodesource.com`, `dl.cloudsmith.io`, `registry.npmjs.org`, Ubuntu mirrors | Installing and updating | During install and updates |

The default AWS security group allows all outbound traffic, which covers all of this. If you ever restrict
outbound, allow the list above.

### 1.3 Inbound

Only **TCP 443** (the portal) and **TCP 80** (Caddy's certificate check and a redirect to https). **Nothing
else**, including port 3000 (the portal listens on `127.0.0.1` only) and SSH (use AWS Session Manager instead).

### 1.4 In your users' browsers

The page loads two font files from Google Fonts. If a workplace blocks that, the portal still works and just
shows a default font.

### 1.5 AWS services used

EC2 (one instance) · EBS (root disk + data disk, encrypted) · Elastic IP · VPC security group · IAM role ·
S3 (backup bucket) · Data Lifecycle Manager (daily snapshots) · Systems Manager Session Manager (shell access) ·
Route 53 or your existing DNS (one `A` record) · CloudWatch (optional alarms).

### 1.6 Accounts and keys you must have to hand

| Item | Where from | Check before go-live |
|---|---|---|
| ClickUp API token, Space ID, Team ID | ClickUp settings | Token still valid |
| Fireflies API key | Fireflies → Developer settings | Still valid |
| Azure app registration (tenant ID, client ID, client secret) and `ORGANIZER_EMAIL` | Azure portal | **Client secret expiry date** (an expired one silently stops Teams scheduling and mail scanning) and that `Mail.Read` (application) consent is still granted |
| Zoho: client ID/secret, refresh token, org ID, data-centre suffix | Zoho API console | Refresh token still works |
| Groq API key | console.groq.com | Still valid; free tier has rate limits |
| Fathom API key | Fathom | Only if still used |
| Compliance portal URL and token | Compliance portal admin | Later; the calendar can import CSV meanwhile |
| A domain you control (e.g. `cadence.nxgsecure.com`) and someone who can add a DNS record | your DNS | — |

### 1.7 Deliberately left out of the bundle

`node_modules/` (rebuilt on the server), `data/` (your live data, moved separately in section 6), `.env` and
`.env.txt` (secrets, rebuilt on the server), `windows-ca-bundle.pem` and `setup-lan.ps1` (only for the office
Zscaler proxy and Windows laptops), `.git`, `.claude/`. Without the `.pem` file the code skips its
"relaunch with the corporate certificate" step, which is what you want on AWS.

### 1.8 Rules the design imposes

- **Exactly one running copy.** Background jobs (auto-sync, meeting auto-join, reminders, mail scan) run inside
  the process. Two copies would join meetings twice, send reminders twice and import mail twice. That includes
  your laptop once production is live.
- One process, one set of data files: no load balancer, no auto-scaling group, no second instance.

---

## 2. Decisions to make first

| Decision | Recommendation |
|---|---|
| Region | **Asia Pacific (Mumbai) `ap-south-1`**: nearest to your team and keeps customer data in India. |
| Address | One hostname, e.g. `cadence.nxgsecure.com`, with an `A` record you can create. |
| Who can reach the portal | **Office and VPN networks only** (`STAFF_IPS`). The portal has passwords and a lockout but **no MFA**. If staff work from changing home IPs, put them behind a VPN with a fixed address first. |
| Customer completion-report links | Open to anyone who has the link (default). They are the only public pages besides `/healthz`. |
| Webhooks | Closed by default. Cadence pulls from ClickUp, Fireflies, Zoho and Microsoft instead. Open one only if a sender outside your network must push (see the end of `Caddyfile.template`). |
| Test data | Delete test tenants, test meetings and leftover ClickUp test tasks **before** the final copy, or they go live. |
| First users | Who are the admins and account managers? Each person gets their own login. No shared logins. |
| Cutover time | A weekday evening or weekend. About 30 minutes of downtime. |

---

## 3. Build the AWS pieces

All in the **Mumbai** region. Names below are suggestions.

### 3.1 S3 bucket for backups

1. S3 → Create bucket → `nxgsecure-cadence-backups` (any unique name), region Mumbai.
2. Leave **Block all public access** ON. Turn **Bucket Versioning** ON. Default encryption: SSE-S3.
3. Management → Lifecycle rule: expire *non-current* versions after 90 days; expire objects under `cadence/backups/`
   after 400 days. (The server can only add objects, never delete them, so this is what keeps the bucket tidy.)

### 3.2 IAM role for the server

1. IAM → Policies → Create policy → JSON → paste `deploy/iam-backup-policy.json`, replacing both
   `YOUR-BACKUP-BUCKET` with your bucket name. Name it `cadence-backup-write`.
2. IAM → Roles → Create role → trusted entity **EC2** → attach `cadence-backup-write` **and**
   `AmazonSSMManagedInstanceCore` (this is what lets you open a shell without SSH). Name it `cadence-ec2-role`.

### 3.3 Security group `cadence-sg`

| Direction | Port | Source | Why |
|---|---|---|---|
| Inbound | 80 | `0.0.0.0/0` | Certificate issue and renewal, plus a redirect. Nothing else is served on it. |
| Inbound | 443 | `0.0.0.0/0` | Caddy itself limits the portal to `STAFF_IPS` and leaves only customer links and `/healthz` open. |
| Inbound | 22 | *(none)* | Use Session Manager. If you must use SSH, allow it from one fixed IP only. |
| Outbound | all | `0.0.0.0/0` | Default; the portal calls the services in 1.2. |

Stricter option: if **no customer** will ever open a completion-report link, restrict **443** to your office/VPN
addresses here too (keep 80 open for the certificate).

### 3.4 Launch the server

EC2 → Launch instance:

- **AMI:** Ubuntu Server 24.04 LTS (64-bit x86).
- **Type:** `t3.small` (2 vCPU, 2 GiB).
- **Key pair:** none if you use Session Manager; otherwise create one.
- **Network:** default VPC and a public subnet; select `cadence-sg`; auto-assign public IP on.
- **Storage:** root **20 GiB gp3**; add a second volume **20 GiB gp3** for the data. Tick **Encrypted** on both.
  In the volume tags add `Backup = cadence` (used in 3.7).
- **Advanced → IAM instance profile:** `cadence-ec2-role`. **Metadata version: V2 only.**
- Name it `cadence-prod`.

### 3.5 Fixed address

EC2 → Elastic IPs → Allocate → Associate with `cadence-prod`. This is the address in your DNS and the one other
services see when the portal calls them.

### 3.6 DNS

Create an `A` record: `cadence.nxgsecure.com` → the Elastic IP. **Wait until it resolves** (`nslookup cadence.nxgsecure.com`)
before running the installer, because Caddy asks for the certificate as soon as it starts.

### 3.7 Daily snapshots of the data disk

EC2 → Lifecycle Manager → Create lifecycle policy → *EBS snapshot policy*. Target resource tag `Backup = cadence`,
daily at 21:30 UTC (03:00 IST), retain 14 snapshots.

### 3.8 Open a shell and mount the data disk

EC2 → select the instance → Connect → **Session Manager**. Then:

```bash
sudo -i
lsblk -f                      # find the empty 20 GB disk with no filesystem, usually nvme1n1
mkfs.ext4 -L cadence-data /dev/nvme1n1          # ONLY on the new, empty data disk. Check the name twice.
mkdir -p /srv/cadence/data
echo 'LABEL=cadence-data /srv/cadence/data ext4 defaults,nofail 0 2' >> /etc/fstab
mount -a && df -h /srv/cadence/data             # should show about 20 GB mounted
```

---

## 4. Put the portal on the server

### 4.1 Get the bundle onto the server

*With Session Manager only (no SSH key):* upload `cadence-portal-<date>.tar.gz` to your bucket under
`cadence/releases/` using the S3 console, then on the server:

```bash
sudo snap install aws-cli --classic
aws s3 cp s3://nxgsecure-cadence-backups/cadence/releases/cadence-portal-<date>.tar.gz /tmp/
```

*With an SSH key:* `scp cadence-portal-<date>.tar.gz ubuntu@<elastic-ip>:/tmp/`.

Check it arrived intact against `SHA256SUMS`: `cd /tmp && sha256sum -c SHA256SUMS` (copy that file too).

### 4.2 Install

```bash
cd /tmp && tar -xzf cadence-portal-<date>.tar.gz && cd cadence-portal
sudo DOMAIN=cadence.nxgsecure.com \
     STAFF_IPS="203.0.113.10/32 198.51.100.0/24" \
     S3_BUCKET=nxgsecure-cadence-backups \
     bash deploy/install.sh
```

`STAFF_IPS` is the list of office and VPN addresses (or ranges) allowed to open the portal. `S3_BUCKET` is
optional and switches on the nightly copy. The script is safe to run again; it never overwrites `.env` or data.

What it does: installs Node 24 and Caddy; creates a `cadence` service user; copies the code to
`/srv/cadence/app` (owned by root, read-only to the service); runs `npm ci --omit=dev`; links
`/srv/cadence/app/data` to the data disk; creates `.env` from `deploy/env.production.template` with random webhook
secrets; installs the systemd service, the Caddy configuration, log rotation and (with `S3_BUCKET`) the backup
timer. It **enables but does not start** the portal, because the portal needs its settings and data first.

---

## 5. Settings (`/srv/cadence/app/.env`)

Edit with `sudoedit /srv/cadence/app/.env`. The file is owned by `cadence`, mode 600. **Never email it or paste it
into chat.** After any change: `sudo systemctl restart cadence`.

| Variable | Needed? | What it is |
|---|---|---|
| `NODE_ENV=production` | yes (set) | Makes a webhook with no secret refuse requests instead of accepting them. |
| `PORT`, `HOST` | set | `3000` and `127.0.0.1`. Leave as they are: only Caddy talks to the portal. |
| `TRUST_PROXY=loopback` | set | Believe the web server's "real client address / HTTPS" headers, but only from this machine. |
| `PUBLIC_BASE_URL` | yes | `https://cadence.nxgsecure.com`. Customer completion-report links start with this. |
| `ADMIN_EMAIL`, `ADMIN_PASSWORD` | **fresh install only** | Creates the first admin once, when there are no users. If you copied an existing `data/`, leave both **empty**. Delete the password after first sign-in. |
| `BACKUP_DIR`, `BACKUP_KEEP`, `BACKUP_INTERVAL_HOURS` | set | The portal's own daily validated backup: `/var/backups/cadence`, newest 30. |
| `INTERNAL_DOMAIN` | yes | `nxgsecure.com`. Mail from this domain is never turned into tasks. |
| `VENDOR_NOISE_DOMAINS` | optional | Extra vendor domains to ignore (comma separated). |
| `AUTO_SYNC_MINUTES` | yes | `30`. `0` stops all automatic syncing. |
| `REMINDER_STALE_DAYS`, `REMINDER_URGENT_DAYS` | optional | When overdue tasks get a ClickUp reminder (defaults 7 and 3). |
| `NXG360_`, `NOTETAKER_`, `FATHOM_`, `COMPLIANCE_WEBHOOK_SECRET` | set | Random values created for you. Give each to the sender that posts to that webhook. Unused ones can stay. |
| `CLICKUP_API_TOKEN`, `CLICKUP_SPACE_ID`, `CLICKUP_TEAM_ID` | yes | Tasks and folders. |
| `FIREFLIES_API_KEY` | yes | Transcripts and the notetaker. |
| `FATHOM_API_KEY` | optional | Older notetaker. |
| `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`, `ORGANIZER_EMAIL` | for Teams | Meeting scheduling. |
| `MS_MAIL_SCAN_ENABLED=1` | optional | Scan staff inboxes for customer requests (needs `Mail.Read` application consent). |
| `ZOHO_CLIENT_ID`, `ZOHO_CLIENT_SECRET`, `ZOHO_REFRESH_TOKEN`, `ZOHO_ORG_ID`, `ZOHO_DC` | for Zoho | Support tickets. `ZOHO_DC` is `in`, `com` or `eu`, matching your Zoho login address. |
| `GROQ_API_KEY` | yes | AI features. |
| `COMPLIANCE_ACTIVITIES_URL`, `COMPLIANCE_API_TOKEN`, `COMPLIANCE_PORTAL_URL`, `COMPLIANCE_FIELD_MAP`, … | later | Leave blank until the Compliance API is known. |
| `NOTETAKER_DUPLICATE_WINDOW_MINUTES`, `COOKIE_SECURE`, `NODE_EXTRA_CA_CERTS` | rarely | Described in the template. `NODE_EXTRA_CA_CERTS` is not needed on AWS. |

Build the file from the template, **not** by copying the laptop's `.env`. The laptop's has duplicate keys and a
stored admin password. If any secret was ever pasted into chat or email, make a new one.

The superadmin can also change integration keys from **Settings → Connected tools** in the portal; that writes
this same file and needs a restart.

---

## 6. Move the data from the laptop (the cutover, about 30 minutes)

Do this once, outside working hours. **Before it:** remove test tenants/meetings, finish installing (section 4)
and confirm `https://cadence.nxgsecure.com` loads from an office network.

1. **Stop the laptop copy and keep it from ever running again alongside production:** close the `node server.js`
   window; if `setup-lan.ps1` was ever run, remove its start-at-boot task and firewall rule
   (`.\setup-lan.ps1 -Remove`).
2. **Pack the data** on the laptop (PowerShell, from the project folder):
   ```powershell
   cd "C:\Users\dell\Desktop\ABC\Meeting Portal Claude\cadence-portal\cadence-portal"
   tar -czf cadence-data.tgz data
   Get-FileHash cadence-data.tgz -Algorithm SHA256
   ```
3. **Copy it up** (S3 console to `cadence/releases/`, or `scp`) and on the server:
   ```bash
   sha256sum cadence-data.tgz                          # must match the laptop's hash
   sudo tar -xzf cadence-data.tgz -C /srv/cadence/     # fills /srv/cadence/data
   sudo chown -R cadence:cadence /srv/cadence/data
   ls -la /srv/cadence/data                            # db.json, audit.jsonl, archives/, backups/ ...
   ```
   Keep `audit.jsonl`: it is a tamper-evident chain and the history continues from it. The sign-in key lives
   inside `db.json`, so existing sessions and users carry over. Make sure `ADMIN_EMAIL`/`ADMIN_PASSWORD` in `.env` are empty.
4. **Start it:** `sudo systemctl start cadence`, then `journalctl -u cadence -f`. Look for *Cadence is running*,
   *task IDs and due-date baselines are up to date* and a backup saved.
5. **Test** (section 7), then **repoint any webhook sender** to the new address, and tell the team.

*Expected on first start:* a few older meetings whose transcripts are in and whose tasks are all decided mark
themselves Completed, stamped with the cutover time. That is the automatic-completion rule and is harmless.

*Rollback in the first hours, before anyone has entered new data:* stop the service on the server, start the
laptop copy with its untouched `data/`, repoint webhooks. After people have worked in production, **do not go back**:
fix forward and restore a backup only if data is damaged.

---

## 7. Verify

**From an office/VPN network:**

```bash
sudo systemctl status cadence caddy        # both "active (running)"
curl -s https://cadence.nxgsecure.com/healthz          # {"ok":true,"uptimeSec":...}
bash /srv/cadence/app/deploy/smoke-test.sh https://cadence.nxgsecure.com
```

The smoke test checks: health answers; http redirects to https; `/data/db.json`, `/.env` and `/server.js` are not
downloadable; the API and audit log refuse anonymous callers; a webhook with no secret is refused; HSTS is sent;
the framework banner is hidden. From a network **outside** `STAFF_IPS`, most of these show `403` by design.

**Signed in, by hand:**

- Sign in as an admin and as an account manager. The manager sees only the tenants assigned to them.
- Dashboard, Tools & Licenses, Meetings, Action Items, Finalize Tasks and the Compliance Calendar load, with the same counts as before the copy.
- Open a task, change it, save it; confirm it updated in ClickUp.
- Log a throwaway Review meeting on a test tenant, confirm its ClickUp list appears, then delete both.
- Suggest agenda works (Groq reachable). Settings → Background sync → run the Zoho, Microsoft 365 and ClickUp syncs; none errors.
- In the browser's developer tools, the `cadence_session` cookie shows **Secure** and **HttpOnly**.
- Audit Log (superadmin): the latest sign-in shows **your real address**, not `127.0.0.1`.
- From a phone on mobile data (not the office): the portal answers `403`, a completion-report link still opens.
- Wait one 30-minute sync and check Settings → System log shows a clean run; at the next real meeting, the notetaker joins once.

---

## 8. Running it

### 8.1 Updating

Build a new bundle, upload it, then:

```bash
sudo bash /srv/cadence/app/deploy/update.sh /tmp/cadence-portal-<new-date>.tar.gz
```

It checks the new code parses, copies `db.json` and `audit.jsonl` to the backup folder, keeps the old code in
`/srv/cadence/previous-app`, installs the new one and **rolls the code back by itself** if `/healthz` doesn't
answer within 40 seconds. Settings and data are never touched.

### 8.2 Backups, and getting data back

| Layer | What | How often | Where |
|---|---|---|---|
| The portal's own | A validated copy of `db.json` (and the latest `audit.jsonl`) | At every start and about daily, newest 30 kept | `/var/backups/cadence` |
| Disk snapshots | The whole data disk | Daily, 14 kept | EBS snapshots |
| Off-server | Backups, `db.json`, `audit.jsonl`, transcripts archive | Nightly 02:30 IST | S3 (add-only; the server cannot delete) |
| Before every update | `db.json`, `audit.jsonl` | At update | `/var/backups/cadence/pre-update-*` |

*Restore a data file:*

```bash
sudo systemctl stop cadence
sudo cp /var/backups/cadence/db-20261201-091500.json /srv/cadence/data/db.json   # or one fetched from S3
sudo chown cadence:cadence /srv/cadence/data/db.json
sudo systemctl start cadence
```

If `db.json` is ever corrupt at start-up, the portal sets it aside as `db.json.corrupt-…` and restores the newest
valid backup by itself. Whole data disk: create a volume from a snapshot and attach it in place of the old one.
Whole server: launch a new one, run section 4, restore the data from S3 (about an hour).
**Do a restore test onto a scratch instance before go-live and then every quarter.** A backup that has never been
restored is a hope, not a backup.

### 8.3 Logs

| What | Where |
|---|---|
| Portal output | `journalctl -u cadence -f` |
| Portal activity log (also Settings → System log, shown in IST) | `/srv/cadence/data/cadence.log`, rotated weekly, 8 kept |
| Who did what | Settings → Audit Log (superadmin). The file `audit.jsonl` must **never** be rotated or trimmed. |
| Web access | `/var/log/caddy/cadence-access.log` (rotated by Caddy) |

### 8.4 Monitoring

- Point an uptime check at `https://cadence.nxgsecure.com/healthz` (it's open to anyone): a Route 53 health check, UptimeRobot, or similar, alerting by email or chat.
- CloudWatch alarm on **StatusCheckFailed_System** with the action **Recover this instance** (EC2 hardware fails rarely, and this fixes it by itself).
- Weekly: `df -h /srv/cadence/data` and a glance at the audit log.

### 8.5 Patching

The operating system and Node get security updates automatically. The portal's own libraries only change when you
install a new bundle, so run `npm audit --omit=dev` on the project each time you build one (it should say 0).
Once a month pick an evening, run `sudo apt-get update && sudo apt-get -y upgrade`,
then `sudo reboot`. Everything starts by itself afterwards (`systemctl is-enabled cadence caddy` should both say enabled).

### 8.6 Secrets calendar

Put reminders in a shared calendar for: the Azure client secret expiry, the Zoho refresh token, the ClickUp and
Fireflies tokens, and the Groq key. Rotate any that were ever shared in chat or email.

### 8.7 Cost (an estimate only; check the AWS Pricing Calculator)

| Item | About, per month |
|---|---|
| `t3.small` in Mumbai | US$15–18 |
| 2 × 20 GiB gp3 | US$3–4 |
| Public IPv4 address | US$3–4 |
| Snapshots + S3 + data transfer | US$2–5 |
| **Total** | **US$25–35** |

### 8.8 Changing who can reach it

Edit the `remote_ip` line in `/etc/caddy/Caddyfile`, then `sudo systemctl reload caddy`. (Re-running `install.sh`
with a new `STAFF_IPS` does the same.) A teammate who gets `403` has an address that isn't on the list.

---

## 9. Security notes

- **No MFA.** That is why the portal is limited to office/VPN addresses. Passwords are hashed, sign-in locks after repeated failures (per client address), every change is in a tamper-evident audit log, and the session cookie is `HttpOnly`, `Secure` and `SameSite=Lax`. Treat MFA/SSO as the next security project.
- **No SSH.** Use Session Manager. IMDSv2 only. Both disks encrypted. The data disk and `.env` are readable only by the service user; the code is read-only to it.
- **The backup bucket is add-only** from the server, with versioning, so a compromised server can't erase the off-server copies.
- **Webhooks fail closed** under `NODE_ENV=production`: a webhook whose secret isn't set is refused.
- **Customer links are public** by design: the page is a one-time, expiring, rate-limited link. Keep `PUBLIC_BASE_URL` correct.
- Review the audit log weekly, especially sign-in failures, lockouts and "blocked" actions.

---

## 10. Troubleshooting

| You see | Likely cause and fix |
|---|---|
| Browser says the site isn't secure / certificate error | DNS not pointing at the Elastic IP yet, or port 80 closed in the security group. Fix, then `sudo systemctl restart caddy` and read `journalctl -u caddy`. |
| `403 Not available from this network.` | Your address isn't in `STAFF_IPS` (home internet, new office line, VPN changed). See 8.8. |
| 502 / "Bad gateway" | The portal isn't running: `sudo systemctl status cadence`, `journalctl -u cadence -n 50`. |
| Service won't start, "ReadWritePaths" or namespace error | The backup folder or data mount is missing: `ls -ld /var/backups/cadence /srv/cadence/data`, `mount -a`. |
| Can't sign in at all on a fresh install | No users yet: set `ADMIN_EMAIL` and `ADMIN_PASSWORD` in `.env`, restart once, then delete the password. |
| Signs in but is asked to sign in again at once | The cookie is `Secure` but the page is on plain http. Use the https address. |
| "Too many failed sign-in attempts" | Lockout (5 wrong passwords, 15 minutes). Wait, or restart the service to clear it. |
| `ENOTFOUND` / `fetch failed` in the log | The server can't reach that service: DNS or outbound firewall. |
| Groq `429` | Free-tier limit; the portal waits and retries by itself. |
| ClickUp/Zoho/Microsoft errors suddenly | An expired token or secret (8.6). |
| Page says "This server doesn't have the Compliance Calendar yet" | An old process is still running: `sudo systemctl restart cadence`. |
| Disk filling | `du -sh /srv/cadence/data/*`; the usual cause is old backups or archives. |

---

## 11. What I did and did not verify

**Checked here, on a development machine:**

- The server code changes made for hosting: the sign-in cookie gets `Secure` only over HTTPS, the real client address and HTTPS are recognised behind the proxy (and forged headers are ignored when trust is turned off), `/healthz`, HSTS, the hidden framework banner, per-client sign-in lockout, and webhooks failing closed with `NODE_ENV=production`.
- That the bundle installs from a clean `npm ci --omit=dev` and starts, twice: as a brand-new production install (the first admin is created, the data folder is built, sign-in over a simulated HTTPS proxy works), and over a **copy of the real data folder** with no `ADMIN_*` settings (2 users, 16 tenants, 28 meetings, 816 tasks all carried over unchanged, the audit chain continued, no admin auto-created).
- The dependency audit. The lock file that was in the project pinned four packages inside Express with published advisories (`body-parser`, `qs`, and `proxy-addr`, the library that decides which client address to trust). The bundle's lock file is updated within the same version ranges (Express 4.22.3) and `npm audit --omit=dev` reports **0 vulnerabilities**. Re-run it when you prepare each new bundle.
- The shell scripts parse (`bash -n`), the JSON policy is valid, and every file uses Linux line endings.

**Not run, because there is no AWS account or Ubuntu server here:**

- `install.sh`, `update.sh`, the backup timer and the smoke test have never been run on a real Ubuntu 24.04 server. Expect a small fix or two on the first run, and read the output as it goes.
- The Caddy file has not been validated here (`install.sh` runs `caddy validate` and stops if it is wrong).
- The AWS console steps are from knowledge of the console; labels may differ slightly. The cost figures are estimates.
- Nothing has been tested against the real Compliance API (it isn't connected yet).

---

## Appendix A. What is in the bundle

```
cadence-portal/
  server.js  package.json  package-lock.json  .env.example
  public/index.html                  the whole web interface
  tools/rewind-mail-scan.js          maintenance helper (works on any OS)
  deploy/
    install.sh                       one-shot server setup
    update.sh                        update with automatic rollback
    smoke-test.sh                    reachability and lock-down checks
    env.production.template          the production settings file
    cadence.service                  systemd service (hardened)
    Caddyfile.template               HTTPS and who-can-reach-what
    backup-to-s3.sh                  nightly copy to S3
    cadence-s3-backup.service/.timer
    iam-backup-policy.json           the S3 permission the server needs
    logrotate-cadence                keeps the activity log from growing forever
  DEPLOY_AWS.md  README.md
```

## Appendix B. Commands you will use

```bash
sudo systemctl status cadence          # is it running
sudo systemctl restart cadence         # after changing .env
journalctl -u cadence -f               # live output
curl -s https://cadence.nxgsecure.com/healthz
sudoedit /srv/cadence/app/.env
sudo bash /srv/cadence/app/deploy/update.sh /tmp/<new bundle>.tar.gz
sudo systemctl start cadence-s3-backup.service       # run the S3 copy now
sudo journalctl -u cadence-s3-backup.service -n 20
```
