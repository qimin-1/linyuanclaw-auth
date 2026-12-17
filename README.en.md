# Lin渊Claw License Service

[简体中文](README.md) · [Contributing](CONTRIBUTING.md) · [Architecture](ARCHITECTURE.md) · [Security](SECURITY.md)

> Account and license backend for the Lin渊Claw assistant — FastAPI + SQLite + built-in admin panel

Companion client: [linyuanclaw](https://github.com/qimin-1/linyuanclaw)

---

## What this is

Login, registration, activation codes, device binding and heartbeat renewal in the client are all provided by this service. It also ships an **admin panel** (`/admin`) for issuing activation codes, managing users and viewing statistics.

**If you only want to use the client, you do not need to deploy this service** — just build the client and enter your own AI Key in its settings. You only need to run this when you want the "sell software by license code" model.

---

## Features

### Accounts

- Register / login (username + password, salted bcrypt hashing)
- JWT dual tokens: user token 30 days, admin token 7 days
- Device binding: one account bound to one machine, hardware-fingerprint check
- By default at most 3 accounts per device (configurable)
- Password recovery: verification-code flow
- Invite codes / redemption codes

### Licensing

- **Duration activation codes**: `XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX` (7 groups × 5 chars = 35 chars)
- **Account activation codes**: 9 digits
- Batch generation (up to 500 per batch)
- Expiry time, trial period (default 3 days), renewal
- Disable / enable / delete / batch operations / CSV export

### Admin panel

Built-in single-page admin UI (`static/admin.html`, 142 KB), including:

| Module | What it can do |
|---|---|
| License codes | generate, list, disable, delete, batch disable/delete, clean unused, export CSV |
| Account codes | batch generate, application review (approve/reject) |
| Users | list, group by status, edit, reset password, delete, renew, set membership tier, batch change tier |
| User devices | view device bindings, unbind, force logout, force heartbeat |
| Plans | CRUD for service plans |
| Announcements | CRUD with priority ordering; fetched and shown by the client |
| Versions | client release management (for auto-update) |
| Blacklist | add, delete, clear |
| Device limits | per-device account-count policy and more |
| Maintenance mode | one-click switch; client shows maintenance notice |
| Notifications | SMS provider config and test sends |
| Security | change admin password, security policy config |
| Logs | view, clear, clean orphan logs |
| Stats | basic + enhanced statistics, anomaly detection, user activity frequency |
| Password resets | review reset requests |
| System config | read/write runtime config by key |

### Other

- HMAC-SHA256 response signing (prevents forged responses by a man-in-the-middle)
- SMS verification codes (Aliyun / Tencent Cloud, optional)
- Terms delivery (user agreement / privacy policy / disclaimer — **the deployer must supply the content**; see [templates/README.md](templates/README.md))
- PWA support (the admin panel can be added to a phone home screen)
- Startup self-check: default keys, default passwords and wildcard CORS all produce warnings

---

## Technology stack

| Item | What it uses |
|---|---|
| Framework | FastAPI |
| Server | Uvicorn / Gunicorn (2 workers) |
| Database | SQLite (`data/auth.db`) |
| ORM | SQLAlchemy 2.x |
| Auth | PyJWT + bcrypt |
| Templates | static HTML only (no frontend framework) |
| Deployment | systemd + Nginx + certbot |

---

## Quick deployment

### 1. Clone the code

```bash
git clone <repo> /opt/linclaw-auth
cd /opt/linclaw-auth
```

### 2. Configure environment variables

```bash
cp .env.example .env
python3 -c "import secrets; print(secrets.token_urlsafe(48))"   # generate JWT_SECRET
vim .env
```

**Must change:**

| Variable | Notes |
|---|---|
| `JWT_SECRET` | random string of at least 32 chars; if unchanged anyone can forge tokens |
| `ADMIN_PASSWORD` | initial admin password |
| `CORS_ORIGINS` | your admin domain; blank means allow all origins |
| `HMAC_SECRET` | response signing key; must match client `LYCLAW_HMAC_SECRET`; blank disables signing |

**Optional:** SMS provider (`SMS_PROVIDER=aliyun` or `tencent` with their keys), port `AUTH_PORT` (default 9528).

### 3. One-click deploy

```bash
chmod +x deploy.sh
sudo ./deploy.sh
```

The script creates a `linclaw` system user → creates a venv and installs dependencies → generates `.env` → registers a systemd service → starts it.

> The install directory defaults to the **directory containing the script**, so clone wherever you want it installed.

### 4. Nginx + HTTPS

See `nginx.conf` in the repository:

```bash
sudo cp nginx.conf /etc/nginx/conf.d/linclaw-auth.conf
# change auth.example.com to your domain
sudo vim /etc/nginx/conf.d/linclaw-auth.conf
sudo certbot --nginx -d auth.your-domain.com
sudo nginx -t && sudo systemctl reload nginx
```

### 5. Open the admin panel

Open `https://your-domain/admin` in a browser.

- Default username `admin` (change with `ADMIN_USERNAME`)
- Password: uses `ADMIN_PASSWORD` if set; otherwise the service generates a random 16-char password on first start and writes it to `data/initial_admin_password.txt` (mode 600). **Change it immediately after first login and delete that file.**

---

## Environment variables

| Variable | Default | Notes |
|---|---|---|
| `JWT_SECRET` | auto-generated per-machine random key (`data/.jwt_secret`, mode 600) | JWT signing key. With multiple instances **must be set explicitly to the same value**, otherwise tokens issued by each instance are not accepted by others |
| `ADMIN_USERNAME` | `admin` | Admin username |
| `ADMIN_PASSWORD` | empty (auto-generates a 16-char random password into `data/initial_admin_password.txt`, mode 600) | Admin password. Change immediately after first login and delete that file |
| `AUTH_HOST` | `0.0.0.0` | Listen address; behind a reverse proxy prefer `127.0.0.1` |
| `AUTH_PORT` | `9528` | Listen port |
| `CORS_ORIGINS` | empty (no cross-origin origins allowed) | Allowed origins, comma-separated. Admin UI and API are same-origin, so normally no config needed; **do not use `*`** |
| `HMAC_SECRET` | empty (= signing off) | Response signing key |
| `HMAC_SIGN_ENABLED` | `1` | Set `0` to disable signing |
| `SMS_PROVIDER` | empty | `aliyun` / `tencent`; empty means registration does not use SMS |
| `SMS_ALIYUN_*` | empty | Aliyun SMS four-piece kit |
| `SMS_TENCENT_*` | empty | Tencent Cloud SMS five-piece kit |

---

## Client integration

The client's `python/auth_proxy.py` reads two environment variables:

| Client variable | Value |
|---|---|
| `LYCLAW_AUTH_SERVER` | address of this service, e.g. `https://auth.your-domain.com` |
| `LYCLAW_HMAC_SECRET` | same value as this service's `HMAC_SECRET` |

The client proxies all `/api/*` license requests to this service; the path allow-list is in `auth_proxy.py`.

---

## Data and backups

- Database: `data/auth.db` (SQLite), **excluded by `.gitignore`**
- Backup: `backup.sh` uses SQLite's `.backup` command for hot backups and keeps 30 days

Add to crontab to run at 3 AM daily:

```cron
0 3 * * * /opt/linclaw-auth/backup.sh
```

---

## Security reminders

1. **Not changing `JWT_SECRET` = anyone can forge an admin token.** The startup log warns; do not ignore it.
2. **Without `ADMIN_PASSWORD`** the service generates a 16-char random password and prints it to the log; change it immediately after first login.
3. **Blank `CORS_ORIGINS` = `allow_origins=['*']`**; in production always fill in the actual domain.
4. **`data/auth.db` holds real user data** — never commit it or distribute it with the code.
5. The service binds to the internal interface by default; external access goes through Nginx + HTTPS.
6. `.env` file permission should be `600`.

---

## Repository layout

```
linyuanclaw-auth/
├── main.py                   FastAPI app (97 routes)
├── auth.py                   JWT / password / permissions
├── config.py                 configuration and startup self-check
├── database.py               database connection and initialization
├── models.py                 SQLAlchemy models
├── notifier.py               SMS notifications
├── requirements.txt          runtime dependencies
├── .env.example              environment template
├── static/
│   ├── admin.html            admin panel (single page)
│   └── pwa/                  PWA assets
├── templates/                terms-text directory (deployer must fill; not provided here)
├── docs/                     development docs and code review notes
├── deploy.sh                 one-click deploy
├── backup.sh                 database backup
├── start.sh                  foreground start (for debugging)
├── nginx.conf                Nginx reverse-proxy example
└── linclaw-auth.service      systemd unit example
```

---

## Icons

The repository ships no brand icon. The three icons under `static/pwa/` are neutral placeholders (blue rounded square + hollow frame) so the PWA manifest loads.

To use your own icon: put a square PNG at least 512×512 named `icon_source.png` into `static/pwa/`, then run:

```bash
python3 static/pwa/generate_pwa_icons.py
```

## Trademark

The "Lin渊Claw" name and icon belong to the author and are **not covered by the AGPL-3.0 license**. Replace them with your own name and icon when redistributing. See the client repository's `TRADEMARK.md`.

---

## License

[GNU Affero General Public License v3.0](LICENSE)

Modified distributions must also be open-sourced under AGPL-3.0; even when provided only as a network service, complete source must be made available to users.
