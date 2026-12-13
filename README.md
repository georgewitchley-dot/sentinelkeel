# Sentinel Keel API

Account sign-in and encrypted sync for https://sentinelkeel.click, deployed on Railway at
https://api.sentinelkeel.click. This branch (`api`) holds only the server; the website is on `main`.

## What it stores

The browser encrypts everything before upload. The server keeps, per account:

- the username or email (lower-cased),
- a salt and an scrypt hash of a key the browser derives from the password with PBKDF2 (the password never leaves the browser),
- a hash of a proof derived from the vault key (lets a recovery password or backup code start a new session),
- `meta`: the vault key wrapped under the password, recovery password and backup codes,
- `vault`: AES-256-GCM encrypted badges, photos and settings.

No one with access to the server or database can read badge data or passwords.

## Endpoints

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| GET | /v1/health | – | Health check (also checks the database) |
| POST | /v1/prelogin | – | Salt for deriving the sign-in key |
| POST | /v1/register | – | Create an account with its encrypted vault |
| POST | /v1/login | – | Sign in; returns a session token, meta and vault |
| POST | /v1/recover/start | – | Recovery-key wraps for an account |
| POST | /v1/recover | – | Session after proving the vault key |
| GET | /v1/rev, /v1/vault | Bearer | Revision / latest encrypted vault |
| PUT | /v1/vault | Bearer | Save vault (optimistic, `base` revision) |
| PUT | /v1/account | Bearer | Change username, password or key wraps |
| POST | /v1/logout, /v1/logout-all | Bearer | End this or every session |
| POST | /v1/delete | Bearer | Delete the account and its data |
| GET | /v1/notice | – | The owner's in-app notice, and whether new sign-ups are open |
| GET | /v1/admin/overview | Owner | Customer counts, sign-ups per day (30 days), active accounts, storage, settings |
| GET | /v1/admin/accounts?q=&sort= | Owner | Accounts: sign-in name, account name, dates, size, devices, status. Never vaults or keys |
| POST | /v1/admin/account | Owner | `{id, action}`: `suspend`, `resume`, `signout`, `delete` (with `confirm` = the id) |
| PUT | /v1/admin/settings | Owner | `{notice: {on, text, level}, signupsOpen}` |

**Owner routes** are for the Watchkeel Command Center's server (Sentinel Keel tab). They need
`Authorization: Bearer <ADMIN_TOKEN>`, refuse any request that carries a browser `Origin`, and
lock out an address after 10 wrong tokens in 15 minutes. They are off when `ADMIN_TOKEN` is unset.
A paused account is signed out everywhere and answers `403 suspended` until it is turned back on.

Wrong passwords are limited to 10 per account per 15 minutes; unknown accounts get the same answers and timing as real ones.

## Configuration (Railway variables)

| Variable | Value |
| --- | --- |
| `DATABASE_URL` | `${{Postgres.DATABASE_URL}}` |
| `SERVER_SECRET` | long random string (generate in Railway) |
| `NODE_ENV` | `production` |
| `ALLOWED_ORIGINS` | `https://sentinelkeel.click,https://www.sentinelkeel.click` |
| `ADMIN_TOKEN` | long random string (32+ characters); the same value is `SK_ADMIN_TOKEN` on the Watchkeel service |

## Local run and test

```
DATABASE_URL=postgres://… PORT=8099 node server.js
API_URL=http://localhost:8099 ADMIN_TOKEN=… node test.js   # owner routes are tested when ADMIN_TOKEN is set
```
