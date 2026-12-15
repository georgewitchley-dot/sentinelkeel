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
| GET | /v1/notice | – | The owner's in-app notice, whether new sign-ups are open, free sample exports a day (`freeExports`) and the Present-mode watermark (`presentWm`) |
| GET | /v1/admin/overview | Owner | Customer counts, sign-ups per day (30 days), active accounts, storage, settings |
| GET | /v1/admin/accounts?q=&sort= | Owner | Accounts: sign-in name, account name, dates, size, devices, status. Never vaults or keys |
| POST | /v1/admin/account | Owner | `{id, action}`: `suspend`, `resume`, `signout`, `delete` (with `confirm` = the id) |
| PUT | /v1/admin/settings | Owner | `{notice: {on, text, level}, signupsOpen, freeExports (0–100), presentWm}` |
| GET | /v1/pricing | – | Card prices: tiers, add-ons, shipping, whether orders are open, `payments` (`card` or `invoice`) |
| POST | /v1/orders | Bearer | `{spec, previews}`: start an order; the server works out the price |
| PUT | /v1/orders/file?id= | Bearer | Body: the print-ready PDF (one page per card side). Returns a Stripe Checkout `url`, or `invoice` |
| POST | /v1/orders/confirm | Bearer | `{id, retry?}`: check payment after Checkout; `retry` returns a fresh payment link |
| GET | /v1/orders | Bearer | The customer's orders and their status and tracking |
| GET | /v1/orders/file?id= | Bearer | Design-only orders: the print-ready PDF, once paid (`delivered`) |
| POST | /v1/orders/cancel | Bearer | Cancel an order that is not paid yet |
| GET | /v1/admin/orders?status=&q= | Owner | Orders, counts by status, 30-day revenue |
| GET | /v1/admin/order?id= | Owner | One order: people, address, previews, history |
| GET | /v1/admin/order/file?id= | Owner | The print-ready PDF |
| POST | /v1/admin/order | Owner | `{id, status?, tracking?, carrier?, note?, markPaid?, emailed?}` |
| POST | /v1/admin/order `{id, markPaid: true, note?}` | Owner | Paid outside Stripe (Cash App through watchkeel.shop): the same paid step as a card payment. `pay` → `new` (printed) or `delivered` (design only, files unlock); an unpaid invoice gets `paid_at`. Closes the open Stripe Checkout. Safe to repeat: `alreadyPaid: true`. `409 not_placed` / `409 cancelled` |
| GET, PUT | /v1/admin/pricing | Owner | `{open, maxCards, tiers: [{min, each}], addons: {back, thick, slot, overlay}, acc: {lanyard, breakaway, reel, holder, armband}, shipping: {flat, freeOver}, tax: {mode, rates, shipping, digital}}` (cents; tax rates in basis points by state, 700 = 7%) |
| GET | /v1/admin/mail?status= | Owner | Order emails: settings, the last 100, 7-day counts by status |
| POST | /v1/admin/mail | Owner | `{action: 'test', to, kind?}` sends a sample; `{action: 'resend', id}`; `{action: 'retry', id}` (failed only) |
| GET, PUT | /v1/me | Bearer | The customer's plan (`pro`: clean exports) and product-news choice (`PUT {news}`) |
| GET | /v1/admin/account?id= | Owner | One account: facts, plan, note, news choice and orders (never badge data) |
| POST | /v1/admin/account `{action: "flags", pro, note}` | Owner | Give or take clean exports; private note (500 chars) |
| GET | /v1/admin/sales?days=7\|30\|90\|365 | Owner | Revenue, orders, cards, printed vs design-only, invoices owed, unfinished checkouts, per-day series, top customers, by card type |
| GET | /v1/admin/recipients?group=all\|news\|pro\|buyers\|inactive | Owner | Email addresses (accounts that sign in with an email) for the Command Center to email |

**Printed card orders are not end-to-end encrypted.** To print and ship cards, the owner has to see
them: an order stores the card PDF, small previews, the people's names and ID numbers, the contact
email and the shipping address. Unfinished orders are deleted after 7 days; print files are deleted
90 days after an order ships or is cancelled. Card numbers go to Stripe only.

Order status: `draft` → `pay` (waiting for Stripe) → `new` → `proofed` → `printing` → `shipped` (or `cancelled`).
Design-only orders (`spec.fulfil = 'digital'`, flat `digital.each` price, no address or shipping) go straight to `delivered` when paid; the customer then downloads the file.
Without `STRIPE_SECRET_KEY`, uploaded orders go straight to `new` marked `invoice`, and the owner bills the customer.
Prices are in cents (`price.total`). An order is paid when `paid_at` is set (card, or marked paid by the owner); `pay` is waiting for payment.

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
| `STRIPE_SECRET_KEY` | optional: Stripe secret key for card payments (Checkout). Without it, orders are invoiced |
| `APP_URL` | optional, default `https://sentinelkeel.click` (where Checkout returns) |

## Local run and test

```
DATABASE_URL=postgres://… PORT=8099 node server.js
API_URL=http://localhost:8099 ADMIN_TOKEN=… node test.js   # owner routes are tested when ADMIN_TOKEN is set
```

Card payments against a fake Stripe (only the card-payment checks run in this mode):

```
STRIPE_SECRET_KEY=sk_test_fake STRIPE_API_BASE=http://localhost:8098 ADMIN_TOKEN=… DATABASE_URL=postgres://… PORT=8099 node server.js
STRIPE_FAKE_PORT=8098 ADMIN_TOKEN=… node test.js
```

## Autopilot and security

The server runs its own background jobs and reports on them (`GET /v1/admin/autopilot`;
`POST` with `{key, action: run|pause|resume}`): expired sessions, unfinished orders (7 days),
old print files (90 days), rate-limit counters, the security log (90 days) and a database check.

A security log (`sec_events`) records sign-ins, wrong passwords, lockouts, recoveries, password
and name changes, sign-out-everywhere, deletions and every owner change or bad owner token.
It never holds passwords, keys or badge data. The owner reads it at `GET /v1/admin/security`
(filters: `kind`, `account`, `limit`) with a 24-hour summary and the busiest bad addresses;
each person sees their own activity and devices at `GET /v1/me/security` (addresses shortened).

When 150 sign-ins fail across the service within 15 minutes, guarded mode cuts each address
from 60 to 10 tries per 15 minutes until things calm down. The client address is the last
public entry of `X-Forwarded-For`, so a made-up address cannot dodge the limits.

## Copies and accessories

- An order's `spec.people` has one entry per design. A person's card has no `qty`. An uploaded artwork order has
  one entry with `qty` copies (for example 25). The card count, and so the price tier, is the total of all copies.
  The PDF has one page per design side, not one per copy.
- `spec.acc` asks for accessories with printed cards, for example `{"lanyard": 25, "reel": 2}`. The items are
  lanyard, breakaway, reel, holder and armband, each priced in `pricing.acc` in cents. A price of 0 takes the item
  off sale, and an order asking for it gets `acc_off`. Files-only orders never carry accessories.

## Ordering links and shipping to each holder

- A signed-in customer makes an ordering link with `POST /v1/collects` (`title`, `org`, `tpl`, colours, `logo`,
  `ask`, `max` 1–500, `days` 1–90, and `pub`: an RSA-OAEP public key as a JWK). At most 20 live links per account.
  The private key stays in the customer's encrypted vault.
- Card holders open `https://sentinelkeel.click/?c=<id>`. The page reads `GET /v1/collect?id=` (public), encrypts the
  holder's details and photo in the browser (AES-GCM, key wrapped with the link's public key) and sends
  `POST /v1/collect/submit` (public, 20 an hour per address). The server stores only the sealed entry.
- The customer lists links (`GET /v1/collects`), reads entries (`GET /v1/collects/entries?id=`), opens them in the
  app, then deletes the server copies (`POST /v1/collects/entries/delete`). `POST /v1/collects/update` opens or closes
  a link; `POST /v1/collects/delete` removes it with its entries. The `collects` job deletes links 30 days after
  they expire and entries older than 90 days.
- `spec.shipEach: true` sends every card to its holder: each person needs `ship` (a US address), copies are not
  allowed, and accessories must be one per card or none. Shipping is `pricing.shipping.each` (cents, default 450)
  per address, with no free-shipping threshold. In rates mode, tax is worked out per delivery state.

## Sales tax

`pricing.tax.mode`:

- `off` (default): no tax.
- `rates`: the owner's own rates by US state (`rates: {FL: 700}` = 7%). Printed cards use the ship-to state; design-only orders ask for the customer's state (`contact.state`). `shipping: true` taxes shipping too; `digital: false` leaves design files untaxed. With Stripe the tax is a line item.
- `stripe`: Stripe Tax works it out at checkout (turn on Stripe Tax and set a default product tax code in the Stripe dashboard). The order price shows tax 0 until paid, then records the tax Stripe charged.

## Order emails

Sent through Resend when these variables are set on the service:

| Variable | Example |
| --- | --- |
| `RESEND_API_KEY` | from resend.com (the sending domain must be verified there) |
| `MAIL_FROM` | `Sentinel Keel <orders@sentinelkeel.click>` |
| `MAIL_REPLY_TO` | optional, where customer replies go |
| `ORDER_ALERT_TO` | optional, owner inbox(es) for new and paid orders, comma separated (up to 5) |

Customer emails: order received (invoice orders), payment received / files ready, approved for printing, printing, shipped (with a tracking link), new tracking number, delivered, cancelled. Owner emails: new invoice order, order paid by card. Every email is stored in `mail_out` (also when email is off, as `off`); the `mail` job retries failed sends with back-off, up to 6 tries. `POST /v1/admin/order` takes `notify: false` to change an order without emailing the customer.
