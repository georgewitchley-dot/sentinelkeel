# Sentinel Keel

Professional badge creator for security officer credentials, ID cards, award badges, contractor and visitor passes.
Live at **https://sentinelkeel.click**.

The app is the single file `index.html`. Badges, photos and settings are encrypted
(AES-256-GCM) in the browser. With sign-in from any device, only the encrypted copy is stored
by the account server (`api.sentinelkeel.click`, code on the `api` branch, hosted on Railway),
which cannot read it.

It installs as an app on phones, tablets and computers (Install app button, or Add to Home
Screen on iPhone/iPad) and keeps working offline.

## Files

| File | Purpose |
| --- | --- |
| `index.html` | The app |
| `CNAME` | Tells GitHub Pages to serve the site at sentinelkeel.click |
| `.nojekyll` | Serves files as they are, without Jekyll processing |
| `404.html` | Sends unknown addresses back to the app |
| `robots.txt` | Lets search engines index the home page |
| `manifest.webmanifest` | App name, colors and icons for installing |
| `sw.js` | Offline support: loads live when online, from the cache when offline. Never caches sign-in or sync |
| `icons/` | App icons (shield logo), including the iPhone home-screen icon |

## Publishing (GitHub Pages)

1. Settings → Pages → Source: **Deploy from a branch**, branch `main`, folder `/ (root)`.
2. Custom domain: `sentinelkeel.click` (already set by the `CNAME` file).
3. When the DNS check passes, tick **Enforce HTTPS**.

## DNS at Spaceship (Advanced DNS)

| Type | Host | Value |
| --- | --- | --- |
| A | @ | 185.199.108.153 |
| A | @ | 185.199.109.153 |
| A | @ | 185.199.110.153 |
| A | @ | 185.199.111.153 |
| AAAA | @ | 2606:50c0:8000::153 |
| AAAA | @ | 2606:50c0:8001::153 |
| AAAA | @ | 2606:50c0:8002::153 |
| AAAA | @ | 2606:50c0:8003::153 |
| CNAME | www | georgewitchley-dot.github.io |
| CAA | @ | 0 issue "letsencrypt.org" |

Remove Spaceship's parking records for `@` and `www` first.

## Updating the app

Replace `index.html` with the new version and commit to `main`. GitHub Pages republishes in about a minute.
Users keep their data: it lives in their own browser, not in this repository.

© 2026 Sentinel Keel. All rights reserved.
