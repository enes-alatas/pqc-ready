# Deploying the web app

This runs the pqc-ready web app on one server, behind
[Caddy](https://caddyserver.com/). Caddy serves HTTPS and gets the
certificate automatically. Everything is in [`deploy/`](../deploy). No file
names a domain: you set it in `deploy/.env`.

## What you need

- A Linux server with Docker and Docker Compose v2.
- Ports 80 and 443 open to the internet. Caddy needs port 80 to get the
  certificate.
- A domain whose DNS `A` record (and `AAAA` record, if the server has IPv6)
  points at the server.
- Outbound access to the internet on any port, because scans connect to the
  port being scanned. Today the web app scans port 443 only.

## Start it

```sh
git clone https://github.com/enes-alatas/pqc-ready.git
cd pqc-ready/deploy
cp .env.example .env      # then fill in PQC_READY_DOMAIN and PQC_READY_FROM
docker compose up -d --build
```

Then open `https://<your domain>/`.

## Settings (`deploy/.env`)

| Variable | Required | What it does |
|---|---|---|
| `PQC_READY_DOMAIN` | yes | The domain the app is served on. Caddy gets its certificate. |
| `PQC_READY_FROM` | yes | Where scans run from. Every report shows it, because a scan's result can depend on where it runs ([METHODOLOGY §5](METHODOLOGY.md#5-who-we-scan)). Name the place and the provider, for example `a server in Frankfurt, Germany (Example Cloud)`. |
| `PQC_READY_SCANS_PER_HOUR` | no | New scans one visitor may start per rolling hour. The default is 10. |
| `PQC_READY_REUSE_SECONDS` | no | How long a target's last result is shown again instead of a new scan. The default is 120. |
| `PQC_READY_STATS_TOKEN` | no | Turns on [visitor stats](#visitor-stats) and is the secret part of their address. At least 32 characters: `openssl rand -hex 32`. |
| `PQC_READY_COUNTRY_DB` | no | With stats on, counts [visitors' countries](#countries). The DB-IP file's path inside the container: `/geo/dbip-country-lite.csv.gz`. |
| `PQC_READY_PORT` | no | The port the app listens on, on `127.0.0.1` only. The default is 8000. Change it if another program on the server uses 8000. |

## How it is put together

- **Two containers.** `web` is the app, built from this repo's
  `Dockerfile` (`--target web`). `caddy` is the official Caddy image,
  pinned by digest.
- **Host networking.** Both containers use the host's network.
  - Caddy sees each visitor's real IPv4 or IPv6 address, which the
    per-visitor limit counts. IPv6 addresses are grouped by /64.
  - The app can scan IPv6-only servers.
  - The app listens on `127.0.0.1` only, on `PQC_READY_PORT` (8000 by
    default), so it is reachable only through Caddy.
- **Visitor addresses.** Caddy replaces any `X-Forwarded-For` header a
  visitor sends with the address it actually sees. The app trusts that
  header only from `127.0.0.1` (`FORWARDED_ALLOW_IPS`), so a visitor cannot
  choose their own address to get round the limit.
- **One process.** The scan queue and the limits live in the app's memory.
  Restarting the app clears them. Don't run more than one copy.
- **Hardening.** The app runs as a non-root user, with a read-only file
  system, no Linux capabilities and `no-new-privileges`.
- **Logs.** The app writes no access log, and Caddy writes none either.
  [Visitor stats](#visitor-stats), if you turn them on, keep counts and
  scanned domains but no addresses.
  The limit keeps visitor addresses in memory only. Two logs do record
  something:
  - When the app can't answer (it is restarting, has crashed or timed out),
    Caddy's error log records the visitor's address and the page they
    asked for.
  - A scan that fails is logged with the domain and the address scanned.

  Docker keeps each container's log in at most three 10 MB files, so old
  entries are deleted as new ones arrive.
- **No admin API.** Caddy's admin API is off (`admin off`), because with
  host networking it would listen on the host's 127.0.0.1:2019 without
  authentication. After changing the `Caddyfile`, run
  `docker compose restart caddy`.
- **What the app refuses to scan.** Before every scan, the app resolves
  the name once and refuses private, loopback and other non-public
  addresses ([SECURITY.md](../SECURITY.md)). It then connects to the
  address it checked.

## Visitor stats

Off unless `PQC_READY_STATS_TOKEN` is set. Then the app counts what
visitors do, and `https://<your domain>/stats/<token>` shows the last 30
days. Any other address under `/stats/` is "not found". Keep the token
secret: anyone with the address can read the page.

It sets no cookie, loads nothing from another site, and writes no visitor
address anywhere. Per UTC day, it counts:

- page views by page and by hour, and unique visitors. A visitor is a hash
  of their address and browser, keyed with a random value that is kept
  only in memory and changes every day, so the same person on two days
  can't be linked. Only the number is written.
- the site a visitor came from (its host name only), their browser,
  operating system, device type (desktop, mobile or tablet) and first
  language. Bots are counted apart, as bot views.
- scans started and how they ended, grades, how long scans took,
  Markdown and JSON downloads, and clicks on the GitHub and "Help us cover
  more" links.

Each kind of count keeps at most 50 different values a day, such as 50
referring sites. Later new values that day are counted together as
"(other)", so nobody can grow the file by sending made-up headers.

It also keeps a list of scanned domains, with how often each was scanned,
its last result and the day of its last scan. A domain is deleted 30 days
after its last scan.

The counts are in a SQLite file in the `stats` volume, so they survive
restarts and updates. To delete them all, stop the app and remove the
volume: `docker compose down web && docker volume rm deploy_stats`. If your
site has a privacy notice, say there what is counted.

### Countries

The stats can also count visitors' countries. The app looks up each
visitor's address in a file on the server, counts the country, and keeps
nothing else. No request goes to anyone else. The file is DB-IP's free
[IP to Country Lite](https://db-ip.com/db/download/ip-to-country-lite)
database, licensed [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/),
and the stats page credits DB-IP as the licence requires.

```sh
cd pqc-ready/deploy
curl -fLo geo/dbip-country-lite.csv.gz \
  "https://download.db-ip.com/free/dbip-country-lite-$(date -u +%Y-%m).csv.gz"
```

Then set `PQC_READY_COUNTRY_DB=/geo/dbip-country-lite.csv.gz` in `.env`
and restart the app: `docker compose up -d web`. In the first days of a
month, before that month's file is out, use the previous month. DB-IP
updates the file monthly. Download it again now and then, since addresses
change hands. If the file can't be read, the app logs it and counts no
countries. An address that isn't in the file, such as a private one,
counts as "unknown".

## Behind a Caddy you already run

If the server already runs Caddy as a system service for other sites, use
that Caddy instead of the kit's:

1. Fill in `deploy/.env` as above. `PQC_READY_DOMAIN` is still required,
   though the kit's Caddy won't run. Set `PQC_READY_PORT` if 8000 is taken.
2. Start only the app: `docker compose up -d --build web`.
3. Add a site to your Caddyfile, with your domain and port, then
   `sudo systemctl reload caddy`:

   ```caddyfile
   pqc.example.com {
   	encode zstd gzip
   	header Strict-Transport-Security "max-age=31536000"
   	reverse_proxy 127.0.0.1:8000
   }
   ```

Two conditions keep the per-visitor limit honest:

- **Caddy must run on the host**, not in a container with its own network.
  The app trusts `X-Forwarded-For` only from `127.0.0.1`. A Caddy in a
  bridge network reaches the app from another address, so every visitor
  would count as that one address, and it couldn't reach `127.0.0.1` at all.
- **Check your Caddy's `trusted_proxies`.** If your Caddyfile's global
  options have `servers { trusted_proxies … }`, Caddy passes on the
  `X-Forwarded-For` of any visitor who connects from inside those ranges,
  so that visitor can choose their own address and get round the limit.
  The setting is shared by every site on that listener, so it can't be
  turned off for pqc-ready alone. Make sure no visitor can reach Caddy from
  inside those ranges (`0.0.0.0/0` means everyone; `private_ranges` means
  any machine on your private network). If you can't, don't use this Caddy
  for pqc-ready: use the kit's own Caddy on another server.

For the checks below, `docker compose ps` shows only `web`, and to update
use `docker compose build --no-cache web && docker compose up -d web`.

## Check it after deploying

1. `curl -fsS https://<your domain>/healthz` prints `ok`.
2. `docker compose ps` shows both containers running, and `web` as
   `healthy`.
3. Scan a public site you run, and check that the report shows the
   `PQC_READY_FROM` text you set.
4. Check the limit counts real visitors. Start more than
   `PQC_READY_SCANS_PER_HOUR` scans of different domains from one machine:
   the next one gets the "That's a lot of scans" page. A scan from a second
   network should still start.
5. Scan your own deployment with the CLI image, from any machine. Build
   it first, as the README shows:
   `docker build -t pqc-ready . && docker run --rm pqc-ready scan <your domain>`.

## Update

```sh
cd pqc-ready && git pull
cd deploy && docker compose build --no-cache web && docker compose up -d
```

`--no-cache` reinstalls Debian's packages, so the app picks up Debian's
current security updates to OpenSSL 3.5. Caddy changes only when the pinned
digest in `deploy/compose.yaml` changes.
