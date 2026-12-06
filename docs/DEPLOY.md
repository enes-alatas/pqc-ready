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

## How it is put together

- **Two containers.** `web` is the app, built from this repo's
  `Dockerfile` (`--target web`). `caddy` is the official Caddy image,
  pinned by digest.
- **Host networking.** Both containers use the host's network.
  - Caddy sees each visitor's real IPv4 or IPv6 address, which the
    per-visitor limit counts. IPv6 addresses are grouped by /64.
  - The app can scan IPv6-only servers.
  - The app listens on `127.0.0.1:8000` only, so it is reachable only
    through Caddy.
- **Visitor addresses.** Caddy replaces any `X-Forwarded-For` header a
  visitor sends with the address it actually sees. The app trusts that
  header only from `127.0.0.1` (`FORWARDED_ALLOW_IPS`), so a visitor cannot
  choose their own address to get round the limit.
- **One process.** The scan queue and the limits live in the app's memory.
  Restarting the app clears them. Don't run more than one copy.
- **Hardening.** The app runs as a non-root user, with a read-only file
  system, no Linux capabilities and `no-new-privileges`.
- **Logs.** The app writes no access log, and Caddy writes none either.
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
