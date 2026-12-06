#!/bin/sh
# Smoke test for the container image (#14): scan a local TLS server and a
# local sshd on a private Docker network, never a public host. Checks that
# the scan works and records the image's own OpenSSL and OpenSSH versions.
# Usage: scripts/image-smoke.sh IMAGE
set -eu
image=$1
base=$(sed -n 's/^ARG BASE=//p' Dockerfile)
net=pqc-ready-smoke-$$
cleanup() { docker rm -f "$net-tls" "$net-ssh" >/dev/null 2>&1 || true; docker network rm "$net" >/dev/null 2>&1 || true; }
trap cleanup EXIT
docker network create "$net" >/dev/null

# A TLS server that prefers the hybrid, run with the image's own OpenSSL.
docker run -d --name "$net-tls" --network "$net" --network-alias tls --entrypoint sh "$image" -c '
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -subj /CN=tls -days 1 -keyout /tmp/k.pem -out /tmp/c.pem 2>/dev/null &&
  exec openssl s_server -accept 4433 -cert /tmp/c.pem -key /tmp/k.pem \
    -groups X25519MLKEM768:X25519 -www -quiet' >/dev/null

# An sshd from the same pinned base. OpenSSH 10.0 offers mlkem768x25519-sha256.
docker run -d --name "$net-ssh" --network "$net" --network-alias ssh "$base" sh -c '
  apt-get update -qq && apt-get install -y -qq --no-install-recommends openssh-server >/dev/null &&
  mkdir -p /run/sshd && ssh-keygen -A && exec /usr/sbin/sshd -D -e' >/dev/null

for host_port in tls:4433 ssh:22; do
  host=${host_port%:*} port=${host_port#*:}
  i=0
  until docker run --rm --network "$net" --entrypoint python3 "$image" \
      -c "import socket; socket.create_connection(('$host', $port), 2)" 2>/dev/null; do
    i=$((i + 1)); [ "$i" -lt 60 ] || { echo "$host_port never came up"; exit 1; }
    sleep 2
  done
done

docker run --rm --network "$net" "$image" scan --json tls:4433 --ssh ssh:22 > scan.json
openssl_v=$(docker run --rm --entrypoint openssl "$image" version | cut -d' ' -f2)
openssh_v=$(docker run --rm --entrypoint ssh "$image" -V 2>&1 | sed -n 's/^OpenSSH_\([0-9.]*\).*/\1/p')
python3 - "$openssl_v" "$openssh_v" <<'PY'
import json, sys
openssl_v, openssh_v = sys.argv[1:]
scan = json.load(open("scan.json"))
print(json.dumps({k: scan[k] for k in ("pqc-ready", "OpenSSL", "OpenSSH")}))
assert scan["OpenSSL"] == openssl_v, (scan["OpenSSL"], openssl_v)
assert scan["OpenSSH"] == openssh_v, (scan["OpenSSH"], openssh_v)
[tls] = scan["tls"]
[ssh] = scan["ssh"]
assert tls["grade"] == "Ready", tls["basis"]
assert ssh["grade"] == "Ready", ssh["basis"]
print("TLS", tls["endpoint"], tls["grade"], "| SSH", ssh["endpoint"], ssh["grade"])
PY
