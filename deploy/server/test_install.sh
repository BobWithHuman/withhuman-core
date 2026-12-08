#!/usr/bin/env bash
# Checks install.sh --dry-run against a throwaway root: what it writes, and that a
# second run keeps the secrets (an upgrade must never change the PG password).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
install_sh="$here/install.sh"
fail() { echo "FAIL: $*" >&2; exit 1; }
[ -f "$install_sh" ] || fail "install.sh not found at $install_sh"

root="$(mktemp -d)"
trap 'rm -rf "$root"' EXIT
export INSTALL_ROOT="$root"
env_file="$root/etc/withhuman/server.env"
value() { grep "^$1=" "$env_file" | head -n1 | cut -d= -f2-; }
mode() { stat -c %a "$1"; }

bash "$install_sh" --dry-run --public-name test.local --jev-url https://jev.example --jev-key k1 </dev/null >"$root/out1" 2>&1 \
    || { cat "$root/out1"; fail "first dry-run exited non-zero"; }

# (a) the four required variables are present and non-empty
for key in WITHHUMAN_HOME WITHHUMAN_PG_PASSWORD WITHHUMAN_VIEWER_PASSWORD WITHHUMAN_ADMIN_TOKEN; do
    [ -n "$(value "$key")" ] || fail "$key missing or empty in server.env"
done
[ "$(value WITHHUMAN_PG_LISTEN)" = "0.0.0.0" ] || fail "PG listen default not written"
[ "$(value WITHHUMAN_REQUIRE_KEY)" = "on" ] || fail "REQUIRE_KEY not on"
[ "$(value JEV_URL)" = "https://jev.example" ] || fail "JEV_URL not written"
[ "$(value JEV_API_KEY)" = "k1" ] || fail "JEV_API_KEY not written"

# (c) permissions
[ "$(mode "$env_file")" = "600" ] || fail "server.env mode is $(mode "$env_file"), want 600"
[ "$(mode "$root/etc/withhuman/tls/server.key")" = "600" ] || fail "server.key not 0600"
[ "$(mode "$root/var/lib/withhuman")" = "700" ] || fail "data dir not 0700"
[ "$(mode "$root/etc/withhuman/tls")" = "750" ] || fail "tls dir not 0750"
[ -f "$root/etc/withhuman/tls/ca.pem" ] || fail "ca.pem missing for self-signed cert"
[ -f "$root/etc/systemd/system/withhuman-server.service" ] || fail "unit not installed"

# the generated cert carries the public name as a SAN
openssl x509 -in "$root/etc/withhuman/tls/server.crt" -noout -text | grep "DNS:test.local" >/dev/null \
    || fail "certificate lacks DNS:test.local"

# summary lists what the security officer needs
grep -q "postgres://withhuman_viewer@test.local:15432/withhuman?sslmode=require" "$root/out1" || fail "PG URL missing from summary"
grep -q "psql -h 127.0.0.1" "$root/out1" || fail "local psql hint missing"
grep -q "8080" "$root/out1" || fail "firewall port missing"

# (b) a second run keeps the secrets
pg1="$(value WITHHUMAN_PG_PASSWORD)"; tok1="$(value WITHHUMAN_ADMIN_TOKEN)"
bash "$install_sh" --dry-run --public-name test.local </dev/null >"$root/out2" 2>&1 || { cat "$root/out2"; fail "second dry-run failed"; }
[ "$(value WITHHUMAN_PG_PASSWORD)" = "$pg1" ] || fail "PG password changed on re-run"
[ "$(value WITHHUMAN_ADMIN_TOKEN)" = "$tok1" ] || fail "admin token changed on re-run"
[ "$(mode "$env_file")" = "600" ] || fail "server.env mode changed on re-run"

# an IP public name becomes an IP SAN
root2="$(mktemp -d)"
INSTALL_ROOT="$root2" bash "$install_sh" --dry-run --public-name 10.1.2.3 --jev-url "" --jev-key kk </dev/null >/dev/null 2>&1 \
    || fail "ip dry-run failed"
openssl x509 -in "$root2/etc/withhuman/tls/server.crt" -noout -text | grep "IP Address:10.1.2.3" >/dev/null || fail "no IP SAN"
rm -rf "$root2"

# no cert and no public name is an error
root3="$(mktemp -d)"
if INSTALL_ROOT="$root3" bash "$install_sh" --dry-run </dev/null >"$root3/out" 2>&1; then fail "expected failure without --public-name"; fi
grep -q "public-name" "$root3/out" || fail "error does not mention --public-name"
rm -rf "$root3"

echo "PASS: install.sh dry-run"
