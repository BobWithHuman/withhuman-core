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
[ "$(value WITHHUMAN_ENV)" = "production" ] || fail "WITHHUMAN_ENV not production"
[ "$(value DECISION_PROVIDER)" = "jev" ] || fail "DECISION_PROVIDER not jev"
[ "$(value JEV_URL)" = "https://jev.example" ] || fail "JEV_URL not written"
[ "$(value JEV_API_KEY)" = "k1" ] || fail "JEV_API_KEY not written"
! grep -q '^JEV_MODEL=' "$env_file" || fail "JEV_MODEL written when unset"
! grep -q '^#' "$env_file" || fail "template comments leaked into server.env"

# (c) permissions
[ "$(mode "$env_file")" = "600" ] || fail "server.env mode is $(mode "$env_file"), want 600"
[ "$(mode "$root/etc/withhuman/tls/server.key")" = "600" ] || fail "server.key not 0600"
[ "$(mode "$root/etc/withhuman/tls/server.crt")" = "644" ] || fail "server.crt not 0644"
[ "$(mode "$root/etc/withhuman/tls/ca.pem")" = "644" ] || fail "ca.pem not 0644"
[ "$(mode "$root/var/lib/withhuman")" = "700" ] || fail "data dir not 0700"
[ "$(mode "$root/etc/withhuman/tls")" = "750" ] || fail "tls dir not 0750"
[ -f "$root/etc/withhuman/tls/ca.pem" ] || fail "ca.pem missing for self-signed cert"
[ -f "$root/etc/withhuman/tls/ca.key" ] || fail "ca.key not kept in the tls dir for --renew-cert"
[ "$(mode "$root/etc/withhuman/tls/ca.key")" = "600" ] || fail "ca.key not 0600"
grep -qF "chown root:root $root/etc/withhuman/tls/ca.key" "$root/out1" || fail "ca.key not handed to root:root"
[ ! -e "$root/etc/withhuman/tls/ca.srl" ] || fail "ca.srl must not be left in tls dir"
[ -f "$root/etc/systemd/system/withhuman-server.service" ] || fail "unit not installed"
grep -qx "PrivateTmp=yes" "$root/etc/systemd/system/withhuman-server.service" || fail "unit missing PrivateTmp=yes"

# the generated CA + leaf cert verify cleanly and satisfy rustls/webpki constraints
openssl verify -CAfile "$root/etc/withhuman/tls/ca.pem" "$root/etc/withhuman/tls/server.crt" >/dev/null \
    || fail "server.crt failed to verify against ca.pem"
server_txt="$(openssl x509 -in "$root/etc/withhuman/tls/server.crt" -noout -text)"
grep -q "DNS:test.local" <<<"$server_txt" || fail "certificate lacks DNS:test.local"
grep -q "CA:FALSE" <<<"$server_txt" || fail "server.crt lacks CA:FALSE"
grep -q "TLS Web Server Authentication" <<<"$server_txt" || fail "server.crt lacks TLS Web Server Authentication"
ca_txt="$(openssl x509 -in "$root/etc/withhuman/tls/ca.pem" -noout -text)"
grep -q "CA:TRUE" <<<"$ca_txt" || fail "ca.pem lacks CA:TRUE"
# the CA signs for this server's name alone
grep -q "X509v3 Name Constraints: critical" <<<"$ca_txt" || fail "ca.pem lacks critical name constraints"
grep -A3 "Permitted:" <<<"$ca_txt" | grep "DNS:test.local" >/dev/null || fail "ca.pem does not permit DNS:test.local"
grep -A3 "Excluded:" <<<"$ca_txt" | grep "IP:0.0.0.0/0.0.0.0" >/dev/null || fail "ca.pem does not exclude IPv4 addresses"
openssl x509 -checkend $((3000 * 86400)) -noout -in "$root/etc/withhuman/tls/ca.pem" >/dev/null \
    || fail "the CA does not outlive several server certificates"
# a certificate the kept CA key signs for any other name does not verify
forge() { # forge DIR SAN: a leaf for SAN signed by the CA in DIR
    openssl req -new -newkey rsa:2048 -nodes -keyout "$1/forged.key" -out "$1/forged.csr" -subj "/CN=forged" >/dev/null 2>&1
    printf 'basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=%s\n' "$2" >"$1/forged.ext"
    openssl x509 -req -days 30 -in "$1/forged.csr" -CA "$1/ca.pem" -CAkey "$1/ca.key" -set_serial 7 \
        -extfile "$1/forged.ext" -out "$1/forged.crt" >/dev/null 2>&1
    rm -f "$1/forged.key" "$1/forged.csr" "$1/forged.ext"
}
for forged_san in "DNS:bank.example.com" "DNS:test.local.evil.example" "IP:1.2.3.4"; do
    forge "$root/etc/withhuman/tls" "$forged_san"
    if openssl verify -CAfile "$root/etc/withhuman/tls/ca.pem" "$root/etc/withhuman/tls/forged.crt" >/dev/null 2>&1; then
        fail "the CA could sign for $forged_san"
    fi
    rm -f "$root/etc/withhuman/tls/forged.crt"
done

# summary lists what the security officer needs
grep -qF "postgres://withhuman_viewer@test.local:15432/withhuman?sslmode=verify-full&sslrootcert=<ca.pem>" "$root/out1" \
    || fail "verify-full PG URL with the CA file missing from summary"
grep -qF "copy /etc/withhuman/tls/ca.pem to the officer's PC" "$root/out1" || fail "summary does not say to copy ca.pem"
grep -qF "sslrootcert=system after installing it in the OS store" "$root/out1" || fail "summary lacks the sslrootcert=system option"
! grep -qF "sslmode=require" "$root/out1" || fail "summary still offers sslmode=require"
grep -q "psql -h 127.0.0.1" "$root/out1" || fail "local psql hint missing"
grep -q "8080" "$root/out1" || fail "firewall port missing"

# (b) a second run keeps the secrets
pg1="$(value WITHHUMAN_PG_PASSWORD)"; tok1="$(value WITHHUMAN_ADMIN_TOKEN)"
bash "$install_sh" --dry-run --public-name test.local </dev/null >"$root/out2" 2>&1 || { cat "$root/out2"; fail "second dry-run failed"; }
[ "$(value WITHHUMAN_PG_PASSWORD)" = "$pg1" ] || fail "PG password changed on re-run"
[ "$(value WITHHUMAN_ADMIN_TOKEN)" = "$tok1" ] || fail "admin token changed on re-run"
[ "$(mode "$env_file")" = "600" ] || fail "server.env mode changed on re-run"

# an IP public name becomes an IP SAN on a CA-signed leaf cert
root2="$(mktemp -d)"
INSTALL_ROOT="$root2" bash "$install_sh" --dry-run --public-name 10.1.2.3 --jev-url "" --jev-key kk </dev/null >/dev/null 2>&1 \
    || fail "ip dry-run failed"
openssl verify -CAfile "$root2/etc/withhuman/tls/ca.pem" "$root2/etc/withhuman/tls/server.crt" >/dev/null \
    || fail "ip server.crt failed to verify against ca.pem"
ip_txt="$(openssl x509 -in "$root2/etc/withhuman/tls/server.crt" -noout -text)"
grep -q "IP Address:10.1.2.3" <<<"$ip_txt" || fail "no IP SAN"
grep -q "CA:FALSE" <<<"$ip_txt" || fail "ip server.crt lacks CA:FALSE"
grep -q "TLS Web Server Authentication" <<<"$ip_txt" || fail "ip server.crt lacks TLS Web Server Authentication"
[ -f "$root2/etc/withhuman/tls/ca.key" ] || fail "ca.key not kept for IP cert"
ip_ca_txt="$(openssl x509 -in "$root2/etc/withhuman/tls/ca.pem" -noout -text)"
grep -q "X509v3 Name Constraints: critical" <<<"$ip_ca_txt" || fail "IP ca.pem lacks critical name constraints"
grep -A3 "Permitted:" <<<"$ip_ca_txt" | grep "IP:10.1.2.3/255.255.255.255" >/dev/null || fail "IP ca.pem does not permit IP:10.1.2.3"
for forged_san in "IP:10.1.2.4" "DNS:bank.example.com"; do
    forge "$root2/etc/withhuman/tls" "$forged_san"
    if openssl verify -CAfile "$root2/etc/withhuman/tls/ca.pem" "$root2/etc/withhuman/tls/forged.crt" >/dev/null 2>&1; then
        fail "the IP CA could sign for $forged_san"
    fi
done
rm -rf "$root2"

# an IPv6 public name
root2="$(mktemp -d)"
INSTALL_ROOT="$root2" bash "$install_sh" --dry-run --public-name fd00::5 --jev-key kk </dev/null >"$root2/out" 2>&1 \
    || { cat "$root2/out"; fail "ipv6 dry-run failed"; }
openssl verify -CAfile "$root2/etc/withhuman/tls/ca.pem" "$root2/etc/withhuman/tls/server.crt" >/dev/null \
    || fail "ipv6 server.crt failed to verify against ca.pem"
openssl x509 -in "$root2/etc/withhuman/tls/ca.pem" -noout -text | grep -A3 "Permitted:" | grep "IP:FD00:0:0:0:0:0:0:5/" >/dev/null \
    || fail "ipv6 ca.pem does not permit IP:fd00::5"
rm -rf "$root2"

# a public name that would break the certificate extensions is refused
root2="$(mktemp -d)"
if INSTALL_ROOT="$root2" bash "$install_sh" --dry-run --public-name "a.example,DNS:b.example" --jev-key kk </dev/null >"$root2/out" 2>&1; then
    fail "a public name with a comma was accepted"
fi
grep -q -- "--public-name" "$root2/out" || fail "error for a bad public name unclear"
rm -rf "$root2"

# --renew-cert: a new server certificate from the kept CA; the CA, server.env and PCs unchanged
tls="$root/etc/withhuman/tls"
ca_sum="$(cksum <"$tls/ca.pem")"; cakey_sum="$(cksum <"$tls/ca.key")"
serial1="$(openssl x509 -in "$tls/server.crt" -noout -serial)"
env_sum="$(cksum <"$env_file")"
bash "$install_sh" --dry-run --renew-cert </dev/null >"$root/renew" 2>&1 || { cat "$root/renew"; fail "--renew-cert failed"; }
[ "$(cksum <"$tls/ca.pem")" = "$ca_sum" ] || fail "--renew-cert changed ca.pem"
[ "$(cksum <"$tls/ca.key")" = "$cakey_sum" ] || fail "--renew-cert changed ca.key"
[ "$(cksum <"$env_file")" = "$env_sum" ] || fail "--renew-cert changed server.env"
[ "$(openssl x509 -in "$tls/server.crt" -noout -serial)" != "$serial1" ] || fail "--renew-cert did not issue a new certificate"
openssl verify -CAfile "$tls/ca.pem" "$tls/server.crt" >/dev/null || fail "renewed server.crt does not verify"
openssl x509 -in "$tls/server.crt" -noout -ext subjectAltName | grep "DNS:test.local" >/dev/null || fail "renewed certificate lost its name"
openssl x509 -checkend $((800 * 86400)) -noout -in "$tls/server.crt" >/dev/null || fail "renewed certificate is not for 825 days"
[ "$(mode "$tls/server.key")" = "600" ] || fail "renewed server.key not 0600"
grep -q "systemctl restart withhuman-server" "$root/renew" || fail "--renew-cert does not restart the server"
grep -q "PCs need no change" "$root/renew" || fail "--renew-cert does not say PCs need no change"
if bash "$install_sh" --dry-run --renew-cert --public-name other.example </dev/null >"$root/renew" 2>&1; then
    fail "--renew-cert accepted a different name"
fi
grep -q -- "--new-ca" "$root/renew" || fail "--renew-cert for another name does not point to --new-ca"
# a CA close to expiry, or no CA key, needs a new CA on every PC
exp="$(mktemp -d)"
cp -p "$tls/ca.pem" "$tls/ca.key" "$exp/"
openssl req -x509 -newkey rsa:2048 -nodes -days 10 -keyout "$tls/ca.key" -out "$tls/ca.pem" -subj "/CN=old CA" >/dev/null 2>&1
if bash "$install_sh" --dry-run --renew-cert </dev/null >"$root/renew" 2>&1; then fail "--renew-cert used a CA that expires within 30 days"; fi
grep -q "new CA must be distributed" "$root/renew" || fail "no new-CA message for an expiring CA"
grep -q -- "--new-ca" "$root/renew" || fail "expiring CA message does not name --new-ca"
cp -p "$exp/ca.pem" "$exp/ca.key" "$tls/"
rm -rf "$exp"
rm -f "$tls/ca.key"
if bash "$install_sh" --dry-run --renew-cert </dev/null >"$root/renew" 2>&1; then fail "--renew-cert worked without ca.key"; fi
grep -q "new CA must be distributed" "$root/renew" || fail "no new-CA message without ca.key"
bash "$install_sh" --dry-run --renew-cert --new-ca </dev/null >"$root/renew" 2>&1 || { cat "$root/renew"; fail "--renew-cert --new-ca failed"; }
[ "$(cksum <"$tls/ca.pem")" != "$ca_sum" ] || fail "--new-ca kept the old CA"
if [ ! -f "$tls/ca.key" ] || [ "$(mode "$tls/ca.key")" != "600" ]; then fail "--new-ca did not keep the new ca.key 0600"; fi
openssl verify -CAfile "$tls/ca.pem" "$tls/server.crt" >/dev/null || fail "server.crt does not verify against the new CA"
grep -q "NEW CA" "$root/renew" || fail "--new-ca does not say the CA must be installed again"
if bash "$install_sh" --dry-run --renew-cert --cert "$tls/server.crt" --key "$tls/server.key" </dev/null >"$root/renew" 2>&1; then
    fail "--renew-cert accepted --cert"
fi

# a certificate of the company's own PKI: the viewer URL verifies against the system's CAs
rootc="$(mktemp -d)"
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=pki.example" \
    -keyout "$rootc/key.pem" -out "$rootc/cert.pem" >/dev/null 2>&1 || fail "could not make a test certificate"
INSTALL_ROOT="$rootc/root" bash "$install_sh" --dry-run --public-name pki.example --cert "$rootc/cert.pem" --key "$rootc/key.pem" \
    --jev-key k </dev/null >"$rootc/out" 2>&1 || { cat "$rootc/out"; fail "--cert/--key dry-run failed"; }
grep -qF "postgres://withhuman_viewer@pki.example:15432/withhuman?sslmode=verify-full&sslrootcert=system" "$rootc/out" \
    || { cat "$rootc/out"; fail "--cert/--key summary lacks the sslrootcert=system URL"; }
! grep -qF "<ca.pem>" "$rootc/out" || fail "--cert/--key summary mentions a CA file"
rm -rf "$rootc"

# no cert and no public name is an error
root3="$(mktemp -d)"
if INSTALL_ROOT="$root3" bash "$install_sh" --dry-run </dev/null >"$root3/out" 2>&1; then fail "expected failure without --public-name"; fi
grep -q "public-name" "$root3/out" || fail "error does not mention --public-name"
rm -rf "$root3"

# upgrades must restart the service: enable --now would leave the old binary running
grep "systemctl restart withhuman-server" "$root/out1" >/dev/null || fail "restart command missing from dry-run output"

# a dry run without INSTALL_ROOT must not write to the real /etc or /opt
before="$(ls -d /etc/withhuman /opt/withhuman 2>/dev/null || true)"
root4="$(mktemp -d)"
env -u INSTALL_ROOT bash "$install_sh" --dry-run --public-name test.local --jev-key k </dev/null >"$root4/out" 2>&1 \
    || { cat "$root4/out"; fail "dry-run without INSTALL_ROOT failed"; }
after="$(ls -d /etc/withhuman /opt/withhuman 2>/dev/null || true)"
[ "$before" = "$after" ] || fail "dry-run without INSTALL_ROOT touched /etc or /opt"
grep "scratch root" "$root4/out" >/dev/null || fail "scratch root not announced"
rm -rf "$root4"

# --with-wazuh: wazuh.sh printing nothing, or failing, must stop with a message.
# Fake systemctl/useradd/chown so the real (non-dry) path can run in a scratch root.
root5="$(mktemp -d)"
mkdir -p "$root5/pkg" "$root5/fakebin"
cp "$here/install.sh" "$here/withhuman-server.service" "$here/server.env.example" "$root5/pkg/"
: >"$root5/pkg/withhuman-server"
for c in systemctl useradd chown; do printf '#!/bin/sh\nexit 0\n' >"$root5/fakebin/$c"; chmod +x "$root5/fakebin/$c"; done
printf '#!/bin/sh\nexit 0\n' >"$root5/pkg/wazuh.sh"
if PATH="$root5/fakebin:$PATH" INSTALL_ROOT="$root5/root" bash "$root5/pkg/install.sh" --with-wazuh --public-name test.local --jev-key k \
    </dev/null >"$root5/out" 2>&1; then fail "empty wazuh.sh output should fail"; fi
grep "wazuh.sh returned no settings" "$root5/out" >/dev/null || { cat "$root5/out"; fail "no message for empty wazuh.sh output"; }
printf '#!/bin/sh\necho boom >&2\nexit 3\n' >"$root5/pkg/wazuh.sh"
if PATH="$root5/fakebin:$PATH" INSTALL_ROOT="$root5/root" bash "$root5/pkg/install.sh" --with-wazuh --public-name test.local --jev-key k \
    </dev/null >"$root5/out" 2>&1; then fail "failing wazuh.sh should fail"; fi
grep "wazuh.sh failed" "$root5/out" >/dev/null || fail "no message for failing wazuh.sh"
grep "boom" "$root5/out" >/dev/null || fail "wazuh.sh stderr not shown"
rm -rf "$root5"

# wazuh.sh --dry-run: pinned version, held package, settings on stdout only, nothing touched
wz="$(mktemp -d)"
bash "$here/wazuh.sh" --dry-run </dev/null >"$wz/out" 2>"$wz/err" || { cat "$wz/err"; fail "wazuh.sh --dry-run failed"; }
grep -F "wazuh-manager=4.14.*" "$wz/err" >/dev/null || fail "wazuh dry run lacks the pinned version"
grep -F "apt-mark hold wazuh-manager" "$wz/err" >/dev/null || fail "wazuh dry run lacks apt-mark hold"
grep -F "agent.conf" "$wz/err" >/dev/null || fail "wazuh dry run lacks the agent.conf trim"
# no enrollment password by default; --enroll-password switches it on
grep -F "agent enrollment: no password on a new manager" "$wz/err" >/dev/null || fail "wazuh dry run does not say enrollment is open"
! grep -F "<use_password>yes</use_password>" "$wz/err" >/dev/null || fail "wazuh dry run requires a password without --enroll-password"
! grep -F "create /var/ossec/etc/authd.pass" "$wz/err" >/dev/null || fail "wazuh dry run creates authd.pass without --enroll-password"
bash "$here/wazuh.sh" --enroll-password --dry-run </dev/null >"$wz/out_pw" 2>"$wz/err_pw" || { cat "$wz/err_pw"; fail "wazuh.sh --enroll-password --dry-run failed"; }
grep -F "<use_password>yes</use_password>" "$wz/err_pw" >/dev/null || fail "--enroll-password dry run lacks the use_password step"
grep -F "create /var/ossec/etc/authd.pass" "$wz/err_pw" >/dev/null || fail "--enroll-password dry run lacks the authd.pass creation"
grep -F "an existing one is kept" "$wz/err_pw" >/dev/null || fail "--enroll-password dry run does not say authd.pass is kept"
[ "$(grep -vc "^WITHHUMAN_WAZUH_" "$wz/out_pw")" = 0 ] || fail "wazuh.sh --enroll-password printed non-setting lines on stdout"
grep -q "^WITHHUMAN_WAZUH_URL=https://127.0.0.1:55000$" "$wz/out" || fail "wazuh dry run: URL line missing"
grep -q "^WITHHUMAN_WAZUH_USER=withhuman$" "$wz/out" || fail "wazuh dry run: user line missing"
grep -Eq "^WITHHUMAN_WAZUH_PASSWORD=.+" "$wz/out" || fail "wazuh dry run: password line missing"
[ "$(grep -Ec "^WITHHUMAN_WAZUH_(CA_FILE|TLS_SKIP_VERIFY)=" "$wz/out")" = 1 ] || fail "wazuh dry run must print exactly one TLS setting"
[ "$(grep -vc "^WITHHUMAN_WAZUH_" "$wz/out")" = 0 ] || fail "wazuh.sh printed non-setting lines on stdout"
# install.sh --with-wazuh --dry-run shows the same commands
bash "$install_sh" --dry-run --with-wazuh --public-name test.local --jev-key k </dev/null >"$wz/inst" 2>&1 || { cat "$wz/inst"; fail "install --with-wazuh --dry-run failed"; }
grep -F "wazuh-manager=4.14.*" "$wz/inst" >/dev/null || fail "install dry run lacks wazuh-manager=4.14.*"
grep -F "apt-mark hold" "$wz/inst" >/dev/null || fail "install dry run lacks apt-mark hold"
! grep -F "create /var/ossec/etc/authd.pass" "$wz/inst" >/dev/null || fail "install dry run creates authd.pass without --wazuh-enroll-password"
grep -F "Wazuh enrollment: no password, agents need only WAZUH_MANAGER" "$wz/inst" >/dev/null || fail "install dry run summary lacks the open enrollment line"
! grep -F "Wazuh enrollment password:" "$wz/inst" >/dev/null || fail "install dry run shows a password without --wazuh-enroll-password"
bash "$install_sh" --dry-run --wazuh-enroll-password --public-name test.local --jev-key k </dev/null >"$wz/inst_pw" 2>&1 \
    || { cat "$wz/inst_pw"; fail "install --wazuh-enroll-password --dry-run failed"; }
grep -F -- "wazuh.sh --enroll-password" "$wz/inst_pw" >/dev/null || fail "install --wazuh-enroll-password did not pass --enroll-password"
grep -F "create /var/ossec/etc/authd.pass" "$wz/inst_pw" >/dev/null || fail "install --wazuh-enroll-password dry run lacks the authd.pass step"
grep -F "Wazuh enrollment password:" "$wz/inst_pw" >/dev/null || fail "install --wazuh-enroll-password summary lacks the password line"
grep -F "1514, 1515" "$wz/inst_pw" >/dev/null || fail "--wazuh-enroll-password does not imply --with-wazuh"
rm -rf "$wz"

# --package: a local .deb instead of packages.wazuh.com, for closed networks
pk="$(mktemp -d)"
make_deb() { # make_deb PACKAGE VERSION OUT
    mkdir -p "$pk/build/DEBIAN"
    printf 'Package: %s\nVersion: %s\nArchitecture: all\nMaintainer: test <test@example.com>\nDescription: test\n' \
        "$1" "$2" >"$pk/build/DEBIAN/control"
    dpkg-deb --build "$pk/build" "$3" >/dev/null 2>&1 || fail "could not build the test package $3"
    rm -rf "$pk/build"
}
good_deb="$pk/wazuh-manager_4.14.11-1_amd64.deb"
make_deb wazuh-manager 4.14.11-1 "$good_deb"
bash "$here/wazuh.sh" --package "$good_deb" --dry-run </dev/null >"$pk/out" 2>"$pk/err" || { cat "$pk/err"; fail "wazuh.sh --package --dry-run failed"; }
grep -F "dpkg -i $good_deb" "$pk/err" >/dev/null || { cat "$pk/err"; fail "--package dry run does not install the local file"; }
grep -F "jq and curl" "$pk/err" >/dev/null || fail "--package dry run does not check for jq and curl"
grep -F "apt-mark hold wazuh-manager" "$pk/err" >/dev/null || fail "--package dry run lacks apt-mark hold"
! grep -F "packages.wazuh.com" "$pk/err" >/dev/null || fail "--package dry run still uses packages.wazuh.com"
! grep -F "apt-get update" "$pk/err" >/dev/null || fail "--package dry run still runs apt-get update"
[ "$(grep -vc "^WITHHUMAN_WAZUH_" "$pk/out")" = 0 ] || fail "wazuh.sh --package printed non-setting lines on stdout"
make_deb wazuh-manager 4.13.2-1 "$pk/old.deb"
if bash "$here/wazuh.sh" --package "$pk/old.deb" --dry-run </dev/null >/dev/null 2>"$pk/err"; then fail "--package accepted wazuh-manager 4.13"; fi
grep -F "4.14" "$pk/err" >/dev/null || { cat "$pk/err"; fail "--package version error does not name 4.14"; }
make_deb wazuh-agent 4.14.11-1 "$pk/agent.deb"
if bash "$here/wazuh.sh" --package "$pk/agent.deb" --dry-run </dev/null >/dev/null 2>"$pk/err"; then fail "--package accepted wazuh-agent"; fi
grep -F "not wazuh-manager" "$pk/err" >/dev/null || { cat "$pk/err"; fail "--package name error unclear"; }
if bash "$here/wazuh.sh" --package "$pk/missing.deb" --dry-run </dev/null >/dev/null 2>"$pk/err"; then fail "--package accepted a missing file"; fi
grep -F "package not found" "$pk/err" >/dev/null || fail "--package missing-file error unclear"
# install.sh --wazuh-package implies --with-wazuh and hands the file to wazuh.sh
bash "$install_sh" --dry-run --wazuh-package "$good_deb" --public-name test.local --jev-key k </dev/null >"$pk/inst" 2>&1 \
    || { cat "$pk/inst"; fail "install --wazuh-package --dry-run failed"; }
grep -F "dpkg -i $good_deb" "$pk/inst" >/dev/null || { cat "$pk/inst"; fail "install --wazuh-package did not pass the file to wazuh.sh"; }
! grep -F "packages.wazuh.com" "$pk/inst" >/dev/null || fail "install --wazuh-package still uses packages.wazuh.com"
grep -F "1514, 1515" "$pk/inst" >/dev/null || fail "install --wazuh-package does not open the Wazuh ports"
pk_root="$(mktemp -d)"
if INSTALL_ROOT="$pk_root" bash "$install_sh" --dry-run --wazuh-package "$pk/missing.deb" --public-name test.local --jev-key k \
    </dev/null >"$pk/inst" 2>&1; then fail "install accepted a missing --wazuh-package"; fi
grep -F "Wazuh package not found" "$pk/inst" >/dev/null || fail "install --wazuh-package missing-file error unclear"
[ ! -e "$pk_root/etc" ] || fail "install.sh wrote files before rejecting a missing --wazuh-package"
rm -rf "$pk" "$pk_root"

# --with-wazuh re-run idempotency: when server.env already has WITHHUMAN_WAZUH_URL,
# install.sh must skip wazuh.sh and keep the existing WITHHUMAN_WAZUH_PASSWORD untouched.
root6="$(mktemp -d)"
mkdir -p "$root6/pkg" "$root6/fakebin"
cp "$here/install.sh" "$here/withhuman-server.service" "$here/server.env.example" "$root6/pkg/"
: >"$root6/pkg/withhuman-server"
for c in systemctl useradd chown curl; do printf '#!/bin/sh\nexit 0\n' >"$root6/fakebin/$c"; chmod +x "$root6/fakebin/$c"; done
cat >"$root6/pkg/wazuh.sh" <<'EOF'
#!/bin/sh
echo "WITHHUMAN_WAZUH_URL=https://127.0.0.1:55000"
echo "WITHHUMAN_WAZUH_USER=withhuman"
echo "WITHHUMAN_WAZUH_PASSWORD=keep-this-password"
echo "WITHHUMAN_WAZUH_TLS_SKIP_VERIFY=1"
EOF
PATH="$root6/fakebin:$PATH" INSTALL_ROOT="$root6/root" bash "$root6/pkg/install.sh" --with-wazuh --public-name test.local --jev-key k \
    </dev/null >"$root6/out1" 2>&1 || { cat "$root6/out1"; fail "initial --with-wazuh install failed"; }
grep -qx "WITHHUMAN_WAZUH_PASSWORD=keep-this-password" "$root6/root/etc/withhuman/server.env" \
    || fail "initial WITHHUMAN_WAZUH_PASSWORD not written"
printf '#!/bin/sh\necho should-not-run >&2\nexit 9\n' >"$root6/pkg/wazuh.sh"
PATH="$root6/fakebin:$PATH" INSTALL_ROOT="$root6/root" bash "$root6/pkg/install.sh" --with-wazuh --public-name test.local \
    </dev/null >"$root6/out2" 2>&1 || { cat "$root6/out2"; fail "re-run --with-wazuh failed instead of skipping wazuh.sh"; }
grep -q "keeping the existing Wazuh settings" "$root6/out2" || { cat "$root6/out2"; fail "skip message missing on --with-wazuh re-run"; }
grep -q "Wazuh enrollment: no password" "$root6/out2" || { cat "$root6/out2"; fail "re-run summary lacks the open enrollment line"; }
# a manager that already requires a password keeps it, and the summary still shows it
mkdir -p "$root6/root/var/ossec/etc" && echo "Enroll1234" >"$root6/root/var/ossec/etc/authd.pass"
printf '<ossec_config>\n  <auth>\n    <use_password>yes</use_password>\n  </auth>\n</ossec_config>\n' \
    >"$root6/root/var/ossec/etc/ossec.conf"
PATH="$root6/fakebin:$PATH" INSTALL_ROOT="$root6/root" bash "$root6/pkg/install.sh" --with-wazuh --public-name test.local \
    </dev/null >"$root6/out3" 2>&1 || { cat "$root6/out3"; fail "second re-run --with-wazuh failed"; }
grep -q "Wazuh enrollment password: Enroll1234 " "$root6/out3" || { cat "$root6/out3"; fail "re-run summary lacks the enrollment password"; }
grep -q "<use_password>yes</use_password>" "$root6/root/var/ossec/etc/ossec.conf" || fail "re-run switched the enrollment password off"
! grep -q "should-not-run" "$root6/out3" || fail "wazuh.sh ran on a --with-wazuh re-run"
! grep -q "should-not-run" "$root6/out2" || fail "wazuh.sh ran on --with-wazuh re-run"
grep -qx "WITHHUMAN_WAZUH_PASSWORD=keep-this-password" "$root6/root/etc/withhuman/server.env" \
    || fail "WITHHUMAN_WAZUH_PASSWORD changed on --with-wazuh re-run"
# --wazuh-enroll-password on an installed manager runs wazuh.sh again, with the flag
cat >"$root6/pkg/wazuh.sh" <<'EOF'
#!/bin/sh
echo "args: $*" >&2
echo "WITHHUMAN_WAZUH_URL=https://127.0.0.1:55000"
echo "WITHHUMAN_WAZUH_PASSWORD=after-enroll"
EOF
PATH="$root6/fakebin:$PATH" INSTALL_ROOT="$root6/root" bash "$root6/pkg/install.sh" --wazuh-enroll-password --public-name test.local \
    </dev/null >"$root6/out4" 2>&1 || { cat "$root6/out4"; fail "re-run --wazuh-enroll-password failed"; }
grep -q "args: --enroll-password" "$root6/out4" || { cat "$root6/out4"; fail "re-run --wazuh-enroll-password did not run wazuh.sh --enroll-password"; }
grep -qx "WITHHUMAN_WAZUH_PASSWORD=after-enroll" "$root6/root/etc/withhuman/server.env" || fail "wazuh.sh settings not replaced"
[ "$(grep -c '^WITHHUMAN_WAZUH_PASSWORD=' "$root6/root/etc/withhuman/server.env")" = 1 ] || fail "duplicate Wazuh password lines"
rm -rf "$root6"

# local/custom Jev without --jev-key writes placeholder key and optional JEV_MODEL
root7="$(mktemp -d)"
env -u JEV_URL -u JEV_MODEL -u JEV_API_KEY INSTALL_ROOT="$root7" \
    bash "$install_sh" --dry-run --public-name test.local \
    --jev-url http://127.0.0.1:11435 --jev-model custom-model \
    </dev/null >"$root7/out" 2>&1 || { cat "$root7/out"; fail "custom Jev without key failed"; }
env7="$root7/etc/withhuman/server.env"
grep -qx "WITHHUMAN_ENV=production" "$env7" || fail "custom Jev: WITHHUMAN_ENV not production"
grep -qx "DECISION_PROVIDER=jev" "$env7" || fail "custom Jev: DECISION_PROVIDER not jev"
grep -qx "JEV_URL=http://127.0.0.1:11435" "$env7" || fail "custom Jev: JEV_URL mismatch"
grep -qx "JEV_MODEL=custom-model" "$env7" || fail "custom Jev: JEV_MODEL mismatch"
grep -qx "JEV_API_KEY=local" "$env7" || fail "custom Jev: JEV_API_KEY placeholder not written"
rm -rf "$root7"

# custom Jev with an explicit --jev-key preserves that key instead of writing "local"
root8="$(mktemp -d)"
env -u JEV_URL -u JEV_MODEL -u JEV_API_KEY INSTALL_ROOT="$root8" \
    bash "$install_sh" --dry-run --public-name test.local \
    --jev-url http://127.0.0.1:11435 --jev-model custom-model --jev-key secret-key \
    </dev/null >"$root8/out" 2>&1 || { cat "$root8/out"; fail "custom Jev with key failed"; }
env8="$root8/etc/withhuman/server.env"
grep -qx "JEV_URL=http://127.0.0.1:11435" "$env8" || fail "custom Jev with key: JEV_URL mismatch"
grep -qx "JEV_MODEL=custom-model" "$env8" || fail "custom Jev with key: JEV_MODEL mismatch"
grep -qx "JEV_API_KEY=secret-key" "$env8" || fail "custom Jev with key: JEV_API_KEY overwritten"
rm -rf "$root8"

# custom Jev without --jev-model omits JEV_MODEL cleanly
root9="$(mktemp -d)"
env -u JEV_URL -u JEV_MODEL -u JEV_API_KEY INSTALL_ROOT="$root9" \
    bash "$install_sh" --dry-run --public-name test.local \
    --jev-url http://127.0.0.1:11435 \
    </dev/null >"$root9/out" 2>&1 || { cat "$root9/out"; fail "custom Jev without model failed"; }
env9="$root9/etc/withhuman/server.env"
grep -qx "JEV_URL=http://127.0.0.1:11435" "$env9" || fail "custom Jev without model: JEV_URL mismatch"
grep -qx "JEV_API_KEY=local" "$env9" || fail "custom Jev without model: JEV_API_KEY placeholder missing"
! grep -q "^JEV_MODEL=" "$env9" || fail "custom Jev without model: JEV_MODEL should be omitted"
rm -rf "$root9"

# invalid JEV_URL values fail early before touching any directories or running Wazuh
for bad_url in \
    "apikey_12345" \
    "http://10.0.0.5:11435" \
    "http://127.999.0.1" \
    "http://localhost.evil.com" \
    "http://localhost@evil.com" \
    "http://127.0.0.1@evil.com:8080" \
    "https://" \
    "https://:8443"; do
    bad_root="$(mktemp -d)"
    if env -u JEV_URL -u JEV_MODEL -u JEV_API_KEY INSTALL_ROOT="$bad_root" \
        bash "$install_sh" --dry-run --public-name test.local --jev-url "$bad_url" \
        </dev/null >"$bad_root/out" 2>&1; then
        rm -rf "$bad_root"
        fail "expected failure for invalid --jev-url $bad_url"
    fi
    grep -q "JEV_URL" "$bad_root/out" || { cat "$bad_root/out"; rm -rf "$bad_root"; fail "error for $bad_url lacks JEV_URL"; }
    grep -q "https" "$bad_root/out" || { cat "$bad_root/out"; rm -rf "$bad_root"; fail "error for $bad_url lacks https"; }
    [ ! -e "$bad_root/etc" ] || { rm -rf "$bad_root"; fail "install.sh created files before rejecting --jev-url $bad_url"; }
    rm -rf "$bad_root"
done

# valid loopback variants (127.0.0.0/8, case-insensitive localhost, IPv6 [::1]) are accepted
for good_url in "http://127.1.2.3:9000/" "http://LOCALHOST:11435" "http://[::1]:11435/v1"; do
    good_root="$(mktemp -d)"
    env -u JEV_URL -u JEV_MODEL -u JEV_API_KEY INSTALL_ROOT="$good_root" \
        bash "$install_sh" --dry-run --public-name test.local --jev-url "$good_url" \
        </dev/null >"$good_root/out" 2>&1 || { cat "$good_root/out"; rm -rf "$good_root"; fail "expected success for --jev-url $good_url"; }
    grep -Fqx "JEV_URL=$good_url" "$good_root/etc/withhuman/server.env" \
        || { rm -rf "$good_root"; fail "JEV_URL mismatch for $good_url"; }
    rm -rf "$good_root"
done

# --admin-from: nothing written by default (admin token from anywhere), written when given,
# kept on a re-run without it
adm="$(mktemp -d)"
adm_env="$adm/etc/withhuman/server.env"
INSTALL_ROOT="$adm" bash "$install_sh" --dry-run --public-name test.local --jev-key k </dev/null >"$adm/out1" 2>&1 \
    || { cat "$adm/out1"; fail "admin default dry-run failed"; }
! grep -q "^WITHHUMAN_ADMIN_ALLOW_FROM=" "$adm_env" || fail "an admin allowlist was written without --admin-from"
[ "$(grep -c "^관리 API:" "$adm/out1")" = 1 ] || fail "summary must have exactly one admin API line"
grep -qxF "관리 API: admin 토큰으로 어디서나 (주소 제한: --admin-from)" "$adm/out1" || fail "summary lacks the open admin API line"
! grep -qF "SSH tunnel" "$adm/out1" || fail "loopback-only note still shown"
INSTALL_ROOT="$adm" bash "$install_sh" --dry-run --public-name test.local --admin-from "10.0.0.5, 192.168.10.0/24" </dev/null >"$adm/out2" 2>&1 \
    || { cat "$adm/out2"; fail "--admin-from re-run failed"; }
[ "$(grep -c '^WITHHUMAN_ADMIN_ALLOW_FROM=' "$adm_env")" = 1 ] || fail "--admin-from left more than one line"
grep -qx "WITHHUMAN_ADMIN_ALLOW_FROM=10.0.0.5,192.168.10.0/24" "$adm_env" || fail "--admin-from not written"
[ "$(grep -c "^관리 API:" "$adm/out2")" = 1 ] || fail "summary must have exactly one admin API line"
grep -qF "관리 API: 10.0.0.5,192.168.10.0/24 에서만" "$adm/out2" || fail "summary lacks the admin allowlist"
[ "$(mode "$adm_env")" = "600" ] || fail "server.env mode changed by --admin-from"
INSTALL_ROOT="$adm" bash "$install_sh" --dry-run --public-name test.local </dev/null >"$adm/out3" 2>&1 \
    || { cat "$adm/out3"; fail "re-run without --admin-from failed"; }
grep -qx "WITHHUMAN_ADMIN_ALLOW_FROM=10.0.0.5,192.168.10.0/24" "$adm_env" || fail "admin allowlist not kept on re-run"
rm -rf "$adm"
for bad_from in "" "," "10.0.0.5;rm -rf /" "any" "10.0.0.5 # x" \
    "10.0.0.5/" "abc" "1.2.3.4.5" "256.1.1.1" "010.0.0.1" "10.0.0.0/33" "10.0.0.0/08" "1.2.3" \
    "fd00::/129" "1::2::3" "12345::" ":1::2" "1:2:3:4:5:6:7" "::ffff:1.2.3" "fd00::5/" "10.0.0.5,abc"; do
    bad_root="$(mktemp -d)"
    if INSTALL_ROOT="$bad_root" bash "$install_sh" --dry-run --public-name test.local --jev-key k --admin-from "$bad_from" \
        </dev/null >"$bad_root/out" 2>&1; then
        rm -rf "$bad_root"
        fail "expected failure for --admin-from '$bad_from'"
    fi
    grep -q -- "--admin-from" "$bad_root/out" || { cat "$bad_root/out"; rm -rf "$bad_root"; fail "error for --admin-from '$bad_from' unclear"; }
    [ ! -e "$bad_root/etc" ] || { rm -rf "$bad_root"; fail "install.sh wrote files before rejecting --admin-from '$bad_from'"; }
    rm -rf "$bad_root"
done
# every form the server accepts (see parse_admin_allow's tests) passes
for good_from in "10.0.0.5" "0.0.0.0/0" "192.168.10.0/24" "fd00::/8" "::1" "::" "::ffff:10.0.0.5" \
    "1:2:3:4:5:6:7:8/128" "1:2:3:4:5:6:1.2.3.4" "FE80::1" "10.0.0.5,fd00::5,"; do
    good_root="$(mktemp -d)"
    INSTALL_ROOT="$good_root" bash "$install_sh" --dry-run --public-name test.local --jev-key k --admin-from "$good_from" \
        </dev/null >"$good_root/out" 2>&1 || { cat "$good_root/out"; rm -rf "$good_root"; fail "--admin-from '$good_from' refused"; }
    rm -rf "$good_root"
done

echo "PASS: install.sh dry-run"
