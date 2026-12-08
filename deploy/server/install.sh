#!/usr/bin/env bash
# Installs withhuman-server from the unpacked release folder.
#   sudo ./install.sh [--with-wazuh] [--wazuh-package DEB] [--public-name NAME] [--cert PEM --key PEM]
#                     [--jev-url URL] [--jev-model MODEL] [--jev-key KEY] [--admin-from LIST] [--dry-run]
#   sudo ./install.sh --renew-cert [--new-ca] [--dry-run]
# --wazuh-package installs the Wazuh manager from that local .deb (closed networks) and
# --wazuh-enroll-password makes agents enroll with a password; both imply --with-wazuh. --admin-from limits the admin API to those addresses or networks
# (comma-separated; without it the admin token works from anywhere). --renew-cert issues a
# new server certificate from the CA this script made, kept in /etc/withhuman/tls (PCs change
# nothing);
# --new-ca makes a new CA too, which every PC must then trust again.
# Every path is prefixed with ${INSTALL_ROOT:-} so --dry-run (and the test) can write to a
# scratch directory instead of the real system.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="${INSTALL_ROOT:-}"
svc_user=withhuman

with_wazuh=0
wazuh_package=""
wazuh_enroll=0
dry_run=0
public_name=""
cert_src=""
key_src=""
jev_url="${JEV_URL-}"
jev_model="${JEV_MODEL-}"
jev_key="${JEV_API_KEY-}"
jev_url_given=0
admin_from=""
admin_from_given=0
renew_cert=0
new_ca=0
[ -n "${JEV_URL+x}" ] && jev_url_given=1

die() { echo "error: $*" >&2; exit 1; }
# Scratch folders (a dry run's root, the staging of new certificates), removed at exit.
temp_dirs=()
trap 'rm -rf "${temp_dirs[@]}"' EXIT

while [ $# -gt 0 ]; do
    case "$1" in
        --with-wazuh) with_wazuh=1 ;;
        --wazuh-package) [ $# -ge 2 ] || die "--wazuh-package needs a value"; wazuh_package="$2"; with_wazuh=1; shift ;;
        --wazuh-enroll-password) wazuh_enroll=1; with_wazuh=1 ;;
        --dry-run) dry_run=1 ;;
        --public-name) [ $# -ge 2 ] || die "--public-name needs a value"; public_name="$2"; shift ;;
        --cert) [ $# -ge 2 ] || die "--cert needs a value"; cert_src="$2"; shift ;;
        --key) [ $# -ge 2 ] || die "--key needs a value"; key_src="$2"; shift ;;
        --jev-url) [ $# -ge 2 ] || die "--jev-url needs a value"; jev_url="$2"; jev_url_given=1; shift ;;
        --jev-model) [ $# -ge 2 ] || die "--jev-model needs a value"; jev_model="$2"; shift ;;
        --jev-key) [ $# -ge 2 ] || die "--jev-key needs a value"; jev_key="$2"; shift ;;
        --admin-from) [ $# -ge 2 ] || die "--admin-from needs a value"; admin_from="$2"; admin_from_given=1; shift ;;
        --renew-cert) renew_cert=1 ;;
        --new-ca) new_ca=1; renew_cert=1 ;;
        -h|--help) sed -n '2,14p' "$0"; exit 0 ;;
        *) die "unknown option: $1" ;;
    esac
    shift
done

# A dry run must not touch the real system: without INSTALL_ROOT it gets a scratch root.
if [ "$dry_run" = 1 ] && [ -z "$root" ]; then
    root="$(mktemp -d)"
    temp_dirs+=("$root")
    echo "[dry-run] writing under the scratch root $root, removed at exit"
fi
bin_dir="$root/opt/withhuman/bin"
data_dir="$root/var/lib/withhuman"
conf_dir="$root/etc/withhuman"
tls_dir="$conf_dir/tls"
env_file="$conf_dir/server.env"
unit_file="$root/etc/systemd/system/withhuman-server.service"

if [ -n "$cert_src" ] || [ -n "$key_src" ]; then
    if [ -z "$cert_src" ] || [ -z "$key_src" ]; then die "--cert and --key go together"; fi
    [ -f "$cert_src" ] || die "certificate not found: $cert_src"
    [ -f "$key_src" ] || die "key not found: $key_src"
fi
if [ -n "$wazuh_package" ]; then
    [ -f "$wazuh_package" ] || die "Wazuh package not found: $wazuh_package"
    wazuh_package="$(cd "$(dirname "$wazuh_package")" && pwd)/$(basename "$wazuh_package")"
fi
if [ "$dry_run" = 0 ] && [ -z "$root" ] && [ "$(id -u)" != 0 ]; then
    die "run as root (sudo ./install.sh)"
fi
case "$jev_url$jev_key$jev_model$public_name$admin_from" in *$'\n'*) die "values must be single-line" ;; esac

# An IPv4 address as the server reads it: four octets 0-255, no leading zeros.
valid_ipv4() {
    local octet
    [[ "$1" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
    for octet in "${BASH_REMATCH[@]:1}"; do
        [[ "$octet" =~ ^(0|[1-9][0-9]*)$ ]] && [ "$octet" -le 255 ] || return 1
    done
}

# An IPv6 address: groups of 1-4 hex digits, at most one "::", optionally ending in IPv4.
valid_ipv6() {
    local addr="$1" groups=0 left right part double=0 group
    local -a split
    [[ "$addr" == *:* ]] || return 1
    if [[ "$addr" =~ ^(.*:)([0-9]+\.[0-9.]+)$ ]]; then
        addr="${BASH_REMATCH[1]}"
        valid_ipv4 "${BASH_REMATCH[2]}" || return 1
        groups=2
        [[ "$addr" == *:: ]] || addr="${addr%:}"
    fi
    if [[ "$addr" == *::* ]]; then
        double=1
        left="${addr%%::*}"
        right="${addr#*::}"
        [[ "$right" != *::* ]] || return 1
    else
        left="$addr"
        right=""
    fi
    for part in "$left" "$right"; do
        [ -n "$part" ] || continue
        IFS=':' read -r -a split <<<"$part"
        [[ "$part" != :* && "$part" != *: ]] || return 1
        for group in "${split[@]}"; do
            [[ "$group" =~ ^[0-9A-Fa-f]{1,4}$ ]] || return 1
            groups=$((groups + 1))
        done
    done
    if [ "$double" = 1 ]; then [ "$groups" -le 7 ]; else [ "$groups" = 8 ]; fi
}

# One --admin-from entry: an address, or a network with a prefix (/0-32 or /0-128).
valid_net() {
    local addr="${1%%/*}" prefix="" max
    if [[ "$1" == */* ]]; then
        prefix="${1#*/}"
        [[ "$prefix" =~ ^(0|[1-9][0-9]{0,2})$ ]] || return 1
    fi
    if valid_ipv4 "$addr"; then
        max=32
    elif valid_ipv6 "$addr"; then
        max=128
    else
        return 1
    fi
    [ -z "$prefix" ] || [ "$prefix" -le "$max" ]
}

# Checked entry by entry before anything is written: the server refuses to start on a bad
# value, and a typo must not leave it restarting in a loop.
if [ "$admin_from_given" = 1 ]; then
    admin_from="${admin_from// /}"
    [ -n "${admin_from//,/}" ] \
        || die "--admin-from takes IP addresses or networks separated by commas, e.g. 10.0.0.5,192.168.10.0/24"
    IFS=',' read -r -a admin_entries <<<"$admin_from"
    for entry in "${admin_entries[@]}"; do
        [ -n "$entry" ] || continue
        valid_net "$entry" \
            || die "--admin-from: '$entry' is not an IP address or network (e.g. 10.0.0.5, 192.168.10.0/24, fd00::/8)"
    done
fi
# The name goes into certificate extensions, where a comma or space would change their meaning.
if [ -n "$public_name" ] && ! [[ "$public_name" =~ ^[A-Za-z0-9.:-]+$ ]]; then
    die "--public-name takes one domain name or IP address"
fi

# Runs a system-changing command, or just prints it under --dry-run.
run() {
    if [ "$dry_run" = 1 ]; then echo "[dry-run] $*"; else "$@"; fi
}

# Hands a path to the service account; a dry run has no such account.
give_to_service() {
    run chown "$1" "$2"
}

is_ip() {
    [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || [[ "$1" == *:* && "$1" =~ ^[0-9a-fA-F:]+$ ]]
}

validate_jev_url() {
    local url="${1,,}"
    if [[ "$url" =~ ^https://[^[:space:]/?#:@][^[:space:]]*$ ]]; then
        return 0
    fi
    if [[ "$url" =~ ^http://(127(\.(25[0-5]|2[0-4][0-9]|[01]?[0-9]{1,2})){3}|localhost|\[::1\])(:[0-9]+)?(/[^[:space:]]*)?$ ]]; then
        return 0
    fi
    die "JEV_URL must use https in production, or http to this machine (loopback)"
}

env_value() { grep "^$1=" "$env_file" 2>/dev/null | head -n1 | cut -d= -f2- || true; }

# The self-signed CA's name constraints: it can sign for this server's name and nothing else,
# so the root every PC trusts cannot be used to pose as another site. A domain name also
# excludes every IP address; an IP address also limits DNS names to itself, which no real
# domain is.
ca_constraints() {
    local name="$1"
    if [[ "$name" == *:* ]]; then
        echo "critical,permitted;DNS:$name,permitted;IP:$name/FFFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF"
    elif is_ip "$name"; then
        echo "critical,permitted;DNS:$name,permitted;IP:$name/255.255.255.255"
    else
        echo "critical,permitted;DNS:$name,excluded;IP:0.0.0.0/0.0.0.0,excluded;IP:::/::"
    fi
}

# issue_ca NAME DIR: a CA for NAME alone, DIR/ca.pem and DIR/ca.key. Ten years, so that the
# server certificate can be renewed from it several times without touching the PCs.
issue_ca() {
    openssl req -x509 -newkey rsa:3072 -nodes -days 3650 \
        -keyout "$2/ca.key" -out "$2/ca.pem" \
        -subj "/CN=WithHuman Server CA" \
        -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -addext "nameConstraints=$(ca_constraints "$1")" >/dev/null 2>&1 \
        || die "openssl could not create the CA"
}

# issue_leaf NAME DIR: DIR/server.key and DIR/server.crt for NAME, signed by DIR/ca.pem and
# DIR/ca.key. An end-entity certificate under a CA, as rustls/webpki clients require (they
# reject a self-signed CA:TRUE certificate as a server's).
issue_leaf() {
    local name="$1" dir="$2" san
    if is_ip "$name"; then san="IP:$name"; else san="DNS:$name"; fi
    openssl req -new -newkey rsa:3072 -nodes \
        -keyout "$dir/server.key" -out "$dir/server.csr" \
        -subj "/CN=$name" >/dev/null 2>&1 || die "openssl could not create the server key"
    printf '%s\n' "basicConstraints=critical,CA:FALSE" "keyUsage=critical,digitalSignature,keyEncipherment" \
        "extendedKeyUsage=serverAuth" "subjectAltName=$san" >"$dir/leaf.ext"
    openssl x509 -req -days 825 \
        -in "$dir/server.csr" \
        -CA "$dir/ca.pem" -CAkey "$dir/ca.key" \
        -set_serial "0x$(openssl rand -hex 16)" \
        -extfile "$dir/leaf.ext" \
        -out "$dir/server.crt" >/dev/null 2>&1 || die "openssl could not sign the server certificate"
    openssl verify -CAfile "$dir/ca.pem" "$dir/server.crt" >/dev/null \
        || die "the new server certificate does not verify against the CA"
}

# install_tls DIR [ca]: the server key and certificate from DIR into the TLS folder, and the
# CA with them when asked. The CA key stays root's alone: the service never needs it.
install_tls() {
    install -m 600 "$1/server.key" "$tls_dir/server.key"
    install -m 644 "$1/server.crt" "$tls_dir/server.crt"
    if [ "${2:-}" = ca ]; then
        install -m 644 "$1/ca.pem" "$tls_dir/ca.pem"
        install -m 600 "$1/ca.key" "$tls_dir/ca.key"
        run chown root:root "$tls_dir/ca.key"
    fi
    give_to_service "$svc_user:$svc_user" "$tls_dir/server.key"
}

# The name a certificate was issued for: its first DNS or IP subject alternative name.
cert_name() {
    local names
    names="$(openssl x509 -in "$1" -noout -ext subjectAltName 2>/dev/null)" || return 0
    awk -F', ' '$1 ~ /^ *(DNS|IP Address):/ { sub(/^ *(DNS|IP Address):/, "", $1); print $1; exit }' <<<"$names"
}

collector_port() {
    local port
    port="$(env_value WITHHUMAN_PUBLIC_ADDR)"; port="${port##*:}"
    echo "${port:-8080}"
}

wait_healthy() {
    local port ok=0
    port="$(collector_port)"
    if [ "$dry_run" = 1 ]; then
        echo "[dry-run] wait up to 60s for https://127.0.0.1:$port/healthz"
        return
    fi
    for _ in $(seq 1 60); do
        if curl -fsk "https://127.0.0.1:$port/healthz" >/dev/null 2>&1; then ok=1; break; fi
        sleep 1
    done
    [ "$ok" = 1 ] || die "the server did not become healthy in 60s: journalctl -u withhuman-server"
}

# --renew-cert: only the certificate changes; the binary, server.env and data stay as they are.
if [ "$renew_cert" = 1 ]; then
    [ -z "$cert_src" ] || die "--renew-cert re-issues the self-signed certificate; to install your own, run install.sh --cert PEM --key PEM"
    [ -f "$tls_dir/server.crt" ] || die "no certificate in $tls_dir to renew; install first"
    old_name="$(cert_name "$tls_dir/server.crt")"
    name="${public_name:-$old_name}"
    [ -n "$name" ] || die "cannot read the name in $tls_dir/server.crt; pass --public-name"
    stage="$(mktemp -d)"
    temp_dirs+=("$stage")
    chmod 700 "$stage"
    if [ "$new_ca" = 0 ]; then
        [ -f "$tls_dir/ca.pem" ] || die "$tls_dir/server.crt was not issued by this script's CA; install a new one with --cert and --key"
        if [ ! -f "$tls_dir/ca.key" ]; then
            die "$tls_dir/ca.key is missing (older installs deleted it), so a new CA must be distributed to every PC: run install.sh --renew-cert --new-ca"
        fi
        if ! openssl x509 -checkend $((30 * 86400)) -noout -in "$tls_dir/ca.pem" >/dev/null; then
            die "the CA expires within 30 days, so a new CA must be distributed to every PC: run install.sh --renew-cert --new-ca"
        fi
        [ "$name" = "$old_name" ] || die "the CA signs for $old_name only; a certificate for $name needs --new-ca"
        cp "$tls_dir/ca.pem" "$tls_dir/ca.key" "$stage/"
        issue_leaf "$name" "$stage"
        install_tls "$stage"
    else
        issue_ca "$name" "$stage"
        issue_leaf "$name" "$stage"
        install_tls "$stage" ca
    fi
    rm -f "$tls_dir/ca.srl"
    run systemctl restart withhuman-server
    wait_healthy
    echo "server certificate for $name renewed, valid until $(openssl x509 -enddate -noout -in "$tls_dir/server.crt" | cut -d= -f2)"
    if [ "$new_ca" = 1 ]; then
        echo "NEW CA: install /etc/withhuman/tls/ca.pem on every PC again (and on the security officer's PC, for sslrootcert)"
    else
        echo "the CA is unchanged (valid until $(openssl x509 -enddate -noout -in "$tls_dir/ca.pem" | cut -d= -f2)); PCs need no change"
    fi
    exit 0
fi

# Jev settings are only needed for a fresh server.env; check them before changing anything.
if [ ! -f "$env_file" ]; then
    if [ "$jev_url_given" = 0 ] && [ -z "$jev_model" ] && [ -z "$jev_key" ] && [ "$dry_run" = 0 ] && [ -t 0 ]; then
        read -r -p "Jev URL (empty = TypeSafe Jev): " jev_url
        if [ -z "$jev_url" ]; then
            read -r -s -p "Jev API key: " jev_key; echo
        else
            validate_jev_url "$jev_url"
            if [ -z "$jev_model" ]; then read -r -p "Jev model (empty = default): " jev_model; fi
            if [ -z "$jev_key" ]; then read -r -s -p "Jev API key (empty if not required): " jev_key; echo; fi
        fi
    fi
    [ -z "$jev_url" ] || validate_jev_url "$jev_url"
    if [ -z "$jev_url" ] && [ -z "$jev_key" ] && [ "$dry_run" = 0 ]; then
        die "TypeSafe's Jev needs a key: pass --jev-key KEY (or --jev-url URL for your own Jev)"
    fi
    if [ -n "$jev_url" ] && [ -z "$jev_key" ]; then
        jev_key="local"
    fi
fi

# 1. account, directories, binary
if ! id "$svc_user" >/dev/null 2>&1; then
    run useradd --system --home-dir /var/lib/withhuman --shell /usr/sbin/nologin "$svc_user"
fi
umask 022
mkdir -p "$bin_dir" "$conf_dir" "$(dirname "$unit_file")"
mkdir -p "$data_dir" && chmod 700 "$data_dir"
give_to_service "$svc_user:$svc_user" "$data_dir"
if [ -f "$here/withhuman-server" ]; then
    install -m 755 "$here/withhuman-server" "$bin_dir/withhuman-server"
elif [ "$dry_run" = 1 ]; then
    echo "[dry-run] withhuman-server binary not found next to install.sh, skipped"
else
    die "withhuman-server binary not found in $here"
fi
install -m 644 "$here/withhuman-server.service" "$unit_file"

# 2. certificates: shared by the Collector and PostgreSQL. PostgreSQL refuses a key that
# group or others can read, so the key is 0600 and owned by the service account.
mkdir -p "$tls_dir" && chmod 750 "$tls_dir"
run chown "root:$svc_user" "$tls_dir"
self_signed=0
if [ -n "$cert_src" ]; then
    install -m 644 "$cert_src" "$tls_dir/server.crt"
    install -m 600 "$key_src" "$tls_dir/server.key"
elif [ -f "$tls_dir/server.crt" ] && [ -f "$tls_dir/server.key" ]; then
    echo "keeping the existing certificate in $tls_dir"
    [ -f "$tls_dir/ca.pem" ] && self_signed=1
    if ! openssl x509 -checkend $((30 * 86400)) -noout -in "$tls_dir/server.crt" >/dev/null 2>&1; then
        echo "NOTE: $tls_dir/server.crt expires within 30 days; renew it with: sudo ./install.sh --renew-cert"
    fi
else
    [ -n "$public_name" ] || die "pass --public-name <domain or IP> (for the self-signed certificate), or --cert and --key"
    # The CA key is kept (root only) for --renew-cert; its name constraints mean it can sign
    # for this server alone.
    stage="$(mktemp -d)"
    temp_dirs+=("$stage")
    chmod 700 "$stage"
    issue_ca "$public_name" "$stage"
    issue_leaf "$public_name" "$stage"
    install_tls "$stage" ca
    self_signed=1
fi
give_to_service "$svc_user:$svc_user" "$tls_dir/server.key"

# 3. server.env: written once; an upgrade must keep the PG password and tokens.
if [ -f "$env_file" ]; then
    echo "keeping the existing $env_file (secrets unchanged)"
else
    (
        umask 077
        {
            sed -e '/^WITHHUMAN_PG_PASSWORD=/d' -e '/^WITHHUMAN_VIEWER_PASSWORD=/d' \
                -e '/^WITHHUMAN_ADMIN_TOKEN=/d' -e '/^#/d' -e '/^$/d' \
                "$here/server.env.example"
            echo "WITHHUMAN_PG_PASSWORD=$(openssl rand -hex 32)"
            echo "WITHHUMAN_VIEWER_PASSWORD=$(openssl rand -hex 32)"
            echo "WITHHUMAN_ADMIN_TOKEN=$(openssl rand -hex 32)"
            [ -z "$jev_url" ] || echo "JEV_URL=$jev_url"
            [ -z "$jev_model" ] || echo "JEV_MODEL=$jev_model"
            [ -z "$jev_key" ] || echo "JEV_API_KEY=$jev_key"
        } >"$env_file"
    )
fi
# Who may use the admin API: given now, or kept from before; no line means the admin token
# alone.
if [ -n "$admin_from" ]; then
    sed -i '/^WITHHUMAN_ADMIN_ALLOW_FROM=/d' "$env_file"
    echo "WITHHUMAN_ADMIN_ALLOW_FROM=$admin_from" >>"$env_file"
fi
chmod 600 "$env_file"
run chown "root:$svc_user" "$env_file"

# 4. Wazuh
if [ "$with_wazuh" = 1 ]; then
    # --wazuh-enroll-password on an installed manager runs wazuh.sh again to switch it on; its
    # new WITHHUMAN_WAZUH_* lines replace the old ones below.
    if [ -n "$(env_value WITHHUMAN_WAZUH_URL)" ] && [ "$wazuh_enroll" = 0 ]; then
        echo "keeping the existing Wazuh settings in $env_file (run wazuh.sh directly to reconfigure)"
    else
        [ -f "$here/wazuh.sh" ] || die "--with-wazuh needs wazuh.sh next to install.sh, and it is missing"
        wazuh_args=()
        [ -z "$wazuh_package" ] || wazuh_args=(--package "$wazuh_package")
        [ "$wazuh_enroll" = 0 ] || wazuh_args+=(--enroll-password)
        if [ "$dry_run" = 1 ]; then
            echo "[dry-run] bash $here/wazuh.sh ${wazuh_args[*]}  (its WITHHUMAN_WAZUH_* lines go into $env_file); it would run:"
            bash "$here/wazuh.sh" "${wazuh_args[@]}" --dry-run >/dev/null || die "wazuh.sh --dry-run failed"
        else
            wazuh_out="$(bash "$here/wazuh.sh" "${wazuh_args[@]}")" || die "wazuh.sh failed (its output is above)"
            wazuh_lines="$(printf '%s\n' "$wazuh_out" | grep '^WITHHUMAN_WAZUH_' || true)"
            [ -n "$wazuh_lines" ] || die "wazuh.sh returned no settings"
            while IFS= read -r line; do
                sed -i "/^${line%%=*}=/d" "$env_file"
                echo "$line" >>"$env_file"
            done <<<"$wazuh_lines"
        fi
    fi
fi

# 5. start and wait for /healthz
run systemctl daemon-reload
run systemctl enable withhuman-server
# restart, not just --now: on an upgrade the old process would keep running the old binary
run systemctl restart withhuman-server
public_port="$(collector_port)"
pg_port="$(env_value WITHHUMAN_PG_PORT)"; pg_port="${pg_port:-15432}"
wait_healthy

# 6. what the security officer needs
name="${public_name:-<server name>}"
echo
echo "== WithHuman server installed =="
echo "Collector:      https://$name:$public_port"
# verify-full: sslmode=require would not check the certificate, and a man in the middle could
# take the viewer password, which reads every record.
viewer_url="postgres://withhuman_viewer@$name:$pg_port/withhuman?sslmode=verify-full"
if [ "$self_signed" = 1 ]; then
    echo "PostgreSQL:     $viewer_url&sslrootcert=<ca.pem>"
    echo "                copy /etc/withhuman/tls/ca.pem to the officer's PC and point sslrootcert at it,"
    echo "                or use sslrootcert=system after installing it in the OS store"
else
    echo "PostgreSQL:     $viewer_url&sslrootcert=system"
fi
echo "viewer password: $(env_value WITHHUMAN_VIEWER_PASSWORD)"
echo "admin token:     $(env_value WITHHUMAN_ADMIN_TOKEN)"
admin_allow="$(env_value WITHHUMAN_ADMIN_ALLOW_FROM)"
if [ -n "$admin_allow" ]; then
    echo "관리 API: $admin_allow 에서만 (admin 토큰 필요)"
else
    echo "관리 API: admin 토큰으로 어디서나 (주소 제한: --admin-from)"
fi
if [ "$self_signed" = 1 ]; then
    echo "CA file:        /etc/withhuman/tls/ca.pem  (give this to clients)"
fi
# Agents enroll with this password when the manager requires one (wazuh.sh creates it once
# and never rotates it); a password switched on before stays on without the flag.
authd_pass="$root/var/ossec/etc/authd.pass"
ossec_conf="$root/var/ossec/etc/ossec.conf"
enroll_on="$wazuh_enroll"
if [ -r "$ossec_conf" ] && grep -q '<use_password>yes</use_password>' <<<"$(sed -n '/<auth>/,/<\/auth>/p' "$ossec_conf")"; then
    enroll_on=1
fi
if [ "$enroll_on" = 1 ]; then
    if [ -r "$authd_pass" ]; then
        echo "Wazuh enrollment password: $(head -n1 "$authd_pass" | tr -d '\r\n')  (WAZUH_REGISTRATION_PASSWORD on each agent; kept in /var/ossec/etc/authd.pass)"
    else
        echo "Wazuh enrollment password: in /var/ossec/etc/authd.pass (not found or not readable)"
    fi
elif [ "$with_wazuh" = 1 ] || [ -r "$ossec_conf" ]; then
    echo "Wazuh enrollment: no password, agents need only WAZUH_MANAGER (to require one: --wazuh-enroll-password)"
fi
ports="$public_port, $pg_port"
[ "$with_wazuh" = 1 ] && ports="$ports, 1514, 1515"
echo "Open in the firewall: $ports"
echo "On this server use: psql -h 127.0.0.1 -p $pg_port -U withhuman_viewer withhuman  (there is no unix-socket access)"
