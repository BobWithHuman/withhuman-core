#!/usr/bin/env bash
# Installs a Wazuh manager (no indexer, dashboard or Filebeat) and creates the read-only
# API account the engine uses. Called by install.sh --with-wazuh, or run on its own:
#   sudo ./wazuh.sh [--dry-run]
# stdout carries only the WITHHUMAN_WAZUH_* settings (install.sh copies them into
# server.env); everything meant for a person goes to stderr.
# Env: WAZUH_ADMIN_USER / WAZUH_ADMIN_PASSWORD  admin API login if it is no longer wazuh/wazuh
#      WAZUH_MANAGER_NAME                       name agents should connect to (default: hostname -f)
set -euo pipefail

# Checked on 4.14.11: the engine's Wazuh client targets the 4.14 API, so the package is pinned.
wazuh_version='4.14.*'
api_url=https://127.0.0.1:55000
api_user=withhuman
# Package-only installs ship this admin login; the security team is expected to change it.
admin_user="${WAZUH_ADMIN_USER:-wazuh}"
admin_password="${WAZUH_ADMIN_PASSWORD:-wazuh}"
# Built-in role with agent:read and syscollector:read, all the engine needs.
role_name='readonly'
keyring=/usr/share/keyrings/wazuh.gpg

dry_run=0
case "${1:-}" in
    --dry-run) dry_run=1 ;;
    "") ;;
    *) echo "usage: wazuh.sh [--dry-run]" >&2; exit 2 ;;
esac

log() { echo "$*" >&2; }
die() { log "error: $*"; exit 1; }
run() {
    if [ "$dry_run" = 1 ]; then log "[dry-run] $*"; else "$@"; fi
}

# The API's own certificate is self-signed (CN wazuh.com, SAN DNS:localhost only), so it
# never verifies for 127.0.0.1. The API listens on loopback only here, so skipping
# verification costs nothing the machine's own boundary does not already give.
tls_line='WITHHUMAN_WAZUH_TLS_SKIP_VERIFY=1'
tls_why='the Wazuh API certificate is self-signed for localhost, not 127.0.0.1, so the engine skips verification (loopback only)'

if [ "$dry_run" = 1 ]; then
    run "curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor > $keyring"
    run "echo 'deb [signed-by=$keyring] https://packages.wazuh.com/4.x/apt/ stable main' > /etc/apt/sources.list.d/wazuh.list"
    run apt-get update
    run apt-get install -y "wazuh-manager=$wazuh_version"
    run apt-mark hold wazuh-manager
    run "trim /var/ossec/etc/ossec.conf (backup ossec.conf.withhuman.bak): disable rootcheck, syscheck, sca, vulnerability-detection, indexer, cis-cat, osquery, docker-listener"
    run "write /var/ossec/etc/shared/default/agent.conf (syscollector hardware/os/packages/processes every 1h; syscheck, rootcheck, sca off)"
    run systemctl enable wazuh-manager
    run systemctl restart wazuh-manager
    run "wait for $api_url, then create/reset user $api_user with role $role_name through the API"
    log "$tls_why"
    echo "WITHHUMAN_WAZUH_URL=$api_url"
    echo "WITHHUMAN_WAZUH_USER=$api_user"
    echo "WITHHUMAN_WAZUH_PASSWORD=dry-run"
    echo "$tls_line"
    exit 0
fi

[ "$(id -u)" = 0 ] || die "run as root (sudo ./wazuh.sh)"

# 1-2. install the manager (skipped when it is already there)
status="$(dpkg-query -W -f='${Status}' wazuh-manager 2>/dev/null || true)"
# apt-mark hold turns the first word into "hold", so match only the tail
if [[ "$status" == *' ok installed' ]]; then
    log "wazuh-manager is already installed, skipping the install"
else
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq >&2
    apt-get install -y -qq curl gpg jq ca-certificates >&2
    curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor >"$keyring"
    chmod 644 "$keyring"
    echo "deb [signed-by=$keyring] https://packages.wazuh.com/4.x/apt/ stable main" >/etc/apt/sources.list.d/wazuh.list
    apt-get update -qq >&2
    apt-get install -y "wazuh-manager=$wazuh_version" >&2
    apt-mark hold wazuh-manager >&2
fi
command -v jq >/dev/null || { apt-get install -y -qq jq >&2; }


# Device identification only: the engine reads agents and syscollector inventory, so the
# security features that need an indexer or a GUI are switched off. Each sed only flips the
# flag inside its own block, so a second run changes nothing.
ossec_conf=/var/ossec/etc/ossec.conf
agent_conf=/var/ossec/etc/shared/default/agent.conf
agent_marker='<!-- managed by withhuman wazuh.sh -->'
conf_changed=0

trim_manager_conf() {
    local before
    before="$(cksum <"$ossec_conf")"
    [ -f "$ossec_conf.withhuman.bak" ] || cp -p "$ossec_conf" "$ossec_conf.withhuman.bak"
    local tag
    for tag in rootcheck syscheck; do
        sed -i -E "/<$tag>/,/<\/$tag>/ s|<disabled>no</disabled>|<disabled>yes</disabled>|" "$ossec_conf"
    done
    for tag in sca vulnerability-detection indexer; do
        sed -i -E "/<$tag>/,/<\/$tag>/ s|<enabled>yes</enabled>|<enabled>no</enabled>|" "$ossec_conf"
    done
    for tag in cis-cat osquery docker-listener; do
        sed -i -E "/<wodle name=\"$tag\">/,/<\/wodle>/ s|<disabled>no</disabled>|<disabled>yes</disabled>|" "$ossec_conf"
    done
    [ "$before" = "$(cksum <"$ossec_conf")" ] || conf_changed=1
}

write_agent_conf() {
    local new
    new="$(mktemp)"
    cat >"$new" <<AGENT
<agent_config>
  $agent_marker
  <wodle name="syscollector">
    <disabled>no</disabled>
    <interval>1h</interval>
    <scan_on_start>yes</scan_on_start>
    <hardware>yes</hardware>
    <os>yes</os>
    <packages>yes</packages>
    <processes>yes</processes>
    <network>no</network>
    <ports all="no">no</ports>
    <users>no</users>
    <groups>no</groups>
    <services>no</services>
    <browser_extensions>no</browser_extensions>
  </wodle>
  <syscheck>
    <disabled>yes</disabled>
  </syscheck>
  <rootcheck>
    <disabled>yes</disabled>
  </rootcheck>
  <sca>
    <enabled>no</enabled>
  </sca>
</agent_config>
AGENT
    if ! cmp -s "$new" "$agent_conf"; then
        if [ -f "$agent_conf" ] && ! grep -qF "$agent_marker" "$agent_conf" && [ -s "$agent_conf" ] \
            && grep -qv -E '^\s*(<\?|<!--|</?agent_config>|$)' "$agent_conf" 2>/dev/null; then
            [ -f "$agent_conf.withhuman.bak" ] || cp -p "$agent_conf" "$agent_conf.withhuman.bak"
        fi
        cat "$new" >"$agent_conf"
        chown wazuh:wazuh "$agent_conf"
        chmod 660 "$agent_conf"
        conf_changed=1
    fi
    rm -f "$new"
    /var/ossec/bin/verify-agent-conf -f "$agent_conf" >&2 || die "Wazuh rejected the agent.conf this script wrote ($agent_conf)"
}

trim_manager_conf
write_agent_conf
log "Log collection set locally in each agent's own ossec.conf is not changed by this."

# 3. start it (restart when the trim above changed the config): systemd when it is PID 1,
# the manager's own control script otherwise
if [ -d /run/systemd/system ]; then
    systemctl enable wazuh-manager >&2
    if [ "$conf_changed" = 1 ]; then systemctl restart wazuh-manager >&2; else systemctl start wazuh-manager >&2; fi
elif [ "$conf_changed" = 1 ]; then
    /var/ossec/bin/wazuh-control restart >&2
else
    /var/ossec/bin/wazuh-control start >&2 || true
fi
log "waiting for the Wazuh API at $api_url ..."
ready=0
for _ in $(seq 1 90); do
    code="$(curl -sk -o /dev/null -w '%{http_code}' "$api_url/" || true)"
    if [ "$code" != 000 ]; then ready=1; break; fi
    sleep 2
done
[ "$ready" = 1 ] || die "the Wazuh API did not answer within 3 minutes"

# curl reads the login from a config stream so passwords stay out of the process list.
api() { # api METHOD PATH [JSON]; prints the body, fails on HTTP >= 400
    local method="$1" path="$2" body="${3-}" args=()
    [ -n "$body" ] && args=(-H 'Content-Type: application/json' -d "$body")
    curl -sk --fail-with-body -X "$method" -H "Authorization: Bearer $token" "${args[@]}" "$api_url$path"
}

# 4. admin token -> account
token="$(curl -sk --fail-with-body -X POST --config <(printf 'user = "%s:%s"\n' "$admin_user" "$admin_password") \
    "$api_url/security/user/authenticate?raw=true")" \
    || die "could not log in to the Wazuh API as '$admin_user'; if its password was changed, run with WAZUH_ADMIN_USER and WAZUH_ADMIN_PASSWORD set"

# 36 random hex digits plus a fixed tail that satisfies the API's rule (8-64 chars with
# upper, lower, digit and symbol).
password="$(head -c 18 /dev/urandom | od -An -tx1 | tr -d "[:space:]")Aa1-"

role_id="$(api GET "/security/roles?search=$role_name" | jq -r --arg n "$role_name" '.data.affected_items[] | select(.name == $n) | .id')"
[ -n "$role_id" ] || die "the built-in role '$role_name' was not found"

user_id="$(api GET '/security/users' | jq -r --arg u "$api_user" '.data.affected_items[] | select(.username == $u) | .id')"
if [ -n "$user_id" ]; then
    log "API user $api_user exists, resetting its password"
    api PUT "/security/users/$user_id" "$(jq -n --arg p "$password" '{password: $p}')" >/dev/null
else
    api POST /security/users "$(jq -n --arg u "$api_user" --arg p "$password" '{username: $u, password: $p}')" >/dev/null
    user_id="$(api GET '/security/users' | jq -r --arg u "$api_user" '.data.affected_items[] | select(.username == $u) | .id')"
    [ -n "$user_id" ] || die "created $api_user but could not find it again"
fi
has_role="$(api GET '/security/users' | jq -r --arg u "$api_user" --argjson r "$role_id" '.data.affected_items[] | select(.username == $u and (.roles | index($r))) | .id')"
[ -n "$has_role" ] || api POST "/security/users/$user_id/roles?role_ids=$role_id" >/dev/null

# Wazuh rejects a token issued in the same second as a role change as "Invalid token", so
# let that second pass before anyone logs in with the new account.
sleep 2

# 5-6. what a person and install.sh each need
manager_name="${WAZUH_MANAGER_NAME:-$(hostname -f 2>/dev/null || hostname)}"
log "$tls_why"
log "NOTE: the manager still has the default admin API login ($admin_user). Have the security team change it; this script does not."
log "Open TCP 1514 (agent events) and 1515 (agent enrollment) in the firewall."
log "On each user PC, install the Wazuh 4.14 agent with WAZUH_MANAGER set, e.g. (Debian/Ubuntu):"
log "  WAZUH_MANAGER='$manager_name' apt-get install -y wazuh-agent=4.14.*"
log "or on Windows (PowerShell, as admin):"
log "  msiexec.exe /i wazuh-agent-4.14.x.msi /q WAZUH_MANAGER='$manager_name'"
echo "WITHHUMAN_WAZUH_URL=$api_url"
echo "WITHHUMAN_WAZUH_USER=$api_user"
echo "WITHHUMAN_WAZUH_PASSWORD=$password"
echo "$tls_line"
