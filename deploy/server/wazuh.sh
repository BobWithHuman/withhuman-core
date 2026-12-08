#!/usr/bin/env bash
# Installs a Wazuh manager (no indexer, dashboard or Filebeat) and creates the read-only
# API account the engine uses. Called by install.sh --with-wazuh, or run on its own:
#   sudo ./wazuh.sh [--package wazuh-manager_4.14.x-1_amd64.deb] [--enroll-password] [--dry-run]
# --package installs that local file instead of using packages.wazuh.com (closed networks);
# jq, curl and the package's dependencies must then be installed already.
# --enroll-password makes agents present the password in /var/ossec/etc/authd.pass to enroll.
# Without it a manager that already requires one keeps doing so; a new one takes any agent.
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

usage='usage: wazuh.sh [--package PATH.deb] [--enroll-password] [--dry-run]'
dry_run=0
package=""
enroll_password_wanted=0
while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run) dry_run=1 ;;
        --enroll-password) enroll_password_wanted=1 ;;
        --package) [ $# -ge 2 ] || { echo "$usage" >&2; exit 2; }; package="$2"; shift ;;
        *) echo "$usage" >&2; exit 2 ;;
    esac
    shift
done

log() { echo "$*" >&2; }
die() { log "error: $*"; exit 1; }
run() {
    if [ "$dry_run" = 1 ]; then log "[dry-run] $*"; else "$@"; fi
}

# A local package must be the manager at the pinned version; apt needs an absolute path to
# take a file rather than a package name.
if [ -n "$package" ]; then
    [ -f "$package" ] || die "package not found: $package"
    command -v dpkg-deb >/dev/null || die "dpkg-deb is needed to check $package"
    package="$(cd "$(dirname "$package")" && pwd)/$(basename "$package")"
    pkg_name="$(dpkg-deb -f "$package" Package 2>/dev/null)" || die "$package is not a .deb package"
    pkg_version="$(dpkg-deb -f "$package" Version)"
    [ "$pkg_name" = wazuh-manager ] || die "$package is $pkg_name, not wazuh-manager"
    [[ "$pkg_version" == 4.14.* ]] || die "$package is wazuh-manager $pkg_version; this script needs 4.14.x"
fi

# The API's own certificate is self-signed (CN wazuh.com, SAN DNS:localhost only), so it
# never verifies for 127.0.0.1. This script pins the API to 127.0.0.1 (api.yaml, below),
# so skipping verification costs nothing the machine's own boundary does not already give.
tls_line='WITHHUMAN_WAZUH_TLS_SKIP_VERIFY=1'
tls_why='the Wazuh API certificate is self-signed for localhost, not 127.0.0.1, so the engine skips verification (loopback only)'

if [ "$dry_run" = 1 ]; then
    if [ -n "$package" ]; then
        run "check that jq and curl are installed (a closed network cannot fetch them)"
        run "apt-get install -s $package (stop if it needs a package that is not installed)"
        run dpkg -i "$package"
    else
        run "curl -fsSL --max-time 30 https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor > $keyring"
        run "echo 'deb [signed-by=$keyring] https://packages.wazuh.com/4.x/apt/ stable main' > /etc/apt/sources.list.d/wazuh.list"
        run apt-get update
        run apt-get install -y "wazuh-manager=$wazuh_version"
    fi
    run apt-mark hold wazuh-manager
    run "trim /var/ossec/etc/ossec.conf (backup ossec.conf.withhuman.bak): disable rootcheck, syscheck, sca, vulnerability-detection, indexer, cis-cat, osquery, docker-listener"
    if [ "$enroll_password_wanted" = 1 ]; then
        run "require an agent enrollment password: <use_password>yes</use_password> in the <auth> block of /var/ossec/etc/ossec.conf"
        run "create /var/ossec/etc/authd.pass (32 random letters and digits, root:wazuh 0640) unless it exists; an existing one is kept"
    else
        run "agent enrollment: no password on a new manager (--enroll-password requires one); <use_password> is left as it is"
    fi
    run "pin the API to host [127.0.0.1] in /var/ossec/api/configuration/api.yaml (backup api.yaml.withhuman.bak)"
    run "write /var/ossec/etc/shared/default/agent.conf (syscollector hardware/os/packages/processes every 1h; syscheck, rootcheck, sca off)"
    run systemctl enable wazuh-manager
    run systemctl restart wazuh-manager
    run "wait for $api_url, verify port 55000 is bound to loopback only, then create/reset user $api_user with role $role_name through the API"
    log "$tls_why"
    echo "WITHHUMAN_WAZUH_URL=$api_url"
    echo "WITHHUMAN_WAZUH_USER=$api_user"
    echo "WITHHUMAN_WAZUH_PASSWORD=dry-run"
    echo "$tls_line"
    exit 0
fi

[ "$(id -u)" = 0 ] || die "run as root (sudo ./wazuh.sh)"

# On a closed network nothing can be fetched, so say up front what has to be there.
if [ -n "$package" ]; then
    missing=""
    for tool in jq curl; do
        command -v "$tool" >/dev/null || missing="${missing:+$missing }$tool"
    done
    [ -z "$missing" ] || die "--package installs offline and these are not installed: $missing. Install them first (apt-get install $missing from the distribution's media or a local mirror)"
fi

# 1-2. install the manager (skipped when it is already there)
status="$(dpkg-query -W -f='${Status}' wazuh-manager 2>/dev/null || true)"
# apt-mark hold turns the first word into "hold", so match only the tail
if [[ "$status" == *' ok installed' ]]; then
    log "wazuh-manager is already installed, skipping the install"
elif [ -n "$package" ]; then
    export DEBIAN_FRONTEND=noninteractive
    # Nothing can be fetched on a closed network, so every dependency must be installed
    # already: apt's dry run names any that are not, before anything changes.
    plan="$(apt-get install -s "$package" 2>&1)" \
        || die "cannot install $package; its dependencies are $(dpkg-deb -f "$package" Depends). apt says: $(tail -n 3 <<<"$plan")"
    extra="$(awk '$1 == "Inst" && $2 != "wazuh-manager" { printf "%s ", $2 }' <<<"$plan")"
    [ -z "$extra" ] || die "$package needs packages that are not installed: ${extra% }. Install them first (on a closed network, from the distribution's media or a local mirror)"
    dpkg -i "$package" >&2 || die "dpkg could not install $package"
    apt-mark hold wazuh-manager >&2
else
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq >&2
    apt-get install -y -qq curl gpg jq ca-certificates >&2
    curl -fsSL --max-time 30 https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor >"$keyring"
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

# The engine knows a PC by the board serial and hostname its agent reports, so an agent that
# anyone on the network could enroll would let them pose as any PC. authd (port 1515) takes
# only agents that present the password in authd.pass. An existing file is kept: rotating it
# would stop every PC that has not enrolled yet.
authd_pass=/var/ossec/etc/authd.pass
require_enrollment_password() {
    local before
    before="$(cksum <"$ossec_conf")"
    grep -q '<auth>' "$ossec_conf" || die "no <auth> block in $ossec_conf; cannot require an enrollment password"
    sed -i -E '/<auth>/,/<\/auth>/ s|<use_password>no</use_password>|<use_password>yes</use_password>|' "$ossec_conf"
    if ! grep -q '<use_password>yes</use_password>' <<<"$(sed -n '/<auth>/,/<\/auth>/p' "$ossec_conf")"; then
        sed -i '0,/<auth>/ s|<auth>|<auth>\n    <use_password>yes</use_password>|' "$ossec_conf"
    fi
    [ "$before" = "$(cksum <"$ossec_conf")" ] || conf_changed=1

    if [ ! -e "$authd_pass" ]; then
        local pw new
        pw="$(head -c 1024 /dev/urandom | LC_ALL=C tr -dc 'A-Za-z0-9')"
        pw="${pw:0:32}"
        [ "${#pw}" = 32 ] || die "could not generate the enrollment password"
        new="$(mktemp "$authd_pass.XXXXXX")"
        printf '%s\n' "$pw" >"$new"
        chown root:wazuh "$new"
        chmod 640 "$new"
        mv "$new" "$authd_pass"
        conf_changed=1
    fi
}

# The API ships listening on 0.0.0.0 and :: with the default admin login wazuh/wazuh, which
# would hand full Wazuh admin to anyone who can reach port 55000. Only the engine on this
# machine needs it, so bind it to loopback.
api_conf=/var/ossec/api/configuration/api.yaml
pin_api_to_loopback() {
    local before
    before="$(cksum <"$api_conf")"
    [ -f "$api_conf.withhuman.bak" ] || cp -p "$api_conf" "$api_conf.withhuman.bak"
    if grep -q '^host:' "$api_conf"; then
        sed -i "s|^host:.*|host: ['127.0.0.1']|" "$api_conf"
    else
        printf "\nhost: ['127.0.0.1']\n" >>"$api_conf"
    fi
    [ "$before" = "$(cksum <"$api_conf")" ] || conf_changed=1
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
[ "$enroll_password_wanted" = 0 ] || require_enrollment_password
pin_api_to_loopback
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
verify_api_loopback_only() {
    local api_port=55000
    local bad=""
    if command -v ss >/dev/null 2>&1; then
        local ss_out _state _rq _sq local_addr _peer host port
        ss_out="$(ss -H -tln)" || die "ss failed while verifying Wazuh API listener"
        while read -r _state _rq _sq local_addr _peer; do
            [ -n "$local_addr" ] || continue
            port="${local_addr##*:}"
            [ "$port" = "$api_port" ] || continue
            host="${local_addr%:*}"
            case "$host" in
                127.0.0.1|127.0.0.1%*|'[::1]'|'::1'|'[::1%'*|'[::ffff:127.0.0.1]'|'::ffff:127.0.0.1') ;;
                *) bad="${bad:+$bad, }$local_addr" ;;
            esac
        done <<<"$ss_out"
    elif [ -r /proc/net/tcp ] || [ -r /proc/net/tcp6 ]; then
        local hex_port proc_file _sl local_addr _rem state _rest host port
        hex_port="$(printf '%04X' "$api_port")"
        for proc_file in /proc/net/tcp /proc/net/tcp6; do
            [ -r "$proc_file" ] || continue
            while read -r _sl local_addr _rem state _rest; do
                [ "${state^^}" = "0A" ] || continue
                port="${local_addr##*:}"
                [ "${port^^}" = "$hex_port" ] || continue
                host="${local_addr%:*}"
                case "${host^^}" in
                    0100007F|7F000001|00000000000000000000000001000000|00000000000000000000000000000001|0000000000000000FFFF00000100007F|00000000000000000000FFFF7F000001) ;;
                    *) bad="${bad:+$bad, }$proc_file:$local_addr" ;;
                esac
            done <"$proc_file"
        done
    else
        die "cannot verify Wazuh API listener: neither ss nor /proc/net/tcp is available"
    fi
    [ -z "$bad" ] || die "Wazuh API port $api_port is listening on a non-loopback address ($bad); check $api_conf"
}

log "waiting for the Wazuh API at $api_url ..."
ready=0
for _ in $(seq 1 90); do
    code="$(curl -sSk --max-time 5 -o /dev/null -w '%{http_code}' "$api_url/" || true)"
    if [ "$code" != 000 ]; then ready=1; break; fi
    sleep 2
done
[ "$ready" = 1 ] || die "the Wazuh API did not answer within 3 minutes"
verify_api_loopback_only

# Secrets never go into argv (any local user can read /proc/*/cmdline): the bearer token
# goes in through a curl config stream, the JSON body through stdin, and the password
# reaches jq through its environment.
api() { # api METHOD PATH [JSON]; prints the body, fails on HTTP >= 400
    local method="$1" path="$2" body="${3-}"
    if [ -n "$body" ]; then
        printf '%s' "$body" | curl -sSk --max-time 30 --fail-with-body -X "$method" \
            --config <(printf 'header = "Authorization: Bearer %s"\n' "$token") \
            -H 'Content-Type: application/json' -d @- "$api_url$path"
    else
        curl -sSk --max-time 30 --fail-with-body -X "$method" \
            --config <(printf 'header = "Authorization: Bearer %s"\n' "$token") "$api_url$path"
    fi
}

# 4. admin token -> account
token="$(curl -sSk --max-time 30 --fail-with-body -X POST --config <(printf 'user = "%s:%s"\n' "$admin_user" "$admin_password") \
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
    api PUT "/security/users/$user_id" "$(p="$password" jq -n '{password: $ENV.p}')" >/dev/null
else
    api POST /security/users "$(u="$api_user" p="$password" jq -n '{username: $ENV.u, password: $ENV.p}')" >/dev/null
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
log "NOTE: the Wazuh API is bound to 127.0.0.1:55000 only; keep TCP 55000 closed in the firewall and do not widen api.yaml."
log "NOTE: the manager still has the default admin API login ($admin_user), usable from this machine only. Have the security team change it; this script does not."
log "Open TCP 1514 (agent events) and 1515 (agent enrollment) in the firewall, and nothing else of Wazuh."
# Whatever the flag, say what the manager now does: a re-run without it leaves a password on.
if grep -q '<use_password>yes</use_password>' <<<"$(sed -n '/<auth>/,/<\/auth>/p' "$ossec_conf")"; then
    [ -r "$authd_pass" ] || die "the manager requires an enrollment password but $authd_pass is missing; re-run with --enroll-password"
    enroll_password="$(head -n1 "$authd_pass" | tr -d '\r\n')"
    log "Agents enroll only with the password in $authd_pass: $enroll_password"
    log "On each user PC, install the Wazuh 4.14 agent with WAZUH_MANAGER and WAZUH_REGISTRATION_PASSWORD set, e.g. (Debian/Ubuntu):"
    log "  WAZUH_MANAGER='$manager_name' WAZUH_REGISTRATION_PASSWORD='$enroll_password' apt-get install -y wazuh-agent=4.14.*"
    log "or on Windows (PowerShell, as admin):"
    log "  msiexec.exe /i wazuh-agent-4.14.x.msi /q WAZUH_MANAGER='$manager_name' WAZUH_REGISTRATION_PASSWORD='$enroll_password'"
else
    log "Agents enroll without a password: any PC that reaches TCP 1515 can enroll (--enroll-password requires one)."
    log "On each user PC, install the Wazuh 4.14 agent with WAZUH_MANAGER set, e.g. (Debian/Ubuntu):"
    log "  WAZUH_MANAGER='$manager_name' apt-get install -y wazuh-agent=4.14.*"
    log "or on Windows (PowerShell, as admin):"
    log "  msiexec.exe /i wazuh-agent-4.14.x.msi /q WAZUH_MANAGER='$manager_name'"
fi
echo "WITHHUMAN_WAZUH_URL=$api_url"
echo "WITHHUMAN_WAZUH_USER=$api_user"
echo "WITHHUMAN_WAZUH_PASSWORD=$password"
echo "$tls_line"
