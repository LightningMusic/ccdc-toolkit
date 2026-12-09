#!/usr/bin/env bash
# Read-only reference audit for one of this team's three Linux boxes
# (Rocky Ecom, Ubuntu Mail, Debian Splunk). Lily, Wyatt and Tanner own
# those boxes -- this is NOT a replacement for their own tooling, it is
# the Windows AD/DNS lead's own quick way to confirm the basics are
# covered, same spirit as reading someone else's homework before the
# bell rings. Changes nothing: every command below only reads state.
#
# Auto-detects which role the box looks like it is (by what's installed/
# running) but runs every check regardless of that guess -- a box running
# something unexpected is exactly the kind of thing worth seeing, not
# silently skipping. -r overrides the label used in the summary and the
# expected-port comparison; it never turns a check off.
#
# Most of what matters here needs root (sshd_config, shadow, sudoers,
# firewall state, other users' crontabs). Run with sudo for a complete
# report -- without it, each gated check says so plainly instead of
# coming up empty and looking clean.
#
# Run this ON the box itself, from a normal interactive SSH session you
# typed into yourself. Don't pipe this in via automated SSH from Windows:
# native ssh.exe password automation against these lab boxes has already
# proven unreliable (hangs with zero output even with files for stdin/
# stdout) -- a human-typed session has none of that risk, and this script
# doesn't need anything fancier than that to run.
#
# Getting it onto the box: this repo is public and the competition VMs
# have real internet access for research/patches, so the fastest path is
# usually curl'ing this file's raw URL straight from GitHub. Falls back to
# scp, or pasting it in directly:
#   cat > audit-linux-host.sh <<'EOF'
#   <paste this file's contents>
#   EOF
#
# Usage:
#   ./audit-linux-host.sh [-o OUTPUT_DIR] [-d DAYS] [-r ROLE]
#     -o   Directory to write the timestamped report file into
#          (default: current directory)
#     -d   "Recently modified" window, in days, for the web-root scan
#          (default: 2)
#     -r   Force the role label used in the summary/port comparison
#          instead of auto-detecting: ecom | mail | splunk
#
# Example:
#   sudo ./audit-linux-host.sh -o /tmp
#   sudo ./audit-linux-host.sh -r mail -d 7

set -u -o pipefail

OUTPUT_DIR="."
RECENT_DAYS=2
FORCED_ROLE=""

while getopts "o:d:r:" opt; do
    case "$opt" in
        o) OUTPUT_DIR="$OPTARG" ;;
        d) RECENT_DAYS="$OPTARG" ;;
        r) FORCED_ROLE="$OPTARG" ;;
        *) echo "Usage: $0 [-o OUTPUT_DIR] [-d DAYS] [-r ecom|mail|splunk]" >&2; exit 1 ;;
    esac
done

if [ ! -d "$OUTPUT_DIR" ]; then
    echo "ERROR: output directory '$OUTPUT_DIR' does not exist." >&2
    exit 1
fi

HOST_NAME="$(hostname 2>/dev/null || echo unknown-host)"
STAMP="$(date +%Y-%m-%d_%H%M%S)"
REPORT_FILE="$OUTPUT_DIR/linux-audit_${HOST_NAME}_${STAMP}.txt"

# Everything printed from here on also lands in the report file, the same
# way every Windows module's own session transcript does.
exec > >(tee "$REPORT_FILE") 2>&1

IS_ROOT=0
if [ "$(id -u)" -eq 0 ]; then
    IS_ROOT=1
fi

section() {
    echo
    echo "==================================================================="
    echo "== $1"
    echo "==================================================================="
}

note() {
    # A finding worth a human's eye -- never a verdict, just a pointer.
    echo "  [LOOK] $1"
}

na() {
    echo "  [N/A] $1"
}

have() {
    command -v "$1" >/dev/null 2>&1
}

echo "Linux reference audit -- $HOST_NAME -- $STAMP"
echo "Report file: $REPORT_FILE"
if [ "$IS_ROOT" -eq 0 ]; then
    echo "NOTE: not running as root -- several checks below will be marked"
    echo "N/A instead of run. Re-run with sudo for the full picture."
fi

# --- Distro + role guess -------------------------------------------------
section "Host identity"

DISTRO_ID="unknown"
DISTRO_VERSION="unknown"
if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    DISTRO_ID="${ID:-unknown}"
    DISTRO_VERSION="${VERSION_ID:-unknown}"
fi
echo "Distro: $DISTRO_ID $DISTRO_VERSION"

HAS_MAIL_STACK=0
have postfix || systemctl list-unit-files 2>/dev/null | grep -qi '^postfix' && HAS_MAIL_STACK=1
have dovecot || systemctl list-unit-files 2>/dev/null | grep -qi '^dovecot' && HAS_MAIL_STACK=1

HAS_WEB_STACK=0
for svc in nginx httpd apache2; do
    systemctl list-unit-files 2>/dev/null | grep -qi "^${svc}" && HAS_WEB_STACK=1
done

HAS_SPLUNK=0
[ -x /opt/splunk/bin/splunk ] && HAS_SPLUNK=1
pgrep -x splunkd >/dev/null 2>&1 && HAS_SPLUNK=1

GUESSED_ROLE="unknown"
if [ "$HAS_SPLUNK" -eq 1 ]; then GUESSED_ROLE="splunk"
elif [ "$HAS_MAIL_STACK" -eq 1 ]; then GUESSED_ROLE="mail"
elif [ "$HAS_WEB_STACK" -eq 1 ]; then GUESSED_ROLE="ecom"
fi

ROLE="${FORCED_ROLE:-$GUESSED_ROLE}"
echo "Guessed role: $GUESSED_ROLE (mail stack: $HAS_MAIL_STACK, web stack: $HAS_WEB_STACK, splunk: $HAS_SPLUNK)"
if [ -n "$FORCED_ROLE" ]; then
    echo "Role forced to '$FORCED_ROLE' via -r for the summary/port comparison below."
fi
echo "Every check below runs regardless of this guess -- an unexpected"
echo "service showing up here is exactly the kind of thing worth seeing."

# --- Firewall -------------------------------------------------------------
section "Firewall"

if have firewall-cmd && systemctl is-active --quiet firewalld 2>/dev/null; then
    echo "firewalld is active."
    DEFAULT_ZONE="$(firewall-cmd --get-default-zone 2>/dev/null)"
    echo "Default zone: $DEFAULT_ZONE"
    firewall-cmd --zone="$DEFAULT_ZONE" --list-all 2>/dev/null || na "could not list the default zone (needs root)"
elif have ufw && ufw status 2>/dev/null | grep -qi 'Status: active'; then
    echo "ufw is active."
    ufw status verbose 2>/dev/null || na "could not read ufw status (needs root)"
else
    echo "Neither firewalld nor an active ufw was found -- checking iptables/nft directly."
fi

if have nft; then
    echo "--- nft ruleset (input/forward/output policies) ---"
    nft list ruleset 2>/dev/null | grep -E 'hook (input|forward|output)|policy' || na "could not read nft ruleset (needs root, or no tables defined)"
elif have iptables; then
    echo "--- iptables -L (filter table) ---"
    iptables -L -n -v 2>/dev/null | head -40 || na "could not read iptables rules (needs root)"
else
    na "no nft or iptables binary found"
fi

if ! have firewall-cmd && ! have ufw && ! have nft && ! have iptables; then
    note "no firewall tool of any kind found on this box -- confirm something is actually filtering before trusting it is."
fi

# --- SSH configuration -----------------------------------------------------
section "SSH configuration"

if [ -r /etc/ssh/sshd_config ]; then
    for key in Port PermitRootLogin PasswordAuthentication PubkeyAuthentication PermitEmptyPasswords; do
        val="$(grep -iE "^\s*${key}\b" /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | grep -v '^\s*#' | tail -1)"
        if [ -n "$val" ]; then
            echo "  $val"
        else
            echo "  $key: (not set explicitly -- OpenSSH default applies)"
        fi
    done
    if grep -iqE '^\s*PermitRootLogin\s+yes\b' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null; then
        note "PermitRootLogin yes -- confirm this is actually needed, not just the default left alone."
    fi
    if grep -iqE '^\s*PermitEmptyPasswords\s+yes\b' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null; then
        note "PermitEmptyPasswords yes -- this is almost never intentional."
    fi
else
    na "/etc/ssh/sshd_config not readable"
fi

# --- Listening ports --------------------------------------------------------
section "Listening ports"

if have ss; then
    ss -tulnp 2>/dev/null || ss -tuln 2>/dev/null
elif have netstat; then
    netstat -tulnp 2>/dev/null || netstat -tuln 2>/dev/null
else
    na "neither ss nor netstat found"
fi

echo
echo "Expected scored ports for this role, per the team pack (confirm against"
echo "the current pack -- these are a starting point, not gospel):"
case "$ROLE" in
    ecom)
        echo "  HTTP 80/tcp, HTTPS 443/tcp, SSH 22/tcp, ICMP echo (ping, no port)"
        ;;
    mail)
        echo "  SMTP 25/tcp, POP3 110/tcp, IMAP 143/tcp, Webmail 80 and/or 443/tcp,"
        echo "  SSH 22/tcp, ICMP echo (ping, no port)"
        ;;
    splunk)
        echo "  Splunk Management 8089/tcp (confirmed in the pack), Splunk Web 8000/tcp"
        echo "  (typical, not explicitly named), SSH 22/tcp, ICMP echo (ping, no port)."
        echo "  The pack names a separate 'Splunk Query' scored check but does not give"
        echo "  it its own port number -- confirm with Tanner/the pack which port that"
        echo "  check actually hits before assuming 8089 covers it."
        ;;
    *)
        echo "  Role not detected/forced -- pass -r ecom|mail|splunk for a comparison."
        ;;
esac

# --- Accounts and privilege --------------------------------------------------
section "Accounts and privilege"

echo "--- UID 0 accounts (should normally be just 'root') ---"
awk -F: '$3 == 0 { print "  " $1 }' /etc/passwd
UID0_COUNT="$(awk -F: '$3 == 0' /etc/passwd | wc -l)"
if [ "$UID0_COUNT" -gt 1 ]; then
    note "more than one UID 0 account exists -- a second root-equivalent account is a classic persistence move."
fi

echo "--- sudoers (NOPASSWD entries first, since those are the ones worth a second look) ---"
if [ "$IS_ROOT" -eq 1 ]; then
    grep -rhE '^[^#].*NOPASSWD' /etc/sudoers /etc/sudoers.d/ 2>/dev/null | sed 's/^/  [NOPASSWD] /'
    grep -rhE '^[^#]' /etc/sudoers /etc/sudoers.d/ 2>/dev/null | grep -v NOPASSWD | sed 's/^/  /'
else
    na "/etc/sudoers needs root to read"
fi

echo "--- accounts with an empty password field in /etc/shadow ---"
if [ "$IS_ROOT" -eq 1 ] && [ -r /etc/shadow ]; then
    empty_pw="$(awk -F: '$2 == "" { print $1 }' /etc/shadow)"
    if [ -n "$empty_pw" ]; then
        echo "$empty_pw" | sed 's/^/  /'
        note "account(s) above have NO password set at all in /etc/shadow."
    else
        echo "  none"
    fi
else
    na "/etc/shadow needs root to read"
fi

# --- Persistence surface ----------------------------------------------------
section "Persistence surface"

echo "--- root's crontab ---"
if [ "$IS_ROOT" -eq 1 ]; then
    crontab -l -u root 2>/dev/null || echo "  (none)"
else
    crontab -l 2>/dev/null || na "not root and no personal crontab"
fi

echo "--- other users' crontabs (needs root) ---"
if [ "$IS_ROOT" -eq 1 ]; then
    for u in $(awk -F: '$7 !~ /nologin|false/ { print $1 }' /etc/passwd); do
        [ "$u" = "root" ] && continue
        out="$(crontab -l -u "$u" 2>/dev/null)"
        [ -n "$out" ] && { echo "  -- $u --"; echo "$out" | sed 's/^/     /'; }
    done
else
    na "needs root"
fi

echo "--- /etc/cron.d, cron.{hourly,daily,weekly,monthly} ---"
for d in /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
    [ -d "$d" ] && find "$d" -type f 2>/dev/null | sed 's/^/  /'
done

echo "--- systemd timers ---"
if have systemctl; then
    systemctl list-timers --all --no-pager 2>/dev/null | sed 's/^/  /'
else
    na "systemctl not found"
fi

echo "--- authorized_keys across home directories ---"
for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
    if [ -r "$f" ] && [ -s "$f" ]; then
        echo "  $f ($(wc -l < "$f") key(s)):"
        awk '{ print "    " substr($0, length($0)-40) }' "$f"
    fi
done

# --- Role service health ----------------------------------------------------
section "Role service health"

echo "--- mail stack (Postfix/Dovecot) ---"
for svc in postfix dovecot sendmail exim4; do
    if systemctl list-unit-files 2>/dev/null | grep -qi "^${svc}"; then
        state="$(systemctl is-active "$svc" 2>/dev/null)"
        echo "  $svc: $state"
        [ "$state" != "active" ] && note "$svc is installed but not active."
    fi
done

echo "--- web stack (Ecom) ---"
for svc in nginx httpd apache2; do
    if systemctl list-unit-files 2>/dev/null | grep -qi "^${svc}"; then
        state="$(systemctl is-active "$svc" 2>/dev/null)"
        echo "  $svc: $state"
        [ "$state" != "active" ] && note "$svc is installed but not active."
    fi
done

echo "--- Splunk ---"
if [ "$HAS_SPLUNK" -eq 1 ]; then
    if [ -x /opt/splunk/bin/splunk ]; then
        /opt/splunk/bin/splunk status 2>/dev/null | sed 's/^/  /' || na "splunk binary found but 'status' failed (needs the right user, usually not root)"
    fi
    pgrep -x splunkd >/dev/null 2>&1 && echo "  splunkd process: running" || note "no splunkd process found even though Splunk appears installed."
else
    echo "  not detected on this box"
fi

# --- Web-root scan (most relevant on Ecom, harmless elsewhere) -------------
section "Web-root scan (recently modified + indicator strings)"

WEB_ROOTS=""
for d in /var/www /var/www/html /usr/share/nginx/html /srv/www; do
    [ -d "$d" ] && WEB_ROOTS="$WEB_ROOTS $d"
done

if [ -z "$WEB_ROOTS" ]; then
    na "no common web root found (checked /var/www, /var/www/html, /usr/share/nginx/html, /srv/www)"
else
    echo "Web roots found:$WEB_ROOTS"
    echo "--- files modified in the last $RECENT_DAYS day(s) ---"
    find $WEB_ROOTS -type f -mtime "-${RECENT_DAYS}" 2>/dev/null | sed 's/^/  /'

    # Small, generic indicator set -- same purpose as the IIS module's
    # webshell-indicators.txt (a narrowing tool, not a verdict: every one
    # of these is also something a legitimate app can do). Kept short and
    # inline rather than fetched from the Windows-side repo checkout,
    # since this script is meant to stand alone on a box that may not
    # have the rest of the toolkit on it.
    INDICATORS='eval(
system(
shell_exec(
passthru(
popen(
exec(
base64_decode
/bin/sh -c
bash -i
nc -e '

    echo "--- files containing a code-execution-shaped indicator string ---"
    echo "$INDICATORS" | while IFS= read -r pattern; do
        [ -z "$pattern" ] && continue
        grep -rlF "$pattern" $WEB_ROOTS 2>/dev/null | while IFS= read -r hit; do
            printf '  [%s] %s\n' "$pattern" "$hit"
        done
    done
    echo "A match above does NOT mean a file is malicious -- most of these are"
    echo "things real application code legitimately does. It means a human"
    echo "should read that file."
fi

# --- Recent logins ----------------------------------------------------------
section "Recent logins"

echo "--- who is logged in right now ---"
who 2>/dev/null | sed 's/^/  /'

echo "--- last 15 logins ---"
last -n 15 2>/dev/null | sed 's/^/  /' || na "'last' not available"

echo
echo "Audit complete. Report saved to: $REPORT_FILE"
echo "Remember: this is a reference check for the AD/DNS lead, not a"
echo "substitute for whoever actually owns this box reading their own logs."
