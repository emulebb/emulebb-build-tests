#!/bin/sh
set -eu

# The host publishes its loopback mapping through eth0. Reject management
# traffic on the test tunnel before the daemon can share this namespace.
iptables -C INPUT -i tun+ -p tcp --dport 20017 -j DROP 2>/dev/null ||
    iptables -I INPUT 1 -i tun+ -p tcp --dport 20017 -j DROP

umask 077
mkdir -p /run/openvpn
{
    case "${EMULEBB_TEST_HIDEME_FORWARDING:-0}" in
        0) tr -d '\r\n' < /run/secrets/openvpn_user ;;
        1)
            # Only the transient login opts in. Never pass user data in argv.
            awk '
                { sub(/\r$/, ""); if (NR != 1 || !length($0) || /\r/) exit 1 }
                { printf "%s%s", $0, ($0 ~ /@pf$/ ? "" : "@pf") }
                END { if (NR != 1) exit 1 }
            ' /run/secrets/openvpn_user
            ;;
        *) exit 1 ;;
    esac
    printf '\n'
    tr -d '\r\n' < /run/secrets/openvpn_password
    printf '\n'
} > /run/openvpn/auth.conf

exec openvpn \
    --cd /gluetun \
    --config custom.conf \
    --verb 3 \
    --auth-user-pass /run/openvpn/auth.conf
