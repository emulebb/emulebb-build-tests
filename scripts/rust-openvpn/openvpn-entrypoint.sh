#!/bin/sh
set -eu

# The host publishes its loopback mapping through eth0. Reject management
# traffic on the test tunnel before the daemon can share this namespace.
iptables -C INPUT -i tun+ -p tcp --dport 20017 -j DROP 2>/dev/null ||
    iptables -I INPUT 1 -i tun+ -p tcp --dport 20017 -j DROP

umask 077
mkdir -p /run/openvpn
{
    tr -d '\r\n' < /run/secrets/openvpn_user
    printf '\n'
    tr -d '\r\n' < /run/secrets/openvpn_password
    printf '\n'
} > /run/openvpn/auth.conf

exec openvpn \
    --cd /gluetun \
    --config custom.conf \
    --verb 3 \
    --auth-user-pass /run/openvpn/auth.conf
