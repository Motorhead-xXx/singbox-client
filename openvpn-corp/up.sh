#!/bin/sh
set -eu

TABLE="corp-nat"
IFACE="$dev"

nft add table ip "$TABLE" 2>/dev/null || true
nft add chain ip "$TABLE" postrouting '{ type nat hook postrouting priority 100 ; }' 2>/dev/null || true
nft flush chain ip "$TABLE" postrouting
nft add rule ip "$TABLE" postrouting oifname "$IFACE" masquerade

echo "up.sh: masquerade включён для $IFACE"
