#!/bin/sh
nft delete table ip corp-nat 2>/dev/null || true
echo "down.sh: corp-nat таблица удалена"
