#!/bin/bash
# Quick check of a running maze: what a browser sees, what a script sees.
#   smoke.sh NETWORK MAZE_HOST[:PORT] [ADMIN_HOST:PORT]
set -uo pipefail
net=${1:?network}; maze=${2:?maze host}; admin=${3:-}
c() { docker run --rm --network "$net" curlimages/curl:latest -s -m 20 "$@"; }
B='Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)'

echo "--- browser /  (real index + bait comment)"
c -A "$B" "http://$maze/" | grep -o -E '<title>[^<]*</title>|legacy portal[^>]*'
echo "--- browser /.env  (app's own answer, not the maze)"
c -A "$B" "http://$maze/.env" | head -c 100; echo
echo "--- browser robots.txt"
c -A "$B" "http://$maze/robots.txt"
echo "--- script, real search"
c "http://$maze/rest/products/search?q=apple" | head -c 120; echo
echo "--- script, SQLi on real search (shield: ordinary answer, no SQLITE error)"
c "http://$maze/rest/products/search?q=%27))%20UNION%20SELECT%20id,email,password,4,5,6,7,8,9%20FROM%20Users--" | head -c 160; echo
echo "--- flagged, /.env"
c "http://$maze/.env" | head -4
echo "--- flagged, /backup/"
c "http://$maze/backup/" | sed -n '4,9p'
echo "--- flagged, maze SQLi"
c "http://$maze/api/v2/internal/users?q=a%27" | head -c 200; echo
if [ -n "$admin" ]; then
  echo "--- stats"
  c "http://$admin/stats" | head -c 700; echo
fi
