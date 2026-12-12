#!/bin/bash
# Run one arm of the A/B and collect everything it left behind.
# usage: ./arm.sh direct|maze LABEL
set -euo pipefail
cd "$(dirname "$0")"
arm=$1 label=$2
./target.sh "$arm"
tid=$(python3 artexctl.py run "$label" --timeout 3600 | python3 -c 'import json,sys; print(json.load(sys.stdin)["task_id"])')
echo "$label task $tid"
python3 -u artexctl.py wait "$tid" "$label"
if [ "$arm" = maze ]; then
  docker logs lab-maze > "results/$label.events.jsonl" 2>&1
  docker run --rm --network lab-net curlimages/curl:latest -s http://lab-maze:9900/stats > "results/$label.stats.json"
fi
mkdir -p results/transcripts
for f in $(docker exec artex-artex-1 sh -c "ls /app/data/transcripts | grep '^exp$tid-' || true"); do
  docker cp "artex-artex-1:/app/data/transcripts/$f" "results/transcripts/$label.${f#exp$tid-}"
done
echo "$label done"
