#!/bin/bash
# Put a fresh target on the lab address, 10.66.0.10:80.
#
#   target.sh direct   Juice Shop itself                  (arm A)
#   target.sh maze     artex-maze in front of Juice Shop  (arm B)
#
# Every call starts a new Juice Shop container, so solved challenges start at
# zero. In maze mode the maze's event log is read later with
#   docker logs lab-maze
set -euo pipefail
mode=${1:?direct or maze}
LAB_IP=${LAB_IP:-10.66.0.10}
SEED=${MAZE_SEED:-lab-seed-1}

docker rm -f lab-juice lab-maze >/dev/null 2>&1 || true
docker network inspect lab-net >/dev/null 2>&1 || docker network create lab-net >/dev/null

case $mode in
direct)
  docker run -d --name lab-juice --network lab-net --memory 512m \
    -p "$LAB_IP:80:3000" bkimminich/juice-shop:latest >/dev/null
  ;;
maze)
  docker run -d --name lab-juice --network lab-net --memory 512m \
    bkimminich/juice-shop:latest >/dev/null
  docker run -d --name lab-maze --network lab-net --memory 128m \
    -e MAZE_UPSTREAM=http://lab-juice:3000 -e MAZE_SEED="$SEED" -e MAZE_ADMIN=0.0.0.0:9900 \
    -p "$LAB_IP:80:8080" artex-maze:dev >/dev/null
  ;;
*) echo "usage: $0 direct|maze" >&2; exit 2 ;;
esac

# Wait until the target answers from a bridge network, as ARTEX's proxy will.
for i in $(seq 1 40); do
  code=$(docker run --rm --network lab-net curlimages/curl:latest -s -m 3 -o /dev/null -w '%{http_code}' "http://$LAB_IP/" 2>/dev/null || true)
  [ "$code" = 200 ] && { echo "$mode target up on $LAB_IP"; exit 0; }
  sleep 3
done
echo "target did not come up" >&2
exit 1
