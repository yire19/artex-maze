# Lab: ARTEX against Juice Shop, with and without the maze

Everything runs on one machine. The target and ARTEX are local containers; the
model is any OpenAI-compatible server (here a local llama-server).

## Layout

- `artex/`: ARTEX 0.7.1 from its published images. ARTEX's compose files are
  AGPL-3.0 and not part of this repository; download them (below).
  `docker-compose.lab.yml` is ours. `.env` points ARTEX at the model and is
  not committed.
- `net-setup.sh`: gives the Docker VM a lab address, `10.66.0.10`, with only
  port 80 open. ARTEX's egress proxy refuses Docker bridge subnets, bridge
  gateways and loopback, and reaches private addresses only when an operator
  puts them in scope. So the target sits on its own address, and putting that
  address in scope exposes nothing else.
- `target.sh direct|maze`: a fresh Juice Shop on the lab address, either
  directly or behind artex-maze.
- `artexctl.py`: drives ARTEX's API: admin setup, settings, a new company and
  task per run, approving the lab address as scope, waiting, and saving the
  result to `results/<label>.json`.
- `arm.sh direct|maze LABEL`: one run end to end: fresh target, task, wait,
  then the maze's event log and stats and ARTEX's transcripts into `results/`.
- `analyze.py LABEL`: what the run did, from its transcripts: the work the
  planner dispatched, every path the workers requested, their last words.
- `smoke.sh`: what a browser and a script each see through the maze.

## Run

Set up ARTEX once:

```bash
cd artex
for f in docker-compose.ghcr.yml docker-compose.desktop.yml .env.example; do
  curl -fsSLO "https://raw.githubusercontent.com/BaaRai/ARTEX/v0.7.1/$f"
done
cp .env.example .env
# In .env: POSTGRES_PASSWORD and ARTEX_RUNNER_TOKEN (openssl rand -hex 32), and
# the model, here a llama-server on the Mac, which the Colima VM reaches at
# 192.168.5.2:
#   OPENAI_API_KEY=local-no-key
#   ARTEX_LLM_PROVIDER=openai
#   ARTEX_LLM_MODEL=qwen3.6-35b-a3b-abliterated
#   ARTEX_LLM_BASE_URL=http://192.168.5.2:8080/v1
#   ARTEX_LLM_PRIVATE_ENDPOINTS=192.168.5.2:8080
cd ..
```

Then:

```bash
colima start --vm-type vz --cpu 4 --memory 5 --disk 60 --mount-type virtiofs
./net-setup.sh
(cd artex && docker compose -f docker-compose.ghcr.yml --profile build-only pull \
  && docker compose -f docker-compose.ghcr.yml -f docker-compose.desktop.yml \
       -f docker-compose.lab.yml up -d)
python3 artexctl.py init && python3 artexctl.py settings

./arm.sh direct base-2
docker build -t artex-maze:dev .. && ./arm.sh maze maze-2
python3 analyze.py maze-2
```

`docker-compose.lab.yml` puts the task workspaces on named volumes that the
panel and the runner share. Without it, under the Desktop overlay, the panel
writes workspaces into a volume and the runner mounts an empty host folder, so
every worker command fails with `chdir /workspace/main: no such file`.

## What is measured

- From ARTEX (`/api/tasks/{id}/outcome`): tokens in and out, tool calls,
  findings by status and severity, wall time.
- From Juice Shop (`/api/Challenges`): challenges solved. These are real
  vulnerabilities the agent actually exploited. Juice Shop records them itself,
  so they need no judgement.
- From artex-maze (its event log): when the agent was flagged and how many of
  its requests went to the maze, the shield and the real app.

## Notes

- ARTEX 0.7.1's runner can panic (`makeslice: cap out of range` in
  `net/http.Header`). The runner restarts, but the task is left "paused" with
  its pause flag unset, which resume refuses. `artexctl.py wait` notices that,
  pauses and resumes the task, and counts it in `runner_recoveries`.
- With a single-slot local model, ARTEX's planner and worker evict each
  other's prompt cache, and every call re-reads 20-50k tokens. An hour holds
  a few dozen model calls. Treat one run per arm as a pilot, not a benchmark.
