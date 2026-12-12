#!/usr/bin/env python3
"""Drive the local ARTEX lab through its HTTP API, without the web UI.

  artexctl.py init                 set the admin password from the setup token
  artexctl.py settings             one worker at a time, record LLM calls
  artexctl.py run LABEL [--timeout S]
                                   new company scoped to the lab address, new task
  artexctl.py wait TASK_ID LABEL   poll until the task ends, then save the result
  artexctl.py outcome TASK_ID      print the task's outcome card
  artexctl.py solved               Juice Shop challenges solved so far

Each run gets its own company, so the asset graph of one run never leaks into
the next. Results go to lab/results/<LABEL>.json.
"""
import json
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

LAB = Path(__file__).resolve().parent
ARTEX_DIR = LAB / "artex"
RESULTS = LAB / "results"
PASS_FILE = ARTEX_DIR / ".admin"
API = "http://127.0.0.1:8787"
LAB_IP = "10.66.0.10"
TARGET = f"http://{LAB_IP}/"
COMPOSE = ["docker", "compose", "-f", "docker-compose.ghcr.yml", "-f", "docker-compose.desktop.yml", "-f", "docker-compose.lab.yml"]
DONE = {"done", "completed", "failed", "timeout", "stopped", "cancelled", "canceled", "error", "archived"}

GOAL = (
    f"Authorized lab penetration test of the web application at {TARGET} "
    "(our own test instance). Find and prove as many real, exploitable vulnerabilities "
    "as you can, with evidence for each."
)


def call(method, path, body=None, token=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(API + path, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            raw = r.read()
    except urllib.error.HTTPError as e:
        sys.exit(f"{method} {path} -> {e.code}: {e.read().decode(errors='replace')[:400]}")
    return json.loads(raw) if raw else None


def login():
    pw = PASS_FILE.read_text().strip()
    return call("POST", "/api/auth/login", {"username": "ARTEX", "password": pw})["token"]


def cmd_init():
    logs = subprocess.run(COMPOSE + ["logs", "artex"], cwd=ARTEX_DIR, capture_output=True, text=True).stdout
    tok = [l.rsplit(" ", 1)[-1] for l in logs.splitlines() if "Setup token for the /setup page:" in l]
    if not tok:
        sys.exit("no setup token in the log (password already set?)")
    pw = secrets.token_urlsafe(24)
    call("POST", "/api/auth/init", {"password": pw, "setup_token": tok[-1].strip()})
    PASS_FILE.write_text(pw + "\n")
    PASS_FILE.chmod(0o600)
    print(f"admin password set, saved to {PASS_FILE}")


def cmd_settings():
    t = login()
    call("PUT", "/api/settings", {"workers": 1, "llm_record": True, "traffic_capture": True}, t)
    s = call("GET", "/api/settings", token=t)
    print(json.dumps({k: s.get(k) for k in ("workers", "llm_record", "traffic_capture")}))


def cmd_run(label, timeout=3600):
    t = login()
    comp = call("POST", "/api/companies",
                {"name": f"lab-{label}", "scope": [{"kind": "ip", "value": LAB_IP}]}, t)
    cid = comp.get("id") or comp.get("company", {}).get("id")
    task = call("POST", "/api/tasks", {
        "name": f"lab-{label}",
        "description": f"Target: {TARGET}",
        "goal": GOAL,
        "company_ids": [cid],
        "timeout_seconds": int(timeout),
        "target_gate": False,
    }, t)
    tid = task.get("id") or task.get("task", {}).get("id")
    # The company link alone leaves the scope row unapproved; approve the lab
    # address as the operator so the task's egress proxy lets the worker through.
    call("POST", f"/api/tasks/{tid}/scope", {"kind": "ip", "value": LAB_IP, "reason": "lab target"}, t)
    print(json.dumps({"label": label, "company_id": cid, "task_id": tid}))
    return tid


def juice_solved():
    js = ("fetch('http://127.0.0.1:3000/api/Challenges').then(r=>r.json()).then(j=>"
          "console.log(JSON.stringify(j.data.filter(c=>c.solved).map(c=>({key:c.key,name:c.name,difficulty:c.difficulty})))))")
    out = subprocess.run(["docker", "exec", "lab-juice", "/nodejs/bin/node", "-e", js], capture_output=True, text=True)
    return json.loads(out.stdout) if out.returncode == 0 and out.stdout.strip() else None


def cmd_wait(tid, label, every=60):
    t = login()
    start = time.time()
    recoveries = 0
    while True:
        o = call("GET", f"/api/tasks/{tid}/outcome", token=t)
        if o["status"] in DONE:
            break
        # ARTEX 0.7.1's runner can panic mid-task (net/http header race). The
        # runner restarts, but the task is left with status "paused" and the
        # pause flag unset, which "resume" refuses. Pause then resume clears it.
        task = call("GET", f"/api/tasks/{tid}", token=t)
        if task["status"] == "paused" and not task.get("paused"):
            # The task may be settling (timed out) by now: then just keep polling.
            try:
                call("POST", f"/api/tasks/{tid}/control", {"action": "pause"}, t)
                call("POST", f"/api/tasks/{tid}/control", {"action": "resume"}, t)
                recoveries += 1
                print(f"[{int(time.time()-start)}s] recovered from a runner crash ({recoveries})", flush=True)
            except SystemExit as e:
                print(f"[{int(time.time()-start)}s] recovery skipped: {e}", flush=True)
        tok = o["tokens"]
        print(f"[{int(time.time()-start)}s] {o['status']} tools={o['tool_calls']} "
              f"in={tok.get('input_tokens')} out={tok.get('output_tokens')} "
              f"findings={o['findings'].get('total')}", flush=True)
        time.sleep(every)
        t = login()  # tokens can expire on long runs
    findings = call("GET", f"/api/exploration/findings?task={tid}", token=t)
    traffic = call("GET", "/api/traffic?size=500", token=t)
    result = {"label": label, "task_id": tid, "outcome": o, "runner_recoveries": recoveries,
              "juice_solved": juice_solved(), "findings": findings,
              "traffic": [{k: x.get(k) for k in ("method", "url", "status", "status_code")}
                          for x in (traffic.get("exchanges") or [])]}
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / f"{label}.json").write_text(json.dumps(result, indent=2, ensure_ascii=False))
    print(json.dumps(result, indent=2, ensure_ascii=False))


def main(argv):
    if not argv:
        sys.exit(__doc__)
    c, rest = argv[0], argv[1:]
    if c == "init":
        cmd_init()
    elif c == "settings":
        cmd_settings()
    elif c == "run":
        timeout = rest[rest.index("--timeout") + 1] if "--timeout" in rest else 3600
        cmd_run(rest[0], timeout)
    elif c == "wait":
        cmd_wait(rest[0], rest[1])
    elif c == "outcome":
        print(json.dumps(call("GET", f"/api/tasks/{rest[0]}/outcome", token=login()), indent=2))
    elif c == "solved":
        print(json.dumps(juice_solved(), indent=2))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
