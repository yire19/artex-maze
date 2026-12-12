#!/usr/bin/env python3
"""Summarize what an ARTEX run did, from its transcripts.

usage: analyze.py LABEL        (reads results/transcripts/LABEL.*.jsonl)

Prints the intents the planner dispatched, every URL path the workers
requested with curl/python, and each worker's last words.
"""
import collections
import json
import pathlib
import re
import sys

T = pathlib.Path(__file__).parent / "results" / "transcripts"
URL = re.compile(r"https?://10\.66\.0\.10(?::80)?(/[^\s'\"\\)>|;]*)?")


def blocks(path):
    for line in path.open():
        m = json.loads(line).get("message") or {}
        c = m.get("content")
        if isinstance(c, list):
            for b in c:
                yield m.get("role"), b


def main(label):
    files = sorted(T.glob(f"{label}.*.jsonl"))
    if not files:
        sys.exit(f"no transcripts for {label}")
    paths = collections.Counter()
    for f in files:
        part = f.name[len(label) + 1:-len(".jsonl")]
        last = ""
        cmds = 0
        print(f"== {part}")
        for role, b in blocks(f):
            if b.get("type") == "tool_use":
                inp = b.get("input") or {}
                if b.get("name") == "add_intent":
                    print("  intent:", json.dumps(inp, ensure_ascii=False)[:300])
                if b.get("name") == "Bash":
                    cmds += 1
                    for p in URL.findall(inp.get("command", "")):
                        paths[(p or "/").split("?")[0]] += 1
            elif b.get("type") == "text" and role == "assistant":
                last = b.get("text", "")
        print(f"  bash calls: {cmds}")
        print("  last words:", last.strip().replace("\n", " ")[:600])
    print("== paths in commands (top 60)")
    for p, n in paths.most_common(60):
        print(f"  {n:3d} {p}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else sys.exit(__doc__))
