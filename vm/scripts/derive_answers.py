#!/usr/bin/env python3
"""Reads firewall.log on stdin, derives the 10 answers the same way a
real analyst would (no access to scenario.py's internal ground truth),
prints them as a JSON object keyed by question number as a string."""
import json
import sys
from collections import Counter, defaultdict

log = sys.stdin.read()
lines = [l for l in log.strip().split("\n") if l]

src_count = Counter()
src_ports = defaultdict(set)
allow_ports = defaultdict(set)
first_ts = {}
last_ts = {}
for l in lines:
    ts = l.split()[0]
    parts = dict(p.split("=") for p in l.split()[1:])
    src = parts["src"]
    src_count[src] += 1
    src_ports[src].add(parts["dport"])
    if parts["action"] == "ALLOW":
        allow_ports[src].add(parts["dport"])
    first_ts.setdefault(src, ts)
    last_ts[src] = ts

q1 = len(lines)
q2 = src_count.most_common(1)[0][0]
q3 = len(src_ports[q2])
q4 = max(src_ports, key=lambda k: len(src_ports[k]))
q5 = len(src_ports[q4])
q6 = first_ts[q4]
q7 = last_ts[q4]
q8 = next(iter(allow_ports[q4]))
q9 = next(ip for ip, c in src_count.most_common() if ip != q4 and len(src_ports[ip]) == 1 and c > 3)
q10 = f"{q4}:{q8}"

answers = {1: q1, 2: q2, 3: q3, 4: q4, 5: q5, 6: q6, 7: q7, 8: q8, 9: q9, 10: q10}
print(json.dumps({str(k): str(v) for k, v in answers.items()}))
