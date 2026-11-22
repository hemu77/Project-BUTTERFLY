#!/usr/bin/env python3
"""Append one record to a JSON list file: rec.py FILE key=value ...
Numeric values become numbers; 'true'/'false' become booleans. Adds a UTC timestamp."""
import datetime
import json
import os
import sys

path, pairs = sys.argv[1], sys.argv[2:]
rec = {"at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
for p in pairs:
    k, _, v = p.partition("=")
    if v in ("true", "false"):
        rec[k] = v == "true"
    else:
        try:
            rec[k] = int(v)
        except ValueError:
            try:
                rec[k] = float(v)
            except ValueError:
                rec[k] = v
data = []
if os.path.exists(path):
    with open(path) as f:
        data = json.load(f)
data.append(rec)
os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
with open(path, "w") as f:
    json.dump(data, f, indent=2)
    f.write("\n")
