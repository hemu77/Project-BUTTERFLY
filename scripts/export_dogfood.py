#!/usr/bin/env python3
"""Export DOGFOOD.md from the Object Lock log, or re-verify an exported DOGFOOD.md. Never edit it by hand.

Prints the head anchor on stdout as `Dogfood-Head: <count> <hash>`. Put that line, unchanged, as a
trailer in every release commit message, and quote the latest one in the write-up.

Anchors: pass every previously published anchor with --expect-head COUNT:HASH, and keep the last head
in a --head-file (spikes/dogfood/run_changes.sh keeps one in its state directory). The export refuses
if any anchor is missing from the chain (the log was truncated or rewritten below it). A missing head
file is refused unless --first-run is given (and --first-run is refused when the file exists). On
success the head file is updated to the new head.

--min-applied N refuses unless N distinct plan hashes were applied: an APPLIED entry following a PASS
entry for the same ticket and plan hash (PLAN.md WP7: 15+ real changes). PASS entries alone do not
count, and reruns of one plan count once.

--verify-only checks the chain, anchors and counts and writes no DOGFOOD.md.
--verify-file PATH re-verifies an exported DOGFOOD.md offline from the file alone (no bucket). On its
own that only proves the file is self-consistent: anyone can rewrite history and recompute every hash.
It means something only against an anchor recorded elsewhere, so it needs --expect-head (every
published Dogfood-Head) or --head-file; --no-anchor runs it anyway with a loud warning.

Exit: 0 ok, 2 chain or file does not verify, 3 an anchor is missing, 4 fewer applied changes than
--min-applied, 5 head file missing (without --first-run) or present (with --first-run).
"""
import argparse
import os
import pathlib
import re
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from minter.ledger import DogfoodLog, S3ObjectLockStore, verify_markdown  # noqa: E402

_ANCHOR = re.compile(r"^(\d+):([a-f0-9]{64})$")


def _anchor(text: str) -> tuple[int, str] | None:
    m = _ANCHOR.match(text.strip())
    return (int(m.group(1)), m.group(2)) if m else None


def _write_atomic(path: pathlib.Path, text: str) -> None:
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".")
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.replace(tmp, path)


def main(argv=None, store=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--bucket")
    src.add_argument("--verify-file", metavar="DOGFOOD_MD")
    p.add_argument("--prefix", default="")
    p.add_argument("--region", default="us-east-1")
    p.add_argument("--out", default="DOGFOOD.md")
    p.add_argument("--expect-head", action="append", default=[], metavar="COUNT:HASH",
                   help="a previously published anchor that must still be in the chain (repeatable)")
    p.add_argument("--head-file", help="last head (COUNT:HASH); required to exist unless --first-run")
    p.add_argument("--first-run", action="store_true", help="no head file yet: the first run of a new log")
    p.add_argument("--min-applied", type=int, default=0, metavar="N",
                   help="refuse unless at least N distinct plan hashes were applied")
    p.add_argument("--verify-only", action="store_true", help="verify; do not write DOGFOOD.md")
    p.add_argument("--no-anchor", action="store_true",
                   help="--verify-file without any anchor: only a self-consistency check (warns)")
    a = p.parse_args(argv)

    anchors = []
    for text in a.expect_head:
        anchor = _anchor(text)
        if anchor is None:
            print(f"bad anchor {text!r}: want COUNT:HASH", file=sys.stderr)
            return 3
        anchors.append(anchor)
    head_file = pathlib.Path(a.head_file) if a.head_file else None
    if head_file is not None:
        if head_file.exists() and a.first_run:
            print(f"--first-run given but {head_file} exists; refusing to drop the anchor", file=sys.stderr)
            return 5
        if not head_file.exists() and not a.first_run:
            print(f"no head file {head_file}: refusing without --first-run (an earlier run's anchor is "
                  "missing; restore it, or pass --first-run only for a brand-new log)", file=sys.stderr)
            return 5
        if head_file.exists():
            anchor = _anchor(head_file.read_text())
            if anchor is None:
                print(f"{head_file} is not COUNT:HASH", file=sys.stderr)
                return 5
            anchors.append(anchor)

    if a.verify_file:
        if not anchors and not a.no_anchor:
            print("--verify-file needs --expect-head COUNT:HASH (every published Dogfood-Head) or --head-file: "
                  "without an anchor a rewritten, recomputed file also verifies. --no-anchor to check "
                  "self-consistency only.", file=sys.stderr)
            return 5
        if not anchors:
            print("WARNING: --no-anchor: this only proves the file is self-consistent, not that it is the "
                  "log's history (a full rewrite with recomputed hashes passes)", file=sys.stderr)
        text = pathlib.Path(a.verify_file).read_text()
        ok, problem = verify_markdown(text)
        if not ok:
            print(f"{a.verify_file} does NOT verify: {problem}", file=sys.stderr)
            return 2
        for anchor in anchors:
            if not verify_markdown(text, expect_head=anchor)[0]:
                print(f"anchor {anchor[0]}:{anchor[1]} is NOT in {a.verify_file}", file=sys.stderr)
                return 3
        print(f"{a.verify_file} verifies; " + [l for l in text.splitlines() if l.startswith("Dogfood-Head:")][0])
        return 0

    if store is None:
        import boto3  # created at runtime, never at import

        store = S3ObjectLockStore(boto3.client("s3", region_name=a.region), a.bucket, a.prefix)
    log = DogfoodLog(store)
    ok, bad = log.verify()
    if not ok:
        print(f"chain verification FAILED at seq {bad}; not writing {a.out}", file=sys.stderr)
        return 2
    for count, h in anchors:
        if not log.has_anchor(count, h):
            print(f"anchor {count}:{h} is NOT in the chain (truncated or rewritten); not writing {a.out}",
                  file=sys.stderr)
            return 3
    count, head = log.head()
    applied = len(log.applied_plan_hashes())
    if applied < a.min_applied:
        print(f"only {applied} applied changes (distinct plan hashes with PASS then APPLIED), fewer than "
              f"--min-applied {a.min_applied}; not writing {a.out}", file=sys.stderr)
        return 4
    if not a.verify_only:
        pathlib.Path(a.out).write_text(log.export_markdown())
    if head_file is not None:
        _write_atomic(head_file, f"{count}:{head}\n")
    print(f"Applied changes: {applied}")
    print(f"Dogfood-Head: {count} {head}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
