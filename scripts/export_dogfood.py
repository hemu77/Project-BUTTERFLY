#!/usr/bin/env python3
"""Export DOGFOOD.md from the Object Lock log. Never edit DOGFOOD.md by hand.

Prints the head anchor on stdout as `Dogfood-Head: <count> <hash>`. Put that line, unchanged, as a
trailer in every release commit message, and quote the latest one in the write-up. Pass every
previously published anchor with --expect-head COUNT:HASH: the export refuses if any is missing
(the log was truncated or rewritten below it). --min-pass N refuses an export with fewer than N PASS
entries (PLAN.md WP7: 15+ real changes).
"""
import argparse
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from minter.ledger import DogfoodLog, S3ObjectLockStore  # noqa: E402


def main(argv=None, store=None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--bucket", required=True)
    p.add_argument("--prefix", default="")
    p.add_argument("--region", default="us-east-1")
    p.add_argument("--out", default="DOGFOOD.md")
    p.add_argument("--expect-head", action="append", default=[], metavar="COUNT:HASH",
                   help="a previously published anchor that must still be in the chain (repeatable)")
    p.add_argument("--min-pass", type=int, default=0, metavar="N",
                   help="refuse unless the verified chain holds at least N PASS entries")
    a = p.parse_args(argv)
    if store is None:
        import boto3  # created at runtime, never at import

        store = S3ObjectLockStore(boto3.client("s3", region_name=a.region), a.bucket, a.prefix)
    log = DogfoodLog(store)
    ok, bad = log.verify()
    if not ok:
        print(f"chain verification FAILED at seq {bad}; not writing {a.out}", file=sys.stderr)
        return 2
    for anchor in a.expect_head:
        count, _, h = anchor.partition(":")
        if not count.isdigit() or not log.has_anchor(int(count), h):
            print(f"anchor {anchor} is NOT in the chain (truncated or rewritten); not writing {a.out}",
                  file=sys.stderr)
            return 3
    count, head = log.head()
    passes = sum(e["outcome"] == "PASS" for e in log.entries())
    if passes < a.min_pass:
        print(f"only {passes} PASS entries, fewer than --min-pass {a.min_pass}; not writing {a.out}",
              file=sys.stderr)
        return 4
    pathlib.Path(a.out).write_text(log.export_markdown())
    print(f"Dogfood-Head: {count} {head}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
