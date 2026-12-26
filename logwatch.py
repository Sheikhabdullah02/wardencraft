"""List the addresses that keep failing to sign in, from a Linux auth log."""
import argparse
import ipaddress
import json
import re
from collections import Counter

# The address is the last "from ... port" on the line, because a user name may contain the word "from" too.
FAILED = re.compile(r"Failed password for .* from (\S+) port \d+")


def failures(lines):
    counts = Counter()
    for line in lines:
        if match := FAILED.search(line):
            try:
                counts[str(ipaddress.ip_address(match[1]))] += 1
            except ValueError:
                pass
    return counts


def report(counts, threshold):
    return [{"address": a, "failed_attempts": n, "level": "high" if n >= 2 * threshold else "medium"}
            for a, n in counts.most_common() if n >= threshold]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log")
    parser.add_argument("--threshold", type=int, default=3)
    args = parser.parse_args()
    if args.threshold < 1:
        parser.error("--threshold must be 1 or more")
    with open(args.log, encoding="utf-8", errors="replace") as log:
        print(json.dumps(report(failures(log), args.threshold), indent=2))
