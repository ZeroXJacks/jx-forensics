#!/usr/bin/env python3
"""Compare the Python and Rust implementations of the recovery core.

Both are given the same image; this checks that the JSONL contract fields
agree field for field. Extraction-dependent fields (sha256, extracted) are
skipped.
"""
import json
import sys

CONTRACT_FIELDS = [
    "mft_record", "sequence", "type", "name", "path", "size", "alloc_size",
    "namespace", "resident", "clusters_total", "clusters_reallocated",
    "verdict", "confidence", "notes", "created", "modified", "mft_changed",
]


def load_python(path):
    with open(path) as f:
        return {r["mft_record"]: r for r in json.load(f)}


def load_rust(path):
    out = {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                r = json.loads(line)
                out[r["mft_record"]] = r
    return out


def main():
    py = load_python(sys.argv[1])
    rs = load_rust(sys.argv[2])

    problems = 0
    for key in sorted(set(py) | set(rs)):
        if key not in py:
            print(f"record {key}: only in rust")
            problems += 1
            continue
        if key not in rs:
            print(f"record {key}: only in python")
            problems += 1
            continue
        for field in CONTRACT_FIELDS:
            a, b = py[key][field], rs[key][field]
            if a != b:
                print(f"record {key} field {field}: python={a!r} rust={b!r}")
                problems += 1
        if [list(x) for x in py[key]["data_runs"]] != [list(x) for x in rs[key]["data_runs"]]:
            print(f"record {key} data_runs: python={py[key]['data_runs']} rust={rs[key]['data_runs']}")
            problems += 1

    print(f"{len(py)} python record(s), {len(rs)} rust record(s), {problems} difference(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
