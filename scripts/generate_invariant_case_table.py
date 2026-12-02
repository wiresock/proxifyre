#!/usr/bin/env python3
"""Generates the upper_runs table in netlib/src/tools/invariant_case.h.

Usage: generate_invariant_case_table.py [path/to/UnicodeData.txt]

Reads the Unicode simple uppercase mapping (field 12 of UnicodeData.txt) for the Basic
Multilingual Plane and prints it as runs of {first, last, delta, stride}: every
stride-th code point from first to last uppercases by adding delta. U+0131 (dotless i)
is left out because .NET ToUpperInvariant, which the validator uses, does not map it.
"""
import sys


def load(path):
    mapping = {}
    with open(path, encoding='utf-8') as data:
        for line in data:
            fields = line.split(';')
            code = int(fields[0], 16)
            if code > 0xFFFF or not fields[12]:
                continue
            upper = int(fields[12], 16)
            if upper <= 0xFFFF and upper != code and code != 0x0131:
                mapping[code] = upper
    return mapping


def runs_of(mapping):
    runs = []
    done = set()
    for first in sorted(mapping):
        if first in done:
            continue
        delta = mapping[first] - first
        best = (first, first, delta, 1)
        for stride in (1, 2):
            last = first
            following = last + stride
            while following in mapping and following not in done and mapping[following] - following == delta:
                last = following
                following = last + stride
            if (last - first) // stride > (best[1] - best[0]) // best[3]:
                best = (first, last, delta, stride)
        runs.append(best)
        done.update(range(best[0], best[1] + 1, best[3]))

    covered = {}
    for first, last, delta, stride in runs:
        for code in range(first, last + 1, stride):
            covered[code] = code + delta
    if covered != mapping:
        raise SystemExit('the runs do not reproduce the mapping')
    return runs


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else '/usr/share/unicode/UnicodeData.txt'
    for first, last, delta, stride in runs_of(load(path)):
        print('            {{ 0x{:04X}, 0x{:04X}, {}, {} }},'.format(first, last, delta, stride))


if __name__ == '__main__':
    main()
