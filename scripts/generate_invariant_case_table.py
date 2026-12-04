#!/usr/bin/env python3
"""Generates the upper_runs table in netlib/src/tools/invariant_case.h.

Usage: generate_invariant_case_table.py [path/to/UnicodeData.txt]

Reads the Unicode simple uppercase mapping (field 12 of UnicodeData.txt) for the Basic
Multilingual Plane and prints it as runs of {first, last, delta, stride}: every
stride-th code point from first to last uppercases by adding delta. U+0131 (dotless i)
is left out because the invariant culture does not map it.

The engine uses this table only off Windows or when LCMapStringEx fails; on Windows it
uses the same NLS casing as the validator (see the comment in invariant_case.h). Against
.NET 8 char.ToUpperInvariant the table matches the whole BMP when that runtime uses ICU
with Unicode 15.1 or earlier. ICU 76 diverges on five letters added later (U+019B,
U+0264, U+1C8A, U+A7CD, U+A7DB). The Windows NLS table may lag behind the Unicode
version of UnicodeData.txt for recently added letters.
"""
import bisect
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

    runs.sort()
    # simple_upper() binary-searches for the last run starting at or before a code point, so
    # runs must not interleave: each must start after the previous one ends.
    for previous, current in zip(runs, runs[1:]):
        if current[0] <= previous[1]:
            raise SystemExit('runs {} and {} overlap; the lookup would miss code points'.format(previous, current))

    # Emulate that lookup for every BMP code point and compare it with the mapping.
    firsts = [run[0] for run in runs]
    for code in range(0x10000):
        index = bisect.bisect_right(firsts, code)
        expected = mapping.get(code, code)
        actual = code
        if index:
            first, last, delta, stride = runs[index - 1]
            if code <= last and (code - first) % stride == 0:
                actual = code + delta
        if actual != expected:
            raise SystemExit('lookup of U+{:04X} gives U+{:04X}, expected U+{:04X}'.format(code, actual, expected))
    return runs


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else '/usr/share/unicode/UnicodeData.txt'
    for first, last, delta, stride in runs_of(load(path)):
        print('            {{ 0x{:04X}, 0x{:04X}, {}, {} }},'.format(first, last, delta, stride))


if __name__ == '__main__':
    main()
