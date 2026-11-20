#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Rewrites of another suite's script that fail when they match nothing.

A harness that runs another suite's script from a private copy rewrites lines of that copy
(its scratch folder, its build folder, its boot's name). When the other script changes, a
rewrite that no longer matches leaves the line as it was, and the copy runs with the original
paths in silence: a stale rewrite. Every rewrite of such a copy goes through Rewrites:

    from rewrite import Rewrites          # with tools/ on sys.path
    rw = Rewrites('tests/way-image/services.sh')
    s = rw.sub(s, old, new)               # old must be in s
    s = rw.sub(s, old, new, count=1)      # old must be in s exactly once
    s = rw.sub(s, old, new, key='w1')     # rewrites with one key: at least one must match
    s = rw.sub(s, old, new, required=False)  # applied; no claim (old is not in s today)
    s = rw.line(s, 'WL=$(cd ', 'WL=...')  # each whole line that starts so; exactly one
    rw.check()                            # SystemExit naming every key that matched nothing

A key is the rewrite's intent. Where a line belongs to one file, the key names that file: a
rewrite applied to a suite's build.sh and run.sh that is meant to match in both has a key for
each, so that it cannot go stale in one of them while it still matches in the other (that
copy would then write where the other suite writes). Alternatives for the same line (two forms
two suites use) share a key. A rewrite applied where its line is absent today (so that a copy
gaining that line is rewritten too) says required=False: it claims nothing. count= makes a
rewrite meant for one place (or n places) fail when it matches more or fewer. sub() alone,
without check(), checks nothing: check() at the end of the step, before anything runs the copy.
"""
import sys


class Rewrites:
    def __init__(self, where):
        self.where = where
        self.hits = {}
        self.wrong = []

    def _count(self, key, found, count):
        if count is not None and found != count:
            self.wrong.append(f'{key!r}: {found} matches, {count} meant')

    def sub(self, text, old, new, key=None, count=None, required=True):
        key = old if key is None else key
        found = text.count(old)
        if required:
            self.hits[key] = self.hits.get(key, False) or found > 0
        self._count(key, found, count)
        return text.replace(old, new)

    def line(self, text, prefix, new, key=None, count=1):
        """Replace every whole line that starts with prefix by new (count: how many there are)."""
        key = prefix if key is None else key
        lines = text.splitlines()
        found = sum(line.startswith(prefix) for line in lines)
        self.hits[key] = self.hits.get(key, False) or found > 0
        self._count(key, found, count)
        return '\n'.join(new if line.startswith(prefix) else line for line in lines) + '\n'

    def stale(self):
        return [key for key, hit in self.hits.items() if not hit]

    def check(self):
        stale = self.stale()
        for key in stale:
            print(f'{self.where}: a rewrite of another suite\'s script matched nothing: {key!r} '
                  '(that script changed: update the rewrite)', file=sys.stderr)
        for wrong in self.wrong:
            print(f'{self.where}: a rewrite of another suite\'s script matched a number of times '
                  f'it is not meant to: {wrong} (that script changed: update the rewrite)', file=sys.stderr)
        if stale or self.wrong:
            parts = ([f'{len(stale)} stale rewrite(s)'] if stale else []) + \
                    ([f'{len(self.wrong)} miscounted rewrite(s)'] if self.wrong else [])
            raise SystemExit(f'{self.where}: {"; ".join(parts)}; nothing was run')
