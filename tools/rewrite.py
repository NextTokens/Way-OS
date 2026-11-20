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
    s = rw.sub(s, old, new, key='w1')     # rewrites with one key: at least one must match
    rw.check()                            # SystemExit naming every key that matched nothing

A key is the rewrite's intent. A rewrite applied to several files (a loop over a suite's
build.sh and run.sh) matches where its line is and nowhere else; it is stale only when it
matched in none of the files it was applied to. Alternatives for the same line (two forms two
suites use) share a key. sub() alone, without check(), checks nothing: check() at the end of the
step, before anything runs the copy.
"""
import sys


class Rewrites:
    def __init__(self, where):
        self.where = where
        self.hits = {}

    def sub(self, text, old, new, key=None):
        key = old if key is None else key
        self.hits[key] = self.hits.get(key, False) or old in text
        return text.replace(old, new)

    def stale(self):
        return [key for key, hit in self.hits.items() if not hit]

    def check(self):
        stale = self.stale()
        if stale:
            for key in stale:
                print(f'{self.where}: a rewrite of another suite\'s script matched nothing: {key!r} '
                      '(that script changed: update the rewrite)', file=sys.stderr)
            raise SystemExit(f'{self.where}: {len(stale)} stale rewrite(s); nothing was run')
