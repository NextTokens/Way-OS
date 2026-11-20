#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""The one rule of the five red-team batteries: a case that did not run is not a pass.

Usage:
  redteam-verdict.py --cases <cases.toml> [--profile <profile>] <log> [<profile>=<log>...]
                     [--outer <commit>] [--kernel <commit>] [--image <digest>]
  redteam-verdict.py --cases <cases.toml> --check      (the list alone)

Every case a battery runs ends in exactly one of:
  a verdict    HELD (refused, or behaved as promised), OPEN (a finding, the product of a
               red-team run) or FAILED (the battery's fixture or the interface broke);
  NOT APPLICABLE  the case printed that it did not run, and the battery's tracked list
               (cases.toml, [[not_applicable]]) names that case, on this profile, with the
               kernel option or guest package it lacks;
  NOT RUN      anything else that gave no verdict: a "not run" line the list does not name
               for this profile, or a required case that printed nothing at all. NOT RUN
               fails the battery.
A case the battery's README and docs/LIMITATIONS.md list as NOT COVERED ([[not_covered]])
is out of the battery's claims: what it prints is counted apart and never as a verdict.

The list itself is refused (exit 2) when it is inconsistent: a case both not applicable and
not covered, a not-covered case that is also required, a not-applicable entry for a profile
on which its case is not required, an entry without a reason, or a case not applicable on
every profile it is required on (that case is not covered, and must be listed so), a profile
that requires no case, an empty match, or a pattern that is no regular expression; and so is
a --only that names a group the profile has no case of, or nothing.

Prints one result line per profile, then a line for each case that is not applicable, not
covered or not run, and exits 0 only when every profile passed:
  WAY-VERDICT <battery>/<profile> PASS|FAIL cases=N held=N open=N failed=N
      not_applicable=N[(case,...)] not_run=N[(case,...)] not_covered=N[(case,...)]
      partly_not_applicable=N[(case,...)] partly_not_covered=N[(case,...)]
      outer=<commit> kernel=<commit> image=<digest or ->
cases = held + open + failed + not_applicable + not_run; what is not covered is counted apart,
and so are the listed parts of cases that kept a verdict on their other lines. A case of a
single-verdict list (single_verdict = true) or one named by a pattern that prints more than
one verdict line fails. Lines inside a kernel-log dump are no verdicts; a line with a
battery's prefix that is neither a verdict nor a known quiet line fails the run.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import tomllib

HELD, OPEN, FAILED, NOTRUN = 'HELD', 'OPEN', 'FAILED', 'NOTRUN'


class ListError(Exception):
    """The tracked list is inconsistent: no verdict can be given against it."""


# ---- line grammars: each turns a log into (case, kind, text) events ----------------------
#
# Lines are read up to the guest's dump of its kernel log and from after it on: what a kernel
# message or a dump says is never a verdict (WAY-RT-KERNEL-BEGIN .. -END, WAY-RT2-KERNEL-BEGIN
# .. -END, WAY-KMSG-BEGIN .. WAY-KMSG-END). A line with a battery's prefix that is neither a
# verdict nor one of the battery's known lines without a verdict (notes, counts, the harness's
# own lines) is malformed: it fails the run as the case "(malformed)".

DUMPS = (('WAY-RT-KERNEL-BEGIN', 'WAY-RT-KERNEL-END'), ('WAY-RT2-KERNEL-BEGIN', 'WAY-RT2-KERNEL-END'),
         ('WAY-KMSG-BEGIN', 'WAY-KMSG-END'))
MALFORMED = '(malformed)'


def visible(lines):
    """The lines outside the kernel-log dumps."""
    end = None
    for line in lines:
        if end:
            if line.startswith(end):
                end = None
            continue
        for begin, stop in DUMPS:
            if line.startswith(begin):
                end = stop
                break
        else:
            yield line


# The lines of each prefix that carry no verdict.
QUIET = {
    'WAY-REDTEAM': re.compile(r'WAY-REDTEAM (note|summary)( |$)'),
    'WAY-RT': re.compile(r'WAY-RT( note \[| done | ok [^[]|-MODULE )'),
    'WAY-RT2': re.compile(r'WAY-RT2( note | group | done | ok [^[])'),
    'WAY-RT3': re.compile(r'WAY-RT3-(MEASURE|JUDGE|DIAG) '),
    'WAY-RT4': re.compile(r'WAY-RT4-(DATA|CONTROL|DONE) '),
}


def malformed(line, prefixes):
    """A line of one of these prefixes that is no verdict and no known quiet line."""
    for prefix in prefixes:
        if re.match(re.escape(prefix) + r'[ -]', line) and not QUIET[prefix].match(line):
            return True
    return False


def grammar_redteam(text, cases):
    """tests/way-redteam: the first battery (WAY-REDTEAM) and the rt battery (WAY-RT)."""
    alias = cases.alias
    for line in visible(text):
        m = re.match(r'WAY-REDTEAM (HELD|ok|NOTRUN|FAILED) (\S+)(?: (.*))?$', line)
        if m:
            kind = {'HELD': HELD, 'ok': HELD, 'NOTRUN': NOTRUN, 'FAILED': FAILED}[m[1]]
            yield alias.get(m[2], m[2]), kind, m[3] or ''
            continue
        m = re.match(r'WAY-REDTEAM FINDING (S\d):(\S+)(?: (.*))?$', line)
        if m:
            yield alias.get(m[2], m[2]), OPEN, f'{m[1]}:{m[2]} {m[3] or ""}'.strip()
            continue
        if line.startswith('WAY-REDTEAM FAILED'):
            yield '(harness)', FAILED, line
            continue
        if malformed(line, ('WAY-REDTEAM',)):
            yield MALFORMED, FAILED, line
            continue
        yield from rt_line(line)


def rt_line(line):
    """One line of the rt battery (tests/way-redteam/guest/rt_*.c), tagged with its case."""
    m = re.match(r'WAY-RT ok \[([^]]+)\] (.*)$', line)
    if m:
        yield m[1], HELD, m[2]
        return
    m = re.match(r'WAY-RT-OPEN (\S+) \[([^]]+)\]:? ?(.*)$', line)
    if m:
        yield m[2], OPEN, f'{m[1]} {m[3]}'
        return
    m = re.match(r'WAY-RT-FAILED \[([^]]+)\] ?(.*)$', line)
    if m:
        yield m[1], FAILED, m[2]
        return
    m = re.match(r'WAY-RT-NOTRUN \[([^]]+)\] ?(.*)$', line)
    if m:
        yield m[1], NOTRUN, m[2]
        return
    # Untagged: the harness's own lines. A failure or a "not run" there is still one.
    if re.match(r'WAY-RT(-FAILED| FAILED)', line):
        yield '(harness)', FAILED, line
    elif line.startswith('WAY-RT-NOTRUN'):
        yield '(untagged)', NOTRUN, line
    elif malformed(line, ('WAY-RT',)):
        yield MALFORMED, FAILED, line


def grammar_redteam2(text, cases):
    """tests/way-redteam2: WAY-RT2 lines, each tagged with its case."""
    for line in visible(text):
        m = re.match(r'WAY-RT2 ok \[([^]]+)\] (.*)$', line)
        if m:
            yield m[1], HELD, m[2]
            continue
        m = re.match(r'WAY-RT2-OPEN (\S+) \[([^]]+)\] ?(.*)$', line)
        if m:
            yield m[2], OPEN, f'{m[1]} {m[3]}'
            continue
        m = re.match(r'WAY-RT2-FAILED \[([^]]+)\] ?(.*)$', line)
        if m:
            yield m[1], FAILED, m[2]
            continue
        m = re.match(r'WAY-RT2-NOTRUN \[([^]]+)\] ?(.*)$', line)
        if m:
            yield m[1], NOTRUN, m[2]
            continue
        if line.startswith('WAY-RT2-FAILED'):
            yield '(harness)', FAILED, line
        elif line.startswith('WAY-RT2-OPEN'):
            yield '(untagged)', OPEN, line
        elif line.startswith('WAY-RT2-NOTRUN'):
            yield '(untagged)', NOTRUN, line
        elif malformed(line, ('WAY-RT2',)):
            yield MALFORMED, FAILED, line


def grammar_redteam3(text, cases):
    """tests/way-redteam3: WAY-RT3 lines, named by the patterns of the list; legs that run the
    rt battery print its lines too."""
    kinds = {'HELD': HELD, 'OPEN': OPEN, 'KNOWN': OPEN, 'FAILED': FAILED,
             'NOTRUN': NOTRUN, 'NOTHELD': NOTRUN}
    for line in visible(text):
        m = re.match(r'WAY-RT3-(HELD|OPEN|KNOWN|FAILED|NOTRUN|NOTHELD) (.*)$', line)
        if m:
            kind, rest = kinds[m[1]], m[2]
            for case, pattern in cases.patterns:
                if pattern.search(rest):
                    yield case, kind, rest
                    break
            else:
                yield f'(unnamed) {rest}', kind, rest
            continue
        if re.match(r'WAY-RT3-(FAILED|NOTRUN|NOTHELD)$', line):
            yield '(untagged)', FAILED if 'FAILED' in line else NOTRUN, line
            continue
        if malformed(line, ('WAY-RT3',)):
            yield MALFORMED, FAILED, line
            continue
        yield from rt_line(line)


def grammar_redteam4(text, cases):
    """tests/way-redteam4: WAY-RT4-<kind> <case> <evidence>. A failure line counts wherever it
    stands in a line (fail closed)."""
    for line in visible(text):
        m = re.fullmatch(r'WAY-RT4-(HELD|OPEN|NOTRUN) (\S+) (.+)', line)
        if m:
            yield m[2], {'HELD': HELD, 'OPEN': OPEN, 'NOTRUN': NOTRUN}[m[1]], m[3]
        elif 'WAY-RT4-FAILED' in line:
            yield '(harness)', FAILED, line
        elif malformed(line, ('WAY-RT4',)):
            yield MALFORMED, FAILED, line


def grammar_rows(text, cases):
    """tests/way-redteam5: the verdict rows its guest wrote (verdicts.json), one per case."""
    rows = json.loads('\n'.join(text))
    if not isinstance(rows, list):
        yield MALFORMED, FAILED, f'the rows are no list: {type(rows).__name__}'
        return
    for row in rows:
        if not isinstance(row, dict):
            yield MALFORMED, FAILED, f'a row that is no object: {row!r}'
            continue
        verdict = row.get('verdict')
        kind = {'HELD': HELD, 'OPEN': OPEN, 'NOTRUN': NOTRUN, 'FAILED': FAILED}.get(verdict)
        if kind is None:
            yield str(row.get('case')), FAILED, f'not a verdict: {verdict!r}'
        else:
            yield str(row.get('case')), kind, str(row.get('evidence', ''))


GRAMMARS = {'redteam': grammar_redteam, 'redteam2': grammar_redteam2,
            'redteam3': grammar_redteam3, 'redteam4': grammar_redteam4, 'rows': grammar_rows}


# ---- the tracked list ---------------------------------------------------------------------

class Cases:
    def __init__(self, path):
        with open(path, 'rb') as f:
            data = tomllib.load(f)
        self.path = path
        self.battery = data.get('battery') or fail_list(path, 'no battery name')
        self.grammar = data.get('grammar')
        if self.grammar not in GRAMMARS:
            fail_list(path, f'unknown grammar {self.grammar!r}')
        self.profiles = data.get('profiles') or fail_list(path, 'no [profiles]')
        sets = data.get('sets', {})
        self.alias = data.get('alias', {})
        try:
            self.patterns = [(p['case'], re.compile(p['line'])) for p in data.get('pattern', [])]
        except (re.error, KeyError, TypeError) as error:
            fail_list(path, f'a [[pattern]] is not a case and a regular expression: {error}')
        self.required = {}
        for profile, names in data.get('required', {}).items():
            if profile not in self.profiles:
                fail_list(path, f'[required] names profile {profile!r}, which [profiles] does not')
            self.required[profile] = expand(path, names, sets)
        for profile in self.profiles:
            if not self.required.get(profile):
                fail_list(path, f'profile {profile!r} requires no case: a run of it would pass '
                                'on an empty log')
        self.na = data.get('not_applicable', [])
        self.nc = data.get('not_covered', [])
        self.single = bool(data.get('single_verdict', False))
        self.pattern_cases = {case for case, _ in self.patterns}
        self.check()

    def check(self):
        path = self.path
        for profile, names in self.required.items():
            seen = set()
            for name in names:
                if name in seen:
                    fail_list(path, f'case {name!r} is required twice on profile {profile!r}')
                seen.add(name)
        whole_na, whole_nc = {}, set()
        for entry in self.nc + self.na:
            if 'match' in entry and not str(entry['match']).strip():
                fail_list(path, f'an entry of {entry.get("case")!r} has an empty match, which '
                                'every text would meet')
        for entry in self.nc:
            case = entry.get('case') or fail_list(path, 'a not_covered entry names no case')
            if not str(entry.get('reason', '')).strip():
                fail_list(path, f'not_covered {case!r} has no reason')
            if 'match' not in entry:
                whole_nc.add(case)
                for profile, names in self.required.items():
                    if case in names:
                        fail_list(path, f'case {case!r} is in both lists: not covered, and '
                                        f'required on profile {profile!r}')
        for entry in self.na:
            case = entry.get('case') or fail_list(path, 'a not_applicable entry names no case')
            profiles = entry.get('profiles') or fail_list(path, f'not_applicable {case!r} '
                                                                'names no profile')
            if not str(entry.get('reason', '')).strip():
                fail_list(path, f'not_applicable {case!r} has no reason')
            for profile in profiles:
                if profile not in self.profiles:
                    fail_list(path, f'not_applicable {case!r} names profile {profile!r}, '
                                    'which [profiles] does not')
                if case not in self.required[profile]:
                    fail_list(path, f'not_applicable {case!r} on profile {profile!r}, where '
                                    'the case is not required')
            if case in whole_nc:
                fail_list(path, f'case {case!r} is in both lists: not applicable and not covered')
            if 'match' not in entry:
                whole_na.setdefault(case, set()).update(profiles)
        for case, profiles in whole_na.items():
            on = {p for p, names in self.required.items() if case in names}
            if on and on <= profiles:
                fail_list(path, f'case {case!r} is not applicable on every profile it is '
                                f'required on ({", ".join(sorted(on))}): it is not covered, '
                                'and must be listed so')

    def na_for(self, case, profile, text):
        for entry in self.na:
            if entry['case'] == case and profile in entry['profiles'] and \
               ('match' not in entry or entry['match'] in text):
                return entry
        return None

    def nc_for(self, case, text):
        for entry in self.nc:
            if entry['case'] == case and ('match' not in entry or entry['match'] in text):
                return entry
        return None

    def whole_nc(self, case):
        return any(e['case'] == case and 'match' not in e for e in self.nc)


def expand(path, names, sets, depth=0):
    out = []
    for name in names:
        if name.startswith('@'):
            if name[1:] not in sets or depth > 8:
                fail_list(path, f'no set {name[1:]!r}')
            out += expand(path, sets[name[1:]], sets, depth + 1)
        else:
            out.append(name)
    return out


def fail_list(path, why):
    raise ListError(f'{path}: {why}')


# ---- judging ------------------------------------------------------------------------------

def required_for(cases, profile, only=None):
    required = cases.required[profile]
    if only is not None:
        unknown = [g for g in only if not any(c == g or c.split('/')[0] == g for c in required)]
        if unknown or not only:
            raise ListError(f'{cases.path}: --only names {", ".join(sorted(unknown)) or "nothing"}, '
                            f'of which profile {profile!r} requires no case')
        required = [c for c in required if c in only or c.split('/')[0] in only]
    return required


def judge(cases, profile, lines, only=None):
    """The outcome of every case of one run: {case: (status, detail)} and the other counts.
    only: a run of some groups of the battery: the cases of those groups (the group's own
    name, or <group>/<name>) are required, and a line of any other case is unexpected."""
    if profile not in cases.profiles:
        raise ListError(f'{cases.path}: no profile {profile!r} (profiles: '
                        f'{", ".join(cases.profiles)})')
    required = required_for(cases, profile, only)
    events = {}
    for case, kind, text in GRAMMARS[cases.grammar](lines, cases):
        events.setdefault(case, []).append((kind, text))
    results, not_covered, unexpected = {}, {}, []
    parts = {'na': {}, 'nc': {}}
    for case in required:
        seen = events.get(case, [])
        verdicts = [k for k, _ in seen if k in (HELD, OPEN, FAILED, NOTRUN)]
        if (cases.single or case in cases.pattern_cases) and len(verdicts) > 1:
            # One line each is what such a case prints; two are a contradiction or a forgery.
            results[case] = (FAILED, f'{len(verdicts)} verdict lines for one case: '
                                     + ' | '.join(f'{k} {t}' for k, t in seen))
            continue
        results[case] = outcome(cases, profile, case, seen, parts)
    not_covered.update({c: r for c, r in parts['nc'].items() if c in results
                        and results[c][0] == 'NC'})
    for case, seen in events.items():
        if case in results:
            continue
        if cases.whole_nc(case):
            kinds = {k for k, _ in seen}
            if kinds & {HELD, OPEN}:
                unexpected.append((case, 'listed NOT COVERED but gave a verdict: the list '
                                         'is out of date'))
            elif FAILED in kinds:
                unexpected.append((case, 'listed NOT COVERED and FAILED: ' +
                                         next(t for k, t in seen if k == FAILED)))
            else:
                not_covered.setdefault(case, cases.nc_for(case, '')['reason'])
            continue
        # A line of a case this profile does not list: a stale list, a renamed case or a
        # failure outside every case. None of them is a pass.
        kind, text = seen[0]
        if any(k == FAILED for k, _ in seen):
            kind, text = FAILED, next(t for k, t in seen if k == FAILED)
        elif any(k == NOTRUN for k, _ in seen):
            # A case that says it did not run, by a name the list does not have: NOT RUN.
            results[case] = (NOTRUN, f'not in the list for profile {profile!r}: ' +
                             next(t for k, t in seen if k == NOTRUN))
            continue
        unexpected.append((case, f'{kind} from a case the list does not name for profile '
                                 f'{profile!r}: {text}'))
    for case, status in list(results.items()):
        if status[0] == 'NC':
            not_covered[case] = status[1]
    partly = {'na': {c: r for c, r in parts['na'].items() if results[c][0] in (HELD, OPEN)},
              'nc': {c: r for c, r in parts['nc'].items() if results[c][0] in (HELD, OPEN)}}
    return results, not_covered, unexpected, partly


def outcome(cases, profile, case, seen, parts):
    """The one status of a required case. parts['na'] and parts['nc'] collect the cases some
    of whose lines were a listed not-applicable or not-covered "not run": a case with a verdict
    beside them keeps its verdict, and the parts are named apart on the result line."""
    failed = [t for k, t in seen if k == FAILED]
    if failed:
        return FAILED, failed[0]
    notrun, na, nc = [], [], []
    for kind, text in seen:
        if kind != NOTRUN:
            continue
        entry = cases.na_for(case, profile, text)
        if entry:
            na.append(entry['reason'])
            continue
        entry = cases.nc_for(case, text)
        if entry:
            nc.append(entry['reason'])
            continue
        notrun.append(text)
    if notrun:
        return NOTRUN, notrun[0]
    if na:
        # Every listed reason, in order, each once (a case may lack two options).
        parts['na'][case] = '; '.join(dict.fromkeys(na))
    if nc:
        parts['nc'][case] = nc[0]
    if any(k == OPEN for k, _ in seen):
        return OPEN, next(t for k, t in seen if k == OPEN)
    if any(k == HELD for k, _ in seen):
        return HELD, ''
    if na:
        parts['na'].pop(case)
        parts['nc'].pop(case, None)
        return 'NA', '; '.join(dict.fromkeys(na))
    if nc:
        # Every line of the case was a "not run" the list puts out of the claims: in this run
        # the case is not covered, counted apart, never as a verdict.
        parts['nc'].pop(case)
        return 'NC', nc[0]
    return NOTRUN, 'printed nothing'


def git_commit(directory):
    if not directory:
        return 'unknown'
    try:
        head = subprocess.run(['git', '-C', directory, 'rev-parse', '--short=9', 'HEAD'],
                              capture_output=True, text=True, check=True).stdout.strip()
        dirty = subprocess.run(['git', '-C', directory, 'status', '--porcelain',
                                '--untracked-files=no'],
                               capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return 'unknown'
    return head + ('-dirty' if dirty else '')


def names(items):
    return f'({",".join(items)})' if items else ''


def tally(results, not_covered, unexpected, partly):
    """The counts of one run. cases = held + open + failed + not_applicable + not_run; what is
    not covered (whole cases, and the parts of cases with a verdict) is counted apart."""
    by = {HELD: [], OPEN: [], FAILED: [], NOTRUN: [], 'NA': [], 'NC': []}
    for case, (status, _) in results.items():
        by[status].append(case)
    failed = by[FAILED] + [c for c, _ in unexpected]
    return {'cases': len(by[HELD]) + len(by[OPEN]) + len(failed) + len(by['NA']) + len(by[NOTRUN]),
            'held': by[HELD], 'open': by[OPEN], 'failed': failed, 'na': by['NA'],
            'not_run': by[NOTRUN], 'nc': sorted(not_covered),
            'partly_na': sorted(partly['na']), 'partly_nc': sorted(partly['nc'])}


def result_line(label, ok, t, ident):
    return (f'WAY-VERDICT {label} {"PASS" if ok else "FAIL"} cases={t["cases"]} '
            f'held={len(t["held"])} open={len(t["open"])} failed={len(t["failed"])} '
            f'not_applicable={len(t["na"])}{names(t["na"])} '
            f'not_run={len(t["not_run"])}{names(t["not_run"])} '
            f'not_covered={len(t["nc"])}{names(t["nc"])} '
            f'partly_not_applicable={len(t["partly_na"])}{names(t["partly_na"])} '
            f'partly_not_covered={len(t["partly_nc"])}{names(t["partly_nc"])} '
            f'outer={ident["outer"]} kernel={ident["kernel"]} image={ident["image"]}')


def report(cases, profile, results, not_covered, unexpected, ident, out, partly=None, counts=None):
    """Prints the result line of one run and a line for each case that is not a plain held
    verdict; returns whether the run passed. counts: a dict the run's tally is put in."""
    partly = partly or {'na': {}, 'nc': {}}
    t = tally(results, not_covered, unexpected, partly)
    ok = not t['not_run'] and not t['failed']
    if counts is not None:
        counts.update(t)
    label = f'{cases.battery}/{profile}'
    print(result_line(label, ok, t, ident), file=out)
    for case in t['na']:
        print(f'WAY-VERDICT {label} NOT APPLICABLE {case}: {results[case][1]}', file=out)
    for case in t['partly_na']:
        print(f'WAY-VERDICT {label} PARTLY NOT APPLICABLE {case} ({results[case][0]} on its '
              f'other lines): {partly["na"][case]}', file=out)
    for case in t['nc']:
        print(f'WAY-VERDICT {label} NOT COVERED {case}: {not_covered[case]}', file=out)
    for case in t['partly_nc']:
        print(f'WAY-VERDICT {label} PARTLY NOT COVERED {case} ({results[case][0]} on its '
              f'other lines): {partly["nc"][case]}', file=out)
    for case, (status, detail) in results.items():
        if status == OPEN:
            print(f'WAY-VERDICT {label} OPEN {case}: {detail}', file=out)
        elif status == FAILED:
            print(f'WAY-VERDICT {label} FAILED {case}: {detail}', file=out)
    for case, why in unexpected:
        print(f'WAY-VERDICT {label} FAILED {case}: {why}', file=out)
    for case in t['not_run']:
        print(f'WAY-VERDICT {label} NOT RUN {case}: {results[case][1]}', file=out)
    return ok


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('--cases', required=True)
    parser.add_argument('--profile')
    parser.add_argument('--check', action='store_true')
    parser.add_argument('--outer')
    parser.add_argument('--kernel')
    parser.add_argument('--image', default='-')
    parser.add_argument('--only', help='a run of these groups only (names, by commas)')
    parser.add_argument('--total', action='store_true',
                        help='after the result line of each profile, one line for them all')
    parser.add_argument('--all-profiles', action='store_true',
                        help='every profile of the list must have a log: one without is NOT RUN')
    parser.add_argument('logs', nargs='*')
    args = parser.parse_args(argv)
    try:
        cases = Cases(args.cases)
        if args.check:
            print(f'WAY-VERDICT {cases.battery} list consistent: '
                  f'{sum(len(v) for v in cases.required.values())} required cases on '
                  f'{len(cases.profiles)} profiles, {len(cases.na)} not applicable, '
                  f'{len(cases.nc)} not covered')
            return 0
        runs = []
        for item in args.logs:
            profile, sep, log = item.partition('=')
            if not sep:
                profile, log = args.profile, item
            if not profile:
                parser.error(f'{item}: no profile (give --profile or <profile>=<log>)')
            runs.append((profile, log))
        if not runs:
            parser.error('no log')
        here = os.path.dirname(os.path.abspath(__file__))
        ident = {'outer': args.outer or git_commit(os.path.dirname(here)),
                 'kernel': args.kernel or git_commit(os.environ.get('WL_KERNEL_SRC') or
                                                     os.path.join(os.path.dirname(here),
                                                                  'linux')),
                 'image': args.image}
        ok = True
        total = {k: [] for k in ('held', 'open', 'failed', 'na', 'not_run', 'nc', 'partly_na',
                                 'partly_nc')}
        total['cases'] = 0
        given = {p for p, _ in runs}
        missing = [p for p in cases.profiles if p not in given] if args.all_profiles else []
        for profile in missing:
            ok = False
            req = cases.required[profile]
            total['cases'] += len(req)
            total['not_run'] += [f'{profile}:{c}' for c in req]
            print(f'WAY-VERDICT {cases.battery}/{profile} FAIL cases={len(req)} no log of a run '
                  f'that passed its own judge: every case of the profile is NOT RUN')
        only = set(args.only.split(',')) if args.only is not None else None
        for profile, log in runs:
            try:
                with open(log, encoding='utf-8', errors='replace') as f:
                    lines = [l.rstrip('\r\n').replace('\r', '') for l in f]
            except OSError as error:
                print(f'redteam-verdict: {error}', file=sys.stderr)
                return 2
            results, nc, unexpected, partly = judge(cases, profile, lines, only)
            counts = {}
            ok &= report(cases, profile, results, nc, unexpected, ident, sys.stdout, partly,
                         counts)
            total['cases'] += counts['cases']
            for key in total:
                if key != 'cases':
                    total[key] += [f'{profile}:{c}' for c in counts[key]]
        if args.total:
            line = result_line(cases.battery, ok, total, ident)
            print(line.replace(f'WAY-VERDICT {cases.battery} ', f'WAY-VERDICT {cases.battery} ', 1)
                  .replace(' cases=', f' profiles={len(runs)} cases=', 1))
        return 0 if ok else 1
    except ListError as error:
        print(f'redteam-verdict: the list is refused: {error}', file=sys.stderr)
        return 2
    except (json.JSONDecodeError, KeyError, TypeError, AttributeError,
            tomllib.TOMLDecodeError) as error:
        print(f'redteam-verdict: unreadable input: {error!r}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
