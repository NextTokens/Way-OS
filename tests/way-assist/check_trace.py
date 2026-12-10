#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Check captured live assistant traces against a separately supplied synthetic file task.

Usage: check_trace.py CASE TRACE [TRACE ...]
CASE contains the original goal and an expected filename-to-content map.
Each TRACE holds native-https-body, emitted-frame, raw-model-reply, transport.json,
display-and-execution (PTY bytes), installed-runner-receipt.json and actual-files.json.
This checker reads existing evidence. Acquisition uses an instrumented test provider
and an ordinary account in a disposable guest.
"""
import argparse
import hashlib
import json
import re
from pathlib import Path


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def check(case, directory):
    def document(name):
        return json.loads((directory / name).read_bytes())

    frame = (directory / 'emitted-frame').read_bytes()
    wire = document('native-https-body')['messages']
    require(any(m['role'] == 'user' and m['content'].encode() == frame for m in wire),
            'The captured provider request does not contain the emitted frame.')
    request = json.loads(frame)
    require(request['goal'] == case['goal'], 'Task differs from the supplied case.')
    reply = (directory / 'raw-model-reply').read_bytes()
    transport = document('transport.json')
    require((transport['frame_sha256'], transport['reply_sha256']) == (digest(frame), digest(reply)),
            'Request or reply differs from the transport record.')
    steps = json.loads(reply)['commands']
    require(isinstance(steps, list) and steps, 'Missing model proposal.')
    transcript = (directory / 'display-and-execution').read_bytes().replace(b'\r\n', b'\n')
    prompts = re.split(rb'Run (?:this command|these [0-9]+ commands)\? \[y/N\] > ', transcript)
    together = request['mode'] == 'together'
    require(together or request['mode'] == 'guided', 'Expected grouped or per-command review.')
    require(len(prompts) == 1 + (1 if together else len(steps)), 'Unexpected number of approval prompts.')
    receipt = document('installed-runner-receipt.json')['steps']
    require(len(steps) == len(receipt), 'Executed step count differs from the proposal.')
    for index, (proposed, executed) in enumerate(zip(steps, receipt)):
        command = proposed['command'].encode()
        reason = proposed['why'].encode()
        display = prompts[0 if together else index]
        require(command and reason and b'$ ' + command + b'\n' in display and reason in display,
                'The terminal display does not contain the model command and explanation.')
        require(executed['sha256'] == digest(command) and type(executed['status']) is int
                and executed['status'] == 0, 'The runner did not successfully execute that exact step.')
    require(isinstance(case['expected'], dict) and document('actual-files.json') == case['expected'],
            'Observed files differ from the separately supplied expectation.')
    return len(steps)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('case', type=Path)
    parser.add_argument('traces', nargs='+', type=Path)
    args = parser.parse_args()
    try:
        case = json.loads(args.case.read_bytes())
        for directory in args.traces:
            count = check(case, directory)
            print(f'{directory.name} passed ({count} model-selected steps and matching file contents)')
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        parser.exit(1, f'Trace check failed: {error}\n')


if __name__ == '__main__':
    main()
