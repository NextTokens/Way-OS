#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare captured terminal assistance with an independently supplied synthetic CASE.

Read CASE TRACE [TRACE ...]. The case provides goal, expected files, and for a
complete capture, mode (guided, together or delegated) and initial files.
Optional output_lines entries name an
exact displayed line and its one-based step. A file-neutral task requires one.

The capture operator supplies the provider exchange, PTY bytes, installed
receipt and separate filesystem observations. Capture v2 also records provenance
and the actual approval inputs with their raw PTY byte offsets. The checker
never calls a provider or runs proposed commands. It trusts the acquisition
operator and case author. It cannot authenticate a remote service or establish
system effects outside the measured files and output.
"""
import argparse
import hashlib
import json
import re
import unicodedata
from pathlib import Path


SCOPE_LINE = {
    'ordinary': b'Ordinary account: can change your files and use the network.',
    'delegated': b'Read-only inspection: isolated folder snapshot, no network.',
}
PROMPT = re.compile(rb'^(Run (?:this command|these [1-9][0-9]* commands)\? \[y/N\] > |'
                    rb'Type "(run group [1-9][0-9]*)" to start these ([1-9][0-9]*) commands; Enter declines > )'
                    rb'([^\r\n]*)\r?\n', re.M)
RAN = re.compile(rb'^Ran: ([^\r\n]*)\r?\n', re.M)


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), 'Duplicate JSON field in trace or case.')
    return obj


def decode(data):
    return json.loads(data, object_pairs_hook=unique)


def document(path):
    return decode(path.read_bytes())


def sha(data):
    return hashlib.sha256(data).hexdigest()


def row(value):
    require(isinstance(value, str) and value.strip() and
            not any(unicodedata.category(c) in ('Cc', 'Cf', 'Cs', 'Zl', 'Zp') for c in value),
            'Expected one printable, nonempty line.')
    return value.encode()


def provenance(directory, transport, frame, reply, current):
    """Classify captured origin. A replay-origin file is local evidence, never a path to follow."""
    replay = directory / 'replay-origin.txt'
    provider = directory / 'cold-session/model.raw'
    kind = transport.get('provenance')
    if current:
        require(kind in ('live', 'replay'), 'Missing or unsupported transport provenance.')
    if replay.exists():
        require(replay.read_bytes().strip() and not provider.exists() and kind in (None, 'replay'),
                'Replay marker conflicts with the provider origin record.')
        return 'replay'
    require(kind != 'replay', 'Replay transport has no origin marker.')
    if not provider.exists():
        require(not current and kind is None, 'Live transport has no captured provider result.')
        return 'unknown'
    record = document(provider)
    require(record['status'] == 'SUCCESS' and type(record['num_turns']) is int and record['num_turns'] == 1
            and record['response'].encode() == reply, 'Captured one-turn provider result disagrees with the reply.')
    require((directory / 'model-prompt').read_bytes().endswith(frame),
            'The captured provider prompt does not end with the submitted frame.')
    return 'live'


def pair_evidence(directory, case):
    frame = (directory / 'emitted-frame').read_bytes()
    wire = document(directory / 'native-https-body')['messages']
    require(isinstance(wire, list) and len(wire) == 1 and wire[0]['role'] == 'user'
            and wire[0]['content'].encode() == frame, 'Native provider request differs from the emitted frame.')
    request = decode(frame)
    require(request['goal'] == case['goal'], 'Task differs from the supplied case.')
    mode = request['mode']
    require(mode in ('guided', 'together', 'delegated') and case.get('mode', mode) == mode,
            'Unexpected execution mode for this case.')
    reply = (directory / 'raw-model-reply').read_bytes()
    transport = document(directory / 'transport.json')
    version = transport.get('capture_version', 1)
    require(type(version) is int and version in (1, 2), 'Unsupported capture version.')
    current = version == 2
    require((transport['frame_sha256'], transport['reply_sha256']) == (sha(frame), sha(reply))
            and transport.get('mode', mode) == mode and transport.get('goal', case['goal']) == case['goal'],
            'Frame, reply or mode differs from its transport record.')
    origin = provenance(directory, transport, frame, reply, current)
    proposal = decode(reply)
    require(set(proposal) == {'summary', 'commands'} and isinstance(proposal['commands'], list)
            and 1 <= len(proposal['commands']) <= 3, 'Malformed proposal.')
    steps = []
    for part in proposal['commands']:
        require(isinstance(part, dict) and set(part) == {'command', 'why'}, 'Malformed command record.')
        steps.append((row(part['command']), row(part['why'])))
    return mode, current, origin, row(proposal['summary']), steps


def terminal(directory, mode, current, title, steps, observations):
    raw = (directory / 'display-and-execution').read_bytes()
    prompts = list(PROMPT.finditer(raw))
    runs = list(RAN.finditer(raw))
    guided = mode == 'guided'
    scope = 'delegated' if mode == 'delegated' else 'ordinary'
    require(len(prompts) == (len(steps) if guided else 1), 'Missing or extra terminal approval prompts.')
    require([m[1] for m in runs] == [command for command, _ in steps],
            'Terminal completion rows differ from the proposed sequence.')
    inputs = document(directory / 'approval-inputs.json') if current else []
    if current:
        require(isinstance(inputs, list) and len(inputs) == len(prompts), 'Missing or extra captured input.')
    for index, prompt in enumerate(prompts):
        first, stop = (index, index + 1) if guided else (0, len(steps))
        begin = runs[first - 1].end() if first else 0
        preview = raw[begin:prompt.start()].replace(b'\r\n', b'\n')
        cursor = 0
        if current and first == 0:
            marker = b'Model proposal: ' + title + b'\n'
            at = re.search(rb'^' + re.escape(marker), preview, re.M)
            require(at, 'Missing attributed proposal before review.')
            cursor = at.end()
        for i in range(first, stop):
            command, why = steps[i]
            block = (b'  $ ' + command + b'\n  ' + why if guided else
                     f'  {i + 1}. $ '.encode() + command + b'\n     ' + why)
            shown = re.search(rb'^' + re.escape(block) + rb'\n', preview[cursor:], re.M)
            require(shown, 'An exact command and explanation were not shown in order before approval.')
            cursor += shown.end()
        if current:
            require(preview[cursor:].splitlines()[-1:] == [SCOPE_LINE[scope]],
                    'The required scope is missing immediately before approval.')
        if mode == 'delegated':
            require(prompt[2] is not None and int(prompt[3]) == len(steps) and prompt[4] == prompt[2],
                    'Delegated group lacks its exact typed approval.')
        else:
            expected = b'Run this command?' if guided or len(steps) == 1 else f'Run these {len(steps)} commands?'.encode()
            require(prompt[1] == expected + b' [y/N] > ' and prompt[4].strip().lower() in
                    ((b'y', b'yes', b'run') if guided else (b'y', b'yes')),
                    'Expected an affirmative response to the displayed command count.')
        if current:
            event = inputs[index]
            require(isinstance(event, dict) and type(event.get('offset')) is int and
                    event['offset'] == prompt.start(4) and event.get('answer') == prompt[4].decode(),
                    'Captured affirmative input does not match its actual PTY prompt boundary.')
        require(prompt.end() <= runs[first].start(), 'A command was reported as run before its approval.')
    for observation in observations:
        i = observation['step']
        require(type(i) is int and 1 <= i <= len(steps), 'Invalid expected output step.')
        # A guided next review or another completion closes this step's own output.
        end = len(raw) if i == len(steps) else (prompts[i].start() if guided else runs[i].start())
        after = raw[runs[i - 1].end():end]
        expected = row(observation['line'])
        # Only the controller's immediate, contiguous numbered output belongs to this command.
        rows = re.match(rb'(?:  \[[1-9][0-9]*\] [^\r\n]*\r?\n)*', after)[0]
        require(re.search(rb'^  \[[1-9][0-9]*\] ' + re.escape(expected) + rb'\r?$', rows, re.M),
                'Independently expected output was absent from the selected step.')
    return scope


def inventory(value):
    return isinstance(value, dict) and all(isinstance(k, str) and isinstance(v, str)
                                           for k, v in value.items())


def check(case, directory):
    mode, current, origin, title, steps = pair_evidence(directory, case)
    observations = case.get('output_lines', [])
    require(isinstance(observations, list), 'Expected output_lines to be a list.')
    scope = terminal(directory, mode, current, title, steps, observations)
    receipt = document(directory / 'installed-runner-receipt.json')
    version = receipt.get('version')
    require(type(version) is int and version in (1, 2) and (not current or version == 2),
            'Expected a supported installed receipt with scope for new captures.')
    require(len(receipt['steps']) == len(steps), 'Installed step count differs from proposal.')
    for (command, _), executed in zip(steps, receipt['steps']):
        require(executed['sha256'] == sha(command) and type(executed['status']) is int and
                executed['status'] == 0, 'Installed receipt does not record success for this exact command.')
        if version == 2 or 'scope' in executed:
            require(executed.get('scope') == scope, 'Installed execution scope differs from reviewed mode.')
    expected = case['expected']
    require(inventory(expected) and document(directory / 'actual-files.json') == expected,
            'Observed final files differ from the independent expectation.')
    before = directory / 'before-files.json'
    if current or before.exists():
        require(inventory(case.get('files')) and document(before) == case['files'],
                'Initial files differ from the independent case.')
    if current:
        require(mode != 'delegated' or expected == case['files'], 'A delegated inspection changed the working files.')
        require('mode' in case, 'A complete trace needs the independently specified intended mode.')
        require(expected != case['files'] or observations, 'Unchanged files need an independent output expectation.')
    return len(steps), origin, current


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--require-complete', action='store_true', help='require full v2 capture evidence')
    parser.add_argument('--require-live', action='store_true', help='require complete v2 captures with a fresh provider record')
    parser.add_argument('case', type=Path)
    parser.add_argument('traces', nargs='+', type=Path)
    args = parser.parse_args()
    try:
        case = document(args.case)
        for directory in args.traces:
            count, origin, complete = check(case, directory)
            reviewed = f'{count} reviewed step' + ('' if count == 1 else 's')
            if complete:
                print(f'{directory.name}: COMPLETE ({origin}, {reviewed}, target observations matched)')
            else:
                print(f'{directory.name}: PARTIAL (historical {origin}, {reviewed}, final files matched; '
                      'v2 scope, directional approval and baseline evidence unavailable as a complete set)')
            require(complete or not (args.require_complete or args.require_live), 'A complete capture is required.')
            require(origin == 'live' or not args.require_live, 'A fresh provider record is required.')
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError) as error:
        parser.exit(1, f'Trace check failed: {error}\n')


if __name__ == '__main__':
    main()
