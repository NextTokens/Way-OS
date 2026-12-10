#!/usr/bin/python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only acceptance checks as an ordinary user in an installed WayOS test VM."""
import argparse
import os
import re
import subprocess


def ask(question):
    return subprocess.run(
        ['/usr/local/bin/ai', '--', question],
        capture_output=True, text=True, timeout=20, check=False,
    )


def observed(question):
    reply = ask(question)
    if reply.returncode:
        raise AssertionError(f'{question}: command failed ({reply.returncode})')
    lines = reply.stdout.splitlines()
    if lines and re.fullmatch(r'ai: waiting for the answer - up to [0-9]+ ms', lines[0]):
        lines = lines[1:]
    prefix = '[AI LOCAL COMMAND] '
    if not lines or not all(line.startswith(prefix) for line in lines):
        raise AssertionError(f'{question}: missing local command provenance')
    return ' '.join(line[len(prefix):] for line in lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('setup', choices=('enabled', 'disabled'))
    args = parser.parse_args()
    if os.geteuid() == 0:
        parser.error('run this check as the test VM login user')
    questions = ('show CPU usage', 'show mounted drives', 'diagnose the sample service',
                 'show resource pressure')
    if args.setup == 'disabled':
        for question in questions:
            answer = ask(question)
            assert answer.returncode and 'AI is off' in answer.stdout + answer.stderr, question
            assert '[AI LOCAL COMMAND]' not in answer.stdout, question
        print('PASS AI opt-out covered every local command')
        return

    cpu = observed(questions[0])
    number = re.search(r'CPU executing:\s*(\d+)%', cpu)
    assert number and 0 <= int(number[1]) <= 100 and 'vmstat' in cpu, 'invalid CPU sample'
    print('PASS ordinary user received a local CPU interval sample')

    mounts = observed(questions[1])
    # On the stock engineering disk root is an ordinary block partition. The
    # kernel major:minor pair is independent of lsblk's own rendered output.
    root_stat = os.stat('/')
    device = f'/sys/dev/block/{os.major(root_stat.st_dev)}:{os.minor(root_stat.st_dev)}'
    device_name = os.path.basename(os.path.realpath(device))
    assert os.path.exists(device) and 'lsblk' in mounts and '/dev/' + device_name in mounts, \
        'root block device absent from mounted-drive output'
    print('PASS mounted-drive output includes this guest root device')

    diagnosis = observed(questions[2])
    assert 'way-w1-harmless' in diagnosis and 'Manager:' in diagnosis and 'journal' in diagnosis.lower()
    print('PASS ordinary user received the service manager state and visible journal result')

    pressure = observed(questions[3]).lower()
    assert all(name in pressure for name in ('cpu', 'memory', 'i/o')), 'missing pressure source'
    print('PASS local pressure output covers CPU, memory and I/O')


if __name__ == '__main__':
    main()
