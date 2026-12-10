# SPDX-License-Identifier: GPL-3.0-or-later
"""Recognize complete local questions before the interactive assistant proposes a plan."""
import re
import subprocess

AI = '/usr/local/bin/ai'
# Only these fixed prompts cross into ai. Its broker checks the owner's AI choice
# before resolving local facts or acknowledging a local read-only command.
QUERIES = {
    'os': 'What OS am I running?',
    'kernel': 'What kernel am I running?',
    'both': 'What OS and kernel am I running?',
    'cpu': 'show CPU usage',
    'mounts': 'show mounted drives',
    'pressure': 'show resource pressure',
}
ERROR = '[AI ERROR] Local system information is unavailable.'
PLACE = r'(?:(?:this|my|our|the) (?:machine|computer|system|device|host|server|vm|laptop|box)|here)'
INTRO = re.compile(
    r'^(?:please )?(?:(?:can|could|would) you (?:please )?)?'
    r'(?:(?:tell me|show me|give me|show|list|display|identify|check) |'
    r"(?:i want to know|i would like to know|i'd like to know) )?"
    r'(?:(?:what|which) (?:is |are )?)?')
CONTEXT = re.compile(
    r' (?:' + PLACE + r' (?:is )?(?:currently )?(?:runs?|running|uses?|using)|'
    r'(?:is |does )?' + PLACE + r' (?:currently )?(?:runs?|running|use)|'
    r'(?:i am|am i|we are|are we) (?:currently )?(?:running|using|on)|'
    r'(?:(?:is |are )?(?:currently )?(?:running|installed)(?: here| (?:on|in) ' + PLACE + r')?)|'
    r'(?:of|on|in|for) ' + PLACE + r')$')
FIELD = {
    'os': re.compile(r'(?:linux )?(?:distro|distribution|os|operating system)(?: (?:name|release|version))?'),
    'kernel': re.compile(r'(?:linux )?kernel(?: (?:release|version)s?)?'),
    'cpu': re.compile(r'(?:cpu|processor) (?:usage|use|utili[sz]ation)'),
    'mounts': re.compile(r'(?:mounted (?:block devices|drives|disks)|(?:drives|disks|block devices) (?:are )?mounted)'),
    'pressure': re.compile(r'(?:resource|system resource) pressure'),
}


def field(clause):
    clause = INTRO.sub('', clause, count=1)
    clause = clause.removesuffix(' right now')
    clause = CONTEXT.sub('', clause, count=1)
    clause = re.sub(r"^(?:(?:this|the|my) (?:machine|computer|system|device|vm)'s |the |my |our )?", '', clause)
    clause = re.sub(r'^(?:release|version) of (?:the |my )?(?=(?:running |linux )?kernel$)', '', clause)
    clause = re.sub(r'^(?:(?:current|currently running|running|installed) ){0,2}', '', clause)
    for kind, pattern in FIELD.items():
        if pattern.fullmatch(clause):
            return kind
    return None


def intent(text):
    if not isinstance(text, str) or not 0 < len(text) <= 450 or not text.isprintable():
        return None
    words = ' '.join(text.lower().replace('’', "'").split()).rstrip('?!').removesuffix('.').rstrip()
    words = words.replace("what's ", 'what is ').replace("i'm ", 'i am ')
    if words in ('os', 'kernel', 'distro', 'distribution', 'operating system'):
        return None
    if words in ('how busy is my cpu', 'how busy is my processor'):
        return 'cpu'
    if words == 'why is my computer slow':
        return 'pressure'
    clauses = re.split(r'\s+and\s+|\s+&\s+|,\s*(?:and\s+)?', words)
    if len(clauses) == 1:
        return field(clauses[0])
    if len(clauses) == 2 and {field(part) for part in clauses} == {'os', 'kernel'}:
        return 'both'
    return None


def local_answer(text):
    """Return labelled local output, including opt-out/errors, or None for an unhandled request."""
    kind = intent(text)
    if kind is None:
        return None
    try:
        result = subprocess.run([AI, '--timeout-ms', '6000', '--', QUERIES[kind]],
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                timeout=7, check=False)
        # The pinned CLI already caps answers and diagnostic output. Discard an
        # unexpected oversized response rather than displaying a partial fact.
        if len(result.stdout) > 64 * 1024:
            return ERROR
        lines = result.stdout.decode('utf-8').rstrip('\n').split('\n')
    except (OSError, UnicodeError, subprocess.TimeoutExpired):
        return ERROR
    if lines and re.fullmatch(r'ai: waiting for the answer - up to [0-9]+ ms', lines[0]):
        lines = lines[1:]
    label = '[AI LOCAL FACT] ' if kind in ('os', 'kernel', 'both') else '[AI LOCAL COMMAND] '
    if not lines or not all(line.isprintable() and line.startswith((label, '[AI ERROR] ')) for line in lines):
        return ERROR
    if result.returncode and not any(line.startswith('[AI ERROR] ') for line in lines):
        lines.append('[AI ERROR] Local observation incomplete (command exited ' + str(result.returncode) + ').')
    if len(lines) > 24:
        omitted = len(lines) - 23
        # Keep the collector's final status or omissions count visible.
        note = label + f'{omitted} display lines omitted. Run "ai {QUERIES[kind]}" for the full local report.'
        lines = lines[:22] + [note, lines[-1]]
    return '\n'.join(lines)
