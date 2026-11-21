# SPDX-License-Identifier: GPL-3.0-or-later
"""The output streams of the publication tools, masked.

PURPOSE. Nothing that these tools print or save about TRACKED content, file names, commit
messages or history reproduces a credential-shaped text: on either stream, in a normal run, in a
failing run, and when the tool itself fails. The filter is not a scrubber for the machine at
large: a secret that exists only in the environment or in a path OUTSIDE the repository, shown by
a failure of the operating system or of the language runtime before the filter is installed, is
outside its job. RULE: before the filter is installed, a tool writes NOTHING to either stream,
whatever is imported from wherever. Its first statements, with only the built-in sys, put a
holder in place of both streams; every import, the loading and checking of this file (install
and mask callable; the pattern finds, and mask changes, a sample credential) and its
installation are in one guarded block on the next statement. A failure of any kind there gives
back the real streams, drops what the holder kept and ends the tool with one fixed line, holding
no path and no error text, on the real error stream and status 2; once the filter is installed,
what the holder kept goes through it, in order, each stream to itself. Imported as a module
(tests do it), a tool leaves the importer's streams alone after its import, writes what it kept
to them masked, and on a failure raises one fixed error without its cause: that is the boundary
for that case. The removal of the tool's own directory from the import path stays as a second
line, not the guarantee. The holder keeps a bounded amount (1,000,000 characters): past it the
tool ends as on any early failure. The holder stays until the masked streams are in place:
install() is given the real streams and puts the filters over them, so nothing an installer
writes reaches a real stream unmasked. Outside, by its nature: what the INTERPRETER writes by
itself, before a tool's first statement (its own start, a start-up module it loads by itself) or
by its own switches (verbose imports and the like); the shell wrapper starts it isolated (-I),
which narrows that; and code in a tracked file that sets out to write around the holder (a
direct write to a descriptor, a stream it kept from before, a child it lets inherit one, its own
exit).

tools/publish-check.py, tools/sanitize-export.py, tools/sanitize-verify.py and
tools/sanitize-dryrun.py load this file first thing and, when run as programs, replace their two
output streams by a filter (install()): every line, whoever writes it (the tool's own prints, the
argument parser, the interpreter's trace of an uncaught error, a child's output the tool passes
on), leaves the process only after every credential-shaped span in it is abbreviated to its
first six characters. A line is held until its end, so a span written in two pieces is seen
whole. Two shapes may run across a line end (a label such as `token =` with its quoted value on
the next line, and `Authorization:` with its scheme or value below it): complete lines that end
in such an unfinished label are carried, with the lines after it, until the shape is decided
(CARRY characters at most). A carry that reaches the bound is withheld whole: one fixed line
stands for it, and the next quoted word is masked as the value would be. A label still carried
when the stream ends is written through mask(), which leaves a label alone unchanged: without its
value it holds no secret. What is left without a line end is written, masked, when the program
ends. mask() is the same rule for a file a tool saves, whole. The shapes are those of the publish
check's credential class (CREDENTIAL), defined here once. A child process that writes to the
streams directly is not covered: the tools capture or discard every child's output.
"""
import atexit
import io
import re
import sys

CREDENTIAL = re.compile(
    r"github_pat_[A-Za-z0-9_]{22,}|\bgh[pousr]_[A-Za-z0-9]{36,}|\bglpat-[A-Za-z0-9_-]{20,}"
    r"|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bxox[abposr]-[A-Za-z0-9-]{10,}|\bAIza[0-9A-Za-z_-]{35}\b"
    r"|\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{32,}|\bhf_[A-Za-z0-9]{30,}"
    r"|\b[a-z][a-z0-9+.-]*://[^/\s:@'\"]+:[^/\s@'\"]{3,}@[^/\s'\"]+"
    r"|\b(?:password|passwd|secret|api[_-]?key|token)\s*[:=]\s*['\"][^'\"\s$]{8,}['\"]"
    r"|\bAuthorization:\s*(?:Bearer|token)\s+[A-Za-z0-9._~+/-]{20,}", re.I)


def mask(text):
    """text with every credential-shaped span abbreviated to its first six characters."""
    return CREDENTIAL.sub(lambda m: m.group()[:6] + "...", text)


# An unfinished label at the end of the complete lines: what may still become a credential when
# the next lines come (the two shapes of CREDENTIAL whose whitespace may hold a line end).
OPEN = re.compile(r"\b(?:password|passwd|secret|api[_-]?key|token)\s*(?:[:=]\s*)?\Z"
                  r"|\bAuthorization:\s*(?:(?:Bearer|token)\s*)?\Z", re.I)
VALUE = re.compile(r"\A(\s*)(['\"][^'\"\s$]{8,}['\"]|[A-Za-z0-9._~+/-]{20,})")
CARRY = 4096
WITHHELD = "[withheld: a possible credential across lines]\n"


class Masked(io.TextIOBase):
    """A text stream that writes each whole line, masked, to the stream it replaces."""

    def __init__(self, stream):
        super().__init__()
        self.stream = stream
        self.pending = ""   # not yet released: complete lines carried, then the line not ended
        self.armed = False  # a carry was withheld: the next quoted word is masked

    def writable(self):
        return True

    def write(self, text):
        self.pending += text
        if "\n" not in self.pending:
            return len(text)
        done, _, rest = self.pending.rpartition("\n")
        done = mask(done + "\n")
        if self.armed and done.strip():
            done = VALUE.sub(lambda m: m.group(1) + m.group(2)[:1] + "...", done, count=1)
            self.armed = False
        tail = OPEN.search(done)
        if tail is None:
            out, self.pending = done, rest
        elif len(done) - tail.start() + len(rest) > CARRY:
            out, self.pending, self.armed = done[:tail.start()] + WITHHELD, rest, True
        else:
            out, self.pending = done[:tail.start()], done[tail.start():] + rest
        if out:
            self.stream.write(out)
            self.stream.flush()
        return len(text)

    def flush(self):
        pass  # a line without its end waits for it: a span may straddle two writes

    def finish(self):
        if self.pending:
            self.stream.write(mask(self.pending))
            self.pending = ""
        self.stream.flush()

    @property
    def encoding(self):
        return getattr(self.stream, "encoding", "utf-8")

    @property
    def errors(self):
        return getattr(self.stream, "errors", "strict")

    def isatty(self):
        return self.stream.isatty()


def install(stdout=None, stderr=None):
    """Put masking filters over the given streams (by default the current ones) in place of
    sys.stdout and sys.stderr, once. The tools give the real streams while their holder is still
    in place, so the holder leaves at the moment the masked streams arrive."""
    if not isinstance(sys.stdout, Masked):
        sys.stdout = Masked(stdout or sys.stdout)
        sys.stderr = Masked(stderr or sys.stderr)
        atexit.register(lambda: (sys.stdout.finish(), sys.stderr.finish()))
