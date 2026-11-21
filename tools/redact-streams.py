# SPDX-License-Identifier: GPL-3.0-or-later
"""The output streams of the publication tools, masked.

PURPOSE. Nothing that these tools print or save about TRACKED content, file names, commit
messages or history reproduces a credential-shaped text: on either stream, in a normal run, in a
failing run, and when the tool itself fails. The filter is not a scrubber for the machine at
large: a secret that exists only in the environment or in a path OUTSIDE the repository, shown by
a failure of the operating system or of the language runtime before the filter is installed, is
outside its job; the tools are written so that the filter is installed first and that nothing is
printed before it. What runs before it: the interpreter's start; `import sys`; the removal of the
tool's own directory and of the empty entry from the import path (RULE: until the filter is
installed, the import path holds no directory of the repository, so no tracked file is read as a
module); then the standard-library imports. The filter is loaded by its explicit path, its
interface checked (install and mask callable; the pattern finds, and mask changes, a sample
credential) and installed inside one
guarded block: if any of that fails, the tool writes one fixed line that holds no path and no
error text and stops with status 2; nothing else is printed. A module a tool takes from beside
it is loaded by its explicit path after the filter is installed.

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


def install():
    """Replace sys.stdout and sys.stderr by masking filters (once)."""
    if not isinstance(sys.stdout, Masked):
        sys.stdout = Masked(sys.stdout)
        sys.stderr = Masked(sys.stderr)
        atexit.register(lambda: (sys.stdout.finish(), sys.stderr.finish()))
