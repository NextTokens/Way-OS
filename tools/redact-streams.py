# SPDX-License-Identifier: GPL-3.0-or-later
"""The output streams of the publication tools, masked.

tools/publish-check.py, tools/sanitize-export.py, tools/sanitize-verify.py and
tools/sanitize-dryrun.py load this file first thing and, when run as programs, replace their two
output streams by a filter (install()): every line, whoever writes it (the tool's own prints, the
argument parser, the interpreter's trace of an uncaught error, a child's output the tool passes
on), leaves the process only after every credential-shaped span in it is abbreviated to its
first six characters. A line is held until its end, so a span written in two pieces is still
seen whole; what is left without a line end is written, masked, when the program ends. mask() is
the same rule for a file a tool saves. The shapes are those of the publish check's credential
class (CREDENTIAL), defined here once. A child process that writes to the streams directly is not
covered: the tools capture or discard every child's output.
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


class Masked(io.TextIOBase):
    """A text stream that writes each whole line, masked, to the stream it replaces."""

    def __init__(self, stream):
        super().__init__()
        self.stream = stream
        self.pending = ""

    def writable(self):
        return True

    def write(self, text):
        self.pending += text
        if "\n" in self.pending:
            done, _, self.pending = self.pending.rpartition("\n")
            self.stream.write(mask(done + "\n"))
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
