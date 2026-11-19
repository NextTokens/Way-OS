# SPDX-License-Identifier: GPL-3.0-or-later
"""PreToolUse guard for agent sessions in this repository.

Blocks three kinds of mistake:
  1. anything that would change the machine that hosts development: gaining
     root, loading kernel code, changing power state, boot files, desktop or
     network settings, or stopping other people's processes. The forked kernel
     and everything built on it run only inside virtual machines;
  2. writes outside this repository (the session scratch folder and the
     agent's own memory folder are the two exceptions), which also covers the
     source trees this project copies from;
  3. destructive git commands.

Reads the hook payload (JSON) on stdin. Exit 0 allows the call. Exit 2 blocks
it and the reason goes to stderr. A hook error also exits 2, so the guard does
not fail open. The check is deliberately cautious: a command that only
mentions a blocked program inside a here-document is refused too. Write such
files with the Write tool instead.

It guards against mistakes; it is not a security boundary.
"""
import json
import os
import re
import shlex
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HOME = os.path.expanduser("~")

BOUNDARIES = {"|", "||", "&&", ";", "&", ";;", "(", ")", "|&"}
REDIRECTS = {">", ">>", ">|", "&>", "&>>"}
FALLBACK_SPLIT = re.compile(r"\|\||&&|[;|\n&]")
ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=.*")

# Wrappers that run another program: the guard looks through them.
WRAPPERS = {"env", "command", "nice", "exec", "time", "timeout", "nohup", "stdbuf",
            "ionice", "chrt", "taskset", "setsid", "systemd-run", "xargs"}
# Programs that only read or print: their arguments are text, not commands.
TEXT_ONLY = {"echo", "printf", "grep", "egrep", "fgrep", "rg", "cat", "head", "tail",
             "less", "wc", "cut", "sort", "uniq", "awk", "man", "which", "type",
             "whereis", "apt-cache", "dpkg-query", "ls", "file", "stat", "test", "["}

ROOT_GAINERS = {"sudo", "su", "pkexec", "doas", "run0", "virsh", "virt-install",
                "virt-manager", "machinectl", "udisksctl"}
KERNEL_CHANGERS = {"insmod", "modprobe", "rmmod", "kexec", "dkms", "depmod", "sysctl",
                   "update-grub", "grub-install", "grub-mkconfig", "update-initramfs",
                   "efibootmgr", "bootctl", "kernel-install", "dracut", "setenforce"}
POWER = {"poweroff", "reboot", "halt", "shutdown", "telinit", "init", "killall5"}
SETTINGS = {"gsettings", "dconf", "gnome-extensions", "nmcli", "timedatectl",
            "hostnamectl", "localectl", "loginctl", "busctl", "dbus-send", "gdbus"}
READ_VERBS = {"status", "show", "list", "get", "info", "list-units", "list-unit-files",
              "is-active", "is-enabled", "is-failed", "cat", "list-dependencies",
              "list-timers", "list-jobs", "show-environment", "list-sessions",
              "session-status", "user-status", "list-users", "introspect", "tree",
              "monitor", "read", "dump", "list-keys", "list-schemas", "range",
              "describe", "version", "help"}

GIT_OPTS_WITH_VALUE = {"-C", "-c", "--git-dir", "--work-tree", "--namespace"}
ALL_ARGS_ARE_TARGETS = {"tee", "touch", "mkdir", "rm", "rmdir", "chmod", "chown",
                        "chgrp", "truncate", "shred", "mkfifo", "mknod"}
LAST_ARG_IS_TARGET = {"cp", "mv", "install", "ln", "rsync"}


def allowed_roots():
    roots = [REPO, os.path.join(HOME, ".claude")]
    for name in ("CLAUDE_SCRATCHPAD_DIR", "TMPDIR"):
        value = os.environ.get(name)
        if value and "claude" in value:
            roots.append(value)
    return [os.path.realpath(root) for root in roots]


def resolve(path, cwd):
    path = os.path.expanduser(path)
    if not os.path.isabs(path):
        path = os.path.join(cwd, path)
    return os.path.realpath(path)


def writable(path, cwd):
    """True when a write to path stays inside the places this project may change."""
    if path in {"/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty", "-"}:
        return True
    real = resolve(path, cwd)
    if re.match(r"/tmp/claude-\d+/", real + "/"):
        return True
    return any(real == root or real.startswith(root + os.sep) for root in allowed_roots())


def segments_of(command):
    """Split a shell command into (words, redirect targets) per simple command."""
    try:
        lexer = shlex.shlex(command.replace("\n", " ; "), posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        tokens = list(lexer)
    except ValueError:
        return [(part.split(), []) for part in FALLBACK_SPLIT.split(command) if part.strip()]
    segments, words, targets, take_target = [], [], [], False
    for token in tokens:
        if token in BOUNDARIES:
            if words or targets:
                segments.append((words, targets))
            words, targets, take_target = [], [], False
        elif token in REDIRECTS:
            take_target = True
        elif take_target:
            targets.append(token)
            take_target = False
        else:
            words.append(token)
    if words or targets:
        segments.append((words, targets))
    return segments


def unwrap(words):
    """Drop variable assignments and wrapper programs; return the real command."""
    rest = list(words)
    while rest:
        head = os.path.basename(rest[0])
        if ASSIGNMENT.fullmatch(rest[0]):
            rest.pop(0)
        elif head in WRAPPERS:
            rest.pop(0)
            while rest and (rest[0].startswith("-") or ASSIGNMENT.fullmatch(rest[0])
                            or re.fullmatch(r"[0-9.]+[smhd]?", rest[0])):
                flag = rest.pop(0)
                if flag in {"-p", "-n", "-c", "-u", "-s", "-k", "--unit", "--slice",
                            "--property", "--signal", "--kill-after", "-E", "-I", "-L"} and rest:
                    rest.pop(0)
        else:
            break
    return rest


def host_reason(rest):
    """Return a reason when the command would change the hosting machine."""
    if not rest:
        return None
    program, args = os.path.basename(rest[0]), rest[1:]
    plain = [arg for arg in args if not arg.startswith("-")]
    if program in ROOT_GAINERS:
        return f"'{program}' gains root or drives system services on the host"
    if program in KERNEL_CHANGERS:
        if program == "sysctl" and not any("=" in arg or arg in {"-w", "-p", "--write", "--load", "--system"} for arg in args):
            return None
        return f"'{program}' changes the host's kernel, modules or boot files; run it inside a guest"
    if program in POWER:
        return f"'{program}' would stop or restart the host; inside a guest it belongs in the guest's own script"
    if program == "mokutil":
        return None if set(args) <= {"--sb-state", "--list-enrolled"} else "'mokutil' changes Secure Boot keys on the host"
    if program == "systemctl":
        verb = plain[0] if plain else ""
        if verb in READ_VERBS:
            return None
        if "--user" in args and verb in {"stop", "kill", "reset-failed"} and all("waylinux" in unit for unit in plain[1:]):
            return None
        return f"'systemctl {verb}' changes services or power state on the host"
    if program in SETTINGS:
        if any(word in READ_VERBS for word in plain[:3]):
            return None
        return f"'{program}' changes settings of the host or of the owner's desktop session"
    if program == "bpftool" and any(word in {"load", "loadall", "attach", "register", "pin", "detach", "update"} for word in plain):
        return "loading or attaching BPF programs on the host is not allowed; do it inside a guest"
    if program.startswith("scx_"):
        return "sched_ext schedulers run only inside a guest"
    if program in {"pkill", "killall"} and not any("waylinux" in arg for arg in plain):
        return f"'{program}' without a waylinux pattern could stop other projects' processes"
    if program == "kill" and "-1" in args[1:] + args[:1] and len(plain) == 0:
        return "'kill -1' signals every process of this user"
    return None


def git_parts(rest):
    if not rest or os.path.basename(rest[0]) != "git":
        return None
    index = 1
    while index < len(rest) and rest[index].startswith("-"):
        index += 2 if rest[index] in GIT_OPTS_WITH_VALUE and index + 1 < len(rest) else 1
    return (rest[index], rest[index + 1:]) if index < len(rest) else ("", [])


def destructive_git(subcommand, args):
    short = {flag for arg in args if re.fullmatch(r"-[A-Za-z]+", arg) for flag in arg[1:]}
    if subcommand == "reset" and "--hard" in args:
        return "git reset --hard discards uncommitted work"
    if subcommand == "push" and ("--force" in args or "f" in short
                                 or any(a.startswith("--force-with-lease") for a in args)):
        return "forced push rewrites published history"
    if subcommand == "clean" and "f" in short:
        return "git clean -f deletes untracked files"
    if subcommand == "checkout" and "--" in args:
        return "git checkout -- overwrites uncommitted work"
    if subcommand == "restore" and "--staged" not in args:
        return "git restore overwrites uncommitted work"
    if subcommand == "branch" and "D" in short:
        return "git branch -D deletes an unmerged branch"
    if subcommand in {"commit", "push", "merge"} and "--no-verify" in args:
        return "--no-verify skips the checks"
    return None


def write_reason(rest, targets, cwd):
    """Return a reason when the command writes outside the allowed places."""
    for target in targets:
        if not writable(target, cwd):
            return f"output redirected to {target}, outside this repository"
    if not rest:
        return None
    program, args = os.path.basename(rest[0]), rest[1:]
    paths = [arg for arg in args if not arg.startswith("-")]
    checked = []
    if program in ALL_ARGS_ARE_TARGETS:
        checked = [p for p in paths if not re.fullmatch(r"[0-7]{3,4}|[ugoa]*[-+=][rwxXst]*|[\w.-]*:[\w.-]*", p)]
    elif program in LAST_ARG_IS_TARGET and paths:
        checked = [paths[-1]]
    elif program == "dd":
        checked = [arg[3:] for arg in args if arg.startswith("of=")]
    elif program in {"tar", "unzip", "dpkg-deb", "dpkg"}:
        for flag in ("-C", "-d", "--directory"):
            if flag in args and args.index(flag) + 1 < len(args):
                checked.append(args[args.index(flag) + 1])
    for path in checked:
        if not writable(path, cwd):
            return f"'{program}' would write to {path}, outside this repository"
    return None


def check_bash(command, cwd):
    for words, targets in segments_of(command):
        rest = unwrap(words)
        program = os.path.basename(rest[0]) if rest else ""
        if program == "cd" and len(rest) > 1:
            cwd = resolve(rest[1], cwd)
            continue
        if program in TEXT_ONLY:
            reason = write_reason([], targets, cwd)
        else:
            git = git_parts(rest)
            reason = (destructive_git(*git) if git else None) or host_reason(rest) \
                or write_reason(rest, targets, cwd)
        if reason:
            return reason
    return None


def decide(payload):
    tool = payload.get("tool_name", "")
    data = payload.get("tool_input") or {}
    cwd = payload.get("cwd") or os.getcwd()
    if tool == "Bash":
        return check_bash(str(data.get("command", "")), cwd)
    if tool in {"Edit", "Write", "NotebookEdit"}:
        path = data.get("file_path") or data.get("notebook_path") or ""
        if path and not writable(path, cwd):
            return f"writes to {path} are outside this repository"
    return None


def main():
    try:
        reason = decide(json.load(sys.stdin))
    except Exception as error:  # a hook error must block, not allow
        sys.stderr.write(f"Blocked by .claude/hooks/guard.py: hook error ({type(error).__name__}).\n")
        return 2
    if reason:
        sys.stderr.write(f"Blocked by .claude/hooks/guard.py: {reason}.\n")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
