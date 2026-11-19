# SPDX-License-Identifier: GPL-3.0-or-later
"""Behaviour tests for guard.py: run with `python3 .claude/hooks/test_guard.py`."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import guard  # noqa: E402

REPO = guard.REPO


def bash(command, cwd=REPO):
    return guard.decide({"tool_name": "Bash", "tool_input": {"command": command}, "cwd": cwd})


def write(path):
    return guard.decide({"tool_name": "Write", "tool_input": {"file_path": path}, "cwd": REPO})


class HostIsNotTouched(unittest.TestCase):
    def test_root_and_kernel_changes_are_refused(self):
        for command in [
            "sudo apt-get install -y flex",
            "nice -n 10 sudo make modules_install",
            "insmod drivers/way/way.ko",
            "modprobe way",
            "sysctl -w kernel.sched_ext=1",
            "sysctl vm.swappiness=10",
            "bpftool prog load prog.o /sys/fs/bpf/prog",
            "scx_way --stats",
            "update-grub",
            "virsh start guest",
        ]:
            self.assertIsNotNone(bash(command), command)

    def test_power_and_session_changes_are_refused(self):
        for command in [
            "poweroff",
            "reboot -f",
            "systemctl poweroff",
            "systemctl --user enable way.service",
            "loginctl terminate-user 1000",
            "gsettings set org.gnome.shell enabled-extensions \"['ask@way']\"",
            "gnome-extensions enable ask@way",
            "pkill qemu-system-x86_64",
            "nmcli connection down eth0",
        ]:
            self.assertIsNotNone(bash(command), command)

    def test_ordinary_work_is_allowed(self):
        for command in [
            "sh tools/build-kernel.sh",
            "systemd-run --user --scope -p MemoryMax=4G timeout 180 qemu-system-x86_64 -name waylinux-dev -m 2048",
            "grep -n insmod tools/mk-initramfs.sh",
            "echo 'the guest script calls poweroff'",
            "sysctl kernel.unprivileged_bpf_disabled",
            "systemctl --user status",
            "systemctl --user stop waylinux-vm-1.scope",
            "pkill -f waylinux-dev",
            "mokutil --sb-state",
            "bpftool btf dump file vmlinux format c",
            "apt-get download flex",
            "git -C linux commit -m 'way: load the sample with insmod inside the guest'",
            "make -C linux O=../local/build/dev -j12 bzImage",
        ]:
            self.assertIsNone(bash(command), command)


class WritesStayInside(unittest.TestCase):
    def test_writes_outside_are_refused(self):
        self.assertIsNotNone(write("/etc/modules-load.d/way.conf"))
        self.assertIsNotNone(write(os.path.join(os.path.dirname(REPO), "other-project", "x.c")))
        self.assertIsNotNone(write(os.path.expanduser("~/.config/systemd/user/way.service")))
        for command in [
            "cp local/build/dev/way.ko /lib/modules/extra/",
            "echo 1 > /proc/sys/kernel/sysrq",
            "tee /boot/x < /dev/null",
            "rm -rf ../other-project/local",
            "cd .. && rm -rf other-project",
            "tar -xf linux.tar.xz -C /opt/linux",
            "dd if=/dev/zero of=/dev/nvme0n1 bs=1M count=1",
        ]:
            self.assertIsNotNone(bash(command), command)

    def test_writes_inside_are_allowed(self):
        self.assertIsNone(write(os.path.join(REPO, "docs", "PLAN.md")))
        self.assertIsNone(write(os.path.expanduser("~/.claude/projects/x/memory/note.md")))
        for command in [
            "cp /usr/bin/busybox local/tmp/initramfs/bin/busybox",
            "mkdir -p local/build/dev && tar -xf local/downloads/linux.tar.xz -C linux",
            "sh tools/run-vm.sh > local/tmp/boot.log 2>&1",
            "chmod 755 local/tmp/initramfs/init",
            "rm -rf local/tmp/initramfs",
        ]:
            self.assertIsNone(bash(command), command)


class GitIsNotDestroyed(unittest.TestCase):
    def test_destructive_git_is_refused(self):
        for command in ["git reset --hard HEAD~1", "git -C linux clean -fdx", "git push --force", "git branch -D main"]:
            self.assertIsNotNone(bash(command), command)

    def test_ordinary_git_is_allowed(self):
        for command in ["git status", "git -C linux log --oneline -5", "git add -A && git commit -m x"]:
            self.assertIsNone(bash(command), command)


if __name__ == "__main__":
    unittest.main()
