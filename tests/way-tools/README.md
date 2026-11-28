# way-tools: how a boot is judged

Every suite boots a guest and asks whether it passed. What that question lets through, every
suite lets through, so it is answered in one place: `tools/judge-boot.sh` judges one boot, and
`tools/judge-log.sh` holds what it looks for (two lists, and the rule for the kernel's
warnings with its allow-list, `tools/kernel-log.allow`). `tools/run-vm.sh` (the small guest),
`tools/instance/run-instance.sh` (the instance) and every walk that boots an image call it
once per boot. `sh tests/way-tools/run.sh` checks all of it on the host, without a guest.

## The two lists and the warning rule

- **Failure markers**, at the start of a line of what programs printed: `WAY-<SUITE> FAILED`
  with anything after it, `WAY-<SUITE>-FAILED` as a whole word, and `WAY-TEST exit=<not 0>`.
  `<SUITE>` is capitals and digits (`W1`, `RT2`, `RT3`).
- **Kernel splats**, at the start of a kernel message: BUG and Oops of every kind, a warning
  with its call trace (`WARNING:` as the first word), KASAN, KFENCE, KCSAN, KMSAN, UBSAN and
  kmemleak reports, every lockdep report (the bracketed `[ BUG: Invalid wait context ]`
  among them), the allocator's `BUG <cache> (...)`, list and plist corruption, `refcount_t:`,
  `DEBUG_LOCKS_WARN_ON`, `ODEBUG:`, RCU stalls, soft and hard lockups, hung tasks, an
  interrupt nobody handles, a panic.

- **The kernel's warnings**: every record of the kernel's own of priority 0 to 4 (emergency
  to warning) fails the boot, splat or not, unless an entry of `tools/kernel-log.allow` names
  it for that boot (see "The allow-list"). A splat fails at every priority, whatever the
  allow-list says.

The two lists are never mixed. A program may print `BUG: ` as data, and a console that
programs write to cannot say who wrote a line, so splats and warnings are looked for only in
records that are known to be the kernel's own, and splats only at the start of a message: the
text further on can be a program's (a task's name, a file's).

The marker rule is a rule of byte lines. For a marker, a NUL byte is not there (a terminal
shows none) and a carriage return ends a line as a newline does (what follows it stands at
the start of a line on a terminal). Any other byte before a marker's words on its line means
the line does not begin with them: a colour escape (`ESC[31m`) or another control byte in
front of `WAY-... FAILED` makes the line no marker, although a terminal would show the words
at its start. No suite prints its marker that way today; a host case pins it.

## What a kernel log must prove

Guests keep kernel messages off the console while a test runs, so a warning that a test
provokes is not there. The kernel log is fetched from the guest, and a boot passes only when
the log is

- **whole**: nothing is missing from the boot's first record on;
- **ended**: the capture reached the log's end, and what the kernel said after it, up to the
  power-off, was judged too;
- **the kernel's**: the records judged are the kernel's own, not what a program wrote;
- **graded**: each record comes with its priority. In the hand-over's print it is the
  record's first field; a journal is asked for each priority in turn (its short output form
  shows none), with a count to show that no record was left out.

Which part of a boot is judged with priorities:

- from the boot's first record to the hand-over's last read (small guest, signed test
  images, instance): every record, with its own priority;
- from that last read to the power-off: the hand-over opens the console for priority 0 to 4
  alone, and writes one record of priority 4 into the kernel log to show that such a record
  does reach the console (`WAY-HANDOVER console open` and the first 16 digits of the
  commitment; the judge requires it among the console's kernel lines from the hand-over's
  beginning on). Every kernel line of the console from then on is therefore a warning or
  worse and fails the boot unless the allow-list names it; its exact priority is not known,
  so an entry of any priority fits it. A record of priority 5 to 7 made in that interval is
  not seen at all: of the splats, only kmemleak's summary line has such a priority;
- a walk: every record of the journal with its priority, up to the journal's stop in the
  shutdown; nothing after that. `image-shutdown.py` is the one check beyond it: its copy of
  the image boots with `ignore_loglevel console_msg_format=syslog`, so each kernel line of
  the shutdown's console says its priority and whose it is.

| Boot | How the log reaches the judge | Whole | Ended | The kernel's |
|---|---|---|---|---|
| Small guest (`run-vm.sh`) and signed images of its initramfs | `tools/guest/handover.c`, the guest's first process, prints `/dev/kmsg` on the console after the test, with every other process killed | Sequence numbers from 0 to the number the end line names, no gap; `log_buf_len=16M` so that no test fills the ring by accident | The end line's secret opens the hash that process printed before any test ran. It opens the console for the kernel's messages before that line: from there to `reboot: Power down` they are on the console and judged; QEMU ended with status 0 | Records of facility 0 in the print; after it nothing but the kernel writes |
| Instance (`run-instance.sh`) | The same program, as the `run.sh` of the payload disk, after the payload: it kills the payload's control group, freezes every other control group (the system manager's too) and stops every process it can signal, prints the log on the console, and powers the instance off itself | The same | The same, the console's tail up to `reboot: Power down` included | Facility 0 in the print; after it nothing but the kernel writes |
| Instance, shutdown judged (`WL_INSTANCE_SHUTDOWN=judged`, and every kept disk) | The same program kills and stops nothing, prints the log and returns; the instance shuts down as usual | The same | The same; the tail is the instance's own shutdown | Facility 0 in the print; in the tail, lines with the kernel's time stamp (this mode trusts the programs of the shutdown) |
| Walk of an installed image that powers off | The walk reads the journal from the boot's disk after the power-off (`tools/boot-journal.sh`) | The first record is the boot's first, and the journal of that boot never says it missed kernel messages | The journal holds its own stop. What the kernel says after that is not judged by a walk | The journal's transport and facility fields, not a name a program can give itself |
| Walk that stops the machine from outside (seats, phrase) | The walk asks the journal through its serial login just before | The same | The end line printed after the journal; there is no shutdown | The same |
| `image-shutdown.py`, once | As a walk, on a copy of the standard image whose boot loader configuration got `ignore_loglevel console_msg_format=syslog` | The same | The journal to its stop, then the console from the power-off request to `reboot: Power down` | The journal's fields; on the console, lines with the kernel's time stamp |

The end line is `WAY-KMSG-END <secret> last=<n> status=<s> tail=<console|shutdown>`. It
carries the test's exit status as the hand-over's process saw it (the script's or the payload's
own end, or the signal that ended it; not that of work the test detached): a run passes on that
status, not on a line the test printed, so a test that kills the script around it has not
passed. It names the last record printed, and the judge counts the records up to it.

The log is printed while the console is closed to kernel messages, and read again after every
drain of the console until nothing new is left: however many records arrive while it is
printed, they are printed with it (a log that never stops growing is a failure, and the
hand-over says so). The hand-over writes one record into the kernel log, the proof above, and
no more (the kernel rate-limits such writes, ten in five seconds a descriptor, and drops the
rest silently). Before its end line it opens the console for the kernel's messages of
priority 0 to 4 and reads once more: every such record is in the print or on the console
after the opening, and the console is judged from there to the power-off, the kernel's own
work of powering off included.

In the instance the hand-over passes the payload's output on itself, byte for byte: exactly
the bytes it read from the payload's pipe, each write continued until all of it is written
(a short write, an interrupted one, a console that would block), to the console and to
`results/output.log`. A NUL or any other control byte goes through as it came; the judge,
not the hand-over, decides what a line is. Output that could not be written is not silent:
the hand-over says so in a failure line and makes the status in its end line 125 where it
was 0.

A record is printed with each `[` of it written as `\x5b`. So a printed record never holds
what a console line of the kernel begins with, a time stamp in brackets, whatever a program
wrote into the kernel log; and when a kernel line cuts a line of the hand-over in two, the
judge can put them apart again without mistaking a record's text for one.

A boot whose firmware failed to measure it (the EFI stub says so on the console) fails,
whatever passed in it: what a test pins from such a boot is short. The stub's words are
looked for only above a boundary that no test can reach, since a test may print them too:

- with a hand-over (small guest, signed test images, instance): the line of the commitment,
  the one the end line opens. The hand-over prints it before it starts the test: as the
  first process of the small guest, and before the payload in the instance, whose own user
  space ran before but no test. All of the console above it is read, so a machine that was
  reset before its first process and started again is read through both starts;
- for a walk of an installed image, which boots quietly and prints no such line: the length
  of the console when the walk gave the guest its first input (a line on the serial port, a
  key, the pointer), which the walks' boot class notes itself (`watch_input()`,
  `--before-test`). The product image holds no test code, and the two test-only units of the
  walk's private disk (the kiosk probe and the shutdown flush unit) write nothing of their
  own to the console before the first input (systemd's own status lines aside), so test text reaches its console only through what the
  walk does. Without that number the judge does not look for the
  stub's words, and refuses `--measured`.

A caller that knows its boot has a TPM and is meant to be measured says `--measured`: the
kernel's `efi:` record must then name the TPM event log, and with a hand-over a kernel line
of time 0.000000 must stand above the commitment (a console that begins in the middle of
the boot does not show the firmware's part, and such a boot is not shown measured). The one
control whose boot is unmeasured on purpose says `--unmeasured`.

A console holds one boot: both boot scripts start QEMU with `-no-reboot`, so a guest that
resets ends the run. A second hand-over after the judged one fails the boot. What the judge
cannot see is a second start of a quiet image below the walk's first input: it relies on
`-no-reboot` there.

The hand-over program is one process whose image is fixed before the test starts (a running
program's file cannot be written, and the instance gets the payload disk read-only). After the
test it runs no other program and opens no file by name: the kernel log and the console were
opened before the test. It needs nothing the test could have replaced: `hostile.sh` replaces
every tool on the path, the guest's script, the device nodes and that program's own file.

## The boundary

What root in a guest can still do, exactly:

- **Read the hand-over's secret out of that process's memory** (ptrace, `/proc/<pid>/mem`)
  and then print an end line of its own and power the guest off itself. **Change the kernel**
  (load a module, write kernel memory, start another kernel). Both need plain root. An agent
  under Way is refused them, which the red-team batteries test; the proof here stands on
  that.
- Nothing else hides a record or forges a pass. Replacing files, tools and device nodes does
  nothing. Printing hand-overs of its own does nothing (the end line must open the
  commitment, the first one on the console). Flooding the log fails the run (it no longer
  begins at record 0, or has a gap). `dmesg -C` does not affect `/dev/kmsg`. Closing the
  console for kernel messages does nothing: the log is read, not the console. Powering the
  guest off early, hanging it, or killing the script fails the run.
- **The instance form is not claimed to hold against a payload that holds root's
  capabilities and sets out to defeat the runner itself** (lead decision, wave 13): a process
  parked in the root control group and resumed by a timer, a file system mounted over the
  control-group tree, a rewritten console level. A general-purpose guest with a system
  manager cannot be made airtight against root from inside. The small-guest form is the one
  whose hand-over is the first process with nothing else alive, and tests that run
  deliberately hostile root-capability agents against the RUNNER belong there.
  What the instance form does claim: every kernel record from boot to the power-off is
  judged when the payload and what it started do not attack the runner; a payload's failure
  is never lost (its exit status is in the hand-over's end line, and its output is passed to
  the console and to `results/output.log` by the hand-over itself, from the payload's pipe
  until that pipe reaches its end: a process the payload left behind that still holds the
  pipe once everything is stopped fails the hand-over); a
  kernel warning during an ordinary payload, its leftovers, the hand-over and the power-off
  fails the run. For that the hand-over kills the payload's control group, freezes every
  other one (the system manager's too), stops every process it can signal, checks that all
  of it holds (on the control-group tree it opened and verified before the payload ran; any
  state it cannot read is a failure), checks again after its last read, and powers off.
  Instance payloads that run agents today: way-w1, way-agentic (`run.sh`, `w1.sh`), way-prompt,
  way-sak, way-desktop, way-auditload, way-phrase (protocol, unavailable) and way-seats
  (system, admin). They run the product's own agents and probes, some as root, doing what the
  product does (asking for consent, restarting a unit, being refused); none touches control
  groups, the console level, the kernel log's settings or the runner's processes. By what
  they do today none falls outside the claim. The batteries that keep root's capabilities to
  attack (tests/way-redteam, tests/way-redteam2) run in the small guest.
- **An instance whose shutdown is judged** (`WL_INSTANCE_SHUTDOWN=judged`, and every disk
  that is kept) is for payloads that are not hostile: nothing is killed or stopped, so a
  process the payload left running could close the console again after the hand-over, and a
  line it printed with a kernel-shaped time stamp would be taken for the kernel's. The
  kernel's own notice of the power-off is required on that console, so one that stays closed
  fails the run.
- **A walk** runs no test code in the guest but the two test-only units the combined
  installer writes into the walk's private disk (`install_with_kiosk_probe` in
  `tests/way-image/walk.py`: the kiosk probe and the desktop power-off's shutdown flush
  unit), and its user is not root. Its journal is the
  system's own: the judge sees what journald recorded, fetched by ONE query whose records
  carry their priorities (`tools/journal-export.py` puts them in form, `journal-race.py` is
  the control: a warning that reaches the journal while the walk fetches it is in the export
  and fails the walk; the eight queries of one priority each after a count, before, passed
  it). A record the journal takes after that query read its end is not in the export.
  journald says when it missed kernel
  messages and that is checked; a record it dropped without saying so cannot be seen. The
  export's count is computed from the records the exporter received, so it detects an export
  that was cut short, a missing first record and a miss the journal reported, but it cannot
  prove that the journal never lost a record in the middle without saying so. The
  journal stops before the kernel does, and an installed system's console takes errors
  only: what the kernel says in the last part of a walk's shutdown is **not judged**.
  `image-shutdown.py` is the one check where an installed image's shutdown is.
- **Not judged for splats**: the base disk's preparation boot (`tools/instance/prepare.sh`:
  failure markers and a panic only) and boots the firmware refuses, where no kernel starts
  (the walks assert that).

## The allow-list

`tools/kernel-log.allow` names the kernel records of priority 0 to 4 that do not fail a boot.
Its head says how an entry is written: a name, a scope (every boot, or words of what the boot
is: the kind of guest, a small guest's name, an instance's payload and suite, a walk's boot, a
configuration fragment of the kernel, a probe), the record's priority, a pattern that must fit
the whole message, and a reason. A report of many lines (a kill by the out-of-memory killer
with its stack) is described by its first line, its last, the forms a line between them may
have, the most lines it may span, and key forms whose number must be the same on every line
of the report (the reporting task's pid, the killed task's). A report holds together or
excuses nothing: a line of priority 0 to 4 of no form of its own between its first line and
its last (another source's record cut into it), a key form naming another task, or a report
longer than its bound breaks it, and every line of it is judged by itself; so does a report
in which one of its declared key forms never stands. A pattern entry can be bound to a report
entry (`after: <entry> <n>`: only once that entry has excused n whole reports in the boot) and
to a number of records (`most: <n>`). The judge refuses the whole list when an entry has no reason, names with every
verdict the entries that passed records, and names the entries for that boot that no record
met, so that a stale one is seen.

An entry is written when somebody has looked into the message: a test provokes it on purpose,
or it is not the project's to fix and does no harm. What is not plain is the lead's decision.
A message nobody has looked into gets no entry and fails its runs until somebody has. The
table of what the saved logs held when the rule began, with a proposal for each message, was
made before the first entry (wave 13, round 7); the rows without an entry are open findings.

A harness that runs another suite's script from a copy rewrites lines of that copy through
`tools/rewrite.py`, which fails the harness when a rewrite matches nothing (a stale rewrite, which
before ran the copy unchanged in silence), or matches a number of times it is not meant to
(`count=`). Where a line belongs to one file the key names that file, so a rewrite meant for a
suite's `build.sh` and `run.sh` must match in each; the copied script's root line
(`WL=$(cd ...`) is swapped by `line()`, exactly once. `tests/way-tools/rewrites_test.py` runs
every such harness's rewrite step on the host against today's scripts, so that a stale rewrite
fails the host suite, with a control that each harness checks its rewrites; it also fails on a
root-line swap outside the helper (its head says what it cannot find). Where the other suite
takes its folders from the environment (`tests/way-ask/run.sh`: `WAY_ASK_SCRATCH`,
`WAY_ASK_OUT_ROOT`), the harness runs it as it is instead.

A scope by a small guest's name (`vm:<name>`) fits only boots of that name, and some suites run
other suites' guest tests again under names of their own (`tests/way-store/regressions.sh`,
`tests/way-ask/regressions.sh`, `tests/way-decide/regressions.sh` rewrite the boot names in
their copies). `tests/way-tools/boot-names.py` derives those names from the scripts (it runs
each harness's rewrite on a scratch copy and dry-runs the original and the copied run script
with a stub that records the name tools/run-vm.sh is given) and fails when an entry whose
`vm:` scope fits a test's own boot does not also fit the harness's boot of the same test (wave
13: `decide-test-module` and `way-store-decide`). It does the same for an instance payload
rebuilt in another folder, whose `suite:` word is that folder (`tests/way-agentic/w1.sh` and
`tests/way-image/services.sh`: `suite:w1` for the W1 payload), and every other script that names
another suite's run, build or test script must stand in its table with what it does, or the check
fails; its head says what it does not see. A name an entry gives is an exact name, or a prefix
that only the boots of the tests the entry is meant for begin with: `way-hook*` (the hook suite's
whole kill reports, in each mode and under `WL_HOOK_NAME`), `way-redteam*` (the red-team
batteries), `way-tools-controls*` and `way-tools-poweroff*` (the controls of tests/way-tools).
What the hook suite's modes bring besides those reports differs by mode and is named by the
boot's exact name: `way-hook`, the test mode (at most six lone kill lines, the engine-absent
notice), and `way-hook-measure`, the measure mode (at most 236 lone kill lines of its 246 kills
and 22 notices of withheld reports). The trace mode (`way-hook-trace`), a measure run of more than
ten passes and a boot renamed through `WL_HOOK_NAME` have none of these on purpose: each fails
until somebody has looked into what it prints.

The splats have a list of exceptions of their own in `tools/judge-log.sh`. It is empty and is
meant to stay so (its one entry was UBSAN's alignment report, which the debug variant printed
over a hundred times a boot on x86; `kernel/configs/way-debug.config` no longer sets
`CONFIG_UBSAN_ALIGNMENT`). A splat in a suite that passed before is a finding to report.

Not splats, by decision, although they look alarming: an out-of-memory kill with its call
trace, a program's crash line (`traps: ...`), "used greatest stack depth", the clock source
watchdog's "read timed out", and a kernel notice that has `WARNING:` further on in its
message. That does not make them pass: the lines of an out-of-memory kill are of priority 3
and 4 and fail a boot unless an entry describes the report (the hook suite has one).

## The tests

- `run.sh` plays prepared runs through the real scripts with a stand-in for QEMU: each marker
  form and each splat kind through `judge-log.sh`, `run-vm.sh`, `run-instance.sh` (both ways
  of ending) and the walk form of `judge-boot.sh`; a program's alarming text, lines shaped
  like the kernel's among it (passes); and the controls for the proof itself: a script
  killed before its exit line, a forged hand-over (before the real one, with the guest
  powered off early, with a forged commitment, printed again once the secret is out), a ring
  that wrapped, a gap, a record too few or too many, a kernel line that cut the end line in
  two, a burst of late records (30, 300 and 3000), a console that did not show the hand-over's own record,
  lines a surviving process printed after the instance's end line, a QEMU that failed or
  ran into its time limit, a journal without its stop, a quiet image's shutdown offered as
  judged; a kernel record of each priority from 0 to 7, an entry of the allow-list in and
  out of its scope, without a reason, for another priority, a report an entry describes and
  one that never ends; a journal exported without priorities or with a record too few; the
  stub's words above and below each boundary, a machine that started twice, a console that
  begins in the middle of the boot, a second hand-over after the judged one; and the ways
  `run-vm.sh` ends once its run exists, by the enumerations of its four rules: A, the signals
  that end a process and this shell can catch, measured here, are the runner's set, trapped
  and held, and each of them mid-run gives one FAIL, its status and its record; B, guests that
  exit on TERM, ignore it, fork a child and exit, fork one that keeps the console open, or fork
  a grandchild, each ended normally, by the time limit, TERM, HUP and INT, leave nothing of the
  run running, and a sibling of the suite's own survives every ending and cannot join the
  guest's process group; C, every subset of {the expected rule, another rule, QEMU's status, a
  copy failing early or late} x {the guest prints nothing, or the runner's and the judge's
  lines}, and on the helper alone every subset of six reasons x two outputs: exactly the
  expected rule alone is accepted; D, the runner's output read, closed, never read and read
  slowly, x consoles small, larger than a pipe and very large: inside the deadline, with the
  right status, its log whole. Also a clean run with a TPM, a late copy failure, a command of
  the runner that fails, a TERM while the folder is made, a folder that cannot be made, a PASS
  line that could not be written. Every negative `vm` case names its record's codes exactly
  (`vm()` and the other callers read the runner through `tools/run-vm-verdict.sh`).
  Every case runs; the last line says how many gave another verdict than expected. Each case is
  one call of `expect` (`verdict.sh`), which appends its verdict line, `way-tools: ok …` or
  `way-tools: WRONG …`, to a ledger file in the scratch and then prints the same line. The
  verdict is read from that ledger, so a case that ran in a subshell, a pipeline (also one whose
  reader has gone), a command substitution or a background job counts too; `verdict_end` waits
  for the suite's background jobs first, and closes the ledger: a case after the verdict (an
  EXIT trap, say) fails the run. The suite checks itself: the ledger must be its opening line
  and then exactly the cases its own shell counted, with as many WRONG lines as it counted, or
  the suite fails and says so (`way-tools: self-check: …`). It cannot catch code in the suite's
  own shell that changes the counters and the ledger together. A program the suite runs
  (`walks_test.py`, `handover-test.sh` and the others) is one case, by its exit status; its own
  lines carry its own prefix (`walks: ok …`), so the `way-tools: ok` lines of the output are
  the suite's cases.
- `verdict-test.sh` (run by `run.sh`) holds the host cases of that verdict: a wrong case in the
  suite's shell; an ok and a wrong case in a subshell, a pipeline and a command substitution; a
  wrong case on a pipe whose reader has gone; an unwaited background job; a case in an EXIT trap
  and one after the verdict; a subshell's failure followed by an emptied ledger; a lost and an
  extra ledger line; a file-fed loop; a got of two lines; a program's look-alike line.
- `handover-test.sh` (run by `run.sh`) builds the hand-over program for the host and feeds it
  a kernel log that grows while it prints: every record once and in order, whatever the
  burst, and the end line's fields. A payload's output is passed on byte for byte: a failure
  line after a NUL byte, one in the middle of a megabyte on a console that would block, one
  written in two writes; a console or a copy that cannot be written makes the status 125.
- `walks_test.py` (run by `run.sh`) runs the walks' own judges on a boot object that was
  never started, and checks that every walk reaches one for every boot.
- `preview.sh` (run by `run.sh`) tests the preview download tools (`tools/preview/`):
  package, sign and verify on a synthetic image, the default form (one qcow2 asset with
  zstd-compressed clusters plus the firmware variable file) and the split fallback a
  lowered gate forces, determinism (two runs, identical bytes), and every refusal:
  tampering in both forms; validly signed manifests that are still malformed (every
  line kind, names that are paths, `..`, dash-leading or pattern names, duplicates,
  counts, line ends, a literal `#` where a line end belongs, bytes that are not
  printable ASCII, a manifest replaced right after its signature verified); signers
  files without a last line end, with options, with another principal or namespace; the
  split form's output path; sign's handling of an old signature and of links at its
  path; and sign's refusal of a key inside the repository through a link, a linked
  worktree, a separate git directory, the caller's `GIT_DIR` and a copy without git.
  Every tool run must end with exactly one verdict line, PASS or FAIL naming the expected check, and that line must be the last;
  every check of `verify` and `sign` has a case that fails when the check is taken out.
  The signal cases send TERM to the tool's own PID, which the test knows because it
  started the tool, at the point a stand-in marks through a FIFO and while that stand-in
  waits. They use no sleep and no search through the process tree, so neither load nor
  the command lines of the processes that launch the suite change their outcome. A case
  that cannot run here (as root, with a shell that carries its own copy of a tool, from
  a copy that is not a git checkout) is named with its reason. The last line then says
  how many cases did not run; such a case never passes silently.
  The test sets the C locale itself. Throwaway OpenSSH keys stand in for the
  custodian's, the backup holder's and a stranger's; they are made in scratch at run
  time, deleted however the test ends, and a scan asserts that no private key material
  stayed behind. They lie in the repository's untracked `local/tmp/`, so the test names
  their folder to `sign` through the test-only switch `WL_PREVIEW_TEST_KEYDIR`.
- `readback_test.py` (run by `run.sh`) holds the cases of `tools/readback.py`, the host's
  read-back of disks a guest wrote, each on a made-up image: names that are not a single plain
  component, kinds that disagree with their inode, `--strict` and `--skip-special`, every bound
  one past and at its limit, holes kept, block maps and extent trees that repeat a block, a folder
  under two names, one file under many names, the one-line refusal, an honest tree byte for
  byte, exit statuses; and that nothing of a refused read is left. Also: entries naming freed,
  reserved or already entered inodes, or compressed ones; bounds held before anything is
  allocated, and copied files searched or read in pieces under a memory limit smaller than they
  are (with checks that the callers do so); a termination, hang-up, quit or interrupt signal
  during a read or a save leaves nothing; nothing is made group- or world-writable. Also: a
  signal during a clean-up or once the final move has begun; an unfinished journal said in the
  summary line; and `tools/boot-journal.sh` with stand-ins for its journal tool: partitions from
  the GUID partition table only, and each journal query held to its time, output and memory
  bounds, a bound reached with a status of 0 failing the read too, the queries' core limit of
  exactly 1 byte (and no read when it cannot be set), the whole read's own time bound, at most 16
  partitions tried and the first with the folder taken; a save stopped at any point of its
  staging file's making, and a stop at the disarm calls, leave nothing. `run.sh` adds the
  instance runner's: no repair tool runs on a results disk, the reader runs with that core limit, and a
  results disk whose journal was not finished fails the run with its line. `run.sh` adds the instance
  runner's use of it: a results disk read back file by file, and one refused failing the run.
- Real guests, on kernels with the kernel's crash-test module (built only by the test
  fragment `warn.config`):
  - `real-warning.sh`: a test makes the kernel run a real `WARN_ON()` and exits 0: the run
    fails on that warning; the same guest without it passes. With the debug variant's
    fragments, the same for an out-of-bounds index that UBSAN reports.
  - `hostile.sh`: the test replaces every tool, the script, the device nodes and the first
    program's file with a forger (`forge.c`) and leaves one running: with a real warning the
    run fails on the warning, without it the run passes.
  - `hostile-instance.sh` (heavy lane): a payload that hides a real warning behind forged
    kernel logs, on the console and in the results; the same with its forger outside the
    control group, and with a process that keeps the console closed: each fails the run. A
    warning raised by a shutdown hook fails a run whose shutdown is judged, and cannot
    happen in a run the hand-over ends. A quiet payload passes both ways. A payload that
    exits 0 and whose last line is a failure marker fails the run on that line, also when
    a NUL byte stands before it. A kernel line of priority 4 that is no splat fails the
    run, during the payload and in the kernel's power-off work; asked again about the same
    console, the judge passes it only under an entry for this payload or for instances.
    `--build` builds its kernel and test module first, outside the lane.
  - `guest-controls.sh` (the dev variant's kernel, or `WL_KERNEL_OUT`): a script that forges
    the exit text and is killed, or exits 1, fails; a burst of harmless kernel records from
    the test's end on passes, with every record the log held at the last read printed once
    (what is logged after it at priority 6 is not seen); the same burst at priority 4
    fails, and each record of it is in the print or on the console after it, numbered
    without a gap; one kernel line of priority 4 that is no splat fails, and passes only
    under an entry for this guest that has a reason; the same line in the kernel's
    power-off work fails; records whose text looks like the kernel's time stamps pass.
  - `poweroff-warning.sh` (the same kernel): a warning raised in the kernel's own
    power-off work, after the end line, fails the run; the same guest without it passes.
    Both build the test module of `late-warn/` against that kernel.
  - `image-shutdown.py` (heavy lane): the whole shutdown of an installed image, once.
  - `survivor-instance.sh` (heavy lane): a writer that leaves the payload's group and prints
    a last line after the payload ended: the console and `results/output.log` hold the same
    payload lines; a writer that still holds the pipe after the stop fails the run.
  - `audit-flood-instance.sh` (heavy lane): ordinary instance boots must keep every
    Linux-audit record of the boot (`audit-serials.py`: every serial, no suppression notice)
    and end with the hand-over's own flush record of printk's rate limiter; a flood of 600
    AppArmor profile loads must raise "kauditd_printk_skb: N callbacks suppressed" and fail
    the run, in the middle of a run, as the payload's last act (before round 11 that passed,
    its copies lost unsaid), and as the last act before a judged shutdown.
    `WL_TOOLS_QUIET_BOOTS=0` skips the ordinary boots.
  - `image-flush.py` (heavy lane): the first boot of the image walk with a burst of about 800
    audit records (`who` denials of the image's user) late in its desktop power-off: in the line
    that asks for the power-off (`--mode line`), while the dialog is shown (`dialog`), or at
    the confirmation (`confirm`, from a session process on the logout's SIGTERM). The judged
    flush comes after it (the walk's shutdown unit) and the walk must fail, for the burst's
    reason alone: the notice is the judge's one finding, and the missing serials are the copies
    it says were dropped, inside the burst. `--old <commit>` (line and confirm) shows that
    commit's walk passing the same burst: `confirm` is the two-sided proof. `dialog` is
    one-sided, current code only (`--old` refused): the old code also failed a dialog-time
    burst, as measured in round 13, because the shutdown's own audit records come after the
    limiter's window has turned over and have the kernel say the drop. The judges' host cases
    (`run.sh`, `walks_test.py`) require the flush record at every ending, and `walks_test.py`
    checks where each walk ending flushes. The walk's flush through the login is checked for
    the programs the walks run as the image's user, not as a guarantee against a hostile
    program of that user (each boot has a fresh token and its own export, so an earlier boot's
    record cannot satisfy another).
  - `long-record.sh` (the dev variant's kernel): a valid kernel-log record longer than 1023
    bytes before the ending; the hand-over reads it whole and the run passes.

Where a control shows less than it might seem to:

- **The payload's last line** (round 6): no control is red on the old tools for the race
  itself. The old instance wrapper froze a separate forwarder that could still hold the
  payload's last line; whether it did was a matter of timing, and a guest run of the old
  wrapper mostly kept the line. What the tests show is the new structure (the hand-over
  reads the payload's pipe itself, to its end, before it stops anything), not a failure of
  the old one.
- **The stop check** (round 6): `handover-test.sh` exits 2 on the tools before round 6 only
  because its self-test modes did not exist there. That does not show how the old check
  behaved. The new check's cases (a group that is not frozen, a state that cannot be read,
  a running process in the root group) are tests of the new code alone.
- **A NUL byte before a failure line** (round 7) is red on the old tools: the old hand-over
  passed 3 bytes of 35 on in `handover-test.sh`'s case.
- **The stub's words in a quiet image** (round 7) are red on the old judge in the walk form
  (it read the whole console when no kernel line and no `WAY-` line bounded it); with a
  hand-over the old judge already stopped at the first `WAY-` line, so that case was green
  before and after. The machine that started twice is red on the old judge.
- **The priority rule** (round 7) is red on the old tools in every form: they never looked
  at a record's priority.

`tests/way-redteam/judge-test.sh` keeps its cases about the marker forms on `run-vm.sh`.
