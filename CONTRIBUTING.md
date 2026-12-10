# Contributing to waylinux

waylinux is a Linux fork that governs AI agents from the kernel. Read `README.md` first (what
the system is, what it is not yet, how to build it and run a first guest), then `docs/PLAN.md`
(why it is built this way) and `docs/ROADMAP.md` (what stands between today and a first
release). The interface documents under `docs/interfaces/` are the contracts the code and the
tests are held to.

## Proposing a change

- For anything larger than a fix, open an issue first and say what you want to change and
  why, so that the approach can be agreed before the work.
- Send the change as a pull request against `main`, one topic per request, from a branch of
  your own. Say in the description what you changed and exactly which checks you ran, with
  their result lines.
- **Kernel changes** are published as the patch series in `kernel/series/`, not as a kernel
  tree. Rebuild the public checkout with `python3 tools/materialize-kernel.py`, commit your
  change in `linux/`, replace the files in `kernel/series/` with a new export,
  `git -C linux format-patch -o ../kernel/series base-v<version>..main` (the version is in
  `kernel/base.env`), write every patch's `Date:` header in UTC with
  `python3 -B tools/patch-dates-utc.py kernel/series/*.patch`, write the new tree id into
  `kernel/series.tree` (`git -C linux rev-parse 'main^{tree}'`) and check it with
  `sh tools/check-series.sh`. The public build identity also pins a UTC Unix timestamp in
  `kernel/series.epoch` and a Git object ID in `kernel/series.commit`. For a new series,
  record its release epoch (the current value is the latest public patch author timestamp).
  Run `python3 tools/materialize-kernel.py --into local/tmp/kernel-review` using an absent
  or empty directory. Once the tree matches, a stale commit pin prints the reproduced ID
  and leaves the destination untouched. Review that ID, update `kernel/series.commit`, and
  rerun the same command on the final public patch files to verify the checkout. A change
  to a commit message can change the Git ID while leaving the kernel tree unchanged. Make
  commits with the time zone set to UTC (`TZ=UTC`) in both repositories.
  In-kernel code is GPL-2.0-only with an SPDX line and keeps changes to existing upstream
  files minimal, each with its reason.
- Follow the licensing and attribution terms below.

## How contributions are licensed

waylinux has no single licence: each file carries a licence line, and `docs/LICENSING.md` says
which component has which. These are the inbound terms of decision 11 of `docs/DECISIONS.md`;
decision 12 there is why the interface headers are Apache-2.0.

- **Project-owned code.** You license your contribution under **GPL-2.0-or-later**. The project
  distributes it under the licence line of the file it lands in: GPL-2.0-only in the kernel tree
  and in code compiled together with kernel files, GPL-3.0-or-later for the programs beside the
  kernel. GPL-2.0-or-later permits both, so code the project owns and that was contributed
  under these terms can be distributed under either licence line without asking each
  contributor again. That does **not** hold for files of upstream Linux, for code adapted from
  them, or for material carried from the earlier projects under other terms
  (`docs/PROVENANCE.md`): each keeps the terms it came with, and none of it moves to the other
  licence line on the strength of this section.
- **The kernel's user-space interface headers** (`include/uapi/linux/way*.h`): the same, with
  the Linux syscall note.
- **Interface headers of the services** (the files `docs/LICENSING.md` lists as interface):
  **Apache-2.0**, so that agents and providers under any licence can use them. A contribution
  to one of them is licensed under Apache-2.0.
- **The brand's artwork and marks** (the files `brand/README.md` lists under its terms): their
  terms are not settled; for now, all rights are reserved.
- **Files the project does not own** (files of upstream Linux that a patch changes, and code
  adapted from them): the file's own licence, unchanged.

Do not add code you did not write unless its licence allows it under the terms above; say where
it comes from in the commit message and keep every licence and copyright notice it carries.

## Optional sign-off

A `Signed-off-by:` trailer is optional for WayLinux commits and its kernel patch series.
Contributions can be developed, merged, synchronized to GitHub and released without it.
Only add your own sign-off if you intend to make the personal certification described in the
Developer Certificate of Origin. Use an address you are willing to publish. When submitting
a patch to another project, follow that project's contribution rules.

## Work done with AI tools

If an AI assistant helped with a change, identify it with an `Assisted-by:` line and review
everything it produced. You are responsible for the submission. For patches submitted to
upstream Linux, see `Documentation/process/coding-assistants.rst` in the kernel tree.

## Reviewing a change

Run the applicable automated checks, read the diff against the interface contract and record
the result with the change. Ask another contributor to review anything that needs a second
judgment. Routine fixes can proceed on the developer's recorded checks.

For free-form AI assistance, test the source of each decision. Give the same request to the
controller with two different model proposals and check which exact command the user saw,
approved and ran. Refuse the plan and repeat with an unavailable provider. Observe that no
command ran in either case. A known request string must never substitute for a model decision.
The ordinary `sh tests/way-ask/run.sh` exercises the controller and native question route.

For each acceptance assertion record the build and entry point, the actual source of its
evidence and the observed result. Distinguish live provider output, replayed or synthetic
responses, real command output and a human's report. For a claimed system fact record which
model-selected tool ran and compare its output with an independent measurement of that guest.
An unavailable measurement stays unknown. A passing fixture establishes only the behavior it
exercised. When an acceptance claim fails its stated requirement, keep its failed verdict and
record a later correction against the new build. For an installed synthetic test with complete evidence, run
`python3 -B tests/way-assist/check_trace.py --require-complete CASE TRACE [TRACE ...]`.
Use `--require-live` when claiming a fresh provider run. Capture the approved input and
displayed execution scope, runner receipts, independent before/after file inventory and
provider evidence. For a read-only task, the case also needs an independently expected
output line. Record whether the expected result came from the user, a separate test oracle
or the model that proposed the check. Keep private prompts and transcripts out of public
records.

The checker reads saved evidence from a trusted test operator. It verifies recorded
agreement and reports incomplete historical evidence. A fresh provider claim also needs a
matching provider record. These records alone cannot authenticate an external provider or
establish success on other tasks.

## The gates a change must pass

A gate is passed when it was run and its verdict line says so; a claim is not a run.

1. **Host checks**, for every change: `sh tools/publish-check.sh`, and the host-side suites of
   the area (they are listed, with what each needs, in `.github/workflows/host.yml` and in
   `README.md`). Hosted CI will run them on every push and pull request once decision 23
   activates the workflow; until then they are run by hand.
   For changes to either graphical presenter, run the following from the checkout
   with GJS, GTK 4 and `gtk4-broadwayd` installed. They open a private display to
   check the controls at small and ordinary window sizes.

   ```sh
   sh tests/way-image/firstboot-layout.sh
   sh tests/way-prompt/card-layout.sh
   ```
2. **The guest suites of the area the change touches**: the `tests/way-<area>/run.sh` of each
   area (for example `tests/way-consent/`, `tests/way-audit/`, `tests/way-image/`). They need
   a machine with KVM; see `README.md`. Every guest boot is judged by `tools/judge-boot.sh`,
   which takes what a boot must not show from `tools/judge-log.sh`: the suites' failure markers
   on the console, and the kernel reports listed there in the boot's kernel log, less that
   file's allow-list of known-harmless lines. Those two files are the rule; read them rather
   than a summary. A kernel report in a suite that passed before is a finding: never add it
   to the allow-list to make a suite pass.
3. **Kernel changes** also pass `sh tests/way-lsm/run.sh normal`, `sh tests/way-audit/run.sh
   notpm`, `sh tests/way-consent/run.sh normal`, `sh tools/check-series.sh`, and the red-team
   batteries in `tests/way-redteam/` to `tests/way-redteam5/` (their READMEs and run scripts say
   how to run each and what each verdict requires).

Tests judge behaviour from outside the product. No test code goes into the normal kernel image:
test-only code is built only by a test configuration.

## Building and testing safely

Everything is built as an ordinary user, and the forked kernel runs only inside the QEMU/KVM
guests that the project's scripts start. Never install the kernel or its modules on the machine
you develop on, never load them there, and never run a test as root on it. Build output and
scratch stay under `local/`, which is not tracked.

## Commit style

- One logical change per commit, with a true, plain subject line that says what the commit
  does.
- The body says why, and which tests were run with what result.
- Keep files and functions small; comments say why, not what.

## What must never be published

Treat everything pushed to the GitHub repository as public, even while it is private. Before you push, make sure your change and its commit messages hold:

- no personal data: no names of people who did not ask to be named, no e-mail addresses
  other than reserved or no-reply ones (the one exception is your own `Signed-off-by:` line,
  above), no account names;
- no machine details: no home or mount paths, host names, addresses or identifiers of the
  machine you work on, and no run-specific paths (write paths relative to the repository root);
- no secrets: no keys, tokens or passwords, not even for tests (tests make their keys in
  scratch at run time and remove them; a deliberate stand-in is listed with its reason in
  `tools/publish-allow.txt`).

`sh tools/publish-check.sh` finds the classes it names (machine and home paths, this
machine's host name, agent session identifiers, e-mail addresses, private keys, credential
shapes, large files). It does **not** find: run identifiers (dates, times, process numbers and
random suffixes in paths); host names, user names and paths of machines other than the one it
runs on; time zones and identities in commit records beyond e-mail addresses; personal names
(it has no rule for names at all: a name in a file, a message or an identity is not found, and
the name on a sign-off line is not judged; only review keeps names out); secrets in shapes it
does not know; what images and archives hold beyond their printable
strings; rights, licences and provenance. Of private keys it does not find: a JWK; a PuTTY key
whose marker line was removed; base64 with comment lines between its lines; a key that starts
inside a token (glued after other base64); a key split across files; a PKCS#12 file; a key in a
compressed or encrypted container. It reads annotated tags and notes only where they point at
the commits it checks, and no other refs. Read your diff, your commit messages, and the tags
and notes you push.

**Security problems are not reported in public.** Do not put the details of a weakness that is
not yet fixed in an issue, a pull request, a commit message or a test name. Report through
the private channel in `SECURITY.md`. The limits that are already documented are in
`docs/LIMITATIONS.md`; the review records and what they omit are indexed in
`docs/review/README.md`.

**The history is a sanitized export** of the development history: `docs/HISTORY.md` says what
that means for commit ids cited elsewhere.
