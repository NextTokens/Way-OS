# Decisions

Decisions the owner has taken about publication and the first release. Each entry says what was
decided and what it means for the work. A decision here is settled: it is not asked again. What the
work still needs from the owner is listed at the end, and it is facts, not choices.

## 2026-11-18: publication and the preview

**1. Publication history.** A sanitized development history is published. The original history is
kept untouched and private, with a map from every original commit to its published commit, so
existing test and review evidence stays traceable. The export is made when the open branches of the
current wave are closed.

**2. Licensing.** The proposed split stands. The kernel as a whole is GPL-2.0-only, and this
project's kernel contributions are under GPL-2.0-compatible terms. Separate, project-owned code
outside the kernel is GPL-3.0-or-later where it is eligible. The boundary is drawn by component and
ownership, not by directory: files outside the kernel tree that carry another licence keep it (the
scheduler's BPF programs and their loader are GPL-2.0-only), and every upstream licence, copyright
and SPDX notice is preserved. The licence texts and notices are added and the README's wording is
corrected. Nothing here relicenses third-party material.

**3. Imported material.** An asset-by-asset provenance and licence inventory is produced and
resolved by the project: the scorer weights, scenario data and recorded scores carried over from the
earlier projects, the small models and golden vectors generated from them, and the ported services,
desktop, tests and kernel code. For each: origin, authorship, applicable terms, required notices. An
asset that cannot be cleared is replaced by an appropriately licensed one that preserves the feature;
removing a generated file alone does not address the data it was generated from. The implementation
scope is not reduced.

**4. Security contact.** A monitored role address, with documented supported versions, reporting
instructions, responsible handling and realistic response expectations, in `SECURITY.md`, together
with GitHub's private vulnerability reporting.

**5. Security reviews.** The reviews and the known limitations are published. Private information is
redacted, and the disclosure of unresolved exploit details is coordinated. The complete internal
evidence is preserved, and what the public record omits or redacts is said plainly. Known
limitations are not hidden, and nothing is presented as secure because a record was withheld.

**6. The project's own brand, and the base distribution's policy.** The project has its own brand.
The base distribution's marks, artwork and presentation are replaced in the published image where
required, with the required notices and factual attribution kept. The components of the image that
derive from the base distribution (packages, branded assets, boot components) are inventoried, the
distribution route is checked against that distribution's current trademark and
intellectual-property policy and each component's licence, and the resulting obligations and
evidence are documented. Publishing source and distributing a binary image have different
inventories. Removing a logo does not by itself establish compliance. Changed on 2026-11-19: which
distribution the base is, is now decision 10, and the public name is decision 13; "WayLinux" is the
working name, not the settled public one.

**7. Preview signing and hosting.** A dedicated preview download-signing key, with a custodian and a
backup holder, separate from the Secure Boot keys and from the eventual release keys. GitHub
Releases is preferred if the packaged image fits its asset limit (each asset under 2 GiB) and suits
the testers; the packaged size is measured, not assumed.

**8. AI operating mode.** With no provider or key configured the system is explicitly in an "AI not
configured" mode; a secure bring-your-own-key setup is used when ready. This is an operating mode.
It postpones, reduces and removes nothing: the full AI and provider implementation and its tests
continue. The preview never presents mock answers as a real provider.

**9. Preview kernels.** The replaceable VM preview carries this project's kernels only, with a tested
procedure for recovering the VM from outside. Removing the distribution's fallback kernel means
removing the boot path, not hiding a menu entry. This does not by itself establish a complete,
enforced boot trust, and the recovery policy for physical machines is decided later, at hardware
acceptance.

## 2026-11-19: the base distribution, the licence terms, and how the work proceeds

**10. The base distribution.** The published system is built from Debian 13 stable, component
`main` only, pinned to a dated snapshot of Debian's archive. Ubuntu is no longer the base. The aim,
stated so that it can be checked:

- no package, image or file taken directly from Canonical's archives, images or sites is in a
  published artifact (an image, a file shipped beside a download, the source bundle, the
  repository's tip), and that includes a copy that would come in through the build machine;
- the old base's marks and artwork are in neither the public tip nor the exported history;
- the finished published build and its tests fetch only from approved sources.

Shared upstream code that Debian or kernel.org distribute is not covered by this, whoever wrote it,
and its attribution is preserved. The development machine's own system and a hosted CI runner's
system are internal use: they are not published, and no file built on or copied from them may reach
a published artifact. The checks that enforce these lines are built during the migration; until
they exist, nothing claims the aim is met. This replaces the base distribution of decision 6.

**11. Terms for contributions.** A contributor licenses a contribution to project-owned code under
GPL-2.0-or-later (with the Linux syscall note for the kernel's user-space interface headers) and
signs it off under the Developer Certificate of Origin. The project distributes each file under the
licence line the file carries. A change to a file the project does not own (a file of upstream
Linux, code adapted from one) takes that file's licence. A contribution to an interface header
(decision 12) is licensed Apache-2.0. A contributor's sign-off line is their own statement, and the
publish check admits it.

**12. Interfaces for other vendors.** Agents and model providers written by others may talk to the
services without being GPL-licensed. The headers a third party needs in order to speak the
protocols of the gate, the consent plane and the broker are Apache-2.0; `docs/LICENSING.md` lists
them. The services themselves stay GPL-3.0-or-later, and so does every function they implement,
whichever header declares it. The kernel's user-space interface headers already carry the syscall
note. A GPL-2.0-only file never includes an Apache-2.0 header.

**13. The name.** `waylinux` is the working codename of the tree, its identifiers and its packages.
The owner's target for the public name is "Way-OS". The name is not a blocker for the current work.
Known and kept visible: a maker of network equipment uses the similar name "WayOS" for its company
and its firmware, and it was the name of the two earlier projects; no name search has been done
yet, and it runs beside the work. Before anything is published under a name, the search result is
recorded and it is settled which public-facing identifiers change from the codename. A public
identifier that contains "Linux" needs the mark holder's sublicence first. This replaces what
decision 6 said about the name.

**14. The order of publication.** Source first, through the sanitized export of decision 1; it is
not urgent, and this sets an order, not a date. Before that export, the old desktop screenshots
taken on the old base leave the tip and the exported history, and the README says plainly which
parts of the tree still refer to the old base. Downloadable images wait for the verified
build based on Debian.

**15. The preview built on the old base.** The assembled preview (this project's kernels only, the
root built from a pinned package list, the brand, the "AI not configured" mode) lands on `main`
once the fix that lets the owner configure AI from the desktop is reviewed and the five guest
checks that failed on that step pass. Its results are kept case by case as the reference the
build based on Debian is compared against. No other new guest proof of the old-base preview is made.

**16. The broker's licence.** This project's broker is published under GPL-3.0-or-later, as its
files say. It shares its origin with a broker the owner publishes separately under other terms; the
shared origin and the notices that apply are recorded in `docs/PROVENANCE.md` and `NOTICE`. Nothing
here changes the terms of that other repository.

## 2026-11-21: what compiles the system

**17. The compilers, and how programs are linked.** The programs of the published system are
compiled inside a builder guest made from the pinned Debian image, by Debian's own C and Rust
compilers at the versions of the pinned package index. A program compiled on a development machine
is not part of a published image. Programs link the image's shared libraries by default, so that
they receive the distribution's fixes; a program is linked statically only where its row in
`image/programs.policy` says so (`docs/interfaces/way-linkpolicy.md`). The kernel is built in the
same builder guest; where its Rust code needs a newer compiler than the distribution's default one,
it uses the second Rust compiler package of the same pinned index. The builder guest for the
project's own builds is the pinned Debian cloud image; where the builder of a public release comes
from is not settled by this decision.

## 2026-11-21: fixes stay in the tree, and the project does not approach outside parties

**21. No approach to outside parties about the project's technical work.** A fix to code the project
shares with others (the kernel, a package of the base distribution) is carried in this tree (in
`kernel/series/` for the kernel), with its test. Sending a report, a patch or a test to another
project is not part of the plan, is not prepared, and is not a condition of publishing the source or
of a release. Licensing and policy matters are the only possible exceptions: they are settled by a
route that needs no contact wherever one exists, and where contact appears unavoidable the owner
decides first, on the specific requirement and its alternatives. What reaches the project through
its published security contact is answered as `SECURITY.md` says. (The numbers 18 to 20 are reserved
for matters that are still open, that concern how the work is run, or that will be recorded here
with the work they govern.)

## 2026-11-25: no fallback to the development machine's compiler

**22. Supported builds use the pinned Debian compilers only.** Every supported build and test of
this tree compiles and links with the pinned Debian compilers of the tool root
(`tools/toolroot-packages.list`), on the development machine as in the builder guest; this extends
decision 17 to the programs that only the development machine runs. The wrappers' route to the
machine's own compiler (a dynamic link that names a sanitizer whose runtime the tool root does not
carry, or any dynamic link while `WL_HOST_LINK=1` is set) is removed. A sanitizer that a supported
build uses has its runtime taken from the same pinned package index into the tool root; a link the
tool root cannot make is refused with a message and is not handed to the machine's compiler.

## 2026-11-26: the boundary of the Debian toolchain, preview signing and hosted CI

**23. What counts as the toolchain, and where the preview download is signed.**
- The shell that runs the Rust wrapper scripts and the runtime of Cargo's build scripts are part of
  the toolchain: they come from the pinned Debian tool root, not from the development machine.
  Ordinary test orchestration may use the shell and the basic tools a Debian system provides.
- The development machine's `dpkg-deb` may unpack the pinned packages of the tool root, because the
  unpacked files are checked against the pinned digests afterwards. The development machine's
  Python may orchestrate and check. Python that sets file-system identifiers or features, or that
  otherwise makes bytes of a shipped image, runs as the tool root's pinned Debian Python or inside
  the Debian builder guest.
- The preview download is signed by the custodian of the preview download-signing key (decision 7)
  on the custodian's own machine, from a clean checkout, with `tools/preview/sign` and Debian's
  `ssh-keygen`, after verifying the image against the download manifest. The private key never
  sits on the build machine. The custodian and the backup holder are named before publication.
- Hosted CI runs its jobs in a digest-pinned Debian 13 container; the operating system of the
  hosted runner itself is infrastructure and is documented as such. This change follows the
  clean Debian 13 demonstration and uses the compilers of decision 22.

## Facts the owner has given (2026-11-19)

- The owner's portions of carried-over material that now sit in kernel-side code are licensed
  GPL-2.0-only there.
- The identities that own both earlier repositories are the owner's; the carried material was
  written by the owner and by tools under the owner's direction; no employer, client or other third
  party has a claim on it. The owner has a company of which they are the only member; the work was
  not done for it or for any client. The owner keeps the copyright, and the company states in
  writing that it has no claim (a private record, not tracked).
- Sign-off is by the owner, under the owner's own name, with an address of the company.
- The collective notice reads "Copyright 2026 The WayLinux Authors" until the public name is
  chosen.
- The published history keeps author and committer identities as they are; the export writes every
  time in UTC.
- The holder of the project's marks is the owner's company. Its legal name and address are with the
  owner and are not written in the tree.

## What the work still needs from the owner (facts, not choices)

- The actual role address for security reports and who monitors it.
- The names of the preview key's custodian and backup holder.
- The sign-off line itself for the kernel patch series (the name and the role address): it is
  added at the next series refresh.
- The result of the name search on the target public name (decision 13).
- For the brand: the logo and palette, the terms under which the brand's own artwork is offered,
  and the project's home address. The brand files carry proposals, marked as proposals.
- For the security policy: confirmation of the response times it states and of its sentence on
  good-faith research. The text is written with proposed figures.
