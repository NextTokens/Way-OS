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

**6. The base distribution's policy, and the WayLinux brand.** The project has its own brand,
WayLinux. The distribution's marks, artwork and presentation are replaced in the published image
where required, with the required notices and factual attribution kept. The components of the image
that derive from the distribution (packages, branded assets, boot components) are inventoried, the
distribution route is checked against the distributor's current intellectual-property policy and
each component's licence, and the resulting obligations and evidence are documented. Publishing
source and distributing a binary image have different inventories. Removing a logo does not by
itself establish compliance, and rebuilding every package is not assumed to be required without a
component-by-component analysis.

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

## What the work still needs from the owner (facts, not choices)

- The actual role address for security reports and who monitors it.
- The names of the preview key's custodian and backup holder.
- Sign-off lines on the kernel patch series: only the author can give them.
- Specific authorship, employer, client or contributor facts about carried-over material, where the
  provenance inventory cannot establish them from the records. The inventory lists them one by one.
- For the brand: the logo and palette, the terms under which the brand's own artwork is offered,
  and the project's home address. Decision 6 settles the name; the brand files carry proposals
  for the rest, marked as proposals.
- For the security policy: confirmation of the response times it states and of its sentence on
  good-faith research. The text is written with proposed figures.
