# Security policy

## Reporting a vulnerability

If the repository’s [security advisories](https://github.com/NextTokens/Way-OS/security/advisories)
page offers **Report a vulnerability**, use that form to contact the maintainers
privately. GitHub offers this feature on public repositories that have enabled it.
This project has not yet published a monitored security email address.

If the button is unavailable, ask a maintainer for a private contact. If you
only have access to the [issue tracker](https://github.com/NextTokens/Way-OS/issues),
post only “How can I contact a maintainer privately about security?” Wait for
the private channel before sharing technical details, logs or a reproducer.

## Supported versions

The project has not made its first release. Until it has, the honest table is short:

| Version | Supported |
|---|---|
| Tip of `main` | Yes. Fixes land here first, each with a regression test. |
| Preview images | There is no public preview disk or supported release. Reports about a privately supplied development image should identify its manifest or source revision. |
| Any older commit, and replaced previews | No. |

There are no stable branches and no backports yet: a fix is written once, on `main`, with a
regression case in the fitting suite.

## What to send

The private report form asks for a summary, details, a proof of concept and an impact
statement. What helps us most:

- **The affected component**: the `way` kernel module (principals, rights, the enforcement
  matrix), the model store (model signatures, the sealed keyring), consent and the trusted
  screen (tickets, tokens, the card, the attention chord, the private phrase), the audit
  chain and its verifiers, the decision core and the engine, the agent launcher and its
  confinement, the agent services (the gate, the consent plane, the broker, the agent
  daemon, the `ai`/Ask path), the images and their boot chain, the release tooling, or a
  test runner or judge.
- **The exact version**: the commit of this repository, the kernel tree id in
  `kernel/series.tree` for kernel findings, or the manifest of an image you ran.
- **How to reproduce it**: the commands, and the script or guest payload if you have one.
  Everything here runs in QEMU/KVM guests; a report that reproduces in a guest is the
  fastest for us to confirm.
- **The impact you see**: what the attacker gains, and from what starting position — an
  unprivileged local user, a confined agent, a capability-holding agent, or root.

## Scope

In scope:

- the `way` kernel module: principals, rights, quotas, consent tickets and tokens, the
  enforcement matrix and its audit records;
- the model store: model signatures, the sealed keyring, one-copy sharing and quotas;
- consent and the trusted screen: the card, the presenter sessions, the attention chord and
  the private phrase;
- the agent launcher and its confinement, and the services around the kernel: the gate, the
  consent plane, the broker, the agent daemon and the `ai`/Ask path;
- the audit chain: the kernel records, the TPM anchor, the collector and the verifiers;
- the decision core and the small-model engine;
- the images and their boot chain: build, signing, Secure Boot, first boot;
- the release tooling;
- the test runners and judges: a flaw by which a failing run would be judged a pass hides
  the project's own evidence, and we treat it as a security finding.

Not a vulnerability here:

- **Key material in the tree is test material.** Signing keys are made per run in scratch
  and never committed; the few key-shaped strings that are committed are deliberate
  stand-ins, each listed with its reason in `tools/publish-allow.txt`. A report that such
  material is accepted by a real configuration, or that a real secret has leaked, is of
  course in scope.
- **The documented limits.** `docs/LIMITATIONS.md` states what the system does not protect
  and does not yet claim; behaviour it already describes is a limit, not a finding. If the
  system enforces less than a documented limit promises, that is a finding and we want the
  report.
- Weaknesses of the upstream kernel or the base distribution that exist independently of
  this project's changes belong upstream; a weakness that appears only with this project's
  configuration, patches, images or services is in scope here.

## Handling and coordinated disclosure

1. **Acknowledgement.** We confirm we received the report.
2. **Assessment.** We reproduce it, decide severity and scope, and answer with our plan and
   its timeline.
3. **Fix.** Written on `main`, with a regression case in the fitting suite, reviewed
   independently of its author like every change.
4. **Disclosure.** The details are published when the fix is merged — in the change, its
   tests and, where it matters to users, a published note. Until then we keep them private
   and ask you to do the same. If you intend to publish after a fixed number of days, tell
   us the date and we will tell you honestly what we can meet.
5. **Credit.** If you want credit for a report, you get it, worded as you choose; we may
   decline wording that is offensive or harmful and ask for another.

We will not take legal action against good-faith research that follows this policy. There is
no bounty programme.

## What to expect

The project is maintained by a very small team. The figures we aim to keep:

| Step | Target |
|---|---|
| Acknowledgement of a report | within 7 days |
| Assessment: severity, scope, and a fix plan or its timeline | within 30 days |
| Updates while a fix is pending | at least every 30 days until it is merged or declined |

These are targets a small team can keep, not guarantees. When we miss one, we say so in the
report thread instead of going quiet; a complex report, or one that needs a guest rebuild,
may take longer, and the assessment will say so.

The security model, with each boundary, where it is enforced, what it promises and what it does
not, is the [security model](docs/SECURITY-MODEL.md); a report that the system enforces less than it states there is
in scope. The system's known limitations are published in `docs/LIMITATIONS.md`, and the public
record of the security reviews is indexed in `docs/review/README.md`.
