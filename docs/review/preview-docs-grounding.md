# VM preview documentation grounding note

This note supports the reader documents at the source revision used for the
host-only draft. References are repository-relative `file:line`; the reader
documents deliberately omit implementation citations.

| Reader claim | Current source or interface |
|---|---|
| The release contains a signed manifest, qcow2 (or split fallback), and an enrolled variable asset; verification checks the signature before assets, then size and SHA-256. The VM recipe checks the copied image and variables against the signed digest lines again. | `docs/preview-signing.md:98-147`, `docs/preview-signing.md:254-270`; `tools/preview/verify:108-155`, `tools/preview/verify:261-319`; `tools/preview/package:286-304` |
| The tester must compare the displayed signing-key fingerprint with a separately trusted publication; real download key and release link are pending. | `docs/preview-signing.md:179-202`, `docs/preview-signing.md:231-253` |
| Debian's OVMF Secure Boot code and enrolled variable store are distinct; the code is read-only, a private variable copy writable, with SMM and `cfi.pflash01` secure mode. | `image/secureboot/debian-loader.sh:109-121`; `image/secureboot/boot.sh:37-50` |
| The software TPM uses a private state folder and Unix control socket; the saved boot script reuses that state with a fresh socket. Boot is bounded and uses KVM, 4 CPUs, 3072 MiB RAM. | `image/secureboot/boot.sh:19-35`; `tools/instance/boot.sh:273-277`, `tools/instance/boot.sh:323-340`; `docs/interfaces/way-image.md:104-115` |
| The recipe defaults to no NIC. With a NIC, the shipped timesyncd starts at boot, resolves Debian's public NTP pool names and polls while online. Its request sends NTP mode/version and a random nonce, not the guest clock; the server replies with timestamps. Only the test instance masks timesyncd. | `image/packages/debian/preview.list:791`; `image/debian/root.sh:6`; `tools/instance/debian/image.env:50-53`; `image/secureboot/debian-loader.sh:80-81`; Debian systemd 257.13 source package `src/timesync/timesyncd-manager.c:95-140`, `src/timesync/timesyncd-manager.h:25-29`, `debian/rules:33,218` |
| The tester uses the installer's `qemu-img create`/`convert -n`/`check` operation on a distinct blank 12 GiB qcow2, then compares the logical disk bytes. The project's installer has a private `local/` path rule for its own callers. | `image/install.py:3-42`; `docs/interfaces/way-image.md:104-115` |
| First boot is currently on `/dev/ttyS0`, creates `wayuser`, asks independent yes/no AI and agent choices and an optional second user; no default password and interrupted setup gates service/login. | `image/guest/way-firstboot.service:3-15`; `image/firstboot.rs:34-55`, `image/firstboot.rs:108-145`; `docs/interfaces/way-image.md:568-608` |
| GDM is the graphical login; the present wizard remains serial even with splash. | `docs/interfaces/way-image.md:895-909`; `docs/interfaces/way-image.md:983-985` |
| No provider returns AI not configured without network; AI-off record refuses broker calls; optional setup is authenticated and stores the key under broker-only permissions. | `services/broker/broker.c:18-68`; `docs/interfaces/way-ai-modes.md:6-18`, `docs/interfaces/way-ai-modes.md:36-74`; `docs/interfaces/way-image.md:575-581` |
| An `ai` question goes through `way-ask` to the broker; the configured HTTPS request includes prompt/model/token settings and credential header, with allow-list and TLS verification. | `services/ask/ai.c:90-145`; `services/ask/ask.c:5-12`; `services/broker/provider_config.c:440-470`; `services/broker/provider_http_json.c:96-150`; `docs/interfaces/way-ask.md:166-210` |
| The configured request also includes temperature; each answer call logs UID, process, status and answer size. The first user is in `adm`. | `image/ai_setup.rs:759`; `services/broker/server.c:94-95`; `image/firstboot.rs:120` |
| AI-off takes precedence over unconfigured mode and gives a different client exit status; no real provider has been tried. | `services/broker/broker.c:40-42`; `services/ask/ai.c:145-153`; `docs/LIMITATIONS.md:11` |
| Model text is labelled unvalidated and cannot choose the restart action; the exact command takes the action path independently. | `services/ask/ai.c:120-163`; `docs/interfaces/way-ai-modes.md:20-34` |
| The attention chord, first phrase, display advice and limits. | `docs/interfaces/way-sak.md:3-18`, `docs/interfaces/way-sak.md:20-69`; `desktop/prompt/no-card.js:14-30` |
| First-boot uses `chpasswd` and the trusted phrase lives in per-user restricted files. | `image/firstboot.rs:50-55`; `docs/interfaces/way-sak.md:43-56` |
| Consent approval/denial and execution produce audit events and service journal entries with correlation/task/actor identifiers. | `services/consent/consent_plane.c:620-649`, `services/consent/consent_plane.c:670-694`; `services/gate/gate.c:562-568`, `services/gate/gate.c:905-912`; `docs/interfaces/way-consent.md:380-403` |
| The persistent audit WAL is append-only in its own implementation, not subject to a declared retention period; journald's persistent store exists. | `docs/interfaces/way-auditlog.md:13-33`; `image/debian/archive.sh:19-26`; `image/debian/builder.sh:430-434` |
| `way-audit-check` executes live verification and exposes statuses 0/1/2/3; a live pass and quote have stated limits. | `image/guest/way-audit-check:3-14`; `image/guest/audit-check:7-25`; `docs/interfaces/way-auditlog.md:233-295`, `docs/interfaces/way-auditlog.md:370-376`, `docs/interfaces/way-auditlog.md:470-485`; `docs/SECURITY-MODEL.md:147-148` |
| The recovery previous UKI is the same build; host-side boot repair and saved-home paths have the documented limits. | `image/secureboot/boot-entries.sh:3-14`; `docs/preview-recovery.md:39-68`, `docs/preview-recovery.md:70-145`; `tools/preview-recover.py:1-20` |
| The image has no in-place update system; Debian package sources and automatic update timers are disabled. | `docs/interfaces/way-image.md:978-1006`; `image/debian/root.sh:195-205`; `image/packages/debian/refused.list:18-24` |
| NetworkManager is included; the image excludes usage-statistics and reportbug packages, has no default provider or credential; network access depends on the VM NIC and later configuration. | `docs/interfaces/way-image.md:1064-1088`; `image/packages/debian/refused.list:22-24`; `docs/interfaces/way-ask.md:264-270`; `tools/instance/boot.sh:255-257` |

The VM recipe's source-aligned commands are checked with `sh -n` by
`tests/way-tools/preview_docs_check.py`; `tests/way-preview-docs/host_fixture.py`
runs its host steps through the disk comparison without starting a VM.
`tests/way-tools/preview.sh` also supplies the verifier's positive and
tampered-asset host fixtures. `tests/way-tools/run.sh` runs both new checks.
The graphical
first-boot change and actual fresh-reader boot remain separate lane work.
