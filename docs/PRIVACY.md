# Privacy and data flow in the VM preview

This notice describes the Debian 13 **test image** as built today. It is a
local virtual machine with an optional, owner-configured HTTPS answer
provider. It does not promise anonymity, a fixed data-retention period, or
protection from the VM's administrator or host controller.

## A question to `ai`

An `ai QUESTION` command sends the typed question to the local `way-ask`
service, then to `wayllm-broker`. With first-boot AI enabled, the updated broker
answers its supported OS and kernel questions locally on the default route. It
reads the guest’s OS identification and running kernel release, labels the answer
`[AI LOCAL FACT]`, and sends no question or credential to a provider. A question
that needs a provider returns `AI not configured` when a provider or usable
credential is missing. Disabling AI at first boot disables both answer paths.

For a provider question after `way-ai-setup set`, the broker constructs one HTTPS JSON chat request
from the configured template. The chosen endpoint receives the question,
selected model, output-token setting, temperature and the configured credential
in an authorization header. It can observe the network connection and can apply
its own logging and retention policies. The image cannot control what that
external provider keeps. The broker requires HTTPS and a matching allowed
host, verifies the certificate and host name, and follows no redirects. Its
reply is displayed as unvalidated model text; it is never an authority for
an action. A command typed in a shell may also remain in that shell's history;
do not put secrets in questions.

The sample service diagnostic runs locally with `way-diagnose way-w1-harmless`.
For an optional model explanation, run `way-diagnose --explain way-w1-harmless`
in your ordinary foreground terminal. The local report appears first. The next
line after “Exact question for your configured AI provider” contains the full
question, with selected manager states, journal visibility and up to three
recognized manager event categories. Timestamps, invocation IDs and log messages
stay in the VM. Type `SEND` to submit that question through the configured
provider. Press **Enter** to keep it local. The reply is labelled
`[AI MODEL/UNVALIDATED]` and the diagnostic leaves the service as it found it.

Each answer call also writes service-journal lines from the answer route and
broker with the requester's UID, process identifier, status and answer size.
The first `wayuser` account belongs to `adm`, so that user can read system
journal entries, including these records. The broker's fixed diagnostic lines
do not include the question or answer text, but the journal still records
activity. The owner reported receiving live OpenAI replies in one engineering VM.
Connecting an external endpoint remains optional. [Test scope](STATUS.md#what-the-live-provider-test-showed)

The product does not ship a mock answer provider or a default credential.
`way-ai-setup set|replace|remove` is a local, authenticated operation. The
key is read from the terminal without echo and stored in a broker-owned
0600 file below the 0700 `/etc/wayllm/keys/` directory; the active provider
configuration is under `/etc/wayllm/providers.d/`. The answer route and
ordinary users cannot traverse the key directory. Guest root and someone
with access to the VM disk or its host can read or replace local files. The
key is not sealed to the TPM. The setup audit records operation intent and
outcome, selected endpoint host and actor UID, but no key bytes.

The first-boot login password is set through `chpasswd`; its hash is part of
the guest's account database, not the downloaded asset. The trusted-screen
phrase is stored per user under `/etc/way-prompt/indicators/` with restricted
ownership and permissions. Both remain on the VM disk and are within reach
of guest root or someone who controls the disk.

## Interactive terminal sessions

On builds with the shorter terminal prompts, supported OS and kernel
questions return local facts with AI enabled. Asking one does not send
anything to a provider or start a shell command.
Supported questions about CPU use, mounted drives and resource pressure run
the same local read-only helpers as the ordinary `ai` command.

For a model proposal or model-suggested check, `ai --assist` shows the request
and what you chose to share. No output is attached by default. Choose
`details` to inspect the exact prompt, including instructions, goal, subgoal,
mode and any clarification. Choose `evidence` to enter an observation, select
output lines or include the last command and its recorded outcome. Commands
and output can contain filenames or private text. Review the result and
type lowercase `send` to submit it. The broker supplies its usual model
settings and authorization header. Entering a fresh task clears the previous
goal, clarification and evidence choices from its request.

Command approval is separate from provider sharing. Commands approved for
your ordinary account can access its files and network. Delegated inspection
gets a read-only snapshot of the selected folder and private temporary space,
with no network. A manual shell takes input directly from you. The assistant
does not capture that shell's input or output.

Your private `way-assist` directory under `$XDG_STATE_HOME` (normally
`~/.local/state`) holds the saved review choice and recovery receipts.
The `review-mode` file records only `each` or `together`. A session ID groups each
step's start time, command hash and exit status when available. Goal text,
command text and output stay out of these receipts. Separately, terminal
scrollback and shell history can retain text. A goal passed on the command
line, including by Ask Way, can also be visible to a process observer.
Run `ai --assist` and enter your goal at its prompt to leave it out of the
initial command line. [Terminal controls](preview-guide.md#work-on-a-task-in-terminal)

## A consent decision

For the exact local command `ai restart way-w1-harmless`, `ai` selects the
action route before a model is called. If agents are enabled, the gate raises
a request to the consent plane. The trusted card shows the action and the
user's chosen private phrase. Approve and Deny produce kernel consent events;
the plane writes `agentd.consent.approve` or `agentd.consent.deny` intent and
result records with correlation, task and actor identifiers, and the gate
records the claim and execution outcome. Those events are copied into
`/var/lib/way-auditlog/audit.wal`. The plane and gate also write operational
messages to the system journal, including consent correlation, task, actor
PID and result. This is activity data, even when a provider was never used.

The kernel audit ring is bounded and can report dropped records. The audit
collector appends its journal across boots and has no rotation or removal
operation of its own. The system journal is present under `/var/log/journal`;
systemd journald manages its storage and rotation. The image sets no privacy
retention deadline for either store. A quote or `way-audit-check` pass is an
integrity statement about available evidence, not a promise that every
activity was logged or that records cannot be removed by root. See the
[first-use guide](preview-guide.md) for the verifier's limits.

## Network and telemetry boundary

The image has NetworkManager and can use the VM's network device. It also
includes an enabled `systemd-timesyncd` clock service. With a connected NIC,
it starts at boot and keeps polling Debian's public NTP pool without a provider,
initially every 32 seconds and backing off to about every 34 minutes. Each
connection first resolves the pool names through QEMU's resolver and the host's
configured DNS resolver. Each request carries the NTP version, client mode and
a random 64-bit value, not the guest's clock reading; the server's reply carries
timestamps. The NTP server sees the NATed source address of a QEMU user-mode
connection. The [tester recipe](preview-vm.md) starts with `-nic none`, which
blocks this and other guest network traffic. Its explicit `online` mode adds
QEMU user-mode networking for a provider experiment and permits NTP traffic.
The build excludes the distribution's `popularity-contest` usage
statistics and `reportbug` packages, ships no configured provider or test
credential, leaves Debian package sources disabled, and masks
`apt-daily.timer` and `apt-daily-upgrade.timer`. There is no project telemetry
endpoint in this preview path. These facts do not make an attached network
private: the clock service, a configured provider, desktop software, the host hypervisor and
any software a user later installs have their own data flows. Use an offline
VM when network traffic is outside your test scope.
