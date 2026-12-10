# Asking the system: provider broker, answer route and `ai`

Built under `services/broker/` and `services/ask/`. This is the answer-only part of W5.
The code is a C port of the broker, configuration parser, JSON extractor, test-only mock provider,
answer route and shell renderer from the old tree at `a581659e`. Each carried file names
its source. Linux supplies transport, process identity, TLS and service management.

```sh
export TMPDIR=$PWD/local/tmp/way-ask
mkdir -p "$TMPDIR"
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus
make -C services -f broker/Makefile             # local/build/way-ask/product/bin
make -C services -f broker/Makefile SAN=1       # sanitized product: product-san/bin
make -C services -f broker/Makefile TEST_MOCK=1 # test double: plain/bin
sh tests/way-ask/run.sh local-facts            # OS and kernel answers, includes private Linux namespaces
sh tests/way-ask/run.sh                        # plain and ASan/UBSan scenarios
sh tests/way-ask/instance.sh                   # guest-only installation and smoke test
sh tests/way-ask/regressions.sh                # existing LSM, audit, consent guest suites
```

The separate makefile and output directory avoid sharing build products with the gate
unit. The only dependency added to the tool-root package list is
`libcurl4-openssl-dev`. Use `tools/fetch-toolroot.sh` to download and unpack it; nothing
is installed on the host. libcurl uses the distribution's OpenSSL backend: certificate
and hostname verification, HTTP framing, chunked bodies and resolver support stay with
the maintained distribution libraries instead of a second vendored TLS stack.

## Processes and trust

- `wayllm-broker --config DIR [--keys DIR] [--ca-file FILE] [--default NAME]` owns the
  provider table. Endpoint `wayllm-broker`; a single provider selects itself, and an
  empty directory means AI is not configured. The mock exists only in test builds.
  The local `--check-config-file FILE` mode runs the same parser on a staged setup file
  and exits before the broker starts or contacts any endpoint.
  Configuration is read
  at startup, so a change takes effect on restart. A bad table prevents startup.
- `way-askd` owns endpoint `way-ask`. Each question goes to the broker once. It answers supported local
  questions directly and routes other questions to the configured provider. The route is a separate small process,
  not part of the action gate. It has no verb registry, planner, executor or shell execution.
- `ai [--provider NAME] [--model NAME] [--tokens N] [--timeout-ms N] [--brief] [--] QUESTION`
  joins its question arguments with spaces. It works from any shell. Default: 120 output
  tokens, 27 seconds, long answer. It exits 0 for an answer, 1 for a service/refusal/display
  failure, 2 for invalid arguments, and 3 with an `AI not configured` explanation when no
  provider or usable credential exists. Explicit tokens above a provider's ceiling are refused.

All three use `WAY_RUNTIME_DIR`, an absolute directory, through the existing shim.
The endpoint directory is writable by the broker and its route group. Socket permissions
may allow other users to ask questions; neither configuration nor credentials belong in
that directory. The broker and answer route have separate service users. The route can
create its socket, while only the broker can traverse the credential directory.

### Local OS and kernel questions

With AI enabled, enter `What OS and kernel am I running?` in Ask Way or run
`ai 'What OS and kernel am I running?'` in a terminal. Both show the installed
OS display name and the running kernel release, each labelled `[AI LOCAL FACT]`.
The broker reads `PRETTY_NAME` from `/etc/os-release` (or `/usr/lib/os-release`
if the first path is missing). If the display name is absent or empty, it uses
`NAME` followed by `VERSION`, then `VERSION_ID` if needed, or just `NAME`.
This gives the same OS identity for OS-only and combined questions. A kernel-only
question reads only the release field from `uname(2)`. Neither an account nor a
network connection is needed. Missing or malformed local identity returns a
labelled local error. The OS reader accepts 16 KiB of metadata and 255 bytes per
UTF-8 display field. Control and direction characters go through the ordinary
answer renderer. The 79-byte `--brief` view shows only complete fields and gives
a notice when it omits one. If neither fits, the error suggests retrying without
`--brief`.

The default route recognizes the following complete questions. ASCII case and
repeated or outer ordinary spaces are ignored. A final period or question/exclamation marks
are optional. The usual input checks for tabs, line breaks and controls still apply.

| Requested information | English questions |
| --- | --- |
| OS | What OS am I running? · Which OS am I running? · What operating system am I running? · What's the OS? |
| OS | What is the OS running? · What is the OS running on this device? · What OS is this VM running? · What OS is running on this machine? |
| Kernel | What kernel am I running? · What kernel version am I running? · What is the kernel version? · What is my kernel version? · What is the kernel version of this VM? |
| Both | What OS and kernel am I running? · What OS and kernel version am I running? · What OS and kernel is this VM running? · What OS and kernel is the VM running? · What is the OS and Kernel version of this VM? |

Other prose and explicit `--provider` or `--model` selections follow the existing
provider route. Turning AI off in setup also turns off these answers.

### Read-only commands in the terminal and Ask Way

With AI enabled, run `ai "show CPU usage"` or type the question in Ask Way.
Each reply shows the exact command under `[AI LOCAL COMMAND]`, followed by
the result from that execution. These commands run as the interactive user
in that user's mount namespace. Command output stays in the client and a
recognized command never falls back to an HTTP provider after an error.

| Request | Fixed command and result |
| --- | --- |
| Show CPU usage! · Show current CPU usage · What is my CPU usage? · What's my CPU usage? · How busy is my CPU? | `/usr/bin/vmstat -n -w -y 1 1` samples one second across CPUs. Executing time excludes idle, I/O wait and stolen time. Percentages use the tool's rounded observations. |
| Show mounted drives · Show me my mounted drives · List mounted drives · Which drives are mounted? · What drives are mounted? | `/usr/bin/lsblk --exclude 7 --list --json --output PATH,MAJ:MIN,MOUNTPOINTS --filter MOUNTPOINTS` reports each visible block device and its mount locations. Loop devices, remote filesystems, swap, virtual filesystems and mount options are outside this view. |
| Show resource pressure · Why is my computer slow? | `/usr/local/bin/way-pressure` reads system-wide CPU, memory and I/O pressure windows. It identifies unavailable readings and leaves the cause of a slowdown open. |
| Diagnose way-w1-harmless · Diagnose the sample service | `/usr/local/bin/way-diagnose way-w1-harmless` reads the fixed sample service's status and current-boot journal summary. An unavailable diagnosis is reported as such. |

Mount locations are quoted, including names with spaces. The full view keeps up
to 32 complete locations and 16 KiB of row text. The brief view keeps one. The
last line counts omitted locations. Invalid output, unavailable utilities, access
errors, an expired timeout or an observation over the 512 KiB input limit produce a
local error. A successful empty block-device inventory gets its own message.
Output uses safe labelled lines, including wrapped text and escaped control characters.

The ordinary AI choice applies before the client executes anything. The client and
broker recognize only complete forms, using the same spelling, space and punctuation
rules as local OS questions. An explicit provider or model selection still asks that
provider. The kernel, device list and service snapshot are never supplied to it by
these commands. Run the focused host cases with `sh tests/way-ask/run.sh local-commands`.

### Start-up ordering

`wayllm-broker.service` owns `RuntimeDirectory=way-ask`. `way-ask.service` is
ordered after it and names `/run/way-ask` in `ReadWritePaths=`, so systemd must
find that directory when it sets up the route's mount namespace. The broker was
`Type=simple`, which systemd counts as started as soon as it has forked, before
the forked child has made the runtime directory. The route could then start
first and fail with `226/NAMESPACE` (`Failed to set up mount namespacing:
/run/way-ask: No such file or directory`). With no `Restart=` policy, the route
stayed dead for the whole boot. Every `ai` then reported `answer route
unavailable after startup wait (errno=2)`, and the boot was `degraded`. The
wave-12 Secure Boot walk investigation saw this in 3 of 21 boots with two guest
CPUs and in none of 17 with four.

The broker is now `Type=exec`: systemd counts it as started only once its
binary has been executed, which comes after the runtime directory exists. The
route is `Type=exec` too. Both units have `Restart=on-failure` and
`RestartSec=1`, limited to three starts in 30 seconds. This is a second line of
defence only. A unit that fails three times in 30 seconds stays failed, and a
restart cannot repair a fault that repeats at every start, such as a bad
provider table. Within that limit it also brings back a server that exits on a
signal, a receive-loop error or its memory limit; a call in flight is not
replayed. The image and Secure Boot walks require both units to be active with
`Result=success` and `NRestarts=0` after the first, the returning and the
AI-off boot, so a restart that hid a start-up failure still fails a walk.
`sh tests/way-ask/units-test.sh` checks the ordering statically for every unit
in the image and instance payloads: each `/run` path in a unit's sandbox must be
the unit's own runtime directory, made by tmpfiles, or made by a unit it is
ordered after whose type makes systemd wait past the directory's creation.

### The earlier second-account failure

What is now known: the start-up race above is a confirmed and reproduced cause
of an answer route that is dead from boot. Its client error is exactly the
`errno=2` route failure, and no other route to ENOENT on the route socket was
found. The follow-up source check also stands: no seat-switch command stops
either answer unit, because the seat supervisor changes only the consent
presenter. The mock provider does not emit `-2` or use HTTP, and a full worker
table has its own `-16` response.

Still not known: whether the race caused the reported second-account
`status=-2`. It fits: a route that failed at boot answers no account for the
rest of that boot, and the old `status=-2: answer service unavailable` label
covered ENOENT among other transport errors. The second account asked minutes
after boot; if any `ai` had answered earlier on that boot, the race would be
excluded for it, and the saved failure does not say. That boot's service state,
journals and errno were not saved, so the hop and the failure mode cannot be
established, and other transport failures at either hop are not excluded. The
image and Secure Boot walks now save both answer units' journals and states
when a step fails (`diagnosis-<boot>.txt`, see [way-image.md](way-image.md)),
and `ai` prints the errno and the hop. A recurrence will therefore identify
itself.

If a route or broker socket is absent or unlistened, the answer transport retries
for at most 1.5 seconds and never beyond the original request deadline. Only this
pre-admission condition is retried; an accepted call that closes is not replayed.
An unset or relative `WAY_RUNTIME_DIR` instead fails immediately as a configuration
error. Transport errors include their numeric errno in the labelled `ai` error;
the route or broker is named for startup and connection failures.

Identity comes from `SO_PEERCRED` and `SO_PEERPIDFD`/pidfs through the shim. Requests
contain no user or process identity fields. The answer route attaches the original
request's accepted reply socket to its broker call; the broker uses `way_handle_owner`
to resolve it. It rejects a file, client-side socket, or ended call as a delegation handle.
Direct broker callers are the shim's authenticated sender. A forwarded handle proves a
live caller, not the endpoint it contacted, exactly as documented for the shim. This
unit adds no claim that SO_PEERCRED implements per-agent model authorization or billing.
Any caller allowed to reach these sockets can use configured providers and their per-call
budgets. Aggregate quotas and a kernel audit emitter are future integrations; current
logs contain identity, status and byte count, never prompts, responses or credentials.

Each daemon admits at most eight concurrent calls. Provider work runs in a child process;
the parent checks the absolute deadline and caller liveness every 10 ms, stops only that
child, and reaps it. This also bounds DNS, connect and TLS stalls, independently of the
transport library's timeout. Successful children must exit cleanly before their result is
accepted, including sanitizer builds. Cancellation returns no partial model text.

## Wire protocol

`services/broker/protocol.h` is authoritative. Linux protocol **version 3** deliberately
rejects the old port-message ABI (versions 1 and 2). Both endpoints accept type `0x11`.
Native little-endian fixed-width fields, x86-64 layout, no pointers:

| Request field | Bytes |
|---|---:|
| version, type | 2 each |
| request id (echoed) | 4 |
| absolute `CLOCK_BOOTTIME` deadline in milliseconds | 8 |
| max tokens, temperature Q8, flags, prompt length | 4 each |
| provider, model (NUL terminated) | 16, 48 |
| prompt | exactly prompt length, 1–3072 |

Request header: 96 bytes. Empty provider/model selects the configured default. Zero tokens
selects min(256, the **explicitly configured** ceiling); an absent ceiling refuses all
HTTP provider work. Temperature is 0–256 inclusive. Flag 1 requests the brief view. Flag 2 requests local command authorization for a recognized command with empty provider and model. Other flags are refused. NUL in the prompt and excess lengths are errors. Deadline 0
chooses 27 seconds from admission; later deadlines are capped there. The CLI always
stamps its request; the route preserves that stamp, so queue time consumes the same budget.
A request already expired starts no provider work. Transport waits include a one-second
reply allowance, bounded by the old 30-second call limit.

| Response field | Bytes |
|---|---:|
| version, type, request id | 2, 2, 4 |
| signed status, flags, provenance, text length | 4 each |
| provider, model, cause message | 16, 48, 64 |
| answer | exactly text length, 0–1023 |

Response header: 152 bytes. One entire response is delivered in the same shim call.
Provenance 1 = deterministic mock; 2 = model/unvalidated; 3 = local OS fact (empty provider and model); 4 = local command acknowledgment (flag 2 only, one byte `1`, empty provider and model, no result data). Flag 1 means the brief view or
mock bound cut the text. Errors have no answer, flags or provenance, and a fixed diagnostic
chosen by the broker; upstream error bodies are never relayed. There are no response files,
fetches or later calls that could escape the original deadline.

## Provider configuration and credentials

At most six `.conf` files; a mock is linked only in `TEST_MOCK=1` test builds. The parser accepts `key = value`, blank
lines and whole-line `#`/`;` comments. Values support escaped newline, tab, quote and
backslash as in the old parser. Unknown/duplicate keys, duplicate names, reserved `mock`
and `local` names, malformed/oversize files and tables, and symlinked files fail startup.
Each file is at most 8191 bytes and each line at most 1279 bytes. Enumeration is bounded
at 1024 directory entries. Order does not select the default.

| Key | Meaning |
|---|---|
| `name` | 1–15 ASCII letters, digits, `.`, `_`, `-` |
| `base_url` | HTTPS URL, at most 191 bytes; userinfo/fragments refused |
| `default_model` | at most 47 bytes |
| `request_template` | at most 1023 bytes; must contain `${PROMPT}` |
| `response_path` | at most 63 bytes; e.g. `choices[0].message.content` or `content[0].text` |
| `max_output_tokens` | positive uint32 ceiling; omission is a refusal, not unlimited |
| `allowed_hosts` | up to four exact hostname matches, comma separated; empty denies all |
| `key_name` | optional credential filename, at most 31 bytes, no slash or `.`/`..` |
| `auth_header` | optional header template, at most 191 bytes before expansion |

Request template substitutions: `${PROMPT}` and `${MODEL}` are JSON-escaped;
`${MAX_TOKENS}` is the admitted number; `${TEMPERATURE}` is Q8 formatted as a decimal.
`${API_KEY}` is forbidden in the body. In keyed providers exactly one `${API_KEY}` must
occur in `auth_header`. Escaped newlines can separate independently validated header
fields, for example an authentication field and a version field. Header controls and
routing/framing overrides (`Host`, `Content-Length`, etc.) are refused.

The allow-list is checked before credential loading, DNS or connect. No redirects,
proxy environment, netrc, plaintext HTTP, or TLS verification bypass is supported.
`--ca-file` replaces the CA bundle for a deployment or test; hostname verification remains
mandatory. The allowance identifies hostnames, not resolved IP ranges. The transport
limits the JSON body to 65536 bytes and the decoded answer to 1023. Oversize answers fail
whole; malformed JSON, a non-string selected value, NUL, invalid UTF-8, empty strings and
excessive nesting fail whole. Raw model controls are retained in the wire answer so the
renderer can show what they were; raw answers must never be printed by another client.

Credentials are files supplied at runtime under `--keys DIR` (suitable for a systemd
credential directory). Only a service-owned regular file with mode 0600 or stricter is
accepted. Both setup and the broker accept 1–1024 printable ASCII bytes (0x21–0x7e).
A credential file may end with one additional LF. Symlinks, non-regular files and group/world
access are refused. No command accepts a credential
value on argv or over IPC, and no command lists or returns credentials. Plaintext scratch
and copied headers are cleared; core dumps are disabled. Credentials and test CA private
keys are never tracked: the host tests generate throwaway fixtures only inside the private
`local/tmp/way-ask/` run directory. Those fixtures authorize only a local TLS test double.

## Errors and presentation

| Status | Meaning |
|---|---|
| 0 | complete answer, or explicitly flagged brief/mock cut |
| -1 | malformed request or unsafe provider configuration |
| -2 | provider HTTP/transport failure or answer service unavailable |
| -3 | provider not registered |
| -4 | no configured token budget, or requested tokens over budget |
| -5 | legacy credential error; missing/unsafe selected credentials now use -21 |
| -6 | deadline expired (arrival versus active work has a distinct cause) |
| -7 | internal/worker/protocol failure |
| -8 | invalid delegated requester handle |
| -11 | host allow-list refusal |
| -16 | eight active calls; retry later |
| -18 | TLS certificate/hostname/handshake failure |
| -19 | invalid answer JSON |
| -20 | oversize HTTP body or decoded answer |
| -21 | AI not configured: no provider or no usable credential; no network request |

`ai` flushes its wait line before calling. Every physical model line, including blank lines
and wraps, starts `[AI MODEL/UNVALIDATED] `; mock lines start `[AI MOCK] ` and local facts start `[AI LOCAL FACT] `. C0 controls,
DEL, C1 controls, invalid UTF-8, and Unicode direction/format controls are shown as escapes.
Tabs are shown as `\t`. Newlines produce a fresh labelled line. Valid Unicode is preserved,
counted conservatively as two cells per character. Width comes from `TIOCGWINSZ`, then
`COLUMNS` for a terminal, otherwise 80. Lines leave the last terminal column unused. A
terminal that cannot fit the label plus 12 cells refuses before making a request.
`[AI ERROR]` and `[AI NOTICE]` are client labels; model text cannot overwrite or forge them.

## Tests, guest integration and omitted parts

`tests/way-ask/run.sh` builds with warnings as errors, then runs the actual daemons and
client against real shim sockets and a loopback-only HTTPS server. It generates a test CA,
a signed hostname certificate and an untracked throwaway authentication value. It checks
success, deadlines, malformed/non-string/oversize JSON, host refusal, hostname verification,
missing/unsafe keys, token refusal before dispatch, chunked HTTP, maximum answers, concurrent
requests, malformed IPC, forged attachments, terminal controls, PTY wrapping, cause messages,
configuration rejection and clean process exits. Logs remain under the printed private run
directory. Services and server are stopped at the end. Sanitizer reports fail the run.
The host test also starts the route and broker 250 ms after a pending `ai` request, in
both orders. It checks the broker and route absent labels with errno, a 1.5-second
bound for a 3-second request, immediate configuration refusal, and no replay after
an accepted connection closes.

`tests/way-ask/instance.sh` stages the executables and their shared libraries as files and
uses `tools/instance/run-instance.sh`. Inside the throwaway Debian guest only, the payload
creates the service users, installs broker/answer units and `/usr/local/bin/ai`, runs a bash
client as `nobody` both directly and through a oneshot systemd unit, verifies the no-provider
mode and the original caller's kernel identity, then configures a local TLS
stand-in with a generated key and checks the guest journal and process metadata. The payload
contains both `run.sh` and `test.sh`. Its setup refuses to run outside `/way/payload`.

The current operating-mode contract is [way-ai-modes.md](way-ai-modes.md). Product builds
omit the mock object and its CLI label. `way-ai-setup set|replace|remove` reads a key
without echo from a local TTY, stages it in a 0600 file under a 0700 broker-owned directory,
validates the provider file with the broker parser, records intent and outcome with the
endpoint host in the kernel audit chain, and restarts the broker. The runtime directory is
sticky so the answer route cannot replace the broker's socket. A product image has
no preloaded provider.

`tests/way-ask/regressions.sh` runs the existing `way-lsm normal`, `way-audit notpm` and
`way-consent normal` suites with `WL_KERNEL_SRC` and `WL_KERNEL_OUT` selecting this unit's
branch/build. It copies only their drivers to private scratch and substitutes output names;
the test programs and project guest judge are unchanged. This avoids overwriting another
unit's initramfs, compiler headers or payload during concurrent sessions.

Not carried: action planning/execution, the desktop Ask Bar, local kernel LLM inference,
embeddings, v2 asynchronous jobs, quota statistics, live configuration mutation and sealed
keyring administration. They are separate integrations or require kernel mechanisms this
unit does not pretend to supply. The old 256-byte port frames, uploaded 8192-byte prompts,
nonces, response files and pushed answer chunks are replaced by one bounded shim exchange;
the Linux question limit is 3072 bytes, the long answer remains 1023 and brief view 79.
The old Ollama plaintext configuration is deliberately refused; it needs a TLS endpoint.
Provider-specific stop/token usage metadata is not inferred from answer text. No remote
paid provider was contacted, and no desktop or production confinement claim is made.

## Validation record

Validated at kernel tip `ca281681149daf18c1c6fcb689535d629ba855c1`
(now an ancestor of `main`; this unit requires no kernel changes), built with the development
and instance fragments into `local/build/kernel-way-ask`:

- `sh tests/way-ask/run.sh`: 53 checks in plain and 53 in ASan/UBSan, no warnings or
  sanitizer findings. Includes clean exits of successful provider workers.
- `sh tests/way-ask/instance.sh`: `run-instance: PASS`, 6 seconds, no failed boot units;
  bash as an ordinary user, systemd services, original requester identity and clean stop.
- `sh tests/way-ask/regressions.sh`: existing LSM 19/19, audit without TPM 16/16,
  consent 8/8, all three project guest judges report PASS.

The first instance attempt failed because the base image lacked `/etc/sysusers.d`; the
payload now creates it. An initial kernel build invocation reported a shell syntax error
after producing the image while the shared build script was being changed; the completed
rerun exits successfully. Neither failure remains open. Real provider accounts, a production
credential deployment and the desktop UI were not tested.
