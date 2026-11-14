# Decision guest tests

Build the kernel with `kernel/configs/way-decide.config`, then run
`sh tests/way-decide/run.sh`. See `docs/interfaces/way-decide.md` for the full
build environment and interface. Everything privileged runs in the project
QEMU guest. The static program is never executed on the host.

The 17 scenarios test default shadow policy, all four real scorer models,
approved advice, an unsafe winner, explicit abstention, expired and in-flight
deadlines, immutable model bindings, bad binding preservation, unbinding,
malformed requests, current rights on inherited descriptors, restricted agents,
the exported kernel API, signal cancellation, queue deadlines and audit
backpressure. Each successful decision is matched to its real audit record and
the whole visible chain is independently verified. `decide_probe.c` is compiled
as a separate test-only module, never into the normal kernel or product module.

`sh tests/way-decide/regressions.sh` runs the existing LSM normal, audit notpm and
consent normal suites with private copies of their path-only harnesses. Original
test sources and guest payloads are used unchanged. Headers, payloads and guest
images have this unit's names so concurrent sessions are not overwritten.

All artifacts and logs remain under `local/tmp/way-decide/`, except the kernel
build, named initramfs images and the VM script's uniquely named serial logs.
