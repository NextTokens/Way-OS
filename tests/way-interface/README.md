# tests/way-interface: the interface headers are enough

A client that is not part of waylinux (`client/`, Apache-2.0) is built from the four Apache-2.0
interface headers of the services (`docs/LICENSING.md`, decision 12 of `docs/DECISIONS.md`) and
system headers alone, linked with none of the project's objects, and served by the services.

- `run.sh` (host): the build checks, the broker as shipped, the host stand-ins of the consent
  plane and the gate. Ordinary user, private sockets under `local/tmp/way-interface/`.
- `guest.sh` (one instance run, heavy lane): the gate as shipped (`services/kernel.mk`), the client
  built as shipped served and the client built on the old wire refused.

## What `run.sh` needs

- A C compiler (`cc`), `make`, binutils (`nm`) and coreutils (`realpath`, `comm`, `sort`).
- The unpacked tool root, `local/toolroot-debian` (made by `sh tools/fetch-toolroot.sh`, which unpacks
  distribution packages and installs nothing). The broker it builds (`services/broker/Makefile`
  as the image's `image/guest-build.sh` runs it in the builder guest, `TEST_MOCK=0`, and its test build with the mock
  provider, `TEST_MOCK=1`) compiles against `<curl/curl.h>` from
  `local/toolroot-debian/usr/include/<triple>/` and links `-lcurl` from `local/toolroot-debian/usr/lib/<triple>/`
  (package `libcurl4-openssl-dev`). At run time the broker loads the host's own `libcurl.so.4`.
- No network, no root, no kernel of this project: the stand-in plane and gate are built by
  `services/Makefile` without `BACKEND=kernel`.

**CI does not run it yet.** `.github/workflows/host.yml` (dormant until decision 23) fetches the
tool root in its container jobs but has no step for this suite, so it (like the broker's own `tests/way-ask/run.sh`) runs only where `local/toolroot-debian`
exists. `guest.sh` needs KVM and this project's instance kernel and disk
(`docs/interfaces/way-instance.md`), and is not a CI job either.
