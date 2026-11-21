# Source bundle host checks

Run `python3 -B tests/way-sources/selftest.py`. The fixtures cover the pinned index chain, installed package mapping, complete source files, notice closure, project and kernel inputs, serial verified fetches, and deterministic shard metadata. The suite uses temporary data under `local/` and makes no network request.

`tools/fetch-debian-sources.py --plan-only` authenticates the three source indexes and reports the closure's size before package files are requested. A full fetch writes verified source files to `local/downloads/debian-sources/`. `tools/bundle-sources.py` reads that cache offline and accepts a separately prepared project export, the pinned upstream kernel tarball, and a notices archive. `tools/check-sources.py --source-only` checks a rehearsal bundle while image notices and binary index integration are pending.

The project and notices tar assets use the installed `zstd` program with one thread. Its input tar is limited to 128 MiB; compression and verification cap its output at 128 MiB with a child process file-size limit. The Debian and kernel assets are plain tar files containing already compressed source files.
