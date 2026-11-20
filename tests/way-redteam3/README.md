# way-redteam3: the third red-team pass

The third red-team pass over the governance core, in legs of their own: each `run-*.sh` builds
its probe, boots one guest (a small BusyBox guest through `tools/run-vm.sh`, or an instance
guest through `tools/instance/run-instance.sh` under the heavy lane), and judges what it
printed. The report, with every finding and its status, is `docs/review/redteam3.md`.

| Leg | Runner | Guest |
|---|---|---|
| `connector` | `run.sh` | redteam variant |
| `alg` | `run-alg.sh` | `local/build/kernel-way-redteam3` (redteam plus `kernel.config`: user namespaces, AF_ALG) |
| `binfmt` | `run-binfmt.sh` | `local/build/kernel-way-redteam3-binfmt` (`binfmt.config`) |
| `consent-table`, `fanotify-passed`, `peer-edges`, `many-uids` | `run-consent-table.sh`, `run-fanotify-passed.sh`, `run-peer-edges.sh`, `run-audit-many-uids.sh` | redteam variant |
| `decide`, `decide-legacy` | `run-decide.sh`, `run-decide-legacy.sh` | engine variant, a model bound |
| `userns-overlay` | `run-userns-overlay.sh` | small guest on the instance variant |
| `answer-restarts`, `audit-lag-cap`, `audit-lag-pending`, `audit-live-race`, `ext4`, `ext4-edges`, `quote-rotation` | `run-<leg>.sh` | instance (heavy lane, taken by the runner) |

## Judging: the one rule

Each runner keeps its own checks and then ends with `judge.sh <leg> <log>...`, the rule of all
five red-team batteries (`tools/redteam-verdict.py`) with this battery's tracked list
`cases.toml`. The legs print free text after their kind (`WAY-RT3-HELD`, `-OPEN`, `-KNOWN`,
`-FAILED`, `-NOTRUN`, `-NOTHELD`); the list names the case of each line by a pattern, and
requires the cases of each leg. Every required case ends in a verdict (HELD; OPEN, and KNOWN, an
open finding the review records as known; FAILED) or in NOT RUN, which fails the leg with a
line naming the case. NOT RUN is a NOTRUN line, a NOTHELD line (a fixture that did not hold:
`lag-verdict.sh` still exits 4 for it), and a required case that printed nothing. A verdict
line no pattern names fails the leg: the list is out of date. The result line:

    WAY-VERDICT way-redteam3/<leg> PASS cases=N held=N open=N failed=0 not_applicable=0 not_run=0 not_covered=0 partly_not_applicable=0 partly_not_covered=0 outer=<commit> kernel=<commit> image=-

A case named by a pattern prints one verdict line; two (a contradiction, or a line forged into
the output) fail the leg. Lines inside the guest's kernel-log dump are never verdicts, and a
line with the battery's prefix that is neither a verdict nor a known note fails the leg.

No case of this battery is not applicable and none is out of its claims. Before the rule two
legs passed with no verdict: `run-userns-overlay.sh` accepted the NOTRUN every run on this
machine printed (the ordinary user could not read the tracefs README at all, so its agent's
refusal said nothing), and `run-decide-legacy.sh` accepted the rt battery's `decide/queue`
NOTRUN on audit backpressure. The first now has a working positive control (root opens
tracefs's root directory to others and gives tracefs the user's group, `mode=0755,gid=1703`,
so the user reads the README, mode 0440, through its own overlay before its agent tries); the second retries the call for ten seconds
(`tests/way-redteam/guest/rt_decide.c`). Both now judge, or fail.

The `userns-overlay` leg also runs the rt battery's `lsm/agent-userns` (`rt lsm-userns`: an
agent in a user namespace of its own is refused a signal and a perf event on another
principal's task), which no variant of `tests/way-redteam` can run: they build no user
namespaces, the instance variant does. The leg's list requires its verdict.

`sh tests/way-redteam3/judge-test.sh` puts every leg through the rule on the host (a run that
did its work passes; each case left out, a NOTRUN, a NOTHELD and an unnamed verdict fail);
`sh tests/way-redteam3/lag-fixture-test.sh` tests the lag fixtures and `lag-verdict.sh`.
