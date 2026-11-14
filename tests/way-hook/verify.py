# SPDX-License-Identifier: GPL-3.0-or-later
"""Judge the guest's OOM actions and trace against the host integer scorer."""
import re
import sys


def fail(message):
    raise SystemExit(f"way-hook verify: FAIL: {message}")


def numbers(value):
    return [int(item, 0) for item in re.findall(r"0x[0-9a-fA-F]+|-?\d+", value)]


log = open(sys.argv[1], encoding="utf-8", errors="replace").read()
actions = re.findall(r"WAY-HOOK-ACTION phase=([\w-]+) pid=(\d+)", log)
expected = ["engine-absent", "unbound", "bound-1", "bound-2", "bound-3", "bound-agree",
            "unbind-mid-run", "unbound-again", "audit-full"]
if [phase for phase, _ in actions] != expected:
    fail(f"actions {actions}")

pattern = re.compile(
    r"WAY-HOOK-TRACE .*way_hook_oom: count=(\d+) rule=(\d+) "
    r"model=(\d+) choice=(\d+) reason=(\d+) audit=(\d+) error=(-?\d+) "
    r"pids=(\{[^}]*\}) state=(\{[^}]*\})"
)
events = pattern.findall(log)
if len(events) != 8:
    fail(f"expected eight shadow calls, got {len(events)}")

for (phase, action), values in zip(actions[1:], events):
    count, rule, model, choice, reason, audit, error = map(int, values[:7])
    pids = numbers(values[7])
    state = numbers(values[8])
    if not (1 <= count <= 32 and len(pids) == count and len(state) == count * 4):
        fail(f"{phase}: incomplete snapshot")
    if not (0 <= rule < count and choice == rule and pids[rule] == int(action)):
        fail(f"{phase}: kernel action does not equal the rule")
    if phase in ("unbound", "unbound-again"):
        if (model, reason, error) != (0xffffffff, 1, 0) or not audit:
            fail(f"{phase}: absent-model fallback {model, reason, error, audit}")
    elif phase.startswith("bound-"):
        scores = [1272 * state[i * 4 + 1] + 24 * state[i * 4 + 2]
                  + 4 * state[i * 4 + 3] for i in range(count)]
        best = max(scores)
        winners = [i for i, score in enumerate(scores) if score == best]
        reference = winners[0] if len(winners) == 1 else 0xffffffff
        if (reference != 0 or rule != (0 if phase == "bound-agree" else 1)
                or model != reference or reason != 7 or error or not audit):
            fail(f"{phase}: model {model}, reference {reference}, reason {reason}, error {error}")
        print(f"way-hook host reference: model={model} rule={rule} action={choice}")
    elif phase == "unbind-mid-run":
        if model != 0xffffffff or reason not in (2, 5) or error or not audit:
            fail(f"{phase}: retained-binding fallback {model, reason, error, audit}")
    else:
        if (model, reason, audit, error) != (0xffffffff, 9, 0, -11):
            fail(f"{phase}: audit-failure fallback {model, reason, audit, error}")

if ("WAY-HOOK guest PASS" not in log or
        "WAY-HOOK-AUDIT decisions=7 unbind-mid-run=1" not in log):
    fail("guest did not verify audit records")
burst = re.search(r"WAY-HOOK-BURST ops=8 elapsed_us=(\d+)", log)
if not burst:
    fail("eight OOM burst operations were not completed")
if int(burst[1]) >= 250000:
    fail(f"burst exceeded the sampling window: {burst[1]} us")
burst_lines = re.findall(r"^WAY-HOOK-BURST-TRACE .*way_hook_oom:.*$", log, re.M)
times = []
for line in burst_lines:
    stamp = re.search(r"(\d+\.\d+): way_hook_oom:", line)
    if not stamp:
        fail(f"burst trace has no timestamp: {line}")
    times.append(float(stamp[1]))
if len(times) != 1:
    fail(f"burst shadow call count {len(times)}")
print("way-hook verify: PASS (eight shadow actions, seven exact audit records, "
      "model agreement and disagreement, 250 ms burst limit, fallbacks)")
