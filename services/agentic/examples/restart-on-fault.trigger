# SPDX-License-Identifier: GPL-3.0-or-later
# From distrib/etc/triggers/restart-on-fault.trigger at a581659e.
name = restart-on-fault
event = service.failed
action_kind = runbook
action = restart-failed-service
payload_key = SERVICE
filter = way-w1-harmless
risk_budget = 2
max_invocations = 1
window_seconds = 60
cooldown_seconds = 60
