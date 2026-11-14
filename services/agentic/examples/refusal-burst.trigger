# SPDX-License-Identifier: GPL-3.0-or-later
name = refusal-burst
event = audit.refusal-burst
action = record-pressure
risk_budget = 0
max_invocations = 1
window_seconds = 60
cooldown_seconds = 60
