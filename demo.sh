#!/usr/bin/env bash
# End-to-end walkthrough of the Security Bastard MVP using the sample data.
# Run from the repo root after: .venv/bin/pip install -e .
set -euo pipefail
SB="${SB:-.venv/bin/sb}"

step() { printf '\n\033[1m== %s ==\033[0m\n' "$*"; }

step "Fresh start"
rm -rf var

step "Ingest: real SonarQube finding (normalizes CRITICAL -> high, 30d deadline)"
$SB ingest samples/finding-sonarqube-subtitles.json --now 2026-07-01T20:00:00Z

step "Ingest: EOL Lambda runtime (override -> medium, 60d deadline)"
$SB ingest samples/finding-eol-lambda.json --now 2026-07-01T20:05:00Z

step "Ingest: reachable critical dependency (deletion primitive, 14d deadline)"
$SB ingest samples/finding-sca-dependency.json --now 2026-07-01T20:10:00Z

step "The Warnings: tickets were written, chat notified"
ls var/tickets/
echo "---"
cat var/chat.log

step "Remediation PRs opened AT INGEST (code-fix PRs + the Lambda's deploy-config PR, ADR 0017)"
ls var/prs/ 2>/dev/null || echo "(no PRs)"

step "Snooze fails on a critical finding (ADR 0004: Extension required)"
SCA_ID=$($SB list --type sca.reachable-critical-dependency | .venv/bin/python -c 'import json,sys; print(json.load(sys.stdin)[0]["id"])')
$SB snooze "$SCA_ID" --by team-platform --days 7 || true

step "Extension works with a security-team approver"
$SB extend "$SCA_ID" --approver security-team --days 10 --reason "vendor patch scheduled" --now 2026-07-02T00:00:00Z

step "Resolution signal closes the SonarQube finding before its deadline"
$SB ingest samples/resolution-sonarqube-subtitles.json --now 2026-07-05T09:00:00Z

step "Tick far past every deadline: shadow mode logs 'would have fired', touches nothing"
$SB tick --now 2026-10-01T00:00:00Z

step "Audit chain verifies (ADR 0015)"
$SB audit-verify

step "Final state"
$SB status
