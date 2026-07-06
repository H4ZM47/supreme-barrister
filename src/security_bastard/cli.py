"""CLI — the manual dev/test ingestion path and the operator console.

This is one implementation of the Ingestion Contract (ADR 0016); the future
automated production pipeline is another. `tick --now` drives the clock
deterministically so a 60-day deadline is testable in seconds.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .engine import Engine
from .errors import SecurityBastardError
from .models import parse_ts


def _print(data):
    print(json.dumps(data, indent=2, sort_keys=True))


def _load_json(path: str) -> dict:
    if path == "-":
        return json.load(sys.stdin)
    with open(path) as fh:
        return json.load(fh)


def _now(args):
    return parse_ts(args.now) if getattr(args, "now", None) else None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sb", description="Security Bastard — findings enforcement agent"
    )
    parser.add_argument("--home", default=".", help="project home (holds config/, finding-types/, var/)")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("ingest", help="submit a finding or resolution signal (Ingestion Contract v1)")
    p.add_argument("file", help="JSON envelope file, or - for stdin")
    p.add_argument("--now", help="simulated clock (RFC 3339), for dev/test")

    p = sub.add_parser("list", help="list findings")
    p.add_argument("--state")
    p.add_argument("--type", dest="finding_type")
    p.add_argument("--resource", dest="resource_id")

    p = sub.add_parser("show", help="show one finding")
    p.add_argument("finding_id")

    p = sub.add_parser("resource", help="combined view of a resource's findings (ADR 0009)")
    p.add_argument("resource_id")

    p = sub.add_parser("snooze", help="self-service snooze (low/medium only)")
    p.add_argument("finding_id")
    p.add_argument("--by", required=True)
    p.add_argument("--days", type=int, required=True)
    p.add_argument("--now")

    p = sub.add_parser("extend", help="approver-gated extension (high/critical)")
    p.add_argument("finding_id")
    p.add_argument("--approver", required=True)
    p.add_argument("--days", type=int, required=True)
    p.add_argument("--reason", required=True)
    p.add_argument("--now")

    p = sub.add_parser("dispute", help="dispute a finding (clock keeps running)")
    p.add_argument("finding_id")
    p.add_argument("--by", required=True)
    p.add_argument("--reason", required=True)
    p.add_argument("--now")

    p = sub.add_parser("dispute-resolve", help="security ruling on a dispute")
    p.add_argument("finding_id")
    p.add_argument("--by", required=True)
    p.add_argument("--outcome", choices=["upheld", "dismissed"], required=True)
    p.add_argument("--now")

    p = sub.add_parser("assign-owner", help="assign an owner (unblocks blocked_unowned)")
    p.add_argument("finding_id")
    p.add_argument("--owner", required=True)
    p.add_argument("--by", required=True)
    p.add_argument("--now")

    p = sub.add_parser("reopen", help="return a blocked/failed finding to the clock")
    p.add_argument("finding_id")
    p.add_argument("--by", required=True)
    p.add_argument("--now")

    p = sub.add_parser("close", help="close a finding as manually remediated")
    p.add_argument("finding_id")
    p.add_argument("--by", required=True)
    p.add_argument("--note", required=True)
    p.add_argument("--now")

    p = sub.add_parser("tick", help="advance the clock: reminders, deadline enforcement")
    p.add_argument("--now", help="simulated clock (RFC 3339)")

    p = sub.add_parser("kill-switch", help="manual org-wide halt (ADR 0008)")
    p.add_argument("action", choices=["on", "off"])
    p.add_argument("--by", required=True)
    p.add_argument("--reason", required=True)

    p = sub.add_parser("breaker-reset", help="reset a tripped circuit breaker")
    p.add_argument("--by", required=True)

    sub.add_parser("audit-verify", help="verify the audit log hash chain (ADR 0015)")
    sub.add_parser("status", help="counts by state, breaker window, flags")
    sub.add_parser("types", help="list registered finding types")

    p = sub.add_parser("serve", help="run the HTTP API (requires fastapi+uvicorn)")
    p.add_argument("--port", type=int, default=8400)

    args = parser.parse_args(argv)
    engine = Engine(Path(args.home))

    try:
        if args.command == "ingest":
            _print(engine.ingest(_load_json(args.file), now=_now(args)))
        elif args.command == "list":
            findings = engine.list_findings(
                state=args.state, finding_type=args.finding_type,
                resource_id=args.resource_id)
            _print([
                {k: f[k] for k in ("id", "state", "severity", "finding_type", "deadline")}
                | {"resource": f["resource"]["id"]}
                for f in findings
            ])
        elif args.command == "show":
            _print(engine.get_finding(args.finding_id))
        elif args.command == "resource":
            _print(engine.resource_view(args.resource_id))
        elif args.command == "snooze":
            _print(engine.snooze(args.finding_id, args.by, args.days, now=_now(args)))
        elif args.command == "extend":
            _print(engine.extend(args.finding_id, args.approver, args.days,
                                 args.reason, now=_now(args)))
        elif args.command == "dispute":
            _print(engine.dispute(args.finding_id, args.by, args.reason, now=_now(args)))
        elif args.command == "dispute-resolve":
            _print(engine.resolve_dispute(args.finding_id, args.by, args.outcome,
                                          now=_now(args)))
        elif args.command == "assign-owner":
            _print(engine.assign_owner(args.finding_id, args.owner, args.by,
                                       now=_now(args)))
        elif args.command == "reopen":
            _print(engine.reopen(args.finding_id, args.by, now=_now(args)))
        elif args.command == "close":
            _print(engine.close_manual(args.finding_id, args.by, args.note,
                                       now=_now(args)))
        elif args.command == "tick":
            _print(engine.tick(now=_now(args)))
        elif args.command == "kill-switch":
            _print(engine.set_kill_switch(args.action == "on", args.by, args.reason))
        elif args.command == "breaker-reset":
            _print(engine.reset_breaker(args.by))
        elif args.command == "audit-verify":
            result = engine.verify_audit()
            _print(result)
            return 0 if result["ok"] else 2
        elif args.command == "status":
            _print(engine.status())
        elif args.command == "types":
            _print([ft.to_dict() for ft in engine.registry.all()])
        elif args.command == "serve":
            import uvicorn
            from .api import build_app
            uvicorn.run(build_app(engine), host="127.0.0.1", port=args.port)
    except SecurityBastardError as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
