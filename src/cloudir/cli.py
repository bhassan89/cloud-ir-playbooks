"""cloudir command line."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, TextIO

from botocore.exceptions import BotoCoreError, ClientError

from . import __version__
from .actionlog import ActionLog
from .context import Context
from .ec2 import (
    DEFAULT_QUARANTINE_NAME,
    CloudIRError,
    capture_metadata,
    isolate_instance,
    snapshot_volumes,
)
from .iam import revoke_iam_key, revoke_role_sessions
from .restore import restore_instance

EXIT_OK, EXIT_ERROR, EXIT_USAGE, EXIT_LOG_BROKEN = 0, 1, 2, 3

SessionFactory = Callable[[str | None, str | None], Any]


def default_session(profile: str | None, region: str | None) -> Any:
    import boto3

    return boto3.Session(profile_name=profile, region_name=region)


def _common(p: argparse.ArgumentParser, mutating: bool = True) -> None:
    p.add_argument(
        "--incident",
        default=os.environ.get("CLOUDIR_INCIDENT"),
        help="incident id recorded on every log entry and tag (env CLOUDIR_INCIDENT)",
    )
    p.add_argument(
        "--log",
        default=os.environ.get("CLOUDIR_LOG", "cloudir-actions.jsonl"),
        help="append-only action log (env CLOUDIR_LOG, default ./cloudir-actions.jsonl)",
    )
    p.add_argument("--profile", help="AWS profile")
    p.add_argument("--region", help="AWS region")
    p.add_argument(
        "--expect-account",
        help="refuse to run unless the credentials belong to this account id",
    )
    if mutating:
        p.add_argument(
            "--execute",
            action="store_true",
            help="make the changes; without it nothing is changed",
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cloudir",
        description="AWS incident response containment. Dry run unless --execute is given.",
    )
    parser.add_argument("--version", action="version", version=f"cloudir {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("isolate-instance", help="swap an instance onto an empty security group")
    p.add_argument("instance_id")
    p.add_argument("--quarantine-sg-name", default=DEFAULT_QUARANTINE_NAME)
    p.add_argument("--detach-asg", action="store_true", help="detach from its auto scaling group")
    p.add_argument(
        "--deregister-targets", action="store_true", help="remove from ELBv2 target groups"
    )
    _common(p)

    p = sub.add_parser("snapshot-volumes", help="snapshot every attached EBS volume")
    p.add_argument("instance_id")
    p.add_argument("--kms-key-id", help="also copy each snapshot, encrypted with this key")
    p.add_argument("--copy-region", help="region for the encrypted copy (default: same)")
    p.add_argument("--wait", action="store_true", help="wait for snapshots to complete")
    _common(p)

    p = sub.add_parser(
        "capture-metadata", help="save instance state, console output, IMDS settings"
    )
    p.add_argument("instance_id")
    p.add_argument("--out", help="directory (default evidence/<incident>/<instance>)")
    _common(p, mutating=False)

    p = sub.add_parser("revoke-iam-key", help="deactivate a key and revoke its sessions")
    p.add_argument("access_key_id")
    p.add_argument("--user", help="owning user, if it cannot be looked up")
    p.add_argument("--refresh", action="store_true", help="move an existing cutoff to now")
    p.add_argument(
        "--cloudtrail-days",
        type=int,
        default=0,
        metavar="N",
        help="summarise CloudTrail events for the key over the last N days",
    )
    _common(p)

    p = sub.add_parser("revoke-role-sessions", help="deny sessions of a role issued before now")
    p.add_argument("role_name")
    p.add_argument("--refresh", action="store_true", help="move an existing cutoff to now")
    p.add_argument("--cloudtrail-days", type=int, default=0, metavar="N")
    _common(p)

    p = sub.add_parser("restore", help="undo isolate-instance using the action log")
    p.add_argument("instance_id")
    p.add_argument("--keep-termination-protection", action="store_true")
    p.add_argument("--reattach-asg", action="store_true")
    p.add_argument(
        "--force", action="store_true", help="restore groups even if they changed after isolation"
    )
    _common(p)

    p = sub.add_parser("log", help="inspect the action log")
    lsub = p.add_subparsers(dest="log_cmd", required=True)
    for name, text in (("verify", "check the hash chain"), ("show", "print records")):
        lp = lsub.add_parser(name, help=text)
        lp.add_argument("--log", default=os.environ.get("CLOUDIR_LOG", "cloudir-actions.jsonl"))
        if name == "show":
            lp.add_argument("--incident")
    return parser


def _log_cmd(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    log = ActionLog(args.log)
    if args.log_cmd == "verify":
        res = log.verify()
        if res.ok:
            print(f"ok: {res.records} record(s), chain intact", file=out)
            return EXIT_OK
        print(f"broken at line {res.line}: {res.error} ({res.records} good record(s))", file=err)
        return EXIT_LOG_BROKEN
    for rec in log.records():
        if args.incident and rec.get("incident") != args.incident:
            continue
        print(
            f"{rec['seq']:5d} {rec.get('ts', '')} {rec.get('mode', ''):8s} "
            f"{rec.get('status', ''):9s} {rec.get('action', '')} {rec.get('target', '')}",
            file=out,
        )
    return EXIT_OK


def main(
    argv: Sequence[str] | None = None,
    session_factory: SessionFactory = default_session,
    out: TextIO | None = None,
    err: TextIO | None = None,
    clock: Callable[[], Any] | None = None,
) -> int:
    out = out or sys.stdout
    err = err or sys.stderr
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.cmd == "log":
        return _log_cmd(args, out, err)

    if not args.incident:
        print("cloudir: --incident (or CLOUDIR_INCIDENT) is required", file=err)
        return EXIT_USAGE

    log = ActionLog(args.log)
    check = log.verify()
    if not check.ok:
        print(
            f"cloudir: action log {args.log} is broken at line {check.line}: {check.error}; "
            "refusing to append",
            file=err,
        )
        return EXIT_LOG_BROKEN

    session = session_factory(args.profile, args.region)
    ctx = Context(
        session=session,
        log=log,
        incident=args.incident,
        command=args.cmd,
        execute=getattr(args, "execute", False),
        out=out,
    )
    if clock:
        ctx.clock = clock

    try:
        ident = ctx.client("sts").get_caller_identity()
        ctx.observe(
            "sts:GetCallerIdentity",
            ident["Account"],
            {"arn": ident["Arn"], "account": ident["Account"], "region": session.region_name},
            detail=f"cloudir {__version__} {args.cmd}",
        )
        if args.expect_account and ident["Account"] != args.expect_account:
            print(
                f"cloudir: credentials are for account {ident['Account']}, "
                f"expected {args.expect_account}",
                file=err,
            )
            return EXIT_ERROR
        ctx.say(f"[{ctx.mode}] {args.cmd} as {ident['Arn']} in {session.region_name}")

        if args.cmd == "isolate-instance":
            isolate_instance(
                ctx,
                args.instance_id,
                quarantine_name=args.quarantine_sg_name,
                detach_asg=args.detach_asg,
                deregister_targets=args.deregister_targets,
            )
        elif args.cmd == "snapshot-volumes":
            snapshot_volumes(
                ctx,
                args.instance_id,
                kms_key_id=args.kms_key_id,
                copy_region=args.copy_region,
                wait=args.wait,
            )
        elif args.cmd == "capture-metadata":
            dest = args.out or str(Path("evidence") / args.incident / args.instance_id)
            capture_metadata(ctx, args.instance_id, dest)
            return EXIT_OK
        elif args.cmd == "revoke-iam-key":
            revoke_iam_key(
                ctx,
                args.access_key_id,
                user=args.user,
                refresh=args.refresh,
                cloudtrail_days=args.cloudtrail_days,
            )
        elif args.cmd == "revoke-role-sessions":
            revoke_role_sessions(
                ctx, args.role_name, refresh=args.refresh, cloudtrail_days=args.cloudtrail_days
            )
        elif args.cmd == "restore":
            restore_instance(
                ctx,
                args.instance_id,
                keep_termination_protection=args.keep_termination_protection,
                reattach_asg=args.reattach_asg,
                force=args.force,
            )
    except CloudIRError as exc:
        print(f"cloudir: {exc}", file=err)
        return EXIT_ERROR
    except (ClientError, BotoCoreError) as exc:
        print(f"cloudir: aws error: {exc}", file=err)
        print(f"cloudir: {ctx.done} change(s) were made before the error; see {args.log}", file=err)
        return EXIT_ERROR

    ctx.say(ctx.summary())
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
