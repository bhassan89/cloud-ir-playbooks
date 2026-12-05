"""IAM containment: deactivate access keys, revoke sessions issued before now."""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timedelta
from typing import Any

from botocore.exceptions import ClientError

from .context import Context
from .ec2 import CloudIRError


def policy_name(incident: str) -> str:
    safe = "".join(c if c.isalnum() or c in "+=,.@_-" else "-" for c in incident)
    return f"cloudir-revoke-sessions-{safe}"[:128]


def deny_before_policy(cutoff: datetime) -> dict[str, Any]:
    """Deny everything for sessions whose token was issued before cutoff.

    Same shape as the console's "Revoke active sessions" (AWSRevokeOlderSessions).
    Requests signed with a long-term access key carry no aws:TokenIssueTime, so
    the condition does not match them; deactivate the key for that.
    """
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "CloudirRevokeOlderSessions",
                "Effect": "Deny",
                "Action": "*",
                "Resource": "*",
                "Condition": {
                    "DateLessThan": {"aws:TokenIssueTime": cutoff.strftime("%Y-%m-%dT%H:%M:%SZ")}
                },
            }
        ],
    }


def _ts(value: Any) -> str | None:
    if value is None:
        return None
    return value.isoformat() if isinstance(value, datetime) else str(value)


def _cloudtrail_hints(ctx: Context, key: str, value: str, days: int) -> None:
    ct = ctx.client("cloudtrail")
    start = ctx.now() - timedelta(days=days)
    events: list[dict[str, Any]] = []
    try:
        pages = ct.get_paginator("lookup_events").paginate(
            LookupAttributes=[{"AttributeKey": key, "AttributeValue": value}],
            StartTime=start,
            PaginationConfig={"MaxItems": 500},
        )
        for page in pages:
            events.extend(page.get("Events", []))
    except ClientError as exc:
        ctx.say(f"  warning  cloudtrail lookup failed: {exc}")
        return
    calls: Counter[str] = Counter()
    ips: Counter[str] = Counter()
    for ev in events:
        try:
            detail = json.loads(ev.get("CloudTrailEvent") or "{}")
        except json.JSONDecodeError:
            detail = {}
        source = detail.get("eventSource", ev.get("EventSource", "?")).split(".")[0]
        calls[f"{source}:{ev.get('EventName', '?')}"] += 1
        if detail.get("sourceIPAddress"):
            ips[detail["sourceIPAddress"]] += 1
    ctx.observe(
        "cloudtrail:LookupEvents",
        value,
        {"days": days, "events": len(events), "calls": dict(calls), "source_ips": dict(ips)},
        detail="management events only, last 90 days at most",
    )
    ctx.say(f"  hint     {len(events)} management event(s) for {value} in the last {days} day(s)")
    for name, n in calls.most_common(10):
        ctx.say(f"             {n:4d}  {name}")
    for ip, n in ips.most_common(5):
        ctx.say(f"             {n:4d}  from {ip}")


def _put_deny(ctx: Context, kind: str, name: str, existing: list[str], refresh: bool) -> None:
    iam = ctx.client("iam")
    pname = policy_name(ctx.incident)
    cutoff = ctx.now()
    doc = deny_before_policy(cutoff)
    if pname in existing and not refresh:
        ctx.skip(
            f"iam:Put{kind}Policy",
            name,
            f"{pname} already attached; --refresh moves the cutoff to now",
        )
        return
    before: dict[str, Any] = {kind.lower(): name, "inline_policies": existing}
    if pname in existing:
        getter = iam.get_user_policy if kind == "User" else iam.get_role_policy
        old = getter(**{f"{kind}Name": name, "PolicyName": pname})["PolicyDocument"]
        before["previous_document"] = json.loads(old) if isinstance(old, str) else old
    put = iam.put_user_policy if kind == "User" else iam.put_role_policy
    ctx.change(
        f"iam:Put{kind}Policy",
        name,
        before=before,
        after={"policy": pname, "document": doc},
        fn=lambda: put(
            **{f"{kind}Name": name},
            PolicyName=pname,
            PolicyDocument=json.dumps(doc),
        ),
        detail=f"{pname}: deny all for tokens issued before {cutoff.isoformat()}",
    )


def revoke_iam_key(
    ctx: Context,
    access_key_id: str,
    user: str | None = None,
    refresh: bool = False,
    cloudtrail_days: int = 0,
) -> None:
    iam = ctx.client("iam")
    last = iam.get_access_key_last_used(AccessKeyId=access_key_id)
    owner = last.get("UserName")
    if user and owner and user != owner:
        raise CloudIRError(f"{access_key_id} belongs to {owner}, not {user}")
    user = user or owner
    if not user:
        raise CloudIRError(f"could not find the user for {access_key_id}; pass --user")

    keys = iam.list_access_keys(UserName=user).get("AccessKeyMetadata", [])
    this = next((k for k in keys if k["AccessKeyId"] == access_key_id), None)
    if this is None:
        raise CloudIRError(f"{access_key_id} is not a key of {user}")
    used = last.get("AccessKeyLastUsed", {})
    policies = iam.list_user_policies(UserName=user).get("PolicyNames", [])
    state = {
        "user": user,
        "key": access_key_id,
        "status": this["Status"],
        "created": _ts(this.get("CreateDate")),
        "last_used": {
            "date": _ts(used.get("LastUsedDate")),
            "service": used.get("ServiceName"),
            "region": used.get("Region"),
        },
        "other_keys": [
            {"key": k["AccessKeyId"], "status": k["Status"]}
            for k in keys
            if k["AccessKeyId"] != access_key_id
        ],
        "inline_policies": policies,
    }
    ctx.observe("iam:GetAccessKeyLastUsed", access_key_id, state, detail="key state before revoke")
    ctx.say(f"{access_key_id} ({this['Status']}) belongs to {user}")

    if this["Status"] == "Inactive":
        ctx.skip(
            "iam:UpdateAccessKey",
            access_key_id,
            "already inactive",
            before={"user": user, "status": "Inactive"},
        )
    else:
        ctx.change(
            "iam:UpdateAccessKey",
            access_key_id,
            before={"user": user, "status": this["Status"]},
            after={"status": "Inactive"},
            fn=lambda: iam.update_access_key(
                UserName=user, AccessKeyId=access_key_id, Status="Inactive"
            ),
            detail="deactivate (not deleted, so it can be matched in logs)",
        )

    # session tokens minted from the key (GetSessionToken, GetFederationToken)
    # outlive deactivation; deny them by issue time
    _put_deny(ctx, "User", user, policies, refresh)

    if used.get("LastUsedDate"):
        ctx.say(
            f"  hint     last used {_ts(used['LastUsedDate'])} on {used.get('ServiceName')} "
            f"in {used.get('Region')}"
        )
    else:
        ctx.say("  hint     no recorded use of this key")
    for other in state["other_keys"]:
        if other["status"] == "Active":
            ctx.say(
                f"  hint     {user} has another active key {other['key']}; check whether "
                "the attacker created it"
            )
    try:
        iam.get_login_profile(UserName=user)
        ctx.say(f"  hint     {user} has a console password; reset it if the user is compromised")
    except ClientError:
        pass
    if cloudtrail_days:
        _cloudtrail_hints(ctx, "AccessKeyId", access_key_id, cloudtrail_days)


def revoke_role_sessions(
    ctx: Context, role_name: str, refresh: bool = False, cloudtrail_days: int = 0
) -> None:
    iam = ctx.client("iam")
    try:
        role = iam.get_role(RoleName=role_name)["Role"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            raise CloudIRError(f"role {role_name} not found") from exc
        raise
    if role.get("Path", "").startswith("/aws-service-role/"):
        raise CloudIRError(f"{role_name} is a service-linked role; inline policies are not allowed")
    policies = iam.list_role_policies(RoleName=role_name).get("PolicyNames", [])
    profiles = [
        p["InstanceProfileName"]
        for p in iam.list_instance_profiles_for_role(RoleName=role_name).get("InstanceProfiles", [])
    ]
    last = role.get("RoleLastUsed", {})
    ctx.observe(
        "iam:GetRole",
        role_name,
        {
            "arn": role["Arn"],
            "last_used": {"date": _ts(last.get("LastUsedDate")), "region": last.get("Region")},
            "max_session_duration": role.get("MaxSessionDuration"),
            "inline_policies": policies,
            "instance_profiles": profiles,
            "trust_policy": role.get("AssumeRolePolicyDocument"),
        },
        detail="role state before revoke",
    )
    ctx.say(f"{role['Arn']}")
    _put_deny(ctx, "Role", role_name, policies, refresh)

    if last.get("LastUsedDate"):
        ctx.say(f"  hint     last used {_ts(last['LastUsedDate'])} in {last.get('Region')}")
    if profiles:
        ctx.say(
            f"  hint     used by instance profile(s) {', '.join(profiles)}: instances get fresh "
            "credentials that pass this policy, so isolate any compromised instance first"
        )
    ctx.say(
        "  hint     whoever can still assume the role gets new sessions; review the trust "
        "policy in the log record"
    )
    if cloudtrail_days:
        _cloudtrail_hints(ctx, "ResourceName", role["Arn"], cloudtrail_days)
