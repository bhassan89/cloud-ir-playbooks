# Runbook: compromised IAM role

Use when temporary credentials for a role are being used from somewhere unexpected:
GuardDuty `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS`, role sessions
calling from an unknown IP or ASN, an SSRF against IMDSv1, a leaked CI token that can assume a
deploy role, or a compromised Lambda or container.

Goal: invalidate every session issued so far, then close the path that let someone get one.

```
export CLOUDIR_INCIDENT=IR-2026-057
export CLOUDIR_LOG=$HOME/ir/IR-2026-057/actions.jsonl
```

## Decision tree

```
How did the attacker get the role's credentials?
├─ from an EC2 instance (IMDS)     -> run compromised-ec2.md first and isolate the
│                                     instance, otherwise it just fetches new ones
├─ from a container / Lambda       -> stop or roll the workload first
├─ by assuming it (trust policy)   -> find the principal that assumed it; contain
│                                     that principal too, then tighten the trust policy
└─ unknown                         -> revoke now, investigate after
Is it a service-linked role (path /aws-service-role/)?
└─ yes -> cloudir refuses; contain the service that uses it instead
```

## Steps

1. **Contain the source** using the tree above. Revoking sessions without that only helps for
   the minutes until new credentials are issued.

2. **Dry run.** Records the role's trust policy, inline policies, instance profiles and last use.

   ```
   cloudir revoke-role-sessions deploy-prod --cloudtrail-days 7
   ```

3. **Revoke.**

   ```
   cloudir revoke-role-sessions deploy-prod --cloudtrail-days 7 --execute
   ```

   Adds `cloudir-revoke-sessions-<incident>`, denying everything for tokens issued before now.
   This is what the console's "Revoke active sessions" button does. Legitimate users of the
   role get an access denied once, then pick up a new session (SDKs do this on their own for
   instance profiles and most container credential providers).

4. **If the attacker can still assume the role**, the policy alone does not help. Tighten the
   trust policy, or after the fix move the cutoff forward:

   ```
   cloudir revoke-role-sessions deploy-prod --refresh --execute
   ```

   `--refresh` rewrites the cutoff to the current time and logs the previous document.

5. **Scope the activity.** Find the `AssumeRole` events for the role and then every call made
   with the resulting session names:

   ```sql
   SELECT eventtime, eventname, sourceipaddress, useridentity.arn, requestparameters
   FROM cloudtrail_logs
   WHERE useridentity.sessioncontext.sessionissuer.arn = 'arn:aws:iam::111122223333:role/deploy-prod'
     AND eventtime > '2026-11-01'
   ORDER BY eventtime;
   ```

## Evidence checklist

- [ ] action log record `iam:GetRole` (trust policy and inline policies before the change)
- [ ] the inline policy document as applied (`iam:PutRolePolicy` record, `after.document`)
- [ ] source of the credentials (instance id, function ARN, CI job) and its own evidence
- [ ] CloudTrail activity for the role's sessions
- [ ] `cloudir log verify` output

## Recovery

Once every source is fixed and the trust policy is right, remove the inline policy. Leave it for
at least the role's `MaxSessionDuration` (recorded in the log) after the last suspicious use;
sessions older than the cutoff cannot outlive that anyway.

```
aws iam delete-role-policy --role-name deploy-prod --policy-name cloudir-revoke-sessions-IR-2026-057
```
