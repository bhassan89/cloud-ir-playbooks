# Runbook: leaked IAM access key

Use when an access key (`AKIA...`) shows up somewhere it should not: a public repository, a
paste site, a log line, an AWS Health "exposed credentials" notice, or GuardDuty
`UnauthorizedAccess:IAMUser/*` / `InstanceCredentialExfiltration` findings for a user.

Goal: make the key useless, revoke anything minted from it, and find out what it was used for.
Assume it was used. Bots scan public GitHub for keys within minutes.

```
export CLOUDIR_INCIDENT=IR-2026-051
export CLOUDIR_LOG=$HOME/ir/IR-2026-051/actions.jsonl
```

## Decision tree

```
Which account owns the key?
├─ not ours           -> report to the owner / AWS, stop
└─ ours
   ├─ Key already deleted?  -> skip step 2; CloudTrail still has its history
   ├─ Human user or workload?
   │  ├─ human    -> also reset the console password and check MFA devices
   │  └─ workload -> find every place the key is configured before deactivating,
   │                 and plan the replacement (prefer a role over a new key)
   ├─ Did the key call sts:GetSessionToken or sts:GetFederationToken?
   │  └─ yes -> those sessions survive key deactivation; step 2 covers them
   └─ Did the key create anything? (CreateUser, CreateAccessKey, CreateRole,
      PutUserPolicy, RunInstances, CreateFunction)
      └─ yes -> treat each new principal as its own incident: run this runbook on
                new keys, compromised-iam-role.md on new roles
```

## Steps

1. **Dry run.** Shows the owner, the key's state, last use, other keys and whether the user has
   a console password.

   ```
   cloudir revoke-iam-key AKIAIOSFODNN7EXAMPLE --cloudtrail-days 14
   ```

2. **Revoke.**

   ```
   cloudir revoke-iam-key AKIAIOSFODNN7EXAMPLE --cloudtrail-days 14 --execute
   ```

   - The key is set to `Inactive`, not deleted, so it stays searchable and can be turned back
     on if this was a false alarm.
   - An inline policy `cloudir-revoke-sessions-<incident>` denies everything for sessions with
     `aws:TokenIssueTime` before now. Requests signed directly with a long-term key carry no
     token issue time and are not affected, so a replacement key for the same user works.

3. **Read the hints.** For each `hint` line:
   - another active key: was it created by the attacker? Check `CreateAccessKey` in CloudTrail.
     If yes, run step 2 on it too.
   - console password: reset it and check the user's MFA devices.

4. **Scope the activity.** The `--cloudtrail-days` summary only covers management events and
   only calls signed with this key id. For the full picture query the trail in Athena:

   ```sql
   SELECT eventtime, eventsource, eventname, sourceipaddress, useragent, errorcode
   FROM cloudtrail_logs
   WHERE useridentity.accesskeyid = 'AKIAIOSFODNN7EXAMPLE'
      OR useridentity.sessioncontext.sessionissuer.username = '<user>'
   ORDER BY eventtime;
   ```

   Session tokens minted from the key have their own `ASIA...` ids; search for
   `GetSessionToken` responses and then for those ids.

5. **Replace the credential** with the owner. Rotate any secrets the key could read (Secrets
   Manager, SSM parameters, S3 objects).

6. **Delete the key** once the investigation is done and nothing still needs it.

## Evidence checklist

- [ ] where the key was found (URL, commit, screenshot), with a timestamp
- [ ] action log records for `iam:GetAccessKeyLastUsed` (before state) and `iam:UpdateAccessKey`
- [ ] CloudTrail summary from the log (`cloudtrail:LookupEvents` record) and the Athena results
- [ ] list of resources created or modified by the key
- [ ] `cloudir log verify` output

## Recovery

To re-enable a key after a false positive:

```
aws iam update-access-key --user-name <user> --access-key-id <key> --status Active
aws iam delete-user-policy --user-name <user> --policy-name cloudir-revoke-sessions-<incident>
```

cloudir does not automate this on purpose: turning a leaked credential back on should take a
human decision.
