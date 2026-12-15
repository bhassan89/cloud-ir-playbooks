# Runbook: compromised EC2 instance

Use when GuardDuty (`Backdoor:EC2/*`, `CryptoCurrency:EC2/*`, `UnauthorizedAccess:EC2/*`,
`Trojan:EC2/*`), an EDR agent, or a person reports that an instance is running something it
should not.

Goal: stop the instance talking to anything, keep its disk and memory state for analysis, and
cut off any credentials it held. Do not terminate or reboot it. Both destroy evidence.

Set these once per incident:

```
export CLOUDIR_INCIDENT=IR-2026-042
export CLOUDIR_LOG=$HOME/ir/IR-2026-042/actions.jsonl
export AWS_PROFILE=ir-responder AWS_REGION=eu-west-1
```

## Decision tree

```
Is the finding confirmed (not a scanner, pentest, or known batch job)?
├─ no  -> capture-metadata only (step 1), check with the owner, stop here if benign
└─ yes
   ├─ Is it serving production traffic that cannot drop right now?
   │  ├─ yes -> get the incident commander's call; isolation still wins if data
   │  │         is leaving (outbound to unknown IPs, mining pools, large S3 reads)
   │  └─ no  -> continue
   ├─ In an auto scaling group?  -> use --detach-asg, or the ASG will replace and
   │                                terminate it once health checks fail
   ├─ Behind a load balancer?     -> use --deregister-targets
   ├─ Has an instance role?       -> step 5 (revoke role sessions) after isolating
   └─ IMDSv1 enabled (step 1)?    -> assume the role credentials were stolen
```

## Steps

1. **Record state before touching anything.** Read-only.

   ```
   cloudir capture-metadata i-0abc123def4567890
   ```

   Writes instance description, console output, user data, IMDS options, security groups and
   volumes to `evidence/$CLOUDIR_INCIDENT/<instance>/` with a sha256 manifest. Note any
   `finding` or `hint` lines it prints.

2. **Snapshot the volumes.** Do this before isolation if you can; it does not change the
   instance and gives you a disk image from before the attacker notices.

   ```
   cloudir snapshot-volumes i-0abc123def4567890 --execute
   cloudir snapshot-volumes i-0abc123def4567890 --kms-key-id alias/ir-evidence --copy-region eu-central-1 --execute
   ```

   The second form copies each snapshot, re-encrypted with a key the forensics account
   controls. Share that copy with the forensics account, not the original.

3. **Dry-run the isolation and read the plan.**

   ```
   cloudir isolate-instance i-0abc123def4567890 --detach-asg --deregister-targets
   ```

4. **Isolate.**

   ```
   cloudir isolate-instance i-0abc123def4567890 --detach-asg --deregister-targets --execute
   ```

   This turns on termination protection, takes the instance out of its ASG and target groups,
   moves every network interface onto the empty `cloudir-quarantine` group and tags the
   instance. Running it again is safe.

   Existing connections are not cut by a security group change if they are tracked. If the
   instance has an open reverse shell or C2 session, also add a deny-all network ACL entry
   for its subnet or move it to a quarantine subnet (manual, see "Limitations" in the README).

5. **Revoke the instance role's sessions** if it has one (capture-metadata prints the role):

   ```
   cloudir revoke-role-sessions web-app-role --cloudtrail-days 7 --execute
   ```

   Every running instance with that role loses its current credentials and fetches new ones
   within minutes. Expect a short blip on healthy instances using the same role.

6. **Memory capture** (optional, manual). If you need memory, do it now through SSM Run
   Command with a tool like AVML, writing to an evidence bucket. The quarantine group blocks
   the SSM agent too, so either do this before step 4 or attach a VPC endpoint-only group
   for the duration.

7. **Verify the log** and attach it to the ticket.

   ```
   cloudir log verify
   cloudir log show --incident $CLOUDIR_INCIDENT
   ```

## Evidence checklist

- [ ] `evidence/<incident>/<instance>/manifest.json` and the files it lists
- [ ] snapshot ids (in the action log, `status: created`) and the KMS copy ids
- [ ] GuardDuty finding JSON
- [ ] VPC flow logs for the ENIs from 24h before the first alert to now
- [ ] CloudTrail events for the instance role (`--cloudtrail-days` summary, then a full Athena
      query over the trail bucket)
- [ ] the action log file and the output of `cloudir log verify`

## Recovery

Rebuild from a known-good AMI. Do not put the compromised instance back into service.
`cloudir restore` exists for false positives:

```
cloudir restore i-0abc123def4567890            # shows what it would undo
cloudir restore i-0abc123def4567890 --execute
```

It puts back the security groups and target group registrations recorded in the log, turns
termination protection off only if it was off before, and leaves the ASG alone unless you pass
`--reattach-asg`.
