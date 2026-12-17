# cloud-ir-playbooks

`cloudir`, a small AWS incident response containment tool, and the runbooks that use it.
It does the first, time-critical steps of an incident (isolate an instance, snapshot its disks,
kill a leaked key or a role's sessions) the same way every time, and writes down what it did
and what things looked like before, so you can prove it later and undo it if you were wrong.

Every command is a dry run unless you pass `--execute`.

## Runbooks

| Runbook | Use when |
|---------|----------|
| [compromised-ec2](runbooks/compromised-ec2.md) | an instance is running something it should not |
| [leaked-access-key](runbooks/leaked-access-key.md) | an `AKIA...` key is somewhere public |
| [compromised-iam-role](runbooks/compromised-iam-role.md) | role sessions are used from the wrong place |
| [s3-data-exposure](runbooks/s3-data-exposure.md) | bucket contents were readable by the wrong people |

Each has a decision tree, the commands to run per step, and an evidence checklist.

## Threat model

The tool is for the responder, not the attacker. What it guards against is the responder's own
mistakes under pressure:

- **Destroying evidence.** Terminating or rebooting a compromised instance loses memory and
  often the disk. An ASG health check does the same thing on its own once the instance stops
  answering. `isolate-instance` turns on termination protection first and can detach from the
  ASG before cutting the network.
- **Half-done containment.** An instance with three ENIs where one kept its old groups; a key
  deactivated while the session tokens minted from it keep working for 12 more hours.
- **Not knowing what was changed.** Two people in the same console at 2am. The action log
  records every planned and executed change with the state before it.
- **Changing the wrong account.** `--expect-account` refuses to run against any other account,
  and every log starts with the caller identity.

## Commands

| Command | What it changes with `--execute` |
|---------|------------------------------------|
| `isolate-instance ID` | termination protection on; detach from ASG (`--detach-asg`); deregister from ELBv2 target groups (`--deregister-targets`); every ENI moved to an empty `cloudir-quarantine` security group; tags `cloudir:incident`, `cloudir:status=isolated` |
| `snapshot-volumes ID` | EBS snapshot of each attached volume, tagged with incident, instance, volume and device; with `--kms-key-id`, an encrypted copy of each (`--copy-region` for another region) |
| `capture-metadata ID` | nothing in AWS (read-only, no `--execute`); writes instance JSON, console output, user data, IMDS settings, security groups and volumes to `evidence/<incident>/<id>/` with a sha256 manifest |
| `revoke-iam-key AKIA...` | key set to `Inactive`; inline deny-all policy for sessions issued before now |
| `revoke-role-sessions NAME` | inline deny-all policy for sessions issued before now |
| `restore ID` | undoes `isolate-instance` from the action log |
| `log verify` / `log show` | nothing; checks or prints the action log |

`revoke-iam-key` and `revoke-role-sessions` take `--cloudtrail-days N` to summarise recent
management events for the key or role (calls by service and source IPs).

## Usage

```
python3 -m venv .venv && .venv/bin/pip install -e .

export CLOUDIR_INCIDENT=IR-2026-042
export CLOUDIR_LOG=$HOME/ir/IR-2026-042/actions.jsonl

cloudir capture-metadata i-0abc123def4567890
cloudir snapshot-volumes i-0abc123def4567890 --execute
cloudir isolate-instance i-0abc123def4567890 --detach-asg --deregister-targets
cloudir isolate-instance i-0abc123def4567890 --detach-asg --deregister-targets --execute
cloudir revoke-role-sessions web-app-role --cloudtrail-days 7 --execute
cloudir log verify
```

`--incident` and `--log` can be given per command instead of through the environment.
`--profile`, `--region` and `--expect-account 111122223333` work on every AWS command.

Exit codes: 0 success, 1 error (AWS error, refused action), 2 usage, 3 action log failed
verification.

## Example

```
$ cloudir isolate-instance i-0abc123def4567890
[dry-run] isolate-instance as arn:aws:sts::111122223333:assumed-role/ir-responder/alice in eu-west-1
i-0abc123def4567890 (running) in vpc-0f1e2d3c4b5a69788, 1 network interface(s)
  plan     ec2:ModifyInstanceAttribute i-0abc123def4567890: enable termination protection
  plan     ec2:CreateSecurityGroup vpc-0f1e2d3c4b5a69788: create cloudir-quarantine, revoke default egress
  plan     ec2:ModifyNetworkInterfaceAttribute eni-07a1b2c3d4e5f6a7b: sg-0123456789abcdef0 -> <new:cloudir-quarantine>
  plan     ec2:CreateTags i-0abc123def4567890: cloudir:status=isolated
  note     security group changes do not drop tracked connections that are already open; see README
dry run: 4 change(s) planned, 0 already in place; re-run with --execute to apply

$ cloudir isolate-instance i-0abc123def4567890 --execute
...
  done     ec2:ModifyNetworkInterfaceAttribute eni-07a1b2c3d4e5f6a7b: sg-0123456789abcdef0 -> sg-0fedcba9876543210
...
4 change(s) made, 0 already in place

$ cloudir isolate-instance i-0abc123def4567890 --execute
...
  skip     ec2:ModifyNetworkInterfaceAttribute eni-07a1b2c3d4e5f6a7b: already quarantined
...
0 change(s) made, 4 already in place
```

```
$ cloudir revoke-iam-key AKIAIOSFODNN7EXAMPLE --execute
[execute] revoke-iam-key as arn:aws:sts::111122223333:assumed-role/ir-responder/alice in eu-west-1
AKIAIOSFODNN7EXAMPLE (Active) belongs to ci-deployer
  done     iam:UpdateAccessKey AKIAIOSFODNN7EXAMPLE: deactivate (not deleted, so it can be matched in logs)
  done     iam:PutUserPolicy ci-deployer: cloudir-revoke-sessions-IR-2026-042: deny all for tokens issued before 2026-11-30T22:41:00+00:00
  hint     last used 2026-11-30T22:17:55+00:00 on iam in us-east-1
  hint     ci-deployer has another active key AKIAI44QH8DHBEXAMPLE; check whether the attacker created it
2 change(s) made, 0 already in place
```

One action log record (one line in the file, wrapped here):

```json
{"action":"ec2:ModifyNetworkInterfaceAttribute","after":{"groups":["sg-0fedcba9876543210"]},
 "before":{"groups":["sg-0123456789abcdef0"],"instance":"i-0abc123def4567890"},
 "command":"isolate-instance","detail":"sg-0123456789abcdef0 -> sg-0fedcba9876543210",
 "hash":"d4b76a7f...","incident":"IR-2026-042","mode":"execute",
 "prev":"ca3dde0b...","seq":5,"status":"done","target":"eni-07a1b2c3d4e5f6a7b",
 "ts":"2026-11-30T22:41:00+00:00"}
```

## Design notes

- **Dry run by default.** Without `--execute` nothing in AWS changes. The dry run still reads
  the real state and prints the exact calls it would make, so the plan can go in the incident
  channel for a second pair of eyes. Planned changes are logged too (`mode: dry-run`).
- **Idempotent.** Each step checks the current state first and skips what is already done:
  an ENI already on the quarantine group, a snapshot already tagged for this incident and
  volume, a key already inactive, a revoke policy already attached. Re-running after a
  partial failure finishes the job without doing anything twice.
- **Order matters.** Isolation goes termination protection, ASG, target groups, network,
  tags. The instance is protected before anything that could make it look unhealthy, and the
  ASG lets go of it before its health checks start failing.
- **Evidence chain.** The action log is JSONL, opened in append mode, `fsync`ed after every
  record. Each record has a sequence number and the sha256 of the previous record, and its
  own hash over its canonical JSON. `cloudir log verify` walks the chain; editing, deleting or
  reordering a line breaks it at that line. Commands refuse to append to a broken log, and
  `restore` refuses to read one.
- **Before state is the undo record.** `restore` does not guess. It reads the earliest
  executed isolation records for the instance and incident and puts back exactly those
  groups and target registrations. If someone changed an ENI's groups after isolation,
  `restore` leaves it alone unless you pass `--force`.
- **Deny by token issue time, not by deleting things.** Keys are deactivated, not deleted, so
  they stay in CloudTrail searches and can be re-enabled after a false positive. Sessions are
  revoked with a deny on `aws:TokenIssueTime` earlier than now, the same mechanism as the
  console's "Revoke active sessions". Long-term key requests carry no token issue time, so a
  freshly rotated key for the same user keeps working.
- **Read-only capture.** `capture-metadata` only calls `Describe*` and `Get*` (there is a test
  for that) and hashes every file it writes. The hashes go in the action log, so the files can
  be checked against it later.
- **Tested without AWS.** Tests run against moto, with botocore's Stubber for CloudTrail. A
  test records every API call the commands make and fails if one is missing from
  `cloudir.permissions` or `docs/iam-policy.json`.

## IAM permissions

[docs/iam-policy.json](docs/iam-policy.json) is the least-privilege policy for a responder role
running every command. Replace `111122223333` with your account id.

- Reads (`Describe*`, `Get*`, `List*`, `cloudtrail:LookupEvents`) are on `*`; EC2 and
  CloudTrail reads do not support resource scoping anyway.
- `ec2:CreateTags` / `ec2:DeleteTags` are limited to `cloudir:*` and `Name` tag keys.
- KMS permissions only apply through EC2 (`kms:ViaService`), and grants only for AWS resources.
- `iam:PutUserPolicy` and `iam:PutRolePolicy` on all users and roles are, in effect,
  administrator access: anyone who can put an inline policy can grant themselves anything.
  This is unavoidable for session revocation. Keep the role behind MFA and a break-glass
  process, alert on its use, and consider a permission boundary on it.

Drop the statements you do not need: a team that only isolates instances does not need the
`IamRevocation` statement at all.

## Development

```
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
.venv/bin/ruff check .
.venv/bin/pytest
```

Nothing in the tests talks to AWS. Credentials are set to dummy values for every test.

## Limitations

- **Tracked connections survive a security group change.** EC2 security groups are stateful;
  a connection that was already open when the groups changed (a reverse shell, an SSH session)
  can keep working until it goes idle. Moving every ENI to a group with no rules stops new
  connections only. For an active C2 channel, also add a deny-all entry to the subnet's network
  ACL (stateless, applies immediately) or move the instance to a quarantine subnet. cloudir
  does not do this because NACLs are shared by everything in the subnet.
- **The quarantine group blocks SSM too.** Memory capture through Run Command needs to happen
  before isolation, or with VPC endpoints and a group allowing only those.
- **No memory acquisition.** Use AVML or LiME through SSM; cloudir only does API-level work.
- **The hash chain is tamper-evident, not tamper-proof.** Someone with write access can
  rewrite the entire file with a valid chain. Copy the log off the machine (S3 with Object
  Lock, the ticket) as you go, and note the last hash in the incident channel.
- **One region per run.** Pass `--region` for each. Cross-account isolation means one run per
  account with that account's role.
- **Session revocation has gaps.** The deny policy does not affect presigned URLs signed with a
  long-term key (deactivate the key), console sessions of IAM users (reset the password), or
  credentials the attacker can mint again (fix the source first; see the IAM role runbook).
  Service-linked roles cannot take inline policies and are refused.
- **`--cloudtrail-days` uses LookupEvents**: management events only, 90 days at most, two
  requests per second. It is a first look, not the investigation; the runbooks give Athena
  queries for the real thing.
- **No S3 commands.** Bucket containment needs judgement about what is meant to be public;
  the S3 runbook lists the CLI calls.
- **ASG re-attach changes capacity.** Detached instances are replaced by the ASG; attaching the
  old one back with `restore --reattach-asg` raises desired capacity by one.
- **EC2-Classic** and instances without a VPC are not supported.
