# Runbook: S3 data exposure

Use when objects in a bucket were, or may have been, readable by someone who should not have
read them: a public bucket policy or ACL, a presigned URL that leaked, GuardDuty
`Policy:S3/BucketBlockPublicAccessDisabled` or `Exfiltration:S3/*`, Macie findings, or a
customer telling you they found your data.

cloudir has no S3 commands. Bucket changes are one or two CLI calls and need judgement about
what is meant to be public; this runbook lists them and uses cloudir for the credentials side.

```
export CLOUDIR_INCIDENT=IR-2026-063
export CLOUDIR_LOG=$HOME/ir/IR-2026-063/actions.jsonl
BUCKET=customer-exports-prod
```

## Decision tree

```
How was the data exposed?
├─ public bucket policy / ACL / Block Public Access off
│  └─ is anything in the bucket meant to be public (website, downloads)?
│     ├─ yes -> remove only the broad statement; move public files elsewhere later
│     └─ no  -> turn on Block Public Access for the bucket (step 2)
├─ credentials with s3:GetObject were used by someone else
│  ├─ IAM user key -> leaked-access-key.md
│  └─ role         -> compromised-iam-role.md
├─ presigned URL leaked
│  └─ revoke the credentials that signed it: URLs signed by a role session die
│     with revoke-role-sessions; URLs signed by a user key die when the key is
│     deactivated
└─ cross-account access in the bucket policy that should not be there
   └─ remove the statement (step 2) and ask the other account's owner what they read
Is the data regulated (personal data, card data, health)?
└─ yes -> legal / DPO now; GDPR notification clock is 72 hours from awareness
```

## Steps

1. **Save the current configuration** before changing it:

   ```
   mkdir -p evidence/$CLOUDIR_INCIDENT/s3
   cd evidence/$CLOUDIR_INCIDENT/s3
   aws s3api get-bucket-policy --bucket $BUCKET > policy.json
   aws s3api get-bucket-acl --bucket $BUCKET > acl.json
   aws s3api get-public-access-block --bucket $BUCKET > public-access-block.json
   aws s3api get-bucket-logging --bucket $BUCKET > logging.json
   aws s3api get-bucket-versioning --bucket $BUCKET > versioning.json
   sha256sum *.json > SHA256SUMS
   ```

2. **Close the exposure.**

   ```
   aws s3api put-public-access-block --bucket $BUCKET --public-access-block-configuration \
     BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
   ```

   or remove the offending statement from the policy and `put-bucket-policy` the result.

3. **Revoke credentials** that had read access and may be in the wrong hands:

   ```
   cloudir revoke-iam-key AKIAIOSFODNN7EXAMPLE --cloudtrail-days 30 --execute
   cloudir revoke-role-sessions export-writer --cloudtrail-days 30 --execute
   ```

4. **Work out what was read.** CloudTrail management events do not include `GetObject`.
   You need one of:
   - S3 data events in CloudTrail (if enabled for the bucket)
   - S3 server access logs (`get-bucket-logging` shows where)
   - neither: you cannot prove what was read; assume everything that was exposed

   ```sql
   SELECT requestdatetime, remoteip, requester, operation, key, httpstatus, bytessent
   FROM s3_access_logs
   WHERE bucket_name = 'customer-exports-prod'
     AND operation LIKE 'REST.GET.OBJECT%'
     AND httpstatus = '200'
   ORDER BY requestdatetime;
   ```

5. **Turn on what was missing** for next time: data events or access logging, versioning,
   account-level Block Public Access.

## Evidence checklist

- [ ] bucket configuration files and `SHA256SUMS` from step 1
- [ ] when it became exposed (CloudTrail `PutBucketPolicy`, `PutBucketAcl`,
      `DeletePublicAccessBlock` events) and who made the change
- [ ] list of objects and their classification
- [ ] access log / data event query results, or a note that none exist
- [ ] cloudir action log for any credential revocation, and `cloudir log verify` output

## Recovery

Put back only what is meant to be public, through the normal change process, not by restoring
`policy.json`.
