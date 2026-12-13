"""IAM actions each command calls. docs/iam-policy.json is checked against this in tests."""

PERMISSIONS: dict[str, list[str]] = {
    "common": ["sts:GetCallerIdentity"],
    "isolate-instance": [
        "ec2:DescribeInstances",
        "ec2:DescribeInstanceAttribute",
        "ec2:DescribeSecurityGroups",
        "ec2:CreateSecurityGroup",
        "ec2:RevokeSecurityGroupEgress",
        "ec2:ModifyNetworkInterfaceAttribute",
        "ec2:ModifyInstanceAttribute",
        "ec2:CreateTags",
        "autoscaling:DescribeAutoScalingInstances",
        "autoscaling:DetachInstances",
        "elasticloadbalancing:DescribeTargetGroups",
        "elasticloadbalancing:DescribeTargetHealth",
        "elasticloadbalancing:DeregisterTargets",
    ],
    "snapshot-volumes": [
        "ec2:DescribeInstances",
        "ec2:DescribeVolumes",
        "ec2:DescribeSnapshots",
        "ec2:CreateSnapshot",
        "ec2:CopySnapshot",
        "ec2:CreateTags",
        "kms:CreateGrant",
        "kms:Decrypt",
        "kms:DescribeKey",
        "kms:GenerateDataKeyWithoutPlaintext",
        "kms:ReEncryptFrom",
        "kms:ReEncryptTo",
    ],
    "capture-metadata": [
        "ec2:DescribeInstances",
        "ec2:DescribeInstanceAttribute",
        "ec2:GetConsoleOutput",
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeVolumes",
        "iam:GetInstanceProfile",
    ],
    "revoke-iam-key": [
        "iam:GetAccessKeyLastUsed",
        "iam:ListAccessKeys",
        "iam:ListUserPolicies",
        "iam:UpdateAccessKey",
        "iam:GetUserPolicy",
        "iam:PutUserPolicy",
        "iam:GetLoginProfile",
        "cloudtrail:LookupEvents",
    ],
    "revoke-role-sessions": [
        "iam:GetRole",
        "iam:ListRolePolicies",
        "iam:ListInstanceProfilesForRole",
        "iam:GetRolePolicy",
        "iam:PutRolePolicy",
        "cloudtrail:LookupEvents",
    ],
    "restore": [
        "ec2:DescribeInstances",
        "ec2:DescribeInstanceAttribute",
        "ec2:ModifyNetworkInterfaceAttribute",
        "ec2:ModifyInstanceAttribute",
        "ec2:CreateTags",
        "ec2:DeleteTags",
        "autoscaling:AttachInstances",
        "elasticloadbalancing:RegisterTargets",
    ],
}


def all_actions() -> set[str]:
    return {a for actions in PERMISSIONS.values() for a in actions}
