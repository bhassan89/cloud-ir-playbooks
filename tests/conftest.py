import io
import json
from datetime import UTC, datetime
from pathlib import Path

import boto3
import pytest
from moto import mock_aws

from cloudir.actionlog import ActionLog
from cloudir.context import Context

REGION = "us-east-1"
FIXTURES = Path(__file__).parent / "fixtures"
FIXED_NOW = datetime(2026, 12, 1, 14, 30, 0, tzinfo=UTC)


@pytest.fixture(autouse=True)
def fake_credentials(monkeypatch):
    # never let a test pick up real credentials, even if moto is bypassed
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", REGION)
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.delenv("CLOUDIR_INCIDENT", raising=False)
    monkeypatch.delenv("CLOUDIR_LOG", raising=False)


@pytest.fixture(autouse=True)
def eni_groups_like_ec2(monkeypatch):
    # moto reports an attached ENI's groups as the union of its own groups and
    # the instance's launch groups, so swapping them never shows up. Real EC2
    # treats the ENI's groups as the whole truth.
    from moto.ec2.models.elastic_network_interfaces import NetworkInterface

    def group_set(self):
        if self._group_set:
            return self._group_set
        return list(self.instance.security_groups) if self.instance else []

    monkeypatch.setattr(NetworkInterface, "group_set", property(group_set))


@pytest.fixture
def aws():
    with mock_aws():
        yield


class CallRecorder:
    def __init__(self):
        self.calls: list[str] = []

    def __call__(self, model, **kwargs):
        self.calls.append(f"{model.service_model.signing_name}:{model.name}")


@pytest.fixture
def calls():
    return CallRecorder()


@pytest.fixture
def session(aws, calls):
    s = boto3.Session(region_name=REGION)
    s.events.register("before-call", calls)
    return s


@pytest.fixture
def log_path(tmp_path):
    return tmp_path / "actions.jsonl"


@pytest.fixture
def make_ctx(session, log_path):
    def make(command="isolate-instance", execute=False, incident="IR-2026-042"):
        return Context(
            session=session,
            log=ActionLog(log_path),
            incident=incident,
            command=command,
            execute=execute,
            out=io.StringIO(),
            clock=lambda: FIXED_NOW,
        )

    return make


@pytest.fixture
def ec2(session):
    return session.client("ec2")


@pytest.fixture
def iam(session):
    return session.client("iam")


def ami(ec2):
    return ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]


@pytest.fixture
def web_sg(ec2):
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    sg = ec2.create_security_group(GroupName="web", Description="web", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=sg,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 443,
                "ToPort": 443,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
    )
    return sg


@pytest.fixture
def instance(ec2, web_sg):
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    default = ec2.describe_security_groups(
        Filters=[{"Name": "vpc-id", "Values": [vpc]}, {"Name": "group-name", "Values": ["default"]}]
    )["SecurityGroups"][0]["GroupId"]
    resp = ec2.run_instances(
        ImageId=ami(ec2),
        MinCount=1,
        MaxCount=1,
        InstanceType="t3.micro",
        SecurityGroupIds=[web_sg, default],
        UserData="#!/bin/bash\necho hello\n",
    )
    return resp["Instances"][0]["InstanceId"]


def groups_of(ec2, instance_id):
    inst = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    return {
        eni["NetworkInterfaceId"]: sorted(g["GroupId"] for g in eni["Groups"])
        for eni in inst["NetworkInterfaces"]
    }


def tags_of(ec2, instance_id):
    inst = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    return {t["Key"]: t["Value"] for t in inst.get("Tags", [])}


def read_log(path):
    return [json.loads(line) for line in Path(path).read_text().splitlines() if line]


@pytest.fixture
def asg_instance(session, ec2):
    asc = session.client("autoscaling")
    subnet = ec2.describe_subnets()["Subnets"][0]["SubnetId"]
    ec2.create_launch_template(
        LaunchTemplateName="web",
        LaunchTemplateData={"ImageId": ami(ec2), "InstanceType": "t3.micro"},
    )
    asc.create_auto_scaling_group(
        AutoScalingGroupName="web-asg",
        LaunchTemplate={"LaunchTemplateName": "web", "Version": "$Latest"},
        MinSize=1,
        MaxSize=3,
        DesiredCapacity=1,
        VPCZoneIdentifier=subnet,
    )
    group = asc.describe_auto_scaling_groups(AutoScalingGroupNames=["web-asg"])
    return group["AutoScalingGroups"][0]["Instances"][0]["InstanceId"]


@pytest.fixture
def target_group(session, ec2, instance):
    elb = session.client("elbv2")
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    tg = elb.create_target_group(
        Name="web", Protocol="HTTP", Port=80, VpcId=vpc, TargetType="instance"
    )
    arn = tg["TargetGroups"][0]["TargetGroupArn"]
    elb.register_targets(TargetGroupArn=arn, Targets=[{"Id": instance, "Port": 8080}])
    return arn


def registered(session, arn):
    health = session.client("elbv2").describe_target_health(TargetGroupArn=arn)
    return [
        (d["Target"]["Id"], d["Target"].get("Port")) for d in health["TargetHealthDescriptions"]
    ]
