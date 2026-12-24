import json
import os

import boto3

sns = boto3.client("sns")
TOPIC_ARN = os.environ["SNS_TOPIC_ARN"]


def handler(event, context):
    detail = event.get("detail", {})
    event_name = detail.get("eventName", event.get("detail-type", "Unknown event"))
    user = detail.get("userIdentity", {})
    who = user.get("userName") or user.get("type") or "unknown"
    when = detail.get("eventTime", event.get("time", "unknown"))
    source_ip = detail.get("sourceIPAddress", "unknown")
    region = detail.get("awsRegion", event.get("region", "unknown"))

    subject = f"[AWS Security Alert] {event_name}"
    message = (
        f"Event: {event_name}\n"
        f"Who: {who}\n"
        f"When: {when}\n"
        f"Source IP: {source_ip}\n"
        f"Region: {region}\n\n"
        f"Full event:\n{json.dumps(event, indent=2, default=str)}"
    )

    sns.publish(TopicArn=TOPIC_ARN, Subject=subject[:100], Message=message)
    return {"statusCode": 200}