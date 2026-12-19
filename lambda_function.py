"""AWS Lambda entry point: runs the audit and emails the report via SNS."""
import os

import boto3

from auditor.report import format_text, summarize
from auditor.runner import run_audit


def lambda_handler(event, context):
    iam = boto3.client("iam")
    findings = run_audit(iam)

    if os.environ.get("USE_AI", "false").lower() == "true":
        from auditor.ai_explain import add_ai_explanations
        add_ai_explanations(findings, boto3.client("bedrock-runtime"))

    summary = summarize(findings)
    report = format_text(findings)
    print(report)  # also lands in CloudWatch Logs

    topic_arn = os.environ.get("TOPIC_ARN")
    if topic_arn:
        boto3.client("sns").publish(
            TopicArn=topic_arn,
            Subject=f"IAM Audit: {summary['total']} finding(s), {summary['HIGH']} HIGH",
            Message=report,
        )

    return {"summary": summary, "findings": findings}