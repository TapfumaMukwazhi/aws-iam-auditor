"""Run the IAM auditor from your laptop."""
import argparse
import sys

import boto3

from auditor.report import format_text, save_reports, summarize
from auditor.runner import run_audit


def main():
    parser = argparse.ArgumentParser(description="AWS IAM security auditor")
    parser.add_argument("--profile", default="iam-auditor", help="AWS CLI profile to use")
    parser.add_argument("--ai", action="store_true", help="Add AI explanations (Amazon Bedrock)")
    args = parser.parse_args()

    session = boto3.Session(profile_name=args.profile)
    iam = session.client("iam")

    findings = run_audit(iam)

    if args.ai:
        from auditor.ai_explain import add_ai_explanations
        bedrock = session.client("bedrock-runtime", region_name="us-east-2")
        add_ai_explanations(findings, bedrock)

    print(format_text(findings))
    print("\nReports saved:", ", ".join(save_reports(findings)))

    # Exit code 1 when HIGH findings exist, so CI pipelines can fail on them later
    sys.exit(1 if summarize(findings)["HIGH"] else 0)


if __name__ == "__main__":
    main()