import boto3
from auditor.checks import check_users_without_mfa

PROFILE = "iam-auditor"   # which AWS login to use (from `aws login`)


def main():
    session = boto3.Session(profile_name=PROFILE)
    iam = session.client("iam")

    findings = check_users_without_mfa(iam)

    print(f"\nFound {len(findings)} issue(s):\n")
    for f in findings:
        print(f"[{f['severity']}] {f['check']} -> {f['resource']}: {f['detail']}")


if __name__ == "__main__":
    main()