import boto3
from auditor.checks import (
    check_users_without_mfa,
    check_access_keys,
    check_root_account,
    check_admin_policies,
    check_password_policy,
    check_inactive_users,
)

PROFILE = "iam-auditor"   # which AWS login to use

CHECKS = [
    check_users_without_mfa,
    check_access_keys,
    check_root_account,
    check_admin_policies,
    check_password_policy,
    check_inactive_users,
]


def main():
    session = boto3.Session(profile_name=PROFILE)
    iam = session.client("iam")

    findings = []
    for check in CHECKS:
        findings.extend(check(iam))

    print(f"\nFound {len(findings)} issue(s):\n")
    for f in findings:
        print(f"[{f['severity']}] {f['check']} -> {f['resource']}: {f['detail']}")


if __name__ == "__main__":
    main()