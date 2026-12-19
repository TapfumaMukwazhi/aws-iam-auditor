"""Runs every check and sorts the findings by severity."""
from auditor import checks

ALL_CHECKS = [
    checks.check_users_without_mfa,
    checks.check_access_keys,
    checks.check_root_account,
    checks.check_admin_policies,
    checks.check_password_policy,
    checks.check_inactive_users,
]

SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "ERROR": 3}


def run_audit(iam):
    findings = []
    for check in ALL_CHECKS:
        try:
            findings.extend(check(iam))
        except Exception as error:  # one broken check should not stop the whole audit
            findings.append(checks.make_finding(
                check.__name__, "ERROR", "auditor", f"Check failed: {error}"))
    return sorted(findings, key=lambda f: SEVERITY_ORDER.get(f["severity"], 9))