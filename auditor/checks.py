"""Security checks for AWS IAM. Each check returns a list of findings."""
from datetime import datetime, timezone

MAX_KEY_AGE_DAYS = 90
MAX_INACTIVE_DAYS = 90


def make_finding(check, severity, resource, detail):
    """Every finding has the same shape, so reports are consistent."""
    return {
        "check": check,
        "severity": severity,
        "resource": resource,
        "detail": detail,
    }


def user_has_console_password(iam, name):
    """True if the user can sign into the AWS console (has a login profile)."""
    try:
        iam.get_login_profile(UserName=name)
        return True
    except iam.exceptions.NoSuchEntityException:
        return False


def mask_key(key_id):
    """Show only the start and end of a key ID in reports (good hygiene)."""
    return key_id[:4] + "..." + key_id[-4:]


def check_users_without_mfa(iam):
    """Flag users who can log into the console but have no MFA."""
    findings = []

    paginator = iam.get_paginator("list_users")
    for page in paginator.paginate():
        for user in page["Users"]:
            name = user["UserName"]

            response = iam.list_mfa_devices(UserName=name)

            if not response["MFADevices"] and user_has_console_password(iam, name):
                findings.append(make_finding(
                    "user_without_mfa", "HIGH", name,
                    "User can log into the console but has no MFA device"))

    return findings


def check_access_keys(iam):
    """Flag access keys that are old or have never been used."""
    findings = []
    now = datetime.now(timezone.utc)

    paginator = iam.get_paginator("list_users")
    for page in paginator.paginate():
        for user in page["Users"]:
            name = user["UserName"]
            keys = iam.list_access_keys(UserName=name)["AccessKeyMetadata"]

            for key in keys:
                key_id = key["AccessKeyId"]
                age_days = (now - key["CreateDate"]).days
                last_used = iam.get_access_key_last_used(AccessKeyId=key_id)["AccessKeyLastUsed"]

                if key["Status"] == "Active" and age_days > MAX_KEY_AGE_DAYS:
                    findings.append(make_finding(
                        "old_access_key", "HIGH", f"{name} / {mask_key(key_id)}",
                        f"Active key is {age_days} days old (limit {MAX_KEY_AGE_DAYS})"))

                if "LastUsedDate" not in last_used:
                    findings.append(make_finding(
                        "unused_access_key", "MEDIUM", f"{name} / {mask_key(key_id)}",
                        "Access key has never been used - delete it if not needed"))
    return findings

def check_root_account(iam):
    """Flag a root user without MFA or with access keys."""
    findings = []
    summary = iam.get_account_summary()["SummaryMap"]

    if summary.get("AccountMFAEnabled", 0) == 0:
        findings.append(make_finding(
            "root_without_mfa", "HIGH", "root",
            "Root user has no MFA enabled"))

    if summary.get("AccountAccessKeysPresent", 0) == 1:
        findings.append(make_finding(
            "root_access_keys", "HIGH", "root",
            "Root user has access keys - delete them and use roles instead"))

    return findings

def _as_list(value):
    """Policy fields can be a single string or a list; always return a list."""
    return value if isinstance(value, list) else [value]


def check_admin_policies(iam):
    """Flag custom policies granting full admin, and admin attached directly to users."""
    findings = []

    for page in iam.get_paginator("list_policies").paginate(Scope="Local"):
        for pol in page["Policies"]:
            version = iam.get_policy_version(
                PolicyArn=pol["Arn"], VersionId=pol["DefaultVersionId"])
            doc = version["PolicyVersion"]["Document"]
            for stmt in _as_list(doc.get("Statement", [])):
                if stmt.get("Effect") != "Allow":
                    continue
                actions = _as_list(stmt.get("Action", []))
                resources = _as_list(stmt.get("Resource", []))
                if "*" in actions and "*" in resources:
                    findings.append(make_finding(
                        "wildcard_policy", "HIGH", pol["PolicyName"],
                        'Policy allows "Action": "*" on "Resource": "*" (full admin)'))
                    break

    for page in iam.get_paginator("list_users").paginate():
        for user in page["Users"]:
            attached = iam.list_attached_user_policies(UserName=user["UserName"])["AttachedPolicies"]
            for pol in attached:
                if pol["PolicyName"] == "AdministratorAccess":
                    findings.append(make_finding(
                        "admin_attached_to_user", "MEDIUM", user["UserName"],
                        "AdministratorAccess attached directly to a user - prefer roles and least privilege"))

    return findings

def check_password_policy(iam):
    """Flag a missing or weak account password policy."""
    try:
        policy = iam.get_account_password_policy()["PasswordPolicy"]
    except iam.exceptions.NoSuchEntityException:
        return [make_finding(
            "no_password_policy", "MEDIUM", "account",
            "No IAM password policy is set (weak AWS defaults apply)")]

    findings = []
    length = policy.get("MinimumPasswordLength", 0)
    if length < 14:
        findings.append(make_finding(
            "weak_password_policy", "LOW", "account",
            f"Minimum password length is {length} (recommend 14+)"))
    return findings


def check_inactive_users(iam):
    """Flag console users who haven't signed in for a long time."""
    findings = []
    now = datetime.now(timezone.utc)

    for page in iam.get_paginator("list_users").paginate():
        for user in page["Users"]:
            last = user.get("PasswordLastUsed")
            if last and (now - last).days > MAX_INACTIVE_DAYS:
                days = (now - last).days
                findings.append(make_finding(
                    "inactive_console_user", "MEDIUM", user["UserName"],
                    f"Console password not used in {days} days - disable if no longer needed"))
    return findings