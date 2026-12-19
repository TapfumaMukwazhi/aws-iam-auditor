"""Security checks for AWS IAM. Each check returns a list of findings."""
from datetime import datetime, timezone

MAX_KEY_AGE_DAYS = 90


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