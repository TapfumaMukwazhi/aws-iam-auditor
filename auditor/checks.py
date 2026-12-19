"""Security checks for AWS IAM. Each check returns a list of findings."""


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