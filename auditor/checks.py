"""Security checks for AWS IAM. Each check returns a list of findings."""


def make_finding(check, severity, resource, detail):
    """Every finding has the same shape, so reports are consistent."""
    return {
        "check": check,
        "severity": severity,
        "resource": resource,
        "detail": detail,
    }


def check_users_without_mfa(iam):
    """Flag IAM users that have no MFA device."""
    findings = []

    # A paginator handles accounts with many users (AWS returns results in pages)
    paginator = iam.get_paginator("list_users")
    for page in paginator.paginate():
        for user in page["Users"]:
            name = user["UserName"]

            # TODO 1: Ask AWS for this user's MFA devices.
            #   Hint: iam.list_mfa_devices(UserName=name)
            #   It returns a dict like: {"MFADevices": [ ...devices... ]}
            response = iam.list_mfa_devices(UserName=name)

            # TODO 2: If the "MFADevices" list is EMPTY, add a finding.
            if not response["MFADevices"]:
                findings.append(make_finding("user_without_mfa", "HIGH", name, "IAM user has no MFA device"))
            #   Use make_finding("user_without_mfa", "HIGH", name,
            #                    "IAM user has no MFA device")
            #   and append it to findings.

    return findings