# LAB-ONLY: AWS IAM trust-policy auditor. Read-only. Runs offline against
# trust-policy / launch-template JSON fixtures from YOUR OWN lab account
# (export with: aws iam list-roles, aws ec2 describe-launch-templates).
#
# What it proves: the review that matters is trust policies, not the
# benchmark. One pass over exported role documents surfaces the classes
# that convert into account takeover: wildcard principals, partner trusts
# without sts:ExternalId, narrow-looking ARN patterns with a wildcard in
# the wrong position, and IMDSv1 fleets whose metadata endpoint converts
# any SSRF into role credentials.
#
# Expected output shape:
#   [HIGH]   role deploy-role trusts Principal "*"
#   [HIGH]   role partner-etrust: arn:aws:iam::111122223333:root, no ExternalId
#   [MED]    role ci-deploy: wildcard in ARN suffix position (role/*-deploy)
#   [HIGH]   launch template web-lt: HttpTokens not required (IMDSv1 reachable)
#   SUMMARY: 4 findings across 3 roles, 1 launch template
#   (exit 1 on any HIGH, so CI can gate on the export)

import json
import re
import sys

# Fixtures in the exact shape `aws iam list-roles` and
# `aws ec2 describe-launch-templates` return. Replace with real exports
# from your sandbox account for a live run; the logic is identical.
ROLES = {
    "deploy-role": {
        "AssumeRolePolicyDocument": {
            "Statement": [
                {"Effect": "Allow", "Principal": {"AWS": "*"},
                 "Action": "sts:AssumeRole"}
            ]
        }
    },
    "partner-etrust": {
        "AssumeRolePolicyDocument": {
            "Statement": [
                {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111122223333:root"},
                 "Action": "sts:AssumeRole"}
            ]
        }
    },
    "ci-deploy": {
        "AssumeRolePolicyDocument": {
            "Statement": [
                {"Effect": "Allow",
                 "Principal": {"AWS": "arn:aws:iam::111122223333:role/*-deploy"},
                 "Action": "sts:AssumeRole"}
            ]
        }
    },
}
LAUNCH_TEMPLATES = {
    "web-lt": {"MetadataOptions": {"HttpTokens": "optional",
                                   "HttpPutResponseHopLimit": 2}},
}

findings = []


def add(sev, msg):
    findings.append(sev)
    print("[%s] %s" % (sev, msg))


def audit_role(name, doc):
    for st in doc.get("AssumeRolePolicyDocument", {}).get("Statement", []):
        principal = st.get("Principal", {})
        # A wildcard principal trusts the world. This is the finding that
        # converts an external foothold into a session in one API call.
        if principal.get("AWS") == "*" or principal == "*":
            add("HIGH", "role %s trusts Principal \"*\"" % name)
            continue
        aws = principal.get("AWS", "")
        arns = aws if isinstance(aws, list) else [aws]
        for arn in arns:
            # Partner-root trust without an external ID is the confused
            # deputy in its purest form: the partner's own compromise
            # becomes this account's exposure.
            if arn.endswith(":root") and "ExternalId" not in json.dumps(
                    st.get("Condition", {})):
                add("HIGH", "role %s: %s, no ExternalId condition" % (name, arn))
            # The wildcard that survives review: restrictive-looking ARN
            # with the wildcard in the suffix position, matching any role
            # name the attacker can register in their own account shape.
            if "*" in arn and re.search(r"/[^/]*\*[^/]*$", arn):
                add("MED", "role %s: wildcard in ARN suffix position (%s)"
                    % (name, arn))
        # A condition block can make an apparently wild policy safe --
        # aws:PrincipalOrgID, StringEquals aws:SourceArn. Absence of any
        # condition on a wildcard-adjacent trust is the aggravator.
        if not st.get("Condition") and principal.get("AWS") not in (None, "*"):
            add("LOW", "role %s: trust has no condition block at all" % name)


def audit_launch_template(name, lt):
    mo = lt.get("MetadataOptions", {})
    # IMDSv1 reachable means any SSRF on the instance reads role
    # credentials from the response body. HttpTokens=required is the flag
    # whose absence converts web findings into account compromise.
    if mo.get("HttpTokens") != "required":
        add("HIGH", "launch template %s: HttpTokens not required (IMDSv1 reachable)" % name)
    if mo.get("HttpPutResponseHopLimit", 1) > 1:
        add("MED", "launch template %s: hop limit %s allows container escape to IMDS"
            % (name, mo.get("HttpPutResponseHopLimit")))


def main():
    for name, doc in ROLES.items():
        audit_role(name, doc)
    for name, lt in LAUNCH_TEMPLATES.items():
        audit_launch_template(name, lt)
    high = findings.count("HIGH")
    print("SUMMARY: %d findings (%d HIGH) across %d roles and %d launch templates"
          % (len(findings), high, len(ROLES), len(LAUNCH_TEMPLATES)))
    return 1 if high else 0


if __name__ == "__main__":
    sys.exit(main())
