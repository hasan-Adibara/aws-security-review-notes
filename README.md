# AWS Security Review Notes

CIS AWS Foundations Benchmark compliance and an AWS breach are not correlated the way boards assume they are. I have reviewed accounts that passed every high-level CIS control and still had a two-minute path from anonymous internet to S3 exfiltration, and accounts failing dozens of controls that an attacker would find boring. The benchmark measures the presence of guards at the gate; it does not measure whether the gate is actually on the path attackers walk. These notes are the ordering I use after the benchmark checkbox run: which deviations get exploited, in what sequence, and why the escalation graph matters more than the control list.

## Initial access is never where the benchmark looks

CIS flags root MFA, root inactivity, CloudTrail coverage, and default VPC hygiene, all correctly. But in eleven years I have never used the root account for initial access. What I actually use: a long-lived IAM access key committed to a public repository or leaked through CI logs, an EC2 instance with IMDSv1 enabled behind an application with an SSRF flaw, or an assumed role whose trust policy accepts a wildcard principal. The Capital One incident in 2019 remains the canonical illustration -- a server-side request forgery reaching instance metadata yielded the instance role's temporary credentials, and none of it would have shown up in a CIS report. The second-order meaning is that identity exposure, not root hygiene, is the real perimeter. A review that spends its first day on root MFA and its last hour on access key inventory has the priorities inverted.

## Trust policies are the review

Every AssumeRolePolicyDocument is a trust decision someone made at 2 AM and never revisited. I pull them all and grep for three things: `"Principal": {"AWS": "*"}`, `ArnLike` conditions loose enough to match an attacker's own account, and missing external ID conditions on third-party integrations. A role that trusts the whole account root of a partner account without an external ID is the confused deputy problem in its purest form, and it is how cross-account data exposures mostly happen. The second-order insight is that the account boundary is not a trust boundary -- trust policies are. Most organizations have never read their own trust policies end to end, and when I present the escalation diagram, the room usually learns something about their own infrastructure. That diagram is worth more than the fifty-page control appendix.

## Effective permissions versus paper permissions

Policy documents describe possibility; attackers work in actuality. I run `aws iam simulate-principal-policy` for the actions that matter -- `s3:GetObject` on sensitive prefixes, `kms:Decrypt`, `ssm:GetParameter` by path, `iam:PassRole` -- and then check whether the interesting ones are even used. The gap between granted and exercised is where every least-privilege program dies quietly: a role scoped to `s3:*` in 2021 for a pipeline that only ever called `PutObject` still holds the whole bucket to anyone who takes it. Wildcards are how escalation paths are minted. `iam:PassRole` combined with `ec2:RunInstances` is a takeover primitive, and permission boundaries that are not attached to the roles that matter are decoration.

## The metadata service is an internal API you exposed to the internet

IMDSv2 requiring a token via PUT with a hop limit is one of the highest-leverage hardening changes AWS ever shipped, and I still find IMDSv1 enabled on fleets running internet-facing applications. The mechanism is trivial: any flaw that lets the attacker make the instance fetch a URL gives them the role credentials. The second-order meaning is that a classic web vulnerability class (SSRF) converts directly into cloud identity theft, which changes the blast radius of every web finding from "application compromise" to "account compromise". When I report SSRF on a cloud-hosted target, I now always test what the instance role can do, because that is what the client's board will ask about. Defense is a launch template flag; the excuse for not flipping it no longer exists.

## Logging is an investigation decision, not a compliance decision

CloudTrail management events on by default, data events off by default, and data events are where S3 reads of stolen objects actually live. GuardDuty catches some of it. The review question is not "is CloudTrail enabled" but "if I exfiltrate 40 GB from a bucket tonight, which log entry tells you tomorrow, and how long is its retention". When the answer is silence, the account's real security posture is the attacker's dwell time. Short-lived STS credentials also mean the credential theft may be survivable -- if and only if the logging exists to reconstruct what the assumed role did. I treat logging findings as incident-response pre-positioning and price them accordingly in severity.

## Storage and secrets are where the data actually is

S3 exposure needs its own pass: Block Public Access at account and bucket level, bucket policies granting cross-org principals, presigned URL patterns in code, and the ACL legacy settings that predate policy-based access. Secrets Manager and Parameter Store often contain the credentials to every downstream system, and a read on their prefix is usually game over. One of the fastest wins I check: whether `ssm:StartSession` on a tag the attacker can set reaches production instances. I have turned a modest tagging permission into shell on a database host more than once.

## The tag-based permission trap

Resource tags look like metadata, but when IAM conditions reference them -- `ssm:StartSession` restricted to instances tagged `Environment=dev`, for example -- the write permission on the tag itself becomes the escalation primitive. A principal who can set tags can re-label a production instance into the "dev" pool and session into it, and the policy never lied: it evaluated exactly as written. I check every condition key that references tags for who can write those tags, and I have turned modest, boring permissions into shell on database hosts more than once this way. The second-order meaning is that attribute-based access control moves the trust boundary from role definitions to data values, and data values are usually writable by someone nobody considered a threat.

## Closing

A CIS score is a floor inspection. Attackers do not inspect floors; they walk the path of least resistance that your identity model accidentally paved. Review the trust policies and the metadata service first, and let the benchmark confirm what is left.

-- If your review starts with the root account and ends before it reads a single trust policy, you have produced a compliance document, not a security assessment.
