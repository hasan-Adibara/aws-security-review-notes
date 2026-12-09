# AWS security review: the benchmark inspects the gate, the attacker walks the path

CIS AWS Foundations Benchmark compliance and an AWS breach are not correlated the way boards assume they are. I have reviewed accounts that passed every high-level CIS control and still had a two-minute path from anonymous internet to S3 exfiltration, and accounts failing dozens of controls that an attacker would find boring. The benchmark measures the presence of guards at the gate; it does not measure whether the gate sits on the path attackers actually walk. These notes are the ordering I apply after the checkbox run: which deviations get exploited, in what sequence, and why the escalation graph matters more than the control list.

## Initial access is never where the benchmark looks

CIS flags root MFA, root inactivity, CloudTrail coverage, and default VPC hygiene, all correctly. But in twelve years I have never used the root account for initial access. What I actually use: a long-lived IAM access key committed to a public repository or leaked through CI logs, an EC2 instance with IMDSv1 enabled behind an application with an SSRF flaw, or an assumed role whose trust policy accepts a wildcard principal. The Capital One incident in 2019 remains the canonical illustration -- a server-side request forgery reaching instance metadata yielded the instance role's temporary credentials, and none of it would have appeared in a CIS report. The second-order meaning is that identity exposure, not root hygiene, is the real perimeter. A review that spends day one on root MFA and its last hour on access-key inventory has the priorities inverted. The concrete first pass I run:

```
    aws iam get-account-summary --query 'SummaryMap[AccessKeysPerUserIamUser, AccountMFAEnabled]'
    aws iam generate-credential-report && aws iam get-credential-report \
      --output text --query Content | base64 -d | \
      awk -F, '$16=="false" && $11=="true" {print $1, "active key, no MFA-user"}'
```

That awk against the credential report fields (`user`, `password_enabled`, `access_key_1_active`, `mfa_active`) finds in seconds what most reviews find never: humans with standing programmatic keys.

## Trust policies are the review

Every AssumeRolePolicyDocument is a trust decision someone made at 2 AM and never revisited. I pull them all and grep for three things: `"Principal": {"AWS": "*"}`, `StringLike`/`ArnLike` conditions loose enough to match an attacker-controlled account, and missing `sts:ExternalId` conditions on third-party integrations. A role that trusts a partner account's root (`arn:aws:iam::111122223333:root`) without an external ID is the confused-deputy problem in its purest form, and it is how cross-account data exposure mostly happens in practice. The second-order insight: the account boundary is not a trust boundary -- trust policies are. Most organizations have never read their own trust policies end to end, and when I present the escalation diagram, the room usually learns something about its own infrastructure. That one diagram is worth more than the fifty-page control appendix that inspired it.

## Effective permissions versus paper permissions

Policy documents describe possibility; attackers work in actuality. I run `aws iam simulate-principal-policy` for the actions that matter -- `s3:GetObject` on sensitive prefixes, `kms:Decrypt`, `ssm:GetParameter` by path, `iam:PassRole`, `sts:AssumeRole` on every other role in the account -- and then check whether the granted ones are even exercised in CloudTrail. The gap between granted and used is where every least-privilege program dies quietly: a role scoped to `s3:*` in 2021 for a pipeline that only ever called `PutObject` still hands the whole bucket to whoever takes it over. Wildcards are how escalation paths are minted, and two pairings turn modest grants into account control: `iam:PassRole` + `ec2:RunInstances` (launch an instance with an admin role and read its credentials), and `iam:CreateAccessKey` on any principal that has never used the console. Permission boundaries that are not attached to the roles that matter are decoration.

## The metadata service is an internal API you exposed to the internet

IMDSv2 -- token requested via PUT with a hop limit and TTL -- is one of the highest-leverage hardening changes AWS ever shipped, and I still find IMDSv1 enabled on fleets running internet-facing applications. The mechanism is trivial: any flaw that makes the instance fetch an attacker-chosen URL yields `169.254.169.254/latest/meta-data/iam/security-credentials/<role>` in the response body, session credentials included. IMDSv2's PUT requirement and hop limit (default 1, unreachable through most NAT/proxy chains) kills the common SSRF gadget classes. The second-order meaning is that a classic web vulnerability converts directly into cloud identity theft, changing the blast radius of every web finding from "application compromise" to "account compromise". When I report SSRF on a cloud-hosted target I always test what the instance role can do, because that is the question the client's board will actually ask. The fix is a launch-template flag (`HttpTokens: required`, `HttpPutResponseHopLimit: 1`); the excuse for not flipping it no longer exists.

## Tag-based conditions move the boundary to a data value

Resource tags look like metadata, but when IAM conditions reference them -- `ssm:StartSession` restricted to instances tagged `Environment=dev`, for example -- write permission on the tag itself becomes the escalation primitive. A principal who can call `ec2:CreateTags` on production instances can re-label one into the "dev" pool and session into it, and the policy never lied: it evaluated exactly as written. I check every condition key referencing `aws:ResourceTag/*` for who can write the tag, and I have turned modest, boring tagging permissions into shell on database hosts more than once this way. Second-order meaning: attribute-based access control moves the trust boundary from role definitions to data values, and data values are usually writable by someone nobody considered a threat.

## Logging is an incident-response decision priced in dwell time

CloudTrail management events are on by default; data events are off by default, and data events are where S3 reads of stolen objects actually live. GuardDuty catches some of the rest. The review question is not "is CloudTrail enabled" but "if I exfiltrate 40 GB from a bucket tonight, which log entry tells you tomorrow, how long is its retention, and who reads it". When the answer is silence, the account's real posture is the attacker's dwell time. Short-lived STS credentials make credential theft survivable -- if and only if logging exists to reconstruct what the assumed session did. I price logging findings as IR pre-positioning, not hygiene. Wiring S3 data events on is one command, which makes the default-off posture a choice rather than an accident:

```
    aws cloudtrail put-event-selectors --trail audit-trail \
      --event-selectors '[{"IncludeManagementEvents":true,"ReadWriteType":"All",
        "DataResources":[{"Type":"AWS::S3::Object","Values":["arn:aws:s3:::"]}]}]'
```

| Finding class | Observable artifact | Severity driver | Typical remediation cost |
|---|---|---|---|
| Wildcard-trust role | AssumeRolePolicyDocument Principal "*" | account takeover from outside | hours (add condition) |
| Missing external ID | partner trust without sts:ExternalId | confused-deputy cross-account read | minutes |
| IMDSv1 on public fleet | HttpTokens absent in launch template | SSRF to account compromise | one template change + rollout |
| Granted-but-unused s3:* | simulate vs CloudTrail diff | stolen-credential blast radius | weeks of right-sizing |
| No S3 data events | CloudTrail event selectors | silent exfiltration | cost conversation, then minutes |

That last column is the argument I use with engineering leadership: the expensive rows are the ones that only matter when the cheap ones have already failed, and the cheap ones are cheap precisely because someone already did the thinking.

## Secrets, sessions, and the paths to shell

Secrets Manager and Parameter Store hold the credentials to every downstream system, and a read on the right prefix is usually game over, so `secretsmanager:GetSecretValue` and `ssm:GetParameter*` grants get enumerated before anything else. The fastest standing-path check I know: whether `ssm:StartSession` reaches production instances, because Session Manager produces shell through the SSM agent with no inbound port, no bastion, and (unless logging is explicitly enabled for the session) no shell transcript. A field note from a recent review: the client's audit had passed because no security group anywhere allowed inbound SSH, and their runbooks had quietly migrated every engineer to Session Manager two quarters earlier. The control they certified and the channel their humans actually used had diverged completely, and nobody had noticed because both were technically named "access". Reviews that check the front door while the side door has become the main entrance are the norm, not the exception.

## What I would attach my name to

A CIS score is a floor inspection. Attackers do not inspect floors; they walk the path of least resistance that your identity model accidentally paved. Review the trust policies, the metadata service, and the tag writes first, and let the benchmark confirm what is left over.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
