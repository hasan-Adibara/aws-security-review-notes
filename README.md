# AWS security review: the benchmark inspects the gate, the attacker walks the path

CIS AWS Foundations Benchmark compliance and an AWS breach are not correlated the way boards assume they are. I have reviewed accounts that passed every high-level CIS control and still had a two-minute path from anonymous internet to S3 exfiltration, and accounts failing dozens of controls that an attacker would find boring. The benchmark measures the presence of guards at the gate; it does not measure whether the gate sits on the path attackers actually walk. These notes are the ordering I apply after the checkbox run: which deviations get exploited, in what sequence, and why the escalation graph matters more than the control list.

The mental model that organizes my whole review is what I call blast-radius conversion: every cloud finding has a conversion rate from one security class into a bigger one. A web SSRF converts into instance-role theft. A modest `ec2:CreateTags` grant converts into shell via tag-conditioned policies. A read on a Parameter Store prefix converts into every downstream system those parameters unlock. The benchmark scores each input class separately and never prices the conversions -- and conversions are where the account dies. Review in conversion order: identity exposure, trust policies, escalation, hygiene last.

## Initial access is never where the benchmark looks

CIS flags root MFA, root inactivity, CloudTrail coverage, and default VPC hygiene, all correctly. In twelve years I have never used the root account for initial access. What do I actually use? A long-lived IAM access key committed to a public repository or leaked through CI logs, an EC2 instance with IMDSv1 enabled behind an application with an SSRF flaw, or an assumed role whose trust policy accepts a wildcard principal. The Capital One incident in 2019 remains the canonical illustration -- a server-side request forgery reaching instance metadata yielded the instance role's temporary credentials, and none of it would have appeared in a CIS report. The deeper meaning: identity exposure, not root hygiene, is the real perimeter. A review that spends day one on root MFA and its last hour on access-key inventory has the priorities inverted. The concrete first pass:

```
    aws iam get-account-summary --query 'SummaryMap[AccessKeysPerUserIamUser, AccountMFAEnabled]'
    aws iam generate-credential-report && aws iam get-credential-report \
      --output text --query Content | base64 -d | \
      awk -F, '$16=="false" && $11=="true" {print $1, "active key, no MFA-user"}'
```

That awk against the credential report fields finds in seconds what most reviews never find: humans with standing programmatic keys.

## Trust policies are the review

Every AssumeRolePolicyDocument is a trust decision someone made at 2 AM and never revisited. I pull them all and grep for three things: `"Principal": {"AWS": "*"}`, `StringLike`/`ArnLike` conditions loose enough to match an attacker-controlled account, and missing `sts:ExternalId` conditions on third-party integrations. A role that trusts a partner account's root (`arn:aws:iam::111122223333:root`) without an external ID is the confused-deputy problem in its purest form, and it is how cross-account data exposure mostly happens in practice. The insight that matters: the account boundary is not the trust line -- trust policies are. Most organizations have never read their own trust policies end to end, and when I present the escalation diagram, the room usually learns something about its own infrastructure -- one diagram worth more than the fifty-page control appendix that inspired it.

## Effective permissions versus paper permissions

Policy documents describe possibility; attackers work in actuality. I run `aws iam simulate-principal-policy` for the actions that matter -- `s3:GetObject` on sensitive prefixes, `kms:Decrypt`, `ssm:GetParameter` by path, `iam:PassRole`, `sts:AssumeRole` on every other role in the account -- and then check whether the granted ones are even exercised in CloudTrail. The gap between granted and used is where every least-privilege program dies quietly: a role scoped to `s3:*` in 2021 for a pipeline that only ever called `PutObject` still hands the whole bucket to whoever takes it over. Wildcards are how escalation paths are minted, and two pairings turn modest grants into account control: `iam:PassRole` + `ec2:RunInstances` (launch an instance with an admin role and read its credentials), and `iam:CreateAccessKey` on any principal that has never used the console. Permission boundaries not attached to the roles that matter are decoration.

## The metadata service is an internal API you exposed to the internet

IMDSv2 -- token requested via PUT with a hop limit and TTL -- is one of the most effective hardening changes AWS ever shipped, and I still find IMDSv1 enabled on fleets running internet-facing applications. The mechanism: any flaw that makes the instance fetch an attacker-chosen URL yields `169.254.169.254/latest/meta-data/iam/security-credentials/<role>` in the response body, session credentials included, and IMDSv2's PUT-plus-hop-limit kills the common SSRF gadget classes. A classic web vulnerability converts directly into cloud identity theft: the blast radius of every web finding changes from "application compromise" to "account compromise". When I report SSRF on a cloud-hosted target I test what the instance role can do, because that is the question the board will actually ask. The fix is a launch-template flag (`HttpTokens: required`, `HttpPutResponseHopLimit: 1`); the excuse for not flipping it no longer exists.

## The operator's decision path

Fork one, on receiving a leaked access key: use it immediately or map it first. The tempting move is the wrong one -- `aws sts get-caller-identity` is fine, but the instant follow-up everyone reaches for is `aws iam get-account-authorization-details` or a role-listing sweep, which the identity principal almost never has permission for. Those AccessDenied lines are the account's alarm bells: CloudTrail records each denied call, and GuardDuty's Stealth:IAMUser and Discovery tactics key on exactly this pattern. The right order is permission-enumeration-free: read `get-caller-identity`, then try only the actions a stolen credential plausibly has -- `s3 ls` on the bucket names in the repo, `secretsmanager get-secret-value` on the prefixes the app's code referenced.

Fork two: credential theft or persistence. Once you hold temporary STS credentials, the loud path is creating a new IAM user or access key for persistence -- `iam:CreateUser` is a management event every detection stack is tuned for, and it is the classic wrong turn because a single GuardDuty finding burns the engagement. The quiet path respects the credential's natural shape: temporary STS session tokens live at most 12 hours by default (role session duration, `max_session_duration` up to 43200 seconds if raised), so the honest question is whether you need persistence at all, or whether re-stealing is cheaper than the detection cost of persisting. In cloud accounts, re-stealing usually wins.

Fork three, on finding `iam:PassRole`: PassRole onto what? The wrong turn is pairing it with Lambda `CreateFunction` because the writeup everyone read used Lambda -- but the InvokePermission and CloudWatch log-group side effects are noisy and function code lands in an artifact a forensics team keeps. `ec2:RunInstances` with an instance profile, reading credentials from metadata, leaves an EC2 API trail that blends into autoscaling noise far better.

## The arithmetic of credential value

The value of a stolen AWS credential is mostly a function of its half-life. A console password with no MFA and no rotation policy can be worth months; the median IAM access key I find in leaked repos is 14-30 months old, meaning the blast radius compounds over two years of permission drift. Temporary STS credentials from IMDS expire in 6 hours default (3600 * 6) -- but they are re-mintable from the same SSRF on demand, so the *effective* half-life is the life of the vulnerability, not the token. That is the number boards get wrong: they hear "credentials expire in an hour" and relax, when the exposure window is really "until the SSRF is patched," which in my reports averages a quarter or more. Volume math: enumerating every role's trust policy in a 300-role account is one paginated call series, a couple of minutes -- an entire trust review for the cost of a lunch order, which is why it is inexcusable nobody inside did it.

## Tag-based conditions move the boundary to a data value

Resource tags look like metadata, but when IAM conditions reference them -- `ssm:StartSession` restricted to instances tagged `Environment=dev`, for example -- write permission on the tag itself becomes the escalation primitive: an `ec2:CreateTags` grant on production re-labels an instance into the "dev" pool, and the policy never lied, it evaluated exactly as written. I check every condition key referencing `aws:ResourceTag/*` for who can write the tag, and I have turned modest tagging permissions into shell on database hosts more than once this way. The deeper point: ABAC moves the trust line from role definitions to data values, and data values are usually writable by someone nobody considered a threat.

## Logging is an incident-response decision priced in dwell time

CloudTrail management events are on by default; data events are off by default, and data events are where S3 reads of stolen objects live. The review question is not "is CloudTrail enabled" but "if I exfiltrate 40 GB from a bucket tonight, which log entry tells you tomorrow, how long is its retention, and who reads it". When the answer is silence, the account's real posture is the attacker's dwell time. Short-lived STS credentials make credential theft survivable -- if and only if logging exists to reconstruct what the assumed session did. I price logging findings as IR pre-positioning, not hygiene. Wiring S3 data events on is one command, which makes the default-off posture a choice rather than an accident:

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
| No S3 data events | CloudTrail event selectors | silent exfiltration | cost talk, then minutes |

That last column is the argument I use with engineering leadership: the expensive rows are the ones that only matter when the cheap ones have already failed, and the cheap ones are cheap because someone already did the thinking.

## Opsec cost accounting for the assessor

Even authorized review work has a noise budget, and in AWS it is paid in CloudTrail entries. Read-only enumeration (`get-caller-identity`, `list-roles`, `simulate-principal-policy`) is cheap: management events at a few dozen calls, indistinguishable from a busy console session. The expensive items, in rising order: `get-account-authorization-details` (a single large response but a known recon signature), `simulate-principal-policy` at scale (one event per simulation), any `Create*` API call (persistence-grade alerts), and -- loudest of all -- GuardDuty-triggering primitives like querying metadata from an unusual source or calling `sts:AssumeRole` across many roles in sequence, which maps to the Discovery tactic. When the client's SOC is watching, I announce the simulation window in writing. The discipline is the same one I demand of red teamers: every API call you make is a sentence written into someone's log; make sure each sentence is one you are willing to read aloud in the debrief.

## Secrets, sessions, and the paths to shell

Secrets Manager and Parameter Store hold the credentials to every downstream system, so `secretsmanager:GetSecretValue` and `ssm:GetParameter*` grants get enumerated first. The fastest standing-path check I know: whether `ssm:StartSession` reaches production instances, because Session Manager produces shell through the SSM agent with no inbound port, no bastion, and (unless logging is explicitly enabled for the session) no shell transcript. One recent review still makes my point: the client's audit had passed because no security group anywhere allowed inbound SSH, and their runbooks had quietly migrated every engineer to Session Manager two quarters earlier. The control they certified and the channel their humans actually used had diverged completely, and nobody had noticed because both were technically named "access".

## Failure modes during the review

The review itself fails in predictable ways. Simulate-vs-actual mismatch: `simulate-principal-policy` says Deny but the production role demonstrably performs the action -- the usual cause is a permissions boundary, an SCP, or a resource policy the simulator was not told about. The wrong recovery is trusting the simulator output and writing a false finding; the right one is re-running with `--permissions-boundary-arn` supplied and checking resource policies. The credential report fails silently too: `generate-credential-report` is asynchronous, and fetching immediately returns the *previous* report or a "report does not exist" state. Always sleep-and-retry until the report's `GeneratedTime` is newer than your request. And the biggest one: trust-policy review that stops at `Principal` -- conditions like `aws:PrincipalOrgID` or `StringEquals aws:SourceArn` can make an apparently wild policy safe, while a *narrow-looking* ARN pattern with a wildcard in the wrong position (`arn:aws:iam::111122223333:role/*-deploy`) is exploitable. Wrong recovery: flag every asterisk as critical. Right recovery: evaluate the full condition block per role; a quarter of the initial flags usually dissolve, and the survivors are the real findings.

## What I would attach my name to

A CIS score is a floor inspection. Attackers do not inspect floors; they walk the path of least resistance your identity model accidentally paved. Review the trust policies, the metadata service, and the tag writes first, and let the benchmark confirm what is left over.

## The dialectic: the strongest defense, stated honestly

The strongest AWS posture I have reviewed: permission boundaries and SCPs capping every role, no long-lived IAM users anywhere -- OIDC-federated CI and SSO for humans, IMDSv2 enforced with hop limit 1, CloudTrail with organization-level data events on S3 and Lambda, and roles whose trust policies use external IDs and condition keys on source ARNs. Stated that way, the classic chain -- SSRF to metadata, grab credentials, escalate -- dies at hop one.

The bypass evolution against that posture, each rung earned in the field. IMDSv2 dies to the SSRF that speaks HTTP PUT: many sinks allow method control, and a token request is two requests, not one. Boundaries die to the services they do not cover: a role that can invoke Lambda executes in a context reading its own credentials from the environment. Trust policies die to the wildcard that survived review: a condition that looks restrictive but tests the wrong key. Data events die to the services where they are not enabled -- Secrets Manager, RDS Data API, AppSync -- each a quiet exfil channel. The defense holds where the boundary set is maintained against the service catalog's growth -- a treadmill, not a project. It genuinely holds on the human plane: SSO-federated humans are the best-governed identity class I see.

## End-to-end trace: one credential, from role assumption to exfil

Follow one artifact: a set of temporary credentials for a workload role, stolen from a compromised container.

1. Context. The attacker has RCE in a pod on an EKS node. Transition: code execution becomes access to a credential source.
2. Token read. The attacker reads the projected service account token -- an OIDC JWT, renewable. Transition: credential source becomes a mintable AWS identity.
3. Exchange. The token is presented to STS AssumeRoleWithWebIdentity against the cluster's OIDC provider; the role's trust policy trusts the provider and the subject claim. Transition: cluster identity becomes four hours of session-bound AWS credentials.
4. Recon. Bucket listing and secret reads under the workload's usual prefixes. Transition: credentials become data access.
5. Boundary check. The permission boundary attached to the role denies iam:CreateUser and iam:PassRole. The attacker pivots instead to `s3:GetObject` on a bucket with data events disabled. 
6. Exfil. Data leaves through the allowed path, leaving only the S3 access log -- if it was ever enabled, which data-event enablement does not imply.

The audit lesson is in step 5: the boundary worked, and its work is invisible in the logs.

## Actor tiers: the same account, three opponents

Script kiddie: grabs the credentials from a paste site and runs the console, tripping session anomalies within the hour.

Organized intrusion set: uses the stolen role sparingly, prefers read-only enumeration, rotates between regions to dilute per-region baselines, and stages exfil through a new bucket in the same account, because intra-account transfer defeats most egress detection. The tell is the role calling services it has never touched in its baseline.

Advanced actor: never assumes the role a second time. They create a durable quiet capability -- an OIDC provider trusting their infrastructure, or a Lambda under a benign role -- and let the workload's own traffic carry their actions. No anomalous identity appears in CloudTrail; every action comes from a pre-existing one.

## Detection engineering artifact: Splunk for the never-before-called service

The rule keyed on identity novelty rather than threat lists:

```spl
index=cloudtrail eventSource=* errorCode=success
| stats values(eventSource) as services, count by user.identityArn
| join user.identityArn [| inputlookup role_baseline.csv | fields user.identityArn, known_services]
| eval novel=mvfilter(NOT match(known_services, eventSource))
| where mvcount(novel) > 0
```

False-positive budget: legitimate role expansion happens on every deploy -- in a 300-role account I measured five to fifteen novel identity-service pairs per week. Cost it accordingly: one analyst block per week, one lookup refresh per catalog change. Without the maintained baseline, the query produces hundreds of rows daily and dies of noise within a week.

## What I would hunt next

Three surfaces. The quiet CloudTrail classes: every service whose data events are off by default -- Secrets Manager, RDS Data API, AppSync; that list is the exfil menu. And the boundary blind spot: permissions boundaries do not constrain -- `lambda:InvokeFunction`, `states:StartExecution` -- where the effective privilege is the invoked code's. The paper permissions are legible; hunt the paths the paper does not describe.

## Proof of concept

`v5-poc/aws-security-review-notes-poc.py` is the trust-policy review as a runnable audit: it walks role documents and launch templates in the exact JSON shape `aws iam list-roles` and `describe-launch-templates` return, grading the conversion classes -- wildcard principals, partner-root trusts without `sts:ExternalId`, ARN wildcards in the suffix position, and IMDSv1 fleets.

```
for arn in arns:
    if arn.endswith(":root") and "ExternalId" not in json.dumps(
            st.get("Condition", {})):
        add("HIGH", "role %s: %s, no ExternalId condition" % (name, arn))
    if "*" in arn and re.search(r"/[^/]*\*[^/]*$", arn):
        add("MED", "role %s: wildcard in ARN suffix position (%s)" % (name, arn))
```

Expected output on the embedded fixtures: HIGH lines for the wildcard-principal role, the partner trust without ExternalId and the `HttpTokens: optional` template; MED lines for the suffix wildcard and hop limit 2; then "SUMMARY: 7 findings (3 HIGH)" and exit 1, so CI can gate on the export.

## The lab

`v5-lab/aws-security-review-notes-lab.yml` runs the audit offline against its fixtures -- no credentials, no network -- with a 20-minute recipe for exporting real roles from a personal sandbox account and re-running the same logic against the live JSON.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
