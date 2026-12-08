# AWS Security Review Notes

Field notes from AWS account security reviews I have run or supervised over the last decade, mapped where it makes sense to the CIS AWS Foundations Benchmark. The framing here is attacker-first: the benchmark tells you what a compliant account looks like, but it does not tell you which deviation actually gets you breached. That ordering is what these notes are for.

## Where the benchmark stops and the attacker starts CIS

will flag root account usage, missing MFA, and absent CloudTrail multi- region trails, and you should check all of those in the first hour. But in live engagements the initial access is almost never the root account. It is a long-lived IAM access key committed to a repository, an STS role trust policy that accepts any principal in a partner account, or an EC2 instance with IMDSv1 still enabled sitting behind an SSRF-able web application. I have delivered client data exfiltration reports where every individual CIS control passed and the account was still fully compromised through an `ssm:StartSession` grant on a tag the attacker could set themselves. The lesson: treat the benchmark as the floor, then work the escalation graph.

## How I approach the account

I assume a read-only role and stay in it. The first pass is inventory, not finding- hunting: `aws sts get-caller-identity`, then enumerate identities with `aws iam list-users`, `aws iam list-roles`, and pull trust policies with `aws iam get-role --role-name X`. Trust policies are where the money is. I am looking for `Principal: {"AWS": "*"}` combined with a condition block that a determined attacker can satisfy, external IDs that are guessable or absent, and roles trusted by federated providers whose audience values I can obtain. The second pass is effective permissions: `aws iam simulate-principal-policy` against the specific actions that matter (`s3:GetObject` on sensitive prefixes, `kms:Decrypt`, `ssm:GetParameter` by path). Reading policy JSON and guessing joins is how you produce false findings; simulation is how you produce ones that survive triage.

## What scanners miss

Posture tools will happily report that GuardDuty is enabled. None of them will tell you that the GuardDuty findings route to an SNS topic nobody subscribes to, which I have seen at more than one client. Scanners also miss conditional logic: a bucket policy that denies `s3:GetObject` unless `aws:SecureTransport` is true is fine, but one that conditions on a UserAgent string or an IP range that includes a shared corporate egress is not. CloudTrail data events are another blind spot - the control says "S3 data events enabled", the reality is enabled for two buckets out of four hundred because someone configured it manually in the console years ago. Verify coverage with a canary read and confirm it lands.

## Edge cases that decide the finding

Permission boundaries and SCPs interact in ways that break naive analysis. An identity policy with `s3:*` means nothing if an SCP denies it, and conversely a restrictive identity policy is not a control at all if the role also carries an administrator role assumption the boundary does not constrain. Watch for `iam:PassRole` paired with a compute service - `ec2:RunInstances` with PassRole on an arbitrary instance profile is a clean escalation to whatever that profile holds, and I have used it more times than I can count. Also check key policies on KMS: a customer-managed key whose policy grants `kms:Decrypt` to `aws:PrincipalOrgPaths` wider than the data it protects quietly defeats your encryption story.

## Detection and reporting angle Report findings

as chains, not as control gaps. "Role X can PassRole to instance profile Y, which holds S3 read on bucket Z containing PII" is a finding an engineer can prioritize; "excessive IAM permissions" is noise they will defer forever. Evidence should include the exact CLI calls and a redacted simulate-principal-policy output so the client can reproduce. For detection recommendations, anchor on CloudTrail: which event names, on which resources, would have caught the chain at which step.

Scope and authorization. All content assumes an authorized engagement with written scope and read-only or explicitly granted credentials. Never test against accounts you do not own or are not contracted to assess.