# AWS Security Monitoring

I built a detection and alerting system for my AWS account: every high-risk action is recorded, and the dangerous ones reach my inbox within minutes. Everything is Terraform, so I can rebuild the whole system from code.

## Architecture

```mermaid
flowchart LR
    A[AWS account activity] --> B[CloudTrail<br/>multi-region trail]
    B --> C[(Private S3 bucket<br/>versioned, encrypted)]
    A --> D[EventBridge rules<br/>root login · SG changes · IAM changes]
    D --> E[Lambda<br/>formats the alert]
    E --> F[SNS topic]
    F --> G[My email]
    H[AWS Config] --> I[Rules: no public S3<br/>encrypted volumes]
```

## My security decisions

- **CloudTrail everywhere.** My trail is multi-region and includes global service events, so IAM changes are recorded too. Log file validation signs digest files, making tampering detectable.
- **The evidence protects itself.** Logs land in a private, versioned, encrypted bucket. The bucket policy allows only the CloudTrail service, and only from my own trail (`aws:SourceArn` condition). Versioning means deleted logs can be recovered.
- **Alerts on the dangerous doors.** EventBridge watches root logins, security group changes, and IAM user/key/policy/login-profile changes — the moves an attacker makes for persistence and access. I alert on both credential types, access keys and console passwords, because persistence can come through either door.
- **Turning off the cameras alerts loudest.** A fourth rule watches CloudTrail itself: stopping logging, deleting or updating my trail, or changing its event selectors all trigger an alert.
- **Least-privilege Lambda.** My alert function can publish to my one SNS topic and write its own logs. Nothing else.
- **No personal data in GitHub.** My alert email lives in a gitignored `terraform.tfvars`. The Lambda zip is a build artifact and is gitignored too.
- **Config for posture.** AWS Config records resource configuration continuously and checks two rules: S3 buckets must not allow public read, and EBS volumes must be encrypted.
- **Known limitation.** GuardDuty requires a paid-plan subscription; my account is on the AWS free plan, so the detector is not deployed. On a paid account I would enable it for managed threat detection over the same activity.

## The test I ran

I deliberately created a throwaway security group and opened SSH to `0.0.0.0/0` — the classic misconfiguration, attached to nothing so there was no real exposure. Within minutes my alert email arrived: event name, who did it, when, and from which IP. Then I deleted the group.

That is the point of the system: detection time measured in minutes, with CloudTrail as the forensic timeline if it had been real.

Testing also found my first gap: deleting the test security group produced no alert, because my rule watched rule changes but not group creation and deletion. I added `CreateSecurityGroup` and `DeleteSecurityGroup` to the rule and retested — both events now alert. A rule only catches the event names I list, so I test the negative cases too.

## Deploy and teardown

```powershell
cd terraform
terraform init
terraform plan
terraform apply
```

After apply, I confirm the SNS email subscription — without that click no alert is delivered. I destroy after testing to control cost: CloudTrail's first management-events trail copy is free, EventBridge/Lambda/SNS are effectively free at this volume, and AWS Config charges per recorded item, so it does not stay running.

## What I learned

- Logging is not detection. Records nobody watches only help after the invoice arrives; alerting on high-risk events is what shrinks detection time.
- A failed apply is not a failed system: Terraform state kept what succeeded, and the next plan showed exactly the one missing rule.
- Account plan limits are real constraints. I document what I cannot deploy and why, instead of pretending.
