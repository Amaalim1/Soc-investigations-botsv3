# SOC Investigations: BOTS v3

Hands-on SOC investigations using Splunk's public Boss of the SOC (BOTS) v3 dataset in a lab Splunk instance. Each write-up follows how a shift works: an alert or signal comes in, I decide whether it is real, scope it, say what I would do, and write the detection that would catch it sooner.

All data comes from a public training dataset. Nothing here comes from an employer or a production system.

## Incidents

| # | Investigation | Verdict | Sources |
|---|---------------|---------|---------|
| 01 | [Leaked AWS key abused from four IPs, then a public S3 bucket](incidents/01-leaked-aws-key-and-public-s3-bucket.md) | True positive, high severity. Key abuse contained in 20 minutes. Bucket exposed to READ and WRITE for everyone, not reverted in the logs | AWS CloudTrail, S3 access logs, Microsoft 365 message trace, Azure AD sign-ins |
| 02 | [Alert triage: endpoint protection blocks and a script login to Exchange Online](incidents/02-alert-triage-symantec-blocks-and-script-login.md) | Both cleared with evidence. One false positive with a monitoring gap, one benign true positive with a hardening finding | Symantec Endpoint Protection, Azure AD sign-ins, firewall, flow, host and DNS logs |

## Detections

Searches written from these investigations are in [detections/](detections/).

## Note on times

Screenshots show Splunk's local display time, which is 4 hours behind UTC (for example, 05:36:12 in a screenshot is 09:36:12Z). All times in the write-ups are UTC.
