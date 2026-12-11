# Leaked AWS key abused from four IPs, then a public S3 bucket

## What happened

GitGuardian emailed an alert that an AWS API key from the `FrothlyBeers/BrewingIOT` GitHub repository was exposed. Two seconds earlier, an IAM user named `web_admin` had started making calls from several IPs. The calls were automated and almost all denied. About 20 minutes after the abuse began, another user (`bstoll`) disabled the key. Roughly 3.5 hours later, `bstoll`'s credentials were used from a different IP, in a session with no MFA, to make the S3 bucket `frothlywebcode` readable and writable by everyone on the internet. The logs show no change that closed it again.

The alert emails do not name the key. I link the leaked key to `web_admin` because the abuse starts within two seconds of the alert, so this is very likely, not confirmed.

## When (UTC)

Splunk shows these times 4 hours earlier. Everything is on 2018-08-20.

| Time | Who and from where | What happened |
|------|--------------------|---------------|
| 09:15:59 | GitHub | Notifies three addresses, including `bstoll@froth.ly`, that a personal access token was added to the account |
| 09:16:12 | `web_admin` from 35.153.154.221 | First calls. `GetSessionToken` succeeds. `CreateUser`, `CreateAccessKey`, `DeleteAccessKey` and `ListAccessKeys` are denied |
| 09:16:14 | GitGuardian | Alert: "Aws apikey exposed on GitHub" for `FrothlyBeers/BrewingIOT` |
| 09:16:14 | `web_admin` from 139.198.18.205 | Starts a burst of 637 calls that continues until 09:28:54 |
| 09:16:18 | `web_admin` from 209.107.196.112 | One denied `ListAccessKeys` from a Windows Server 2012 R2 client |
| 09:16:53 | AWS | Support case email sent to the same recipients |
| 09:27:06 | `web_admin` from 82.102.18.111 | Two more calls |
| 09:28:54 | `web_admin` | Last call from this key |
| 09:34:50 | `bstoll` from 157.97.121.132 | Azure AD sign-in from Denver on Windows 10 with Edge. MFA requirement satisfied |
| 09:35:27 | `bstoll` from 157.97.121.132 | AWS console login from the same IP and the same browser. No MFA |
| 09:36:12 | `bstoll` from 157.97.121.132 | Sets `web_admin`'s access key to Inactive |
| 12:19:44 | `bstoll` credentials | A new session is created. No login event exists for it in the data |
| 13:01:31 | `bstoll` from 107.77.212.175 | Reads the bucket's ACL, policy, encryption and versioning settings (15 requests in 17 seconds) |
| 13:01:46 | `bstoll` from 107.77.212.175 | `PutBucketAcl` on `frothlywebcode`. Grants READ and WRITE to AllUsers. No MFA |

**Response time:** 19 minutes 58 seconds from the GitGuardian alert to the key being disabled, and 20 minutes from the first abuse.

## Proof

### 1. The leak was announced by email

![Leak alert emails](../screenshots/01-aws-key-and-s3/01-leak-alert-emails.png)

The Microsoft 365 message trace shows the GitHub token notice (09:15:59), the GitGuardian alert (09:16:14) and the AWS support case (09:16:53), each sent to the same three recipients. Two of them are not company addresses: a personal webmail address and an EC2 hostname. The AWS case email to the personal address shows `Failed`.

### 2. The key was tested from many places at once

![web_admin activity](../screenshots/01-aws-key-and-s3/02-web-admin-multi-ip-denied-calls.png)

Within six seconds the same key is used from three IPs with different client setups (two Linux, one Windows Server), all through the Python AWS SDK (Boto3). The calls that fail are account-changing ones: `CreateUser`, `CreateAccessKey` and `ListAccessKeys`, plus `CreateDefaultVpc` and `DescribeKeyPairs`, which return `Client.UnauthorizedOperation`.

![web_admin source IPs](../screenshots/01-aws-key-and-s3/03-web-admin-source-ips.png)

646 events from four IPs between 09:16:12 and 09:28:54, with 637 from 139.198.18.205. Only 17 of the 646 succeeded: 16 `GetCallerIdentity` calls and one `GetSessionToken`. The key could confirm who it was and nothing more. The other 629 calls returned errors.

### 3. The key was disabled by someone who looks like the real user

![Access key set to Inactive](../screenshots/01-aws-key-and-s3/04-containment-key-set-inactive.png)

`bstoll` runs `UpdateAccessKey` on `web_admin` with status `Inactive` at 09:36:12. The key's last use was 09:28:54, so no calls followed the disable.

![Console login without MFA](../screenshots/01-aws-key-and-s3/05-console-login-without-mfa.png)

![Azure AD sign-ins](../screenshots/01-aws-key-and-s3/06-azure-ad-sign-ins.png)

The AWS console login at 09:35:27 came from 157.97.121.132 with a Windows 10 Edge browser. Azure AD recorded a sign-in at 09:34:50 for the same user from the same IP and the same browser, with MFA satisfied. That makes this login consistent with the real user responding to the alert. The AWS login itself did not use MFA.

### 4. The bucket was opened to everyone

![PutBucketAcl raw event](../screenshots/01-aws-key-and-s3/07-bucket-acl-change-raw-event.png)

The raw CloudTrail event shows `bstoll`, from 107.77.212.175 through the AWS console, calling `PutBucketAcl` on `frothlywebcode`, with `mfaAuthenticated` set to `false` and grants to the `AllUsers` group.

![ACL permissions](../screenshots/01-aws-key-and-s3/08-acl-grants-read-write.png)

The grants to AllUsers are **READ and WRITE**. Anyone on the internet could list and download the bucket's contents and also upload or overwrite objects.

## Impact and confidence

- **Confirmed:** `frothlywebcode` was readable and writable by everyone from 13:01:46Z. I searched for other bucket-policy and public-access changes (`PutBucketPolicy`, `DeletePublicAccessBlock`) and found none, so the logs show nothing that closed it.
- **Confirmed:** the `web_admin` key was abused from four IPs and, from what the logs show, could do nothing beyond identity checks.
- **Very likely, not confirmed:** the key in the GitGuardian alert is the `web_admin` key, based on timing.
- **Not determined: whether `bstoll` made the bucket change deliberately.** Signs of a routine change: the session browsed the bucket's settings for 17 seconds first and made about 295 console calls over 30 minutes. Signs of a compromised session: a new IP and browser string, no MFA, and a session created at 12:19:44 with no login event. Unlike the 09:35 login, nothing ties the 13:01 session to the MFA-verified device. Treat it as an exposure and confirm with `bstoll` through a separate channel.
- **Not determined: whether anyone read from or wrote to the open bucket.** The S3 access logs I reviewed show reads from `splunk_access` before the change, which look like inventory collection, and a read by an AWS Config role. I did not finish checking the remaining sources for anonymous requests after 13:01:46Z.

## MITRE ATT&CK

| Technique | Status |
|-----------|--------|
| T1552.001 Unsecured Credentials: Credentials In Files | Likely. An API key exposed in a code repository |
| T1078.004 Valid Accounts: Cloud Accounts | Observed. `web_admin` key used from four IPs |
| T1087.004 Account Discovery: Cloud Account | Observed. `ListAccessKeys` and identity checks |
| T1136.003 Create Account: Cloud Account | Attempted and denied (`CreateUser`) |
| T1098.001 Account Manipulation: Additional Cloud Credentials | Attempted and denied (`CreateAccessKey`) |
| T1530 Data from Cloud Storage | Possible after 13:01:46Z. Not confirmed |

## Response I would take

1. Set the bucket back to private (`aws s3api put-bucket-acl --bucket frothlywebcode --acl private`) and turn on S3 Block Public Access.
2. Reach `bstoll` out of band to confirm whether the 13:01 change was theirs. If not, revoke the session, reset credentials and enable MFA.
3. Because WRITE was open, check the bucket's objects and version history for changes made after 13:01:46Z, especially if the bucket holds web code.
4. Review the S3 access logs for anonymous requests during the exposure window.
5. Rotate the `web_admin` key permanently, remove the key from the repository and its history, and review the GitHub account that received the token notice.
6. Make sure leak alerts reach the security team, not only individual and personal mailboxes.

## Lessons

- **Secrets scanning works, but only as fast as the response.** The leak alert and the abuse arrived within seconds of each other, and the key stayed live for 20 minutes. An automatic key disable on a leak alert would cut that to seconds.
- **Alert on public grants.** Any `PutBucketAcl` that grants AllUsers or AuthenticatedUsers should page someone immediately. Nothing in this data raised an alert, and the exposure stayed open for the rest of the logs.
- **Alert on one key from several IPs.** A single identity with many errors from more than one source IP in 15 minutes is a strong credential-abuse signal.
- **Require MFA** for AWS console sessions and sensitive changes. The user was MFA-verified in Azure AD minutes before an AWS login that had no MFA, which is why the 13:01 session can't be told apart from a stolen one.
- **Use preventive controls:** S3 Block Public Access at the account level, and AWS Config rules `s3-bucket-public-read-prohibited` and `s3-bucket-public-write-prohibited`.

Detection searches for these are in [detections/](../detections/).

## Limitations

- CloudTrail and S3 logs show what was called, not who was at the keyboard. IP ownership was not looked up.
- I did not list every other write action the `bstoll` session made.
- The S3 access-log check for outside requesters is incomplete (see Impact).
