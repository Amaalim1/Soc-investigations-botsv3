# Alert triage: endpoint protection blocks and a script login to Exchange Online

Two alerts that look worrying at first glance and need a decision. I cleared both with evidence, and each one produced a recommendation.

## Triage decisions

| Alert | First impression | Verdict | Action |
|-------|------------------|---------|--------|
| 170 Symantec Endpoint Protection behaviour blocks on four laptops | Possible malware activity (medium) | **False positive**, with a monitoring gap. 156 of 170 events (92%) are blocks on the Splunk forwarder's own files | Tune an exclusion for the forwarder. Check the remaining 14 events |
| Python script signs in to Exchange Online with no MFA | Possible credential abuse (high) | **Benign true positive.** Automated collection from a company cloud host. Hardening finding | Confirm with the owner, move to app-based authentication, allow-list the source |

---

## Alert 1: Symantec behaviour blocks

### What fired

170 events in `symantec:ep:behavior:file`, all with action `Blocked`. The log's `host` field is the management server (`SEPM`), so the real endpoint is only in the raw text. I extracted it with a regular expression to see which machines were affected.

### Proof

![Blocks by caller](../screenshots/02-alert-triage/01-symantec-blocks-by-caller.png)

Grouping by endpoint, rule and the program that triggered the block gives four endpoints (BTUN-L, JWORTOS-L, BGIST-L and PCERF-L):

- **149 events:** `splunkd.exe` from `C:/Program Files/SplunkUniversalForwarder` blocked by the rule "File and Folder Access Attempts" (56 on BTUN-L, 49 on JWORTOS-L, 42 on BGIST-L, 2 on PCERF-L).
- **7 events:** `getendpointinfo.exe`, also from the Splunk forwarder folder (the `TA-remote_endpoint_info` add-on), blocked by "Prevent modification of system files" on BGIST-L.
- **14 events:** `svchost.exe` (8) and `RuntimeBroker.exe` (5) under rules that block the Security and Sharing tabs, plus one `cmd.exe` event.

![Raw Symantec events](../screenshots/02-alert-triage/02-symantec-raw-events.png)

The raw events show what the blocks were. On BGIST-L at 09:36:08Z, `getendpointinfo.exe` was blocked from writing and deleting `msvcr90.dll`, `msvcm90.dll` and `msvcp90.dll` in `C:/Windows/Temp/_MEI11722/`. The `_MEI` folder name is what executables packaged with PyInstaller create when they unpack their runtime libraries, which fits a packaged Splunk helper. Another event shows `cmd.exe` blocked while running `win_listening_ports.bat` from the Splunk Windows add-on.

### Decision

**False positive.** 92% of the events are the Splunk forwarder doing its normal work: reading files, unpacking its own libraries and running its own scripts. Nothing in these events points to malware.

The 14 other events are Windows shell components (`svchost.exe`, `RuntimeBroker.exe`) tripping user-interface rules that block the Security and Sharing tabs. I did not inspect their targets, so I rate them low risk and not cleared.

### Why it still matters

Endpoint protection that blocks the log forwarder can blind the SOC on that host. `splunkd.exe` was blocked on 14 distinct targets on each of three laptops, so some log sources may not have been collected. Noise like this also trains analysts to ignore the real alert.

### Lessons

- Add a tuned exclusion for the Splunk forwarder's install path and add-on scripts in the endpoint protection policy, instead of disabling the rules.
- Alert when a forwarder stops sending or reports blocked reads, so a blocked agent doesn't go unnoticed.
- Review the 14 non-Splunk events by target to confirm they are harmless UI-rule noise.

---

## Alert 2: Python script login to Exchange Online

### What fired

Azure AD recorded a successful sign-in on 2018-08-20 at 09:27:58Z for `jacobsmythe@frothly.onmicrosoft.com` to **Office 365 Exchange Online**, with device information `Python Requests 2.12`, from IP 34.215.24.225 (Boardman, Oregon), and **MFA not required**.

![Azure AD sign-in](../screenshots/02-alert-triage/03-azure-ad-python-sign-in.png)

This pattern warrants a look: a scripting library, a single-factor login, and a source IP outside the office.

### Checks

1. **Is the IP a known company host?** 34.215.24.225 appears in 30,486 events across 11 sources between 09:00 and 09:36Z, including host-level logs (`netstat`, `lsof`, `syslog`), firewall logs, VPC flow logs and DNS. A machine that shows up in internal telemetry like this is one the organisation monitors.

![The IP across sources](../screenshots/02-alert-triage/04-collector-ip-across-sources.png)

2. **Does it have a data-collection role?** The same IP is the source of the `splunk_access` user's reads of S3 bucket settings (see Incident 01). One host reading AWS settings and signing in to Microsoft 365 with a script fits a data collector that pulls logs from several services.
3. **Does the location fit?** Boardman, Oregon is consistent with an AWS Oregon region host, which matches a cloud-hosted collector.

### Decision

**Benign true positive.** The login is real, but it is automation, not an attacker. Confidence is moderate to high. I inferred the host's role from its telemetry and have not seen an asset inventory, so the owner should confirm it.

### Hardening finding

A named user account is used for scripted access with no MFA. If that password leaked, nothing else would stop a login. Better options:
- Use an app registration with the minimum permissions in place of a user account.
- Restrict the sign-in with a Conditional Access rule to the collector's IP.
- Allow-list this source in the alert so the next analyst doesn't have to repeat this investigation.

### Lesson

A rule that flags script user agents without MFA is useful, but it needs an allow-list of known collectors. Without one it either floods the queue or gets turned off.

---

## MITRE ATT&CK

No adversary technique was confirmed in either alert. Both were cleared as benign activity.

## Limitations

- I did not inspect the targets of the 14 non-Splunk Symantec events.
- The Azure AD data has only two sign-in events, so I could not compare this login against a longer history for the account.
- Ownership of 34.215.24.225 is inferred from its logs, not an asset inventory.
- Detection searches for both alerts are in [detections/](../detections/). Rules 4 and 5 have not been run as scheduled searches.
