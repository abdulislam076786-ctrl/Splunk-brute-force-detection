# SSH Brute Force Detection with Splunk

A home SOC lab where I simulate an SSH brute force attack and detect it in Splunk using Windows authentication logs. The goal was to understand how a SIEM detects brute force the way Splunk or Wazuh would in a real SOC.

## Lab Setup

| Machine | Role | Details |
|---|---|---|
| Kali Linux (VM) | Attacker | Runs Hydra against the victim over SSH |
| Windows 10 laptop | Victim | OpenSSH Server + Splunk Universal Forwarder |
| Windows laptop | SIEM | Splunk Enterprise, receiving logs on port 9997 |

The forwarder on the victim ships Windows Security logs to the Splunk indexer.

## The Attack

On Kali, I made a small password list ending in the correct password, then ran Hydra:

```
hydra -l labuser -P pass.txt ssh://<victim-ip> -t 1 -V
```

Hydra tried each password in turn and found the valid one. I created a dedicated `labuser` account as the target so my real account was never at risk.

## The Detection

Failed logins in Windows are Event ID **4625**, and a successful login is **4624**. The signature of a brute force is many 4625s from one source, sometimes followed by a 4624 (meaning the attacker got in).

Search to count failed logins per account:

```
index=* EventCode=4625 | stats count by Account_Name | where count > 5
```

![Failed logins in Splunk](screenshots/failed-logins.png)

## The Alert

I saved the search as a scheduled alert that runs every 5 minutes (cron `*/5 * * * *`) over the last 15 minutes, triggering when any account crosses the failed-login threshold. Severity: High.

![Triggered alert](screenshots/triggered-alert.png)

## The Dashboard

A timechart of failed logins per minute. The spikes line up exactly with the two attacks I ran.

```
index=* EventCode=4625 | timechart span=1m count
```

![Brute force dashboard](screenshots/dashboard.png)

## What I Learned / Limitations

- **4625 vs 4624**: knowing the difference is the core of login-based detection.
- **Detection is not prevention.** This lab detects the attack; it does not stop it. Real prevention would be an account lockout policy, MFA, and strong passwords.
- **Windows SSH does not log the source IP in Event 4625** — it leaves the field blank. The attacker IP actually lands in the `OpenSSH/Operational` log, which would need to be onboarded separately to attribute and block the source. A clear next step.

## How a SOC would respond

On this alert, an L1 analyst would disable the targeted account, block the source IP at the firewall, check whether a 4624 followed (possible compromise), and escalate to L2 if it did.
