# Firewall log SIEM with Wazuh and MITRE-mapped detections

[![CI](https://github.com/saifan404/firewall-siem-wazuh-detections/actions/workflows/ci.yml/badge.svg)](https://github.com/saifan404/firewall-siem-wazuh-detections/actions/workflows/ci.yml)

**Problem:** firewall logs usually sit in the firewall. Nobody sees a port scan, a guessed admin password or an out-of-hours rule change until it is too late.
**Built:** a Wazuh SIEM that ingests Palo Alto and FortiGate syslog plus Windows DC and Linux agent logs, with eight detections mapped to MITRE ATT&CK, a Sigma twin for each, and a CI pipeline that runs every rule through the real Wazuh engine.
**Result:** all eight detections pass 81 automated checks on Wazuh 4.14.11 against synthetic sample logs (positive and negative cases). Lab triggers: <measured value> of 8 fired. *(Lab in progress: lab results are filled in only from real alerts.)*

**Skills and tools:** Wazuh 4.14 · SIEM · Detection engineering · MITRE ATT&CK · Sigma (correlation rules) · Palo Alto NGFW (PAN-OS 11.1) · FortiGate (FortiOS 6.4) · Windows Security auditing · Linux sshd · Syslog · CDB threat lists · Docker · GitHub Actions · gitleaks

## Architecture

```mermaid
flowchart LR
    T["Test host (outside)<br/>198.51.100.100"] -. "test traffic" .-> PA["PA-FW1<br/>Palo Alto"]
    PA -->|syslog| WZ["WAZUH-01<br/>manager + indexer + dashboard"]
    FGT["FGT-BR<br/>FortiGate"] -->|syslog| WZ
    DC["DC-01<br/>(agent)"] --> WZ
    LX["WEB-DMZ-01<br/>Linux (agent)"] --> WZ
```

| Component | Address | Notes |
|---|---|---|
| WAZUH-01 | 192.168.100.50 (mgmt), 10.10.20.50 (servers) | Ubuntu 24.04, all-in-one, 8 GB |
| PA-FW1 | 192.168.100.11 | From [P1](https://github.com/saifan404/paloalto-enterprise-edge-ha) |
| FGT-BR | 192.168.100.41 | From [P3](https://github.com/saifan404/fortigate-sdwan-ipsec-interop) |
| DC-01 / WEB-DMZ-01 | 10.10.20.10 / 172.16.10.10 | Wazuh agents |

Full addressing, routes and RAM plan: [docs/topology.md](docs/topology.md).

## Detection catalogue

| ID | Detection | MITRE | Data source | Trigger | Evidence | Tuning notes |
|---|---|---|---|---|---|---|
| 100110 | One source denied on 20+ ports in 60 s | T1046 | PAN-OS traffic (deny) | [`nmap -sS` from outside](tests/trigger.md#d1-port-scan-100110-t1046) | 04 *(pending)* | Exclude scanner and monitoring sources |
| 100120-100122 | 5+ failed logins from one source in 2 min | T1110 | PAN-OS system, FortiOS event, sshd | [wrong admin password ×5](tests/trigger.md#d2-brute-force-100120--100121--100122-t1110) | 05 *(pending)* | Saved wrong passwords in scripts |
| 100130 | Login success after a brute-force alert | T1110, T1078 | Same as above | [correct password after D2](tests/trigger.md#d3-login-after-brute-force-100130-t1110--t1078) | 06 *(pending)* | Admin who mistyped five times |
| 100140-100143 | Firewall config change outside Mon-Fri 10:00-16:00 | T1562 (v20: T1686.002) | PAN-OS config, FortiOS event | [commit at 02:00](tests/trigger.md#d4-config-change-outside-the-change-window-100140--100141-t1562) | 07 *(pending)* | Approved emergency changes |
| 100150 | Traffic to an IP on the lab threat list | T1071 | PAN-OS traffic | [`curl` to 198.51.100.200](tests/trigger.md#d5-threat-list-destination-100150-t1071) | 08 *(pending)* | Shared hosting / CDN on feeds |
| 100160 | 50 MB+ upload to an unknown destination | T1048 | PAN-OS traffic (end) | [60 MB TLS upload](tests/trigger.md#d6-large-upload-to-an-unusual-destination-100160-t1048) | 09 *(pending)* | Backups, updates, cloud sync |
| 100170 | User added to Domain Admins | T1098 | Windows Security 4728 | [`Add-ADGroupMember`](tests/trigger.md#d7-user-added-to-domain-admins-100170-t1098) | 10 *(pending)* | Planned admin onboarding |
| 100180 | Security audit log cleared | T1070.001 (v20: T1685.005) | Windows Security 1102 | [`wevtutil cl Security`](tests/trigger.md#d8-security-log-cleared-100180-t1070001) | 11 *(pending)* | Announced rebuilds |

Rules: [rules/local_rules.xml](rules/local_rules.xml) (each block carries its false-positive note). Sigma twins: [sigma/](sigma/).

MITRE IDs: the Wazuh rules use the IDs in Wazuh 4.14's bundled ATT&CK database, so the dashboard can map them. ATT&CK v20 replaced two of them (T1562 and T1070.001, now under the new Defense Impairment tactic); the Sigma rules carry the v20 IDs.

## What I built

1. **Wazuh all-in-one** on Ubuntu with the official installation assistant ([docs/install.md](docs/install.md)).
2. **Agents** on the domain controller and a Linux DMZ server, with a least-privilege PA rule for the DMZ agent.
3. **Firewall logging:** a PAN-OS syslog profile and log forwarding profile on every rule plus system and config logs ([panos-log-forwarding-set.txt](configs/panos-log-forwarding-set.txt)); FortiGate `log syslogd` ([fortigate-syslog.conf](configs/fortigate-syslog.conf)); a Wazuh syslog listener that accepts only the two firewall IPs ([ossec-syslog.xml](configs/ossec-syslog.xml)).
4. **Decoders, rules and lists:** the stock PAN-OS and FortiOS decoders, plus one added PAN-OS decoder that extracts the admin's source IP and user from login events ([why](docs/design-decisions.md)); eight detections as child rules of the stock ruleset; two CDB lists.
5. **Triggers:** one safe, reversible lab trigger per detection ([tests/trigger.md](tests/trigger.md)).
6. **Tuning** from an hour of normal lab traffic.

Step-by-step: [docs/runbook.md](docs/runbook.md). Why each choice: [docs/design-decisions.md](docs/design-decisions.md).

## Verification

**Automated (done):** [tests/logtest-container.sh](tests/logtest-container.sh) starts the official `wazuh/wazuh-manager:4.14.11` image, loads the repo's files the way the runbook does, and runs every line in [tests/samples/](tests/samples/) through `wazuh-logtest` (Windows events through the agent queue). Each detection has positive and negative cases, for example 4 failed logins plus a success must stay silent, and 49,999,999 bytes must not trip the 50 MB rule. CI runs it on every push, along with `sigma check` and gitleaks.

```
$ tests/logtest-container.sh
ok   d1-portscan-negative.log: 64508 64508 ... 64508
ok   d1-portscan-panos.log: 64508 ... 64508 100110 64508
ok   d2-d3-bruteforce-fortigate.log: 81606 81606 81606 81606 100121 100130
ok   d2-d3-bruteforce-panos.log: 100100 100100 100100 100100 100120 100130
ok   d2-d3-bruteforce-sshd.log: 5760 5760 5760 5760 100122 100130
ok   d2-negative-panos.log: 100100 100100 100100 100100 100101
ok   d4-config-change.log: 100140 100142 100142
ok   d5-threat-list-panos.log: 100150 100150 64507
ok   d6-exfil-panos.log: 100160 64507 64507
ok   d7-d8-windows.log: 100170 60141 100180

81 checks, 0 failures (manager clock is outside the change window)
```

The sample logs are **synthetic**, written from the vendors' documented log formats; they prove the rule logic, not the lab. Real log lines from the lab replace them as they are captured.

**Lab (pending):**

<!-- screenshot pending: evidence/01-wazuh-agents.png (agents active) -->
<!-- screenshot pending: evidence/02-firewall-logs-arriving.png (PAN-OS and FortiGate events) -->
<!-- screenshot pending: evidence/03-logtest-decoder.png (real PAN-OS log decoded) -->
<!-- screenshot pending: evidence/12-mitre-dashboard.png (MITRE ATT&CK view) -->

See [EVIDENCE-TODO.md](EVIDENCE-TODO.md).

## Results

| Measure | Value |
|---|---|
| Wazuh version installed | <measured value> |
| Detections fired from their lab trigger | <measured value> of 8 |
| False positives in one hour of normal traffic | <measured value> |
| Automated rule checks (synthetic samples) | 81 passed, 0 failed |

## Limitations and what I would do in production

- **Synthetic test samples** until lab captures replace them. Field positions in real PAN-OS 11.1 and FortiOS 6.4 logs may differ from the samples.
- **Single-node, UDP syslog.** Production would use TCP or TLS syslog (or a log collector), a multi-node indexer and retention sized to policy.
- **Port scan, threat list and large upload are PAN-OS only** in the lab. FortiGate traffic logs decode, but the branch has no internet path to trigger them.
- **Threat list is static.** Production would feed the CDB list from a threat-intel platform with expiry dates.
- **Change window is hard-coded** in the rules. Production would pull approved windows from the change system.
- **Check Point not ingested.** R81.20 (from [P2](https://github.com/saifan404/checkpoint-to-paloalto-migration)) could be added through Log Exporter.
- **The PAN-OS decoder file is a modified copy of Wazuh's** (GPL-2.0, credited in the file). Wazuh upgrades need a diff against the new stock file.

## How this maps to real-world work

Firewall teams own the richest network logs in most organisations but rarely write the detections on top of them. This project is that handover: getting multi-vendor firewall logs into a SIEM cleanly, writing detections a SOC can triage (each with a MITRE technique and a false-positive note), proving them with safe triggers, and keeping the rules portable through Sigma.

## Licence

MIT, except [rules/decoders/0505-paloalto_decoders.xml](rules/decoders/0505-paloalto_decoders.xml), which is a modified copy of a Wazuh file under GPL-2.0.
