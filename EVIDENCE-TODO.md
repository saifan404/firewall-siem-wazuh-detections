# Evidence still needed

Save each screenshot in `evidence/` with the exact file name below. Crop to the relevant pane, keep the hostname or dashboard header visible, and redact serial numbers, device IDs and licence details before saving. Where the source is CLI output, also paste the text into the thread so it can go into the README as a code block.

| # | File | What it must show | How to capture | Done |
|---|---|---|---|---|
| 01 | `01-wazuh-agents.png` | DC-01 and WEB-DMZ-01 **Active** | Dashboard > Agents management > Summary | ☐ |
| 02 | `02-firewall-logs-arriving.png` | PAN-OS and FortiGate events side by side | Threat Hunting > Events, filter `rule.groups: (paloalto or fortigate)` | ☐ |
| 03 | `03-logtest-decoder.png` | A real PAN-OS auth-fail line decoded with `srcip`, `dstuser` and rule 100100 | `sudo /var/ossec/bin/wazuh-logtest` on WAZUH-01 | ☐ |
| 04 | `04-alert-portscan.png` | Rule 100110 with T1046 | [trigger D1](tests/trigger.md#d1-port-scan-100110-t1046) | ☐ |
| 05 | `05-alert-bruteforce.png` | Rule 100120 (and 100122 if run) with T1110 | trigger D2 | ☐ |
| 06 | `06-alert-login-after-bruteforce.png` | Rule 100130 with T1110 and T1078 | trigger D3 | ☐ |
| 07 | `07-alert-config-change.png` | Rule 100140 or 100141 with T1562, showing the time | trigger D4 | ☐ |
| 08 | `08-alert-threat-list.png` | Rule 100150 with T1071 | trigger D5 | ☐ |
| 09 | `09-alert-large-upload.png` | Rule 100160 with T1048 and the byte count | trigger D6 | ☐ |
| 10 | `10-alert-domain-admins.png` | Rule 100170 with T1098 | trigger D7 | ☐ |
| 11 | `11-alert-log-cleared.png` | Rule 100180 with T1070.001 | trigger D8 | ☐ |
| 12 | `12-mitre-dashboard.png` | MITRE ATT&CK view with the eight techniques hit | Threat intelligence > MITRE ATT&CK | ☐ |

## Text to paste back

- `sudo /var/ossec/bin/wazuh-control info` (installed Wazuh version)
- One raw syslog line each: PAN-OS traffic deny, traffic end, system auth-fail, auth-success, config; FortiGate admin login failed, login successful, config change. Serials and device IDs are redacted before commit.
- `wazuh-logtest` output for each of those lines
- Any alert from runbook step 6 that was not one of your triggers (becomes a tuning note)
- Whether the inside-window config change (D4) stayed silent
