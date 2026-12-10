# Design decisions

**Build on the stock Wazuh decoders, override only what is missing.** Wazuh 4.14 already decodes PAN-OS (0505) and FortiOS (0100) syslog. One gap blocked the brute-force correlation: PAN-OS puts the admin's source IP and user name only inside the free-text description of `auth-fail` / `auth-success` system logs. A decoder in `etc/decoders/` cannot add a sibling to a stock decoder (tested: siblings across files are ignored, and grandchild decoders are rejected), so the repo ships a copy of the stock file with one extra sibling and excludes the original with `decoder_exclude`. The copy keeps Wazuh's copyright and GPL-2.0 notice.

**Child rules of the stock rules, not new root rules.** Wazuh walks the rule tree and stops at the first matching branch, so a custom root rule for PAN-OS would never be reached once stock 64500 matches. Every detection hangs off a stock rule (`if_sid` / `if_matched_sid`), which also keeps the stock alerts working.

**One brute-force rule per source.** A single rule counting the `authentication_failed` group across all sources looked neater but fired after two failures in testing on 4.14.11. Three rules with `if_matched_sid` (PAN-OS 100100, FortiGate 81606, sshd 5760) count correctly. The follow-up rule 100130 does use `if_matched_group brute_force`, which tested correctly for all three sources.

**Thresholds.** Port scan: 20 distinct ports in 60 s (the playbook's definition); a client retrying one blocked port never fires because `different_field` requires distinct ports. Brute force: 5 in 2 minutes; higher than a mistyped password (tested: 4 failures and a success stays silent), low enough to catch a slow guess. Upload: 50 MB; above routine web use, below a real data dump. All are lab starting points, tuned in [runbook step 6](runbook.md#6-tuning).

**Regex for the byte threshold.** Wazuh rules have no numeric comparison, so `bytes_sent >= 50,000,000` is `^(?:[5-9]\d{7}|\d{9,})$`. Tested at 62,914,560 (fires) and 49,999,999 (silent).

**Change window in manager time.** `<time>` and `<weekday>` use the manager's clock when the event arrives, not the timestamp in the log. WAZUH-01 runs Asia/Kolkata; PA-FW1 logs in UTC (P1). Two rules per vendor because Wazuh ANDs `<time>` and `<weekday>`: one for weekday evenings and nights, one for weekends.

**CDB lists for indicators.** The threat list and known destinations are lists, not regexes in rules, so analysts update them without touching rule logic. Documentation-range addresses only.

**Two ATT&CK versions.** Wazuh 4.14.11 ships an older ATT&CK database: it knows T1562 (Impair Defenses) and T1070.001 but not their ATT&CK v20 replacements, T1686.002 (Disable or Modify System Firewall: Network Device Firewall) and T1685.005 (Clear Windows Event Logs), both under the new Defense Impairment tactic. A Wazuh rule with an ID the database lacks cannot appear in the MITRE dashboard, so the Wazuh rules keep the old IDs and the Sigma rules, checked against current ATT&CK by `sigma check` in CI, use the new ones.

**Correct the stock MITRE mapping.** Stock 63103 maps a Security log clear to T1070 and 60159 maps Domain Admins changes to T1484 (Domain Policy Modification). The children map them to T1070.001 and T1098 (Account Manipulation), which is what the playbook and most detection catalogues use.

**Syslog on the management network, agents on the servers VLAN.** Firewalls send syslog from their management interfaces, so the listener sits on 192.168.100.50 and accepts only the two firewall IPs. Agents on the servers VLAN keep agent traffic off the management network. The DMZ agent crosses PA-FW1 on a service-based rule (Wazuh has no App-ID).

**Tests run the real engine.** `tests/logtest-container.sh` loads the rules into the official `wazuh/wazuh-manager` image and runs `wazuh-logtest`. Windows events cannot go through `wazuh-logtest` (it decodes them as plain JSON), so the runner injects them into the analysis queue the way an agent does and reads `alerts.json`. The samples are synthetic, built from vendor log formats, and marked as such; lab captures replace them as the person pastes them back.

**Sigma twins.** Correlation detections use Sigma correlation rules (`value_count`, `event_count`, `temporal_ordered`), so the logic, not only the single events, ports to another SIEM. The change window has no Sigma equivalent and is documented as a backend filter.

**Check Point not included.** The playbook scopes P6 to Palo Alto, FortiGate, Windows and Linux. Check Point R81.20 (P2) could be added through Log Exporter in syslog format; it is listed under limitations.
