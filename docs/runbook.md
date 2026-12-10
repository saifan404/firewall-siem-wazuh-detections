# Runbook

Build order for P6. Each phase ends with a check; do not move on until it passes. Phase numbers match "What I built" in the README.

## 1. Wazuh server

Follow [install.md](install.md). Check: dashboard loads at `https://192.168.100.50`.

## 2. Agents (DC-01, WEB-DMZ-01)

1. On PA-FW1, paste the last block of [`configs/panos-log-forwarding-set.txt`](../configs/panos-log-forwarding-set.txt) (address WAZUH-01, service SVC-WAZUH-AGENT, rule `dmz-to-trust-servers-wazuh-agent`) and commit.
2. Dashboard > **Agents management > Summary > Deploy new agent**. Pick the OS, server address **10.10.20.50**, agent name `DC-01` / `WEB-DMZ-01`. The wizard prints the install and start commands for your exact version.
3. Neither host has an internet path in the P1 design. Download the package on the 7300 and copy it over (DC-01: SMB share; WEB-DMZ-01: `scp` from a host the policy allows, or a temporary NIC on the PNETLab cloud for the install only, removed afterwards).
4. DC-01 audit policy, in an elevated prompt:
   ```powershell
   auditpol /get /subcategory:"Security Group Management"
   ```
   It must show **Success**. If not: `auditpol /set /subcategory:"Security Group Management" /success:enable`.

Check: both agents **Active** in the dashboard (evidence 01).

## 3. Firewall logs

1. PA-FW1: paste the rest of [`configs/panos-log-forwarding-set.txt`](../configs/panos-log-forwarding-set.txt), commit.
2. FGT-BR: paste [`configs/fortigate-syslog.conf`](../configs/fortigate-syslog.conf).
3. WAZUH-01: add [`configs/ossec-syslog.xml`](../configs/ossec-syslog.xml) inside `<ossec_config>` in `/var/ossec/etc/ossec.conf`, then `sudo systemctl restart wazuh-manager`.
4. Check packets arrive: `sudo tcpdump -ni ens3 udp port 514`.
5. Check Wazuh decodes them: Dashboard > **Threat Hunting > Events**, filter `rule.groups: paloalto` and `rule.groups: fortigate` (evidence 02). Only events at level 3 or above are indexed by default, so log in to each firewall with a wrong password once to create a visible event.

**Paste back:** one raw line of each type (PAN-OS traffic, system, config; FortiGate traffic, event) from `sudo tcpdump -A -ni ens3 udp port 514` or `/var/ossec/logs/archives/archives.log` (needs `<logall>yes</logall>`). Serial numbers and device IDs get redacted before anything is committed. These lines replace the synthetic samples in `tests/samples/` if the real format differs.

## 4. Decoders, rules and lists

```bash
cd /tmp && git clone https://github.com/saifan404/firewall-siem-wazuh-detections.git && cd firewall-siem-wazuh-detections
sudo cp rules/local_rules.xml /var/ossec/etc/rules/local_rules.xml
sudo cp rules/decoders/0505-paloalto_decoders.xml /var/ossec/etc/decoders/
sudo cp rules/lists/lab-threat-ips rules/lists/known-destinations /var/ossec/etc/lists/
sudo chown wazuh:wazuh /var/ossec/etc/rules/local_rules.xml /var/ossec/etc/decoders/0505-paloalto_decoders.xml /var/ossec/etc/lists/lab-threat-ips /var/ossec/etc/lists/known-destinations
```

`local_rules.xml` replaces the stock example file. If you already have your own rules in it, merge by hand.

Edit the `<ruleset>` block in `/var/ossec/etc/ossec.conf` as shown in [`configs/ossec-ruleset.xml`](../configs/ossec-ruleset.xml) (one `decoder_exclude`, two `list` lines), then:

```bash
sudo systemctl restart wazuh-manager
sudo grep -E "CRITICAL|ERROR" /var/ossec/logs/ossec.log | tail     # must not mention local_rules or decoders
```

Check with a pasted real PAN-OS auth-fail line:

```bash
sudo /var/ossec/bin/wazuh-logtest
```

Phase 2 must show `srcip` and `dstuser`; phase 3 must show rule `100100` (evidence 03).

## 5. Trigger each detection

Run [`tests/trigger.md`](../tests/trigger.md) in order. Phase A (PA, Windows, Linux) first; then shut down DC-01, CLIENT-01 and the P1 support nodes and start FGT-BR for phase B. Screenshot each alert with its MITRE technique (evidence 04-11), then the MITRE ATT&CK dashboard (evidence 12).

## 6. Tuning

Leave the lab running normal traffic for an hour (browsing from CLIENT-01, admin logins, a scheduled `nmap` from the monitoring host if you have one). Note any detection alert that is not one of your triggers and paste it back; it becomes a tuning note in the catalogue.

## Rollback

```bash
sudo cp /var/ossec/etc/ossec.conf.bak /var/ossec/etc/ossec.conf     # take this copy before step 3
sudo rm /var/ossec/etc/decoders/0505-paloalto_decoders.xml
echo '<group name="local,"></group>' | sudo tee /var/ossec/etc/rules/local_rules.xml
sudo systemctl restart wazuh-manager
```
