# Topology and addressing

Fictional company: **Acme Corp**. Internet addresses come from the documentation ranges in RFC 5737, so no real public IP appears in this repo. The firewall, DC and DMZ server are the [P1 lab](https://github.com/saifan404/paloalto-enterprise-edge-ha) (PA-FW1 only, no HA peer needed); FGT-BR is the branch firewall from [P3](https://github.com/saifan404/fortigate-sdwan-ipsec-interop).

## Diagram

```mermaid
flowchart LR
    T["Test host (outside)<br/>198.51.100.100"] -. "nmap, test traffic" .-> PA["PA-FW1<br/>PAN-OS 11.1"]
    PA -->|"syslog udp/514<br/>from mgmt .11"| WZ["WAZUH-01<br/>manager + indexer + dashboard<br/>mgmt 192.168.100.50 / servers 10.10.20.50"]
    FGT["FGT-BR<br/>FortiOS 6.4"] -->|"syslog udp/514<br/>from mgmt .41"| WZ
    DC["DC-01 (agent)<br/>10.10.20.10"] -->|"agent tcp/1514"| WZ
    LX["WEB-DMZ-01 (agent)<br/>172.16.10.10"] -->|"agent tcp/1514<br/>through PA-FW1"| WZ
    CL["CLIENT-01<br/>10.10.10.50"] -. "upload, threat-list test" .-> PA
```

## Addressing

| Device | Interface | IP / mask | Role in P6 |
|---|---|---|---|
| WAZUH-01 (Ubuntu 24.04) | ens3 | 192.168.100.50/24 | Lab management: syslog listener, dashboard, internet for the install |
| WAZUH-01 | ens4 | 10.10.20.50/24 | Servers VLAN 20: agent enrolment (1515) and events (1514) |
| PA-FW1 | management | 192.168.100.11/24 | Syslog source; admin login target for the brute-force test |
| PA-FW1 | ethernet1/1 | 198.51.100.2/26 (untrust) | Published address 198.51.100.10 is the port-scan target |
| FGT-BR | port1 | 192.168.100.41/24 | Syslog source (`source-ip`); admin login target |
| DC-01 (Windows Server 2022) | NIC | 10.10.20.10/24 | Wazuh agent: Domain Admins and log-cleared tests |
| WEB-DMZ-01 (Linux) | eth0 | 172.16.10.10/24 | Wazuh agent: SSH brute-force test |
| CLIENT-01 (Windows 10/11) | NIC | 10.10.10.50/24 | Source of the threat-list and large-upload tests |
| Internet host (Linux) | eth0 | 198.51.100.100/26, plus .101 and .200 as secondary IPs | Outside test host: scanner, upload receiver, "threat" address |

WAZUH-01 has a static route `172.16.10.0/24 via 10.10.20.1` so replies to the DMZ agent go back through PA-FW1. Its default route stays on ens3 (the management network).

Core switch: WAZUH-01 ens4 plugs into a spare vIOS-L2 port set to `switchport access vlan 20` (for example Gi1/0).

## Lab lists

| CDB list | Entries | Used by |
|---|---|---|
| `lab-threat-ips` | 198.51.100.200, 198.51.100.201, 203.0.113.66 | Rule 100150 |
| `known-destinations` | 198.51.100.100 (lab web server), 10.10.20.10 | Rule 100160 (excluded from the upload alert) |

## RAM budget (Latitude 5511, keep under about 26 GB)

| Node | RAM | Phase A (PA + Windows + Linux) | Phase B (FortiGate) |
|---|---|---|---|
| PA-FW1 | 6.5 GB | on | on (or off) |
| WAZUH-01 | 8 GB | on | on |
| DC-01 | 4 GB | on | off |
| CLIENT-01 | 4 GB | on | off |
| WEB-DMZ-01, internet host, ISP1 | 1.5 GB | on | off |
| Core switch | 1 GB | on | off |
| FGT-BR | 2 GB | off | on |
| **Total** | | **25 GB** | **10.5-16.5 GB** |
