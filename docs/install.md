# Wazuh all-in-one install (WAZUH-01)

Official installation assistant, all three central components on one host. Source: [Wazuh 4.14 quickstart](https://documentation.wazuh.com/4.14/quickstart.html). The repo's rules were tested on **4.14.11**; record the version you actually install in the README (`/var/ossec/bin/wazuh-control info`).

## 1. VM

- PNETLab node: Ubuntu Server 24.04, 4 vCPU, 8 GB RAM, 50 GB disk.
- NIC 1 (ens3) on the PNETLab management cloud, NIC 2 (ens4) on the core switch, access VLAN 20.

## 2. Network (`/etc/netplan/01-lab.yaml`)

```yaml
network:
  version: 2
  ethernets:
    ens3:
      addresses: [192.168.100.50/24]
      routes:
        - to: default
          via: <management gateway>   # the PNETLab cloud's gateway; it gives the install internet access
      nameservers:
        addresses: [<management DNS>]
    ens4:
      addresses: [10.10.20.50/24]
      routes:
        - to: 172.16.10.0/24          # DMZ agent replies go back through PA-FW1
          via: 10.10.20.1
```

```bash
sudo netplan apply
sudo timedatectl set-timezone Asia/Kolkata   # rule 100140's change window uses manager local time
```

## 3. Install

```bash
curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh && sudo bash ./wazuh-install.sh -a
```

The summary prints the dashboard URL and the `admin` password. Store `wazuh-install-files.tar` outside the repo (it is in `.gitignore`).

Disable the package repository so an `apt upgrade` cannot move the version under the rules:

```bash
sudo sed -i "s/^deb /#deb /" /etc/apt/sources.list.d/wazuh.list && sudo apt update
```

## 4. Check

```bash
sudo /var/ossec/bin/wazuh-control info          # version
sudo systemctl status wazuh-manager wazuh-indexer wazuh-dashboard --no-pager
```

Open `https://192.168.100.50` from the 7300 and sign in as `admin`.
