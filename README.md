# Enterprise Mini-SOC Home Lab: Wazuh SIEM, Cross-Platform Telemetry, Detection Engineering & Automated Active Response

![Wazuh](https://img.shields.io/badge/SIEM-Wazuh%204.14.10-00A9E0?style=for-the-badge&logo=wazuh&logoColor=white)
![Sysmon](https://img.shields.io/badge/Telemetry-Sysmon%20(Win%20%26%20Linux)-0078D6?style=for-the-badge&logo=windows&logoColor=white)
![Ubuntu](https://img.shields.io/badge/Linux-Ubuntu%2024.04%20LTS-E95420?style=for-the-badge&logo=ubuntu&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-CC0000?style=for-the-badge)
![VMware](https://img.shields.io/badge/Virtualization-VMware%20Workstation%20Pro-607078?style=for-the-badge&logo=vmware&logoColor=white)

An end-to-end, multi-OS **Security Operations Center (SOC)** home lab built from scratch on VMware Workstation Pro using **Wazuh 4.14.10**, **Sysmon (Windows & Linux)**, **real-time File Integrity Monitoring (FIM)**, **custom XML detection engineering**, and **automated Active Response (`firewall-drop`)**.

Rather than relying on default dashboards, this project covers the complete SOC engineering lifecycle: deploying and scaling SIEM storage under LVM, building a raw forensic archival pipeline (`wazuh-archives-*`), emulating real adversary techniques mapped to **MITRE ATT&CK**, writing evasion-resistant custom detection rules, and transitioning from passive detection to automated intrusion prevention.

---

## Executive Highlights

- **Centralized Multi-OS SIEM Architecture:** Deployed Wazuh 4.14.10 All-in-One on Ubuntu 24.04 LTS monitoring active **Windows 10 Pro** and **Ubuntu 24.04.5 LTS** endpoints over encrypted TCP/AES channels.
- **Deep Endpoint Visibility (Sysmon on Windows & Linux):** Enriched Windows telemetry with Olaf Hartong's `sysmon-modular` (`Sysmon64.exe`) and Linux telemetry with **Sysmon for Linux** (`Linux-Sysmon/Operational` via `journald`), ingested alongside raw `wazuh-archives-*` logs.
- **Adversary Emulation & Log Triage:** Simulated local account creation (`4720`), privilege escalation (`4732`), account deletion (`4726`), built-in `Guest` account activation (`4722`), and cross-host SSH brute-force attacks—validating full actor attribution (`Subject` SID & Logon ID).
- **Custom SOC Operations Dashboard:** Engineered the 5-panel **Faaz-Soc Activity Dashboard** tracking authentication failures, account lifecycle spikes, Top 10 Sysmon/endpoint alerts, SSH brute-force attempts, and MITRE ATT&CK tactics.
- **Cross-Platform Real-Time FIM:** Monitored high-value decoy paths on Windows (`C:\secret` and Windows Startup) and Ubuntu (`/opt/secret` with kernel `auditd` / `whodata`).
- **Evasion-Resistant Detection Engineering & Automated Blocking:** Authored custom rules in `local_rules.xml` targeting the immutable Windows Guest RID (`-501`, `T1078.001`) and rapid SSH brute-force thresholds (`T1110`), integrated with Wazuh Active Response (`firewall-drop` via `iptables`) for automated 180-second IP containment.

---

## Table of Contents

1. [Lab Architecture & Asset Inventory](#1-lab-architecture--asset-inventory)
2. [Phase 1: SIEM Deployment & LVM Disk Expansion](#2-phase-1-siem-deployment--lvm-disk-expansion)
3. [Phase 2: Raw Telemetry & Forensic Archival Pipeline](#3-phase-2-raw-telemetry--forensic-archival-pipeline)
4. [Phase 3: Multi-OS Agent Onboarding & Sysmon Enrichment](#4-phase-3-multi-os-agent-onboarding--sysmon-enrichment)
5. [Phase 4: Adversary Emulation & Forensic Log Triage](#5-phase-4-adversary-emulation--forensic-log-triage)
6. [Phase 5: Custom SOC Visualization (`Faaz-Soc Activity Dashboard`)](#6-phase-5-custom-soc-visualization-faaz-soc-activity-dashboard)
7. [Phase 6: Cross-Platform File Integrity Monitoring (FIM)](#7-phase-6-cross-platform-file-integrity-monitoring-fim)
8. [Phase 7: Custom Detection Engineering (`local_rules.xml`)](#8-phase-7-custom-detection-engineering-local_rulesxml)
9. [Phase 8: Automated Incident Response (`firewall-drop`)](#9-phase-8-automated-incident-response-firewall-drop)
10. [Detection Coverage & MITRE ATT&CK Matrix](#10-detection-coverage--mitre-attck-matrix)
11. [Real-World Troubleshooting & Root-Cause Log](#11-real-world-troubleshooting--root-cause-log)
12. [Repository Structure](#12-repository-structure)
13. [Key Takeaways & Next Steps](#13-key-takeaways--next-steps)

---

## 1. Lab Architecture & Asset Inventory

All virtual machines operate inside an isolated VMware Workstation Pro NAT subnet (`192.168.61.0/24`).

```mermaid
flowchart LR
    subgraph Endpoints["Monitored Endpoints (192.168.61.0/24)"]
        WIN["Windows 10 Pro<br/>faaz-windows (ID: 001)<br/>192.168.61.132<br/>Sysmon64 + Realtime FIM"]
        UBU["Ubuntu 24.04.5 LTS<br/>faaz-ubuntu (ID: 002)<br/>192.168.61.131<br/>Linux Sysmon + auditd FIM + iptables"]
    end

    subgraph SIEM["Wazuh 4.14.10 All-in-One (192.168.61.130)"]
        MGR["Wazuh Manager<br/>local_rules.xml & Active Response"]
        IDX["Wazuh Indexer (OpenSearch)<br/>wazuh-alerts-* & wazuh-archives-*"]
        DSH["Wazuh Dashboard<br/>Faaz-Soc Activity Dashboard"]
    end

    ANALYST["SOC Analyst Host<br/>192.168.61.1 (Whitelisted)"]

    WIN -- "TCP 1514 (AES Encrypted Telemetry)" --> MGR
    UBU -- "TCP 1514 (SSH / Sysmon / FIM Logs)" --> MGR
    MGR -- "Active Response: firewall-drop (180s)" --> UBU
    MGR --> IDX --> DSH
    ANALYST -- "HTTPS 443 / SSH" --> DSH
```

| Role | Hostname / Agent Name | Agent ID | IP Address | OS / Build | Installed Telemetry & Controls |
| :--- | :--- | :---: | :--- | :--- | :--- |
| **SIEM Server** | `wazuh-server` (`node01`) | Manager | `192.168.61.130` | Ubuntu 24.04 LTS | Wazuh Manager, Indexer, Dashboard (`v4.14.10`), Filebeat, 48 GB LVM root |
| **Windows Endpoint** | `faaz-windows` (`DESKTOP-TMUVVDT`) | `001` | `192.168.61.132` | Windows 10 Pro (`19045.3803`) | Wazuh Agent `v4.14.10`, Sysmon (`sysmon-modular`), Realtime FIM (`C:\secret`) |
| **Linux Endpoint** | `faaz-ubuntu` | `002` | `192.168.61.131` | Ubuntu 24.04.5 LTS | Wazuh Agent `v4.14.10`, Sysmon for Linux, OpenSSH, `auditd` Whodata FIM (`/opt/secret`), `iptables` Active Response |
| **Management Host** | Host Machine | — | `192.168.61.1` | Windows Host | VMware Workstation Pro, Browser Dashboard Access, SSH Admin (Whitelisted) |

---

## 2. Phase 1: SIEM Deployment & LVM Disk Expansion

### Challenge Encountered: Root Partition Exhaustion
During initial installation of the Wazuh 4.14 All-in-One stack, the default Ubuntu LVM logical volume filled to **`98.1%` of `23.45 GB`**, causing OpenSearch/Wazuh Indexer initialization failures.

### Resolution
1. Cleaned up the partial deployment using `sudo bash ./wazuh-install.sh -u`.
2. Expanded the virtual disk in VMware Workstation Pro and extended the Linux LVM root partition (`24 GB` to `48 GB`) using `lvextend` and `resize2fs`.
3. Re-executed the full Wazuh 4.14 automated installation (`curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh && sudo bash ./wazuh-install.sh -a`) and verified `wazuh-indexer`, `wazuh-manager`, and `wazuh-dashboard` service health.

| Pre-Reinstall Cleanup (`-u`) | Root Disk Exhaustion (`98.1%`) Before LVM Expansion |
| :---: | :---: |
| ![Wazuh Uninstall Cleanup](screenshots/ss01.png) | ![Disk Usage 98.1 Percent](screenshots/ss02.png) |

Once storage was expanded and services initialized cleanly, the Wazuh 4.14 Dashboard came online with baseline manager telemetry (`123` Medium and `175` Low alerts).

![Wazuh Dashboard Initial Overview](screenshots/ss03.png)

---

## 3. Phase 2: Raw Telemetry & Forensic Archival Pipeline

By default, Wazuh only indexes events that match an existing rule (`wazuh-alerts-*`). In a real SOC, threat hunters require access to **all raw telemetry**—even events that do not trigger a default alert—so custom rules can be authored and historical investigations can be run.

Edited `/var/ossec/etc/ossec.conf` on `wazuh-server` to enable full JSON archival and enabled archive shipping in Filebeat to expose the **`wazuh-archives-*`** index pattern in Discover:

```xml
<global>
  <jsonout_output>yes</jsonout_output>
  <alerts_log>yes</alerts_log>
  <logall>yes</logall>
  <logall_json>yes</logall_json>
</global>
```

![Enabling logall and logall_json in ossec.conf](screenshots/ss04.png)

---

## 4. Phase 3: Multi-OS Agent Onboarding & Sysmon Enrichment

### 4.1 Deploying Windows & Ubuntu Agents
Deployed `wazuh-agent-4.14.10-1.msi` on Windows 10 via Administrator PowerShell pointing to the manager (`192.168.61.130`) and onboarded `faaz-ubuntu` (`192.168.61.131`), confirming **2/2 Active** agents on `node01`.

```powershell
Invoke-WebRequest -Uri [https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.10-1.msi](https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.10-1.msi) -OutFile $env:tmp\wazuh-agent
msiexec.exe /i $env:tmp\wazuh-agent /q WAZUH_MANAGER='192.168.61.130' WAZUH_AGENT_NAME='faaz-windows'
NET START Wazuh
```

![Windows Agent PowerShell Deployment](screenshots/ss05.png)
![Active Wazuh Endpoints Summary](screenshots/ss06.png)

### 4.2 Windows Sysmon (`sysmon-modular`) & Linux Sysmon Telemetry
Standard Windows Event Logs miss granular process command lines, file creations, and DLL loads. To close this visibility gap:
- Deployed Microsoft Sysinternals **Sysmon** on `faaz-windows` with **Olaf Hartong's `sysmon-modular`** configuration, tagging events with native MITRE ATT&CK metadata (such as `Event ID 11` mapped to `T1574.010` — *Services File Permissions Weakness*).
- Configured the Windows agent `ossec.conf` (`192.168.61.130:1514`, TCP/AES, `queue_size: 5000`) to ingest `Microsoft-Windows-Sysmon/Operational`.
- Deployed **Sysmon for Linux** on `faaz-ubuntu`, shipping `Linux-Sysmon/Operational` kernel telemetry (such as `Event ID 5` — Process Terminated) via `journald` into `wazuh-archives-*`.

| Windows Agent `ossec.conf` & `sysmon-modular` | Local Event Viewer Verifying Sysmon Event ID 11 |
| :---: | :---: |
| ![Windows ossec.conf and Sysmon Modular](screenshots/ss07.png) | ![Windows Event Viewer Sysmon Operational](screenshots/ss08.png) |

| Windows Sysmon in `wazuh-archives*` (`526 hits`) | Sysmon for Linux (`journald`) in `wazuh-archives*` |
| :---: | :---: |
| ![Windows Sysmon Logs in Wazuh Archives](screenshots/ss09.png) | ![Linux Sysmon Logs in Wazuh Archives](screenshots/ss10.png) |

---

## 5. Phase 4: Adversary Emulation & Forensic Log Triage

### 5.1 Windows Account Persistence & Privilege Escalation Simulation
Simulated an attacker establishing persistence and escalating privileges on `DESKTOP-TMUVVDT` (`faaz-windows`) via Administrator PowerShell:

```powershell
# 1. Enable dormant built-in Guest account & set password
net user guest /active:yes
net user guest <lab_password>

# 2. Create backdoor local user and escalate to Administrators
net user student1 password /add
net localgroup administrators student1 /add
net localgroup administrators

# 3. Simulate anti-forensics cleanup by deleting temporary account
net user student1 /delete
```

| Creating `student1` & Enabling `Guest` | Privilege Escalation to `administrators` & Deletion |
| :---: | :---: |
| ![Windows Account Creation Simulation](screenshots/ss11.png) | ![Windows Privilege Escalation and Delete](screenshots/ss12.png) |

### 5.2 SOC Analyst Log Validation & Actor Attribution
Triaged the Windows `Security` channel logs in Wazuh Discover, cross-referencing **Event ID `4726`** (*A user account was deleted*) against the **Ultimate Windows Security Encyclopedia** and validating **Event ID `4720`** (*A user account was created*):
- **Target Account:** `student1` (`S-1-5-21-721310129-1362827238-425882569-1002`)
- **Acting Subject:** `faaz` (`S-1-5-21-721310129-1362827238-425882569-1001`, Logon ID `0x527E3`) on `DESKTOP-TMUVVDT`

| Discover Triage: `Event ID 4726` (`student1`) | Analyst Reference Verification (`4726`) |
| :---: | :---: |
| ![Event ID 4726 Discover Query](screenshots/ss13.png) | ![Ultimate Windows Security 4726 Reference](screenshots/ss14.png) |

| Full Message Attribution (`Subject: faaz`, `0x527E3`) | Account Creation Proof (`data.win.system.eventID:4720`) |
| :---: | :---: |
| ![Event ID 4726 Full Attribution Message](screenshots/ss15.png) | ![Event ID 4720 Account Created](screenshots/ss16.png) |

### 5.3 Linux SSH Brute-Force & Baseline Authentication Triage
Simulated lateral movement from `faaz-windows` (`192.168.61.132`) targeting `faaz-ubuntu` (`192.168.61.131`) using both non-existent usernames (`fakeuser`) and valid credentials (`faaz`):
- **Failed Invalid-User Attempts (`fakeuser`):** `5 hits` logged by `sshd` (`Connection reset by invalid user fakeuser 192.168.61.132 port 49597 [preauth]`).
- **Authorized Baseline (`faaz AND accepted`):** Verified legitimate authentication (`Accepted password for faaz from 192.168.61.132 port 49598 ssh2`).

| Failed SSH Logins (`fakeuser` — 5 Hits) | Valid SSH Login Verification (`faaz AND accepted`) |
| :---: | :---: |
| ![Ubuntu SSH Failed Fakeuser](screenshots/ss17.png) | ![Ubuntu SSH Accepted Faaz](screenshots/ss18.png) |

---

## 6. Phase 5: Custom SOC Visualization (`Faaz-Soc Activity Dashboard`)

Built a centralized 5-panel operational dashboard in Wazuh Dashboards to give Tier-1 analysts single-pane visibility across both endpoints:

1. **Failed Windows Logon (Metric):** Tracks authentication failure volume (`11` events).
2. **Windows Account Changes Over Time (Timeline):** Tracks high-risk Account Management Event IDs (`4738`, `4722`, `4724`, `4732`, `4733`).
3. **Top 10 Alerts (Donut Chart):** Surfaces noisy and high-signal Sysmon/endpoint alerts (e.g., PowerShell loading, `taskschd.dll` loads, scripting files, AppArmor denials).
4. **Ubuntu Failed SSH Authentication Activity (Data Table):** Lists timestamp, targeted endpoint (`faaz-ubuntu`), attempted username (`fakeuser`), source IP (`192.168.61.132`), and attempt count.
5. **MITRE ATT&CK Tactics Breakdown (Horizontal Bar Chart):** Aggregates alerts across *Privilege Escalation*, *Defense Evasion*, *Execution*, *Command and Control*, *Persistence*, and *Lateral Movement*.

![Faaz-Soc Activity Dashboard](screenshots/ss19.png)

---

## 7. Phase 6: Cross-Platform File Integrity Monitoring (FIM)

Configured real-time File Integrity Monitoring (`syscheck`) across both operating systems to detect unauthorized tampering with sensitive files and persistence locations.

### 7.1 Windows Real-Time FIM (`C:\secret` & Startup Persistence)
Added real-time monitoring directives inside `<syscheck>` in `C:\Program Files (x86)\ossec-agent\ossec.conf`:

```xml
<directories realtime="yes">%PROGRAMDATA%\Microsoft\Windows\Start Menu\Programs\Startup</directories>
<directories realtime="yes">C:\secret</directories>
```

Created and modified a decoy confidential file (`C:\secret\safe.txt`), confirming immediate **Rule `550`** (*Integrity checksum changed.*, Level 7) alerting under `Endpoint Security > File Integrity Monitoring > Events`.

| Windows `<syscheck>` Configuration | Modifying Decoy File (`C:\secret\safe.txt`) |
| :---: | :---: |
| ![Windows FIM Syscheck Config](screenshots/ss20.png) | ![Windows Confidential Test File](screenshots/ss21.png) |

![Wazuh FIM Event Alert Rule 550](screenshots/ss22.png)

### 7.2 Ubuntu Real-Time `whodata` FIM (`/opt/secret` + `auditd`)
Configured `/var/ossec/etc/ossec.conf` on `faaz-ubuntu` to monitor `/opt/secret` with `whodata="yes"` and `report_changes="yes"`. After troubleshooting a missing kernel audit service (`Unit file auditd.service does not exist`), installed and enabled **`auditd`**, restarted `wazuh-agent`, verified the Whodata engine startup (`INFO: 6019`), and validated live file-modification tracking on `/opt/secret/sample.txt`.

---

## 8. Phase 7: Custom Detection Engineering (`local_rules.xml`)

### 8.1 Evasion-Resistant Windows Built-In Guest Account Detection (`Rule 100300`)
Initial triage with DQL `Guest AND 4722` isolated built-in Guest account activation on `DESKTOP-TMUVVDT` (`targetSid: S-1-5-21-721310129-1362827238-425882569-501`).

**Why RID Matching Matters:** Matching solely on `targetUserName == Guest` can be bypassed if an adversary renames the built-in Guest account. Because Windows always assigns the built-in Guest account **Relative Identifier (RID) `-501`**, Rule `100300` matches `win.eventdata.targetSid` using PCRE2 (`-501$`), escalates severity to **Level 12**, injects dynamic host/actor attribution, and maps to **MITRE ATT&CK `T1078.001`** (*Valid Accounts: Default Accounts*).

```xml
<group name="windows,account_management,custom_detections,">
  <rule id="100300" level="12">
    <if_sid>60110</if_sid>
    <field name="win.eventdata.targetSid" type="pcre2">-501$</field>
    <description>CRITICAL - Built-in Windows Guest Account (RID -501) Enabled as $(win.eventdata.targetUserName) on $(win.system.computer) by $(win.eventdata.subjectUserName)</description>
    <mitre>
      <id>T1078.001</id>
    </mitre>
  </rule>
</group>
```

| Discover Triage: `Guest AND 4722` (RID `-501`) | Custom Rule `100300` in `local_rules.xml` |
| :---: | :---: |
| ![Guest Account 4722 Discover](screenshots/ss23.png) | ![Custom Rule 100300 XML](screenshots/ss25.png) |

![Custom Rule 100300 Triggered Live in Discover](screenshots/ss24.png)

---

### 8.2 Custom SSH Brute-Force Correlation Rules (`Rule 100101` & `Rule 100400`)
Wazuh's built-in SSH brute-force rule (`5763`) waits for 8 failures by default. To tighten detection to **3 failed SSH login attempts within 120 seconds** from the same source IP (mapped to **MITRE ATT&CK `T1110`**), I iterated through two real-world correlation designs:

1. **Initial Draft & Debugging:** Combining `<decoded_as>sshd</decoded_as>` with `<if_matched_group>authentication_failed</if_matched_group>` prevented composite frequency matching, causing Wazuh to fall back to individual `sshd: authentication failed.` events.
2. **Production Correlation Rules:** Removed the conflicting `<decoded_as>` tag and deployed clean correlation rules—**`100101`** (matching single parent `<if_matched_sid>5760</if_matched_sid>`) and **`100400`** (matching `<if_matched_group>authentication_failed</if_matched_group>` with `frequency="2"`, which fires on the 3rd total failure).

```xml
<group name="local,syslog,sshd,authentication_failed,">
  <rule id="100101" level="10" frequency="3" timeframe="120">
    <if_matched_sid>5760</if_matched_sid>
    <same_source_ip />
    <description>Multiple SSH login failures observed from the same source IP</description>
    <mitre>
      <id>T1110</id>
    </mitre>
    <group>authentication_failed,ssh_bruteforce,credential_access,</group>
  </rule>
</group>

<group name="syslog,sshd,authentication_failures,custom_detections,">
  <rule id="100400" level="10" frequency="2" timeframe="120">
    <if_matched_group>authentication_failed</if_matched_group>
    <same_source_ip />
    <description>SSH Brute Force Detected - 3 failed login attempts from $(srcip) on $(hostname)</description>
    <mitre>
      <id>T1110</id>
    </mitre>
  </rule>
</group>
```

| Initial Rule `100400` Draft (`<decoded_as>` Conflict) | Debugging Raw `sshd` Logs Before Rule Fix |
| :---: | :---: |
| ![Initial Rule 100400 Draft](screenshots/ss26.png) | ![SSH Alerts Before Fix](screenshots/ss27.png) |

| Refined Rule `100101` (`if_matched_sid: 5760`) | Live Verification: Both `100101` & `100400` Firing |
| :---: | :---: |
| ![Rule 100101 XML](screenshots/ss28.png) | ![Custom SSH Brute Force Alerts Triggered](screenshots/ss29.png) |

---

## 9. Phase 8: Automated Incident Response (`firewall-drop`)

To transition the lab from passive SIEM monitoring to active intrusion prevention, configured Wazuh **Active Response** in `/var/ossec/etc/ossec.conf` on `wazuh-server` to dynamically insert a 180-second `iptables` `DROP` rule on `faaz-ubuntu` whenever an SSH brute-force rule triggers.

### Configuration (`/var/ossec/etc/ossec.conf`)
```xml
<!-- Prevent administrative self-lockout -->
<global>
  <white_list>127.0.0.1</white_list>
  <white_list>^localhost.localdomain$</white_list>
  <white_list>192.168.61.1</white_list>
  <white_list>192.168.61.130</white_list>
</global>

<!-- Automated 3-minute IP ban on target endpoint -->
<active-response>
  <disabled>no</disabled>
  <command>firewall-drop</command>
  <location>local</location>
  <rules_id>100400,5763,5712</rules_id>
  <timeout>180</timeout>
</active-response>
```

### Verification Workflow
- Validated configuration syntax cleanly via `sudo /var/ossec/bin/wazuh-analysisd -t` and restarted `wazuh-manager`.
- Executed failed SSH login attempts from a non-whitelisted attacker VM (`192.168.61.132`) while running a continuous `ping` against `faaz-ubuntu` (`192.168.61.131`).
- Confirmed immediate `100%` packet loss upon rule `100400` firing, verified the live `DROP` rule in `sudo iptables -L -n` and `/var/ossec/logs/active-responses.log`, and verified automatic unblocking after 180 seconds.

---

## 10. Detection Coverage & MITRE ATT&CK Matrix

| Simulated Threat Activity | Target OS | Log Source / Event ID | Wazuh Rule ID | Level | MITRE ATT&CK Technique | Automated Action |
| :--- | :--- | :--- | :---: | :---: | :--- | :--- |
| **Built-In Guest Account Activation** | Windows 10 | Security (`4722`, RID `-501`) | `100300` (Custom) | `12` | `T1078.001` — Valid Accounts: Default Accounts | High-Severity Alert + Attribution |
| **Local Account Creation** | Windows 10 | Security (`4720`) | `60109` | `8` | `T1136.001` — Create Account: Local Account | Dashboard & Discover Tracking |
| **Local Admin Privilege Escalation** | Windows 10 | Security (`4732`) | `60154` | `5` | `T1098` — Account Manipulation | Dashboard Lifecycle Tracking |
| **Account Deletion (Anti-Forensics)** | Windows 10 | Security (`4726`) | `60111` | `8` | `T1531` — Account Access Removal | Actor Attribution (`Subject` SID) |
| **Sensitive File Modification (Win)** | Windows 10 | `syscheck` (`C:\secret\safe.txt`) | `550` | `7` | `T1565.001` — Stored Data Manipulation | Real-Time FIM Event & Checksum Diff |
| **Sensitive File Modification (Linux)** | Ubuntu 24.04 | `auditd` / `whodata` (`/opt/secret`) | `550` | `7` | `T1565.001` — Stored Data Manipulation | Real-Time Kernel Audit Alert |
| **Sysmon File & Process Telemetry** | Win & Linux | `Sysmon/Operational` (`ID 11`, `ID 5`) | Native / Modular | `3–12` | `T1574.010`, `T1059` | Raw Archival + Top 10 Alerts Panel |
| **SSH Brute Force (3+ Failures)** | Ubuntu 24.04 | `sshd` (`5760` / `auth_failed`) | `100400` / `100101` (Custom) | `10` | `T1110` — Brute Force | **`firewall-drop` (`iptables` 180s Ban)** |

---

## 11. Real-World Troubleshooting & Root-Cause Log

Building a production-style SIEM lab surfaced genuine infrastructure, virtualization, and rule-engine challenges. Each issue was diagnosed from logs rather than rebuilt blindly:

| # | Incident / Symptom | Root Cause | Resolution | Engineering Takeaway |
| :-: | :--- | :--- | :--- | :--- |
| **1** | Wazuh Indexer failed to initialize during setup | Root LVM volume hit `98.1%` of `23.45 GB` | Cleaned partial install (`-u`), expanded VMware VMDK and LVM root to `48 GB`, reinstalled cleanly | OpenSearch enforces flood-stage disk watermarks; always provision 40–50 GB+ when enabling `logall_json`. |
| **2** | Browser lost dashboard access after VM reboot | VMware DHCP shifted server IP from `.129` to `.130` | Audited `ip -4 addr show ens33`, updated agent `<address>` targets, restarted Wazuh stack | Pin DHCP reservations or static IPs for SIEM managers to prevent silent agent disconnection. |
| **3** | Windows `WazuhSvc` threw **Error 1053** on restart | Hung `wazuh-agent.exe` process after editing `ossec.conf` | Audited `ossec.log` for XML errors, force-terminated process (`taskkill /F`), restarted `WazuhSvc` | Always validate `<syscheck>` XML placement and inspect `ossec.log` before bouncing Windows services. |
| **4** | Windows 10 VM crashed with **`WHEA_UNCORRECTABLE_ERROR` BSOD** | Host Hyper-V/VBS virtual CPU collision + RAM contention across 4 running VMs | Suspended idle VMs, tuned vCPUs, unchecked nested VT-x/EPT, disabled Hyper-V side-channel mitigations | Nested virtualization conflicts with Windows Host Memory Integrity under VMware Workstation. |
| **5** | Ubuntu `whodata` FIM produced *"No results match your search criteria"* | `auditd` package was not installed (`auditd.service does not exist`) | Installed and enabled `auditd`, ensured `/opt/secret` existed prior to restarting `wazuh-agent`, verified `INFO: 6019` | Linux `whodata` FIM depends directly on kernel `auditd` and pre-existing target directories. |
| **6** | Custom SSH rule `100400` did not fire and host `ping` never dropped | Three engine behaviors: `<decoded_as>` conflicted with `<if_matched_group>`, `<if_matched_sid>` rejects comma-separated lists, and host IP was in `<white_list>` | Removed `<decoded_as>`, used `frequency="2"` (3 total hits) + single-SID `5760` rule `100101`, tested from non-whitelisted VM | Always test Active Response from a non-whitelisted endpoint and validate XML with `wazuh-analysisd -t`. |

---

## 12. Repository Structure

```text
wazuh-soc-home-lab/
├── README.md                              # Full architecture, walkthrough, rules & troubleshooting log
├── rules/
│   └── local_rules.xml                    # Custom rules: 100300 (Guest RID -501), 100101 & 100400 (SSH Brute Force)
└── screenshots/                           # 29 chronological proof screenshots (ss01 through ss29)
    ├── ss01.png
    ├── ...
    └── ss29.jpg
```

---

## 13. Key Takeaways & Next Steps

### Core SOC Skills Demonstrated
- **SIEM Engineering:** All-in-One deployment, LVM storage administration, raw archive indexing, and multi-OS agent fleet management.
- **Detection Engineering:** Translating raw Windows/Linux telemetry into evasion-resistant PCRE2 and frequency-based XML correlation rules mapped to MITRE ATT&CK.
- **Incident Triage & Response:** End-to-end alert validation, actor attribution via SIDs/Logon IDs, dashboard creation, and automated `iptables` containment.

### Planned Lab Expansions
- [ ] Integrate **VirusTotal API** with Wazuh FIM to automatically scan newly dropped executables in `C:\secret` and Windows `Startup`.
- [ ] Connect **Shuffle SOAR** webhooks to enrich high-severity alerts (`Level >= 10`) and send automated Discord/Slack SOC notifications.
- [ ] Add an **Active Directory Domain Controller** VM to practice Kerberoasting (`4769`) and Pass-the-Hash detection engineering.

---

*Built and documented as part of hands-on defensive cybersecurity and SOC analyst portfolio engineering.*
