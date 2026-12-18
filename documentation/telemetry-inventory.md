# Telemetry Inventory

**Project:** Cyberion ThreatShield  
**Engagement:** CDL-DET-V2  
**Phase:** Week 1  
**Status:** Initial Inventory Complete

---

## 1. Purpose

This document describes the security telemetry available for the Cyberion ThreatShield detection engineering and threat hunting engagement.

The inventory identifies the selected datasets, their structure, relevant event types, available fields, and analytical value for detection development.

The project uses two primary telemetry sources:

1. EVTX Attack Samples
2. UWF-ZeekData22

---

## 2. Dataset Overview

| Dataset | Records | Columns | Format |
|---|---:|---:|---|
| EVTX Attack Samples | 4,633 | 326 | CSV |
| UWF-ZeekData22 | 10,260 | 23 | CSV |

Both datasets contain publicly available security telemetry associated with system and network activity.

They are analyzed independently. Events from the two datasets are not assumed to belong to the same environment or incident.

---

## 3. EVTX Attack Samples

**Dataset:** EVTX-ATTACK-SAMPLES  
**File:** `evtx_data.csv`

### 3.1 Description

The EVTX dataset contains Windows Event Log records associated with different attack techniques and adversary behaviours.

The dataset includes Windows Security events, Sysmon telemetry, and other Windows operational logs.

### 3.2 Important Fields

| Field | Description | Analytical Value |
|---|---|---|
| EventID | Windows event identifier | Identifies event type |
| SystemTime | Event timestamp | Timeline reconstruction |
| Computer | Reporting hostname | Host identification |
| Channel | Windows event channel | Log source identification |
| Image | Process image path | Process investigation |
| CommandLine | Process command line | Command execution analysis |
| ParentImage | Parent process path | Process lineage |
| TargetFilename | Target file path | File creation investigation |
| Event-specific XML fields | Flattened event properties | Authentication, access, registry and other activity |

Field availability varies by event type and source sample. Not every field is populated in every record.

### 3.3 Relevant Event IDs Observed

| Event ID | Source | Description | Investigation Use |
|---|---|---|---|
| 1 | Sysmon | Process creation | Execution and process lineage |
| 3 | Sysmon | Network connection | Network activity |
| 7 | Sysmon | Image loaded | DLL and module loading |
| 8 | Sysmon | CreateRemoteThread | Process injection investigation |
| 10 | Sysmon | Process access | LSASS and process-access investigation |
| 11 | Sysmon | File creation | File creation and staging |
| 12 | Sysmon | Registry object creation/deletion | Registry activity |
| 13 | Sysmon | Registry value set | Registry modification |
| 15 | Sysmon | File stream creation | Alternate data stream investigation |
| 4104 | PowerShell Operational | Script Block Logging | PowerShell execution |
| 4624 | Security | Successful logon | Authentication analysis |
| 4625 | Security | Failed logon | Authentication failure analysis |
| 4662 | Security | Directory service access | DCSync investigation |
| 4663 | Security | Object access | File and object access |
| 4688 | Security | Process creation | Process execution |
| 4697 | Security | Service installation | Service persistence |
| 4698 | Security | Scheduled task creation | Scheduled task persistence |
| 4699 | Security | Scheduled task deletion | Scheduled task activity |
| 4702 | Security | Scheduled task update | Scheduled task modification |
| 4719 | Security | System audit policy change | Security configuration changes |
| 4720 | Security | User account creation | Account management |
| 4732 | Security | Member added to security-enabled local group | Group membership modification |
| 4771 | Security | Kerberos pre-authentication failure | Authentication investigation |
| 4776 | Security | Credential validation | Authentication investigation |
| 5145 | Security | Detailed file share access check | SMB share investigation |
| 1102 | Security | Audit log cleared | Event log clearing |
| 7045 | System | Service installation | Service persistence |

Event availability and counts vary across the individual attack samples.

### 3.4 Analytical Applications

The EVTX dataset supports investigations involving:

- Credential access and authentication.
- Process execution and injection.
- PowerShell and command-shell activity.
- Registry modification and persistence.
- Scheduled tasks and Windows services.
- File and SMB share access.
- Security log clearing.
- LSASS access and directory replication activity.

---

## 4. UWF-ZeekData22 Network Dataset

**Dataset:** UWF-ZeekData22  
**File:** `zeek_network_sample.csv.csv`

### 4.1 Description

The Zeek dataset provides network connection telemetry used to examine communication patterns between hosts.

It includes connection metadata such as addresses, ports, protocols, connection states, packet counts, byte counts, and timestamps.

### 4.2 Important Fields

| Field | Description | Analytical Value |
|---|---|---|
| uid | Zeek connection identifier | Connection identification |
| ts | Connection timestamp | Timeline analysis |
| datetime | Readable timestamp | Investigation timeline |
| src_ip | Source IP address | Source host identification |
| src_port | Source port | Network flow analysis |
| dest_ip | Destination IP address | Destination identification |
| dest_port | Destination port | Service identification |
| protocol | Network transport protocol | Protocol analysis |
| service | Identified application service | Service-level analysis |
| duration | Connection duration | Behaviour analysis |
| conn_state | Connection state | Connection outcome analysis |
| orig_pkts | Originator packet count | Traffic analysis |
| resp_pkts | Responder packet count | Traffic analysis |
| orig_bytes | Originator byte count | Traffic volume |
| resp_bytes | Responder byte count | Traffic volume |
| orig_ip_bytes | Originator IP byte count | Traffic analysis |
| resp_ip_bytes | Responder IP byte count | Traffic analysis |
| history | Connection history | Connection behaviour |
| missed_bytes | Missed byte count | Telemetry quality |
| local_orig | Local originator indicator | Network direction |
| local_resp | Local responder indicator | Network direction |
| community_id | Flow correlation identifier | Flow correlation |
| mitre_attack_tactics | Dataset-provided ATT&CK label | Contextual classification |

### 4.3 Initial Network Inventory

| Attribute | Observed Value |
|---|---|
| Total records | 10,260 |
| Total columns | 23 |
| DNS service records | 7,973 |
| UDP records | 8,078 |
| TCP records | 2,123 |
| ICMP records | 59 |

Service distribution:

| Service | Records |
|---|---:|
| DNS | 7,973 |
| Missing service value | 2,256 |
| DHCP | 25 |
| NTP | 6 |

Connection-state distribution:

| Connection State | Records |
|---|---:|
| S0 | 9,261 |
| SHR | 739 |
| SF | 201 |
| OTH | 59 |

### 4.4 Analytical Applications

The Zeek dataset supports:

- Network service discovery investigations.
- Source and destination communication analysis.
- Connection-state analysis.
- DNS traffic investigation.
- Network traffic volume analysis.
- Identification of unusual communication patterns.

### 4.5 Data Quality and Limitations

During analysis, duplicate records were identified in the Zeek dataset.

The initial 10,260 records reduced to 8,211 unique connection UIDs after deduplication.

In particular, 2,048 Reconnaissance-labelled rows represented only eight unique UIDs and should not be interpreted as 2,048 independent reconnaissance connections.

Additional limitations:

- DNS query names were unavailable.
- DNS query types and answers were unavailable.
- DNS response codes were unavailable.
- Network connection metadata alone does not establish malicious intent.
- Dataset-provided ATT&CK labels require independent validation.

---

## 5. Cross-Dataset Correlation Limitations

The EVTX and Zeek datasets are treated as independent telemetry sources.

No assumption is made that matching IP addresses, timestamps, or host activity represent the same incident.

Cross-dataset correlation would require supporting evidence establishing a common environment and reliable time alignment.

---

## 6. Detection Engineering Relevance

The inventory establishes the available telemetry for future detection development.

Potential detection areas include:

- Suspicious process creation.
- LSASS access.
- Directory replication activity.
- PowerShell script execution.
- Process injection.
- Registry persistence.
- Scheduled task creation.
- Service installation and execution.
- SMB administrative-share activity.
- Network service discovery.
- Suspicious authentication patterns.

Detection rules will only be developed where the available event fields support meaningful and testable logic.

---

## 7. Conclusion

The selected datasets provide Windows endpoint and network connection telemetry suitable for detection engineering and threat hunting.

The EVTX dataset provides detailed endpoint and operating-system activity, while Zeek provides network-level communication metadata.

The inventory also identifies visibility gaps that must be considered when developing detections and making ATT&CK coverage claims.

**Inventory Status:** Initial Complete  
**Next Phase:** Detection Engineering and ATT&CK Coverage Mapping
