# Telemetry Inventory

**Project:** Cyberion ThreatShield  
**Engagement:** CDL-DET-V2  
**PRD Version:** 2.0  
**Phase:** Week 1–2  
**Status:** Initial Inventory and Detection Telemetry Mapping Complete

---

## 1. Purpose

This document describes the security telemetry available for the Cyberion ThreatShield detection engineering and threat hunting engagement.

The inventory identifies the selected datasets, their structure, relevant event types, available fields, analytical value, and their application in the initial Sigma detection development phase.

The project uses two primary telemetry sources:

1. EVTX Attack Samples
2. UWF-ZeekData22

The inventory also documents telemetry limitations and the relationship between available event sources and the 15 Sigma detection candidates developed during Week 2.

---

## 2. Dataset Overview

| Dataset | Records | Columns | Format |
|---|---:|---:|---|
| EVTX Attack Samples | 4,633 | 326 | CSV |
| UWF-ZeekData22 | 10,260 | 23 | CSV |

Both datasets contain publicly available security telemetry associated with system and network activity.

They are analyzed independently. Events from the two datasets are not assumed to belong to the same environment or incident.

### 2.1 Primary Dataset Locations

| Dataset | Repository Location |
|---|---|
| EVTX Attack Samples | `datasets/raw/EVTX-ATTACK-SAMPLES/evtx_data.csv` |
| UWF-ZeekData22 | `datasets/raw/UWF-ZeekData22/zeek_network_sample.csv.csv` |

---

## 3. EVTX Attack Samples

**Dataset:** EVTX-ATTACK-SAMPLES  
**File:** `evtx_data.csv`

### 3.1 Description

The EVTX dataset contains Windows Event Log records associated with different attack techniques and adversary behaviours.

The dataset includes Windows Security events, Sysmon telemetry, and other Windows operational logs.

The records originate from multiple individual attack scenarios and sample files.

### 3.2 Important Fields

| Field | Description | Analytical Value |
|---|---|---|
| EventID | Windows event identifier | Identifies event type |
| EVTX_FileName | Original EVTX sample filename | Dataset and scenario identification |
| SystemTime | Event timestamp | Timeline reconstruction |
| Computer | Reporting hostname | Host identification |
| Channel | Windows event channel | Log source identification |
| Provider | Event provider | Event interpretation |
| Image | Process image path | Process investigation |
| CommandLine | Process command line | Command execution analysis |
| ParentImage | Parent process path | Process lineage |
| TargetFilename | Target file path | File creation investigation |
| TargetObject | Registry or object path | Registry and object investigation |
| Details | Event-specific value or information | Registry and event analysis |
| SourceImage | Source process image | Process access investigation |
| TargetImage | Target process image | Process access investigation |
| GrantedAccess | Requested process access rights | Process access analysis |
| SourceIp | Source IP address | Network-related event analysis |
| DestinationIp | Destination IP address | Network-related event analysis |
| DestinationPort | Destination service port | Network service analysis |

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
| 19 | Sysmon | WMI event filter | WMI persistence investigation |
| 20 | Sysmon | WMI event consumer | WMI persistence investigation |
| 21 | Sysmon | WMI filter-to-consumer binding | WMI persistence investigation |
| 4104 | PowerShell Operational | Script Block Logging | PowerShell execution |
| 4624 | Security | Successful logon | Authentication analysis |
| 4625 | Security | Failed logon | Authentication failure analysis |
| 4662 | Security | Directory service access | DCSync investigation |
| 4663 | Security | Object access | File and object access |
| 4688 | Security | Process creation | Process execution |
| 4698 | Security | Scheduled task creation | Scheduled task persistence |
| 4699 | Security | Scheduled task deletion | Scheduled task activity |
| 4702 | Security | Scheduled task update | Scheduled task modification |
| 5140 | Security | Network share accessed | SMB share investigation |
| 5145 | Security | Detailed file share access check | SMB share investigation |
| 1102 | Security | Audit log cleared | Security log clearing |
| 104 | System / other providers | Event log cleared or provider-specific event | Log-clearing investigation with provider context |
| 7045 | System | Service installation | Service persistence |

Event availability and counts vary across individual attack samples.

Event IDs must be interpreted with their provider, channel, and event-specific context. An event identifier alone does not establish malicious activity.

### 3.4 Important Sysmon Telemetry

The following Sysmon event categories were particularly relevant during Week 2:

| Event ID | Telemetry | Detection Application |
|---|---|---|
| 1 | Process creation | PowerShell, CMD, WMI and process execution |
| 3 | Network connection | Network service discovery |
| 8 | CreateRemoteThread | Remote thread and injection behaviour |
| 10 | Process access | LSASS access and sensitive process interaction |
| 12 | Registry object activity | Registry persistence |
| 13 | Registry value modification | Run keys, Winlogon and registry persistence |
| 19 | WMI event filter | Permanent WMI subscriptions |
| 20 | WMI event consumer | Permanent WMI subscriptions |
| 21 | WMI filter-to-consumer binding | Permanent WMI subscriptions |

### 3.5 Analytical Applications

The EVTX dataset supports investigations involving:

- Credential access and authentication.
- Process execution and injection.
- PowerShell and command-shell activity.
- Registry modification and persistence.
- Scheduled tasks and Windows services.
- File and SMB share access.
- Security log clearing.
- LSASS access and directory replication activity.
- WMI execution and persistence.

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
|---|---:|
| Total records | 10,260 |
| Total columns | 23 |
| DNS service records | 7,973 |
| UDP records | 8,078 |
| TCP records | 2,123 |
| ICMP records | 59 |

### 4.4 Service Distribution

| Service | Records |
|---|---:|
| DNS | 7,973 |
| Missing service value | 2,256 |
| DHCP | 25 |
| NTP | 6 |

### 4.5 Connection-State Distribution

| Connection State | Records |
|---|---:|
| S0 | 9,261 |
| SHR | 739 |
| SF | 201 |
| OTH | 59 |

### 4.6 Analytical Applications

The Zeek dataset supports:

- Network service discovery investigations.
- Source and destination communication analysis.
- Connection-state analysis.
- DNS traffic investigation.
- Network traffic volume analysis.
- Identification of unusual communication patterns.

### 4.7 Data Quality and Limitations

Duplicate records were identified during Zeek analysis.

The initial 10,260 records reduced to 8,211 unique connection UIDs after deduplication.

In particular, 2,048 Reconnaissance-labelled rows represented only eight unique UIDs and should not be interpreted as 2,048 independent reconnaissance connections.

Additional limitations:

- DNS query names were unavailable.
- DNS query types and answers were unavailable.
- DNS response codes were unavailable.
- DNS service records were predominantly UDP, with one TCP record.
- Network connection metadata alone does not establish malicious intent.
- Dataset-provided ATT&CK labels require independent validation.

---

## 5. Week 2 Detection Telemetry Mapping

The following table maps the 15 authored Sigma detection candidates to the telemetry used during evidence inspection and rule development.

| Rule | Detection Area | Primary Telemetry |
|---|---|---|
| CDL-001 | DCSync | Security Event ID 4662 |
| CDL-002 | LSASS process access | Sysmon Event ID 10 |
| CDL-003 | RDP remote logon | Security Event ID 4624, LogonType 10 |
| CDL-004 | SMB/Admin share activity | Sysmon Event ID 1 and Security share events |
| CDL-005 | PowerShell execution | Sysmon Event ID 1 |
| CDL-006 | Command shell execution | Sysmon Event ID 1 |
| CDL-007 | Remote thread creation | Sysmon Event ID 8 |
| CDL-008 | Network service discovery | Sysmon Event ID 3 |
| CDL-009 | Security audit log clearing | Security Event ID 1102 |
| CDL-010 | Scheduled task creation | Security Event IDs 4698, 4699 and 4702 |
| CDL-011 | Service installation | System Event ID 7045 |
| CDL-012 | Registry Run key persistence | Sysmon Event IDs 12 and 13 |
| CDL-013 | Winlogon shell modification | Sysmon Event ID 13 |
| CDL-014 | Service-based execution | Sysmon Event ID 1 |
| CDL-015 | WMI-based execution | Sysmon Event ID 1, with WmiPrvSE.exe parent context |

The mapping represents the primary telemetry used for initial detection development. Supporting evidence and additional event types may be used during broader testing.

### 5.1 Additional Investigation Findings

Several additional telemetry observations were recorded during Week 2.

**Security log clearing**

- 21 Security Event ID 1102 records were identified.
- Two Event ID 104 records were associated with the Microsoft-Windows-Eventlog provider.
- Other Event ID 104 records belonged to Remote Desktop Services telemetry and were excluded from the log-clearing interpretation.

**Scheduled tasks**

- 11 scheduled task lifecycle records were identified.
- Event ID 4698: 3 records.
- Event ID 4699: 3 records.
- Event ID 4702: 5 records.

**Service installation**

- Four Event ID 7045 records were identified across two datasets.

**Registry persistence**

- 242 registry-related records were identified.
- Event ID 12: 80 records.
- Event ID 13: 162 records.

**WMI activity**

- WMI-related permanent subscription telemetry included Sysmon Event IDs 19, 20 and 21.
- These events represent a separate investigation area from WMI-based process execution.

These findings describe the reviewed sample telemetry and are not claims of production-wide activity frequency.

---

## 6. Cross-Dataset Correlation Limitations

The EVTX and Zeek datasets are treated as independent telemetry sources.

No assumption is made that matching IP addresses, timestamps, or host activity represent the same incident.

Cross-dataset correlation would require supporting evidence establishing:

- A common environment.
- Reliable timestamp alignment.
- Defensible host or network identity mapping.
- A meaningful relationship between the observed events.

Correlation-style detections must be based on defensible event relationships rather than coincidental similarities.

---

## 7. Detection Engineering Relevance

The inventory establishes the available telemetry for detection development.

The initial Week 2 detection engineering phase produced 15 Sigma candidates.

The rules were authored using evidence inspection and available event fields.

All 15 rules passed YAML parsing and the available Sigma CLI checks.

However, syntax validation does not establish detection effectiveness.

The following activities remain necessary:

- Broad rule-to-dataset matching.
- Positive and negative test evaluation.
- False-positive investigation.
- Missed-detection analysis.
- Correlation-style detection development.
- Evidence-based ATT&CK coverage classification.

---

## 8. Telemetry Quality and Interpretation Principles

The following principles apply throughout the project:

1. Event IDs must be interpreted with provider and channel context.
2. Missing fields must be treated as visibility limitations.
3. Process lineage must be considered when interpreting process execution.
4. Network connections to common service ports do not independently establish scanning or malicious intent.
5. Registry modifications must be evaluated using the target path and modified value.
6. Service and scheduled task events must be assessed in their operational context.
7. Independent datasets must not be correlated without supporting evidence.
8. Dataset-provided labels must not replace independent investigation.
9. Detection coverage must be based on tested rule behaviour.

---

## 9. Conclusion

The selected datasets provide Windows endpoint and network connection telemetry suitable for detection engineering and threat hunting.

The EVTX dataset provides detailed endpoint and operating-system activity, while Zeek provides network-level communication metadata.

During Week 1, the datasets supported the assessment of 20 MITRE ATT&CK techniques.

During Week 2, the available endpoint telemetry supported the development of 15 Sigma detection candidates covering credential access, execution, persistence, discovery, and defence evasion behaviours.

The inventory also identifies visibility gaps that must be considered when developing detections and making ATT&CK coverage claims.

**Inventory Status:** Updated through Week 2  
**Detection Candidates:** 15 authored  
**Detection Effectiveness:** Pending broader testing  
**Next Phase:** Detection Testing, Correlation Development, and ATT&CK Coverage Evaluation
