# Data Dictionary

**Project:** Cyberion ThreatShield  
**Engagement:** CDL-DET-V2  
**PRD Version:** 2.0  
**Phase:** Week 1–2  
**Status:** Initial Data Dictionary

---

## 1. Purpose

This document defines the principal fields used during telemetry analysis and detection engineering within Cyberion ThreatShield.

It provides a reference for understanding field names, their meanings, expected data types, telemetry sources, and their relevance to security investigations.

The dictionary covers the two primary datasets:

1. EVTX Attack Samples
2. UWF-ZeekData22

Field availability varies between individual event records and datasets. Definitions describe the intended meaning of fields and do not imply that every record contains a populated value.

---

## 2. EVTX Dataset Fields

**Dataset:** EVTX-ATTACK-SAMPLES  
**File:** `evtx_data.csv`

### 2.1 General Event Fields

| Field | Expected Type | Description | Security Relevance |
|---|---|---|---|
| EventID | Integer | Windows event identifier | Event classification |
| EVTX_FileName | String | Original EVTX sample filename | Dataset identification |
| SystemTime | Datetime/String | Event timestamp | Timeline analysis |
| Computer | String | Reporting computer or hostname | Host identification |
| Channel | String | Windows event channel | Log source identification |
| Provider | String | Event provider name | Event interpretation |
| RecordNumber | Integer/String | Event record identifier, when available | Event reference |

### 2.2 Process Execution Fields

| Field | Expected Type | Description | Security Relevance |
|---|---|---|---|
| Image | String | Executable image path | Process identification |
| CommandLine | String | Process execution command line | Execution analysis |
| ParentImage | String | Parent process image path | Process lineage |
| ProcessId | Integer/String | Process identifier | Process investigation |
| ParentProcessId | Integer/String | Parent process identifier | Process relationships |
| User | String | Associated user context, when available | Execution attribution |
| IntegrityLevel | String | Process integrity level | Privilege context |

### 2.3 Process Access and Injection Fields

| Field | Expected Type | Description | Security Relevance |
|---|---|---|---|
| SourceImage | String | Source process image | Process access investigation |
| TargetImage | String | Target process image | Target process identification |
| GrantedAccess | String | Requested access rights | Sensitive process access |
| CallTrace | String | Process access call trace | Supporting investigation context |
| StartAddress | String | Remote thread start address | Injection investigation |
| StartModule | String | Module associated with thread start | Module context |
| StartFunction | String | Function associated with thread start | Execution context |

### 2.4 Registry Fields

| Field | Expected Type | Description | Security Relevance |
|---|---|---|---|
| TargetObject | String | Registry key or value path | Registry modification |
| Details | String | Registry value or event-specific details | Persistence investigation |
| Image | String | Process responsible for registry activity | Process attribution |
| ProcessName | String | Associated process name, when available | Registry activity context |

### 2.5 Network Event Fields

| Field | Expected Type | Description | Security Relevance |
|---|---|---|---|
| SourceIp | String | Source IP address | Network origin |
| DestinationIp | String | Destination IP address | Network destination |
| DestinationPort | Integer/String | Destination service port | Service identification |
| Protocol | String | Network protocol | Traffic classification |
| Initiated | Boolean/String | Connection initiation indicator, when available | Connection context |

### 2.6 Scheduled Task Fields

| Field | Expected Type | Description | Security Relevance |
|---|---|---|---|
| TaskName | String | Scheduled task name or path | Task identification |
| TaskContent | String | Scheduled task definition or XML content | Task behaviour analysis |
| SubjectUserName | String | User associated with the task event | Attribution |
| SubjectDomainName | String | Associated account domain | Account context |
| SubjectLogonId | String | Logon session identifier | Session investigation |

### 2.7 Windows Service Fields

| Field | Expected Type | Description | Security Relevance |
|---|---|---|---|
| ServiceName | String | Installed service name | Service identification |
| ImagePath | String | Service executable or command path | Service execution analysis |
| ServiceType | String | Service type | Service classification |
| StartType | String | Service startup configuration | Persistence analysis |
| AccountName | String | Account used by the service | Privilege context |

---

## 3. Windows Event ID Reference

The following event identifiers were observed or investigated during the project.

| Event ID | Source | Description | Detection Relevance |
|---|---|---|---|
| 1 | Sysmon | Process creation | Process execution |
| 3 | Sysmon | Network connection | Network activity |
| 7 | Sysmon | Image loaded | DLL and module loading |
| 8 | Sysmon | CreateRemoteThread | Process injection |
| 10 | Sysmon | Process access | LSASS and sensitive process access |
| 11 | Sysmon | File creation | File activity |
| 12 | Sysmon | Registry object creation/deletion | Registry activity |
| 13 | Sysmon | Registry value set | Registry persistence |
| 19 | Sysmon | WMI event filter | WMI persistence |
| 20 | Sysmon | WMI event consumer | WMI persistence |
| 21 | Sysmon | WMI filter-to-consumer binding | WMI persistence |
| 4624 | Security | Successful logon | Authentication |
| 4625 | Security | Failed logon | Authentication failures |
| 4662 | Security | Directory service access | DCSync |
| 4663 | Security | Object access | Object access |
| 4688 | Security | Process creation | Process execution |
| 4698 | Security | Scheduled task creation | Scheduled task persistence |
| 4699 | Security | Scheduled task deletion | Scheduled task activity |
| 4702 | Security | Scheduled task update | Scheduled task modification |
| 1102 | Security | Security audit log cleared | Defence evasion |
| 104 | Provider-dependent | Event log cleared event | Log clearing investigation |
| 7045 | System | Service installation | Service persistence |

Event interpretation must consider provider and channel context.

---

## 4. Zeek Network Dataset Fields

**Dataset:** UWF-ZeekData22  
**File:** `zeek_network_sample.csv.csv`

### 4.1 Connection Identification and Timing

| Field | Expected Type | Description | Security Relevance |
|---|---|---|---|
| uid | String | Unique Zeek connection identifier | Flow identification |
| ts | Numeric/Datetime | Connection timestamp | Timeline analysis |
| datetime | Datetime/String | Readable connection timestamp | Investigation timeline |

### 4.2 Network Address and Protocol Fields

| Field | Expected Type | Description | Security Relevance |
|---|---|---|---|
| src_ip | String | Source IP address | Source identification |
| src_port | Integer | Source port | Network flow analysis |
| dest_ip | String | Destination IP address | Destination identification |
| dest_port | Integer | Destination port | Service identification |
| protocol | String | Transport protocol | Protocol classification |
| service | String | Identified application service | Service analysis |

### 4.3 Connection Behaviour Fields

| Field | Expected Type | Description | Security Relevance |
|---|---|---|---|
| duration | Numeric | Connection duration | Behaviour analysis |
| conn_state | String | Connection state | Connection outcome |
| history | String | Zeek connection history | Connection behaviour |
| missed_bytes | Integer | Bytes missed during monitoring | Telemetry quality |

### 4.4 Traffic Volume Fields

| Field | Expected Type | Description | Security Relevance |
|---|---|---|---|
| orig_pkts | Integer | Originator packet count | Traffic analysis |
| resp_pkts | Integer | Responder packet count | Traffic analysis |
| orig_bytes | Integer | Originator payload bytes | Traffic volume |
| resp_bytes | Integer | Responder payload bytes | Traffic volume |
| orig_ip_bytes | Integer | Originator IP bytes | Traffic volume |
| resp_ip_bytes | Integer | Responder IP bytes | Traffic volume |

### 4.5 Network Context Fields

| Field | Expected Type | Description | Security Relevance |
|---|---|---|---|
| local_orig | Boolean/String | Indicates local originator status | Network direction |
| local_resp | Boolean/String | Indicates local responder status | Network direction |
| community_id | String | Community ID flow identifier | Flow correlation |
| mitre_attack_tactics | String | Dataset-provided ATT&CK label | Contextual classification |

---

## 5. Detection Rule Field Mapping

The following table identifies important fields used in the initial 15 Sigma detection candidates.

| Rule | Detection Area | Important Fields |
|---|---|---|
| CDL-001 | DCSync | EventID, AccessMask, Properties |
| CDL-002 | LSASS process access | EventID, TargetImage, GrantedAccess |
| CDL-003 | RDP remote logon | EventID, LogonType |
| CDL-004 | SMB/Admin share activity | EventID, Image, CommandLine |
| CDL-005 | PowerShell execution | EventID, Image, CommandLine |
| CDL-006 | Command shell execution | EventID, Image, CommandLine |
| CDL-007 | Remote thread creation | EventID, SourceImage, TargetImage |
| CDL-008 | Network service discovery | EventID, DestinationPort |
| CDL-009 | Security log clearing | EventID |
| CDL-010 | Scheduled task activity | EventID, TaskName, TaskContent |
| CDL-011 | Service installation | EventID, ServiceName, ImagePath |
| CDL-012 | Registry Run key persistence | EventID, TargetObject, Details |
| CDL-013 | Winlogon shell modification | EventID, TargetObject, Details |
| CDL-014 | Service-based execution | EventID, Image, ParentImage, CommandLine |
| CDL-015 | WMI-based execution | EventID, Image, ParentImage, CommandLine |

The table describes relevant telemetry fields, not necessarily every field used in each final Sigma condition.

---

## 6. Data Quality and Interpretation

The following considerations apply when using the documented fields:

1. Fields may be absent or empty depending on event type.
2. Event-specific fields must not be assumed to exist in all records.
3. Numeric identifiers may require conversion before analysis.
4. Missing values must not be treated as evidence that an activity did not occur.
5. Command lines may contain long or encoded content and require careful inspection.
6. Process paths should be interpreted alongside parent process context.
7. Registry paths must be interpreted with their modified values.
8. Network ports and protocols provide context but do not independently establish malicious activity.
9. Dataset-provided ATT&CK labels require independent validation.
10. EVTX and Zeek records must remain independent unless a defensible correlation basis exists.

---

## 7. Telemetry Limitations

Important limitations identified during the investigation include:

- Inconsistent field availability across EVTX records.
- Missing account attribution in some event records.
- Incomplete process command-line information.
- Limited DNS query-level visibility in the Zeek dataset.
- Missing DNS query names, query types, answers, and response codes.
- No guaranteed time synchronization between endpoint and network datasets.
- Uneven coverage of event types across individual attack samples.

These limitations must be considered during detection testing and ATT&CK coverage assessment.

---

## 8. Conclusion

This data dictionary establishes a common reference for the telemetry fields used in Cyberion ThreatShield.

It supports consistent interpretation of Windows endpoint events, process activity, registry modifications, service operations, scheduled tasks, and Zeek network connections.

The documented fields provide the foundation for the 15 initial Sigma detection candidates and subsequent detection testing.

The dictionary will be expanded when additional telemetry sources, event fields, and correlation requirements are introduced.

**Data Dictionary Status:** Initial Version Complete  
**Detection Mapping:** CDL-001 through CDL-015  
**Next Phase:** Detection Testing and Correlation Development
