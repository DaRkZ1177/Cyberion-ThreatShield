# Week 1 Assessment Summary

**Project:** Cyberion ThreatShield  
**Engagement:** CDL-DET-V2  
**Phase:** Week 1  
**Status:** Complete

---

## 1. Week 1 Objectives

Week 1 focused on preparing the detection engineering environment, understanding available security telemetry, and assessing attacker behaviours represented in the selected datasets.

The primary objectives were:

- Validate the analysis environment.
- Load and inspect the available datasets.
- Identify available telemetry sources and relevant event fields.
- Assess 20 MITRE ATT&CK techniques against the available evidence.
- Document investigation outcomes and telemetry limitations.
- Finalize the initial technique assessment scope.

## 2. Datasets Analyzed

### EVTX Attack Samples

Windows Event Log dataset containing attack-related samples and system activity.

Relevant telemetry included:

- Windows Security events.
- Sysmon process creation and process access events.
- Authentication and logon activity.
- PowerShell operational events.
- Registry modifications.
- File creation events.
- Service and scheduled task activity.

### UWF-ZeekData22

Network connection dataset containing:

- Source and destination IP addresses.
- Source and destination ports.
- Protocol information.
- Connection states.
- Packet and byte counts.
- Connection duration.
- ATT&CK-related labels.

## 3. Dataset Inventory

| Dataset | Records | Columns |
|---|---:|---:|
| EVTX Attack Samples | 4,633 | 326 |
| UWF-ZeekData22 | 10,260 | 23 |

The Zeek dataset contained 7,973 DNS records. However, DNS query-level fields were unavailable.

## 4. ATT&CK Technique Assessment

A total of 20 techniques were investigated.

### Confirmed technique-related behaviour

The following 16 techniques had supporting evidence in the reviewed attack samples:

- T1003.006 - DCSync
- T1003.001 - LSASS Memory
- T1021.001 - Remote Desktop Protocol
- T1021.002 - SMB/Windows Admin Shares
- T1059.001 - PowerShell
- T1059.003 - Windows Command Shell
- T1055 - Process Injection
- T1046 - Network Service Discovery
- T1070.001 - Clear Windows Event Logs
- T1053.005 - Scheduled Task
- T1547.001 - Registry Run Keys/Startup Folder
- T1112 - Modify Registry
- T1543.003 - Windows Service
- T1569.002 - Service Execution
- T1087.001 - Local Account Discovery
- T1105 - Ingress Tool Transfer

### Inconclusive investigations

Four techniques remained inconclusive:

- T1110 - Brute Force
- T1018 - Remote System Discovery
- T1069.001 - Local Groups Discovery
- T1071.004 - DNS

These outcomes reflect limitations in the available evidence and do not establish that the behaviours never occurred.

## 5. Important Telemetry Limitations

- Authentication failures were insufficient to establish a brute-force pattern.
- Direct remote-system enumeration was not established.
- Direct local-group enumeration was not established.
- DNS query names, record types, answers, and response codes were unavailable.
- File creation alone was not treated as proof of ingress transfer.
- EVTX and Zeek datasets were treated as independent sources rather than correlated by timestamps or IP addresses without supporting evidence.

## 6. Scope Finalization

All 20 techniques were retained in the initial assessment scope.

The assessment scope is separate from final detection coverage. Each technique will later be classified as Covered, Partially Covered, or Not Covered based on detection rules and their validation results.

## 7. Week 1 Outcome

Week 1 established the technical foundation for the remaining engagement.

Completed work:

- Environment validation.
- Dataset familiarization.
- Initial telemetry inventory.
- Investigation of 20 ATT&CK techniques.
- Evidence and limitation documentation.
- Final assessment scope lock.

No Sigma detection rules were authored during this phase.

## 8. Next Phase

Week 2 focuses on detection engineering:

- ATT&CK coverage matrix development.
- Detection opportunity identification.
- Sigma rule development.
- Rule validation against actual attack telemetry.
- False-positive analysis and documentation.

---

**Week 1 Status: Complete**
