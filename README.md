# Cyberion ThreatShield

**Evidence-Based Detection Engineering | Threat Hunting | MITRE ATT&CK | Incident Response**

Cyberion ThreatShield is a four-week, hands-on cybersecurity detection engineering and threat hunting project focused on analyzing real security telemetry, identifying attacker behaviours, developing evidence-based Sigma detection rules, conducting structured threat hunts, and documenting security investigations.

The project follows the Cyberion Defense Labs Detection Engineering & Threat Hunting engagement requirements (CDL-DET-V2).

---

## Project Objectives

- Analyze real-world Windows and network security telemetry.
- Identify attacker behaviours and map them to MITRE ATT&CK.
- Develop and validate Sigma detection rules against actual attack data.
- Build an ATT&CK coverage matrix to evaluate detection visibility.
- Conduct hypothesis-driven threat hunts.
- Investigate security events and produce incident reports.
- Develop practical incident response playbooks.
- Document indicators of compromise and investigation findings.

---

## Project Status

**Current Phase:** Week 1 Complete  
**Next Phase:** Week 2, Day 1  
**Overall Duration:** 4 Weeks

| Milestone | Status |
|---|---|
| Environment setup and validation | Complete |
| Dataset familiarization | Complete |
| Telemetry inventory | Complete |
| ATT&CK technique assessment | Complete |
| Assessment of 20 techniques | Complete |
| Technique assessment scope lock | Complete |
| ATT&CK coverage matrix | Pending |
| Sigma detection engineering | Pending |
| Threat hunting | Pending |
| Incident investigation and reporting | Pending |
| Incident response playbooks | Pending |

### Week 1: Data Familiarization and Assessment

Week 1 focused on establishing the analytical environment, understanding available telemetry, and assessing attacker behaviours represented in the datasets.

Key accomplishments:

- Configured and validated the project environment.
- Loaded and examined Windows EVTX and Zeek network datasets.
- Reviewed available event types, fields, and telemetry limitations.
- Assessed 20 proposed MITRE ATT&CK techniques.
- Documented supporting evidence and investigation limitations.
- Finalized the initial 20-technique assessment scope.

**Assessment results:** 16 techniques had confirmed technique-related behaviour in the reviewed samples, while 4 investigations remained inconclusive. These results do not imply that all 20 techniques are currently detectable.

---

## Data Sources

The project currently uses two primary telemetry datasets.

### 1. EVTX Attack Samples

Windows Event Log samples containing activity associated with different adversary techniques.

Telemetry includes:

- Windows Security Event Logs
- Sysmon events
- PowerShell operational events
- Authentication and logon events
- Process creation and process access
- Registry modifications
- File creation activity
- Service and scheduled task activity

### 2. UWF-ZeekData22

Network connection telemetry analyzed using Zeek-formatted records.

Available fields include:

- Source and destination IP addresses
- Source and destination ports
- Network protocols
- Connection states
- Packet and byte counts
- Connection duration
- ATT&CK-related labels

**Data limitation:** The available Zeek sample does not expose DNS query names, record types, or response codes. This limits DNS command-and-control investigation.

---

## MITRE ATT&CK Assessment

A total of 20 techniques were assessed against the available telemetry.

| Technique | ID | Investigation Outcome |
|---|---|---|
| Brute Force | T1110 | Inconclusive |
| DCSync | T1003.006 | Confirmed |
| LSASS Memory | T1003.001 | Confirmed |
| Remote Desktop Protocol | T1021.001 | Confirmed activity |
| SMB/Windows Admin Shares | T1021.002 | Confirmed activity |
| PowerShell | T1059.001 | Confirmed |
| Windows Command Shell | T1059.003 | Confirmed |
| Process Injection | T1055 | Confirmed |
| Network Service Discovery | T1046 | Confirmed probing |
| Clear Windows Event Logs | T1070.001 | Confirmed |
| Scheduled Task | T1053.005 | Confirmed |
| Registry Run Keys/Startup Folder | T1547.001 | Confirmed |
| Modify Registry | T1112 | Confirmed |
| Windows Service | T1543.003 | Confirmed |
| Service Execution | T1569.002 | Confirmed |
| Remote System Discovery | T1018 | Inconclusive |
| Local Account Discovery | T1087.001 | Confirmed |
| Local Groups Discovery | T1069.001 | Inconclusive |
| Ingress Tool Transfer | T1105 | Confirmed |
| DNS | T1071.004 | Inconclusive |

Investigation outcomes and final detection coverage classifications are separate. Final coverage will be determined only after detection rules are developed and tested.

---

## Repository Structure

```text
Cyberion-ThreatShield/
│
├── datasets/
│   ├── raw/
│   └── processed/
│
├── documentation/
│
├── executive-summary/
│
├── incident-reports/
│
├── incident-response-playbooks/
│
├── ioc-research/
│
├── mitre-attack/
│
├── notebooks/
│   ├── 01_environment_validation.ipynb
│   └── 02_detection_engineering.ipynb
│
├── sigma-rules/
│
├── threat-hunting/
│
├── .gitignore
├── LICENSE
└── README.md
```

---

## Four-Week Project Roadmap

| Week | Focus | Expected Deliverables |
|---|---|---|
| Week 1 | Data familiarization and technique assessment | Dataset inventory, data dictionary, initial ATT&CK assessment |
| Week 2 | Detection engineering | 15+ Sigma rules, validation, ATT&CK coverage matrix |
| Week 3 | Threat hunting and incident investigation | 2+ hunt reports, incident investigations, initial case reports |
| Week 4 | Finalization and reporting | Remaining case reports, 3+ response playbooks, IOC research, executive summary and final presentation |

---

## Project Deliverables

The engagement aims to produce:

- 15 or more evidence-based Sigma detection rules.
- MITRE ATT&CK coverage matrix.
- At least 2 structured threat hunt reports.
- At least 2 full incident investigation reports.
- At least 3 incident response playbooks.
- IOC research notes.
- Dataset methodology and telemetry documentation.
- Executive summary and final presentation.

All submitted detection rules will be tested against actual telemetry, with false-positive considerations documented.

---

## Methodology

The project follows an evidence-driven workflow:

1. Dataset familiarization and telemetry validation.
2. ATT&CK technique assessment.
3. Detection opportunity identification.
4. Sigma rule development.
5. Rule testing against real attack telemetry.
6. ATT&CK coverage evaluation.
7. Hypothesis-driven threat hunting.
8. Incident investigation and reporting.
9. Incident response playbook development.
10. Final documentation and review.

Investigation conclusions are based on available evidence. Missing telemetry and inconclusive findings are documented rather than treated as confirmed malicious activity.

---
### Current Progress

**Week 2 - Day 1: Complete**

- [x] Investigated 20 MITRE ATT&CK techniques.
- [x] Assessed detection feasibility.
- [x] Documented supporting telemetry and evidence.
- [x] Identified telemetry limitations.

**Next Phase: Sigma Detection Engineering**

- [ ] Develop 15+ Sigma detection rules.
- [ ] Develop 3+ correlation-style rules.
- [ ] Validate detections and document false positives.
- [ ] Complete ATT&CK coverage matrix.
- [ ] Conduct 2+ threat hunts.
- [ ] Prepare 2+ incident case reports.
- [ ] Develop 3+ incident response playbooks.

## Disclaimer

This repository is intended for educational, research, and portfolio purposes. It uses publicly available security datasets and does not represent monitoring or testing of a live production environment.

---

**Project:** Cyberion ThreatShield  
**Engagement Reference:** CDL-DET-V2  
**Focus:** Detection Engineering and Threat Hunting
