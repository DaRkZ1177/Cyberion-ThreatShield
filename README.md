# Cyberion ThreatShield

**Evidence-Based Detection Engineering | Threat Hunting | MITRE ATT&CK | Incident Response**

Cyberion ThreatShield is a four-week, hands-on cybersecurity detection engineering and threat hunting engagement focused on analyzing real-world security telemetry, identifying attacker behaviours, developing evidence-based Sigma detections, conducting structured threat hunts, and documenting security investigations.

The project follows the **Cyberion Defense Labs Detection Engineering & Threat Hunting Engagement, PRD v2.0 (CDL-DET-V2)**.

---

## Project Objectives

- Assess attacker techniques using the MITRE ATT&CK framework.
- Analyze publicly available Windows and network telemetry datasets.
- Develop and validate Sigma detection rules.
- Identify opportunities for multi-event and cross-source correlation.
- Conduct hypothesis-driven threat hunts.
- Investigate confirmed detections and document incident findings.
- Develop practical incident response playbooks.
- Evaluate detection coverage, false positives, and detection limitations.

## Project Scope

This is an individual detection engineering engagement. The project focuses on telemetry analysis, detection development, threat hunting, and incident documentation.

It does not involve developing a custom application, backend, database, or deploying a production SIEM.

## Repository Structure

```text
Cyberion-ThreatShield/
│
├── datasets/
│   └── raw/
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
├── sigma/
│   └── rules/
│       ├── cdl_001_dcsync_replication.yml
│       ├── cdl_002_lsass_process_access.yml
│       ├── cdl_003_rdp_remote_logon.yml
│       ├── cdl_004_admin_share_execution.yml
│       ├── cdl_005_suspicious_powershell.yml
│       ├── cdl_006_suspicious_cmd_execution.yml
│       ├── cdl_007_suspicious_remote_thread.yml
│       ├── cdl_008_network_service_discovery.yml
│       ├── cdl_009_security_log_clearing.yml
│       ├── cdl_010_scheduled_task_creation.yml
│       ├── cdl_011_suspicious_service_installation.yml
│       ├── cdl_012_registry_run_keys.yml
│       ├── cdl_013_winlogon_shell_modification.yml
│       ├── cdl_014_suspicious_service_execution.yml
│       └── cdl_015_suspicious_wmi_execution.yml
│
└── threat-hunting/
```

## Data Sources

The project uses publicly available security telemetry, including:

| Dataset | Telemetry |
|---|---|
| EVTX Attack Samples | Windows event logs from simulated attack scenarios |
| UWF-ZeekData22 | Zeek network telemetry |

### Telemetry Categories

- Windows Security Event Logs
- Sysmon process creation and process access events
- Windows registry events
- Windows service and scheduled task events
- Network connection telemetry
- Zeek network logs

The analysis preserves dataset boundaries. Events from unrelated datasets are not treated as correlated incidents without supporting evidence.

## Detection Engineering

Detection development is based on observed telemetry and mapped to MITRE ATT&CK techniques.

### Current Detection Inventory

**15 Sigma detection candidates authored**

| Rule | Detection | ATT&CK |
|---|---|---|
| CDL-001 | DCSync Replication Rights Access | T1003.006 |
| CDL-002 | Suspicious LSASS Process Access | T1003.001 |
| CDL-003 | RDP Remote Logon | T1021.001 |
| CDL-004 | Admin Share Execution | T1021.002 |
| CDL-005 | Suspicious PowerShell Execution | T1059.001 |
| CDL-006 | Suspicious Command Shell Execution | T1059.003 |
| CDL-007 | Suspicious Remote Thread Creation | T1055 |
| CDL-008 | Network Service Discovery | T1046 |
| CDL-009 | Windows Security Log Clearing | T1070.001 |
| CDL-010 | Scheduled Task Creation | T1053.005 |
| CDL-011 | Suspicious Service Installation | T1543.003 |
| CDL-012 | Registry Run Key Persistence | T1547.001 |
| CDL-013 | Winlogon Shell Modification | T1547.004 |
| CDL-014 | Suspicious Service Execution | T1569.002 |
| CDL-015 | Suspicious WMI-Based Execution | T1047 |

### Rule Validation Status

All 15 authored rule files have passed:

- YAML parsing.
- Available Sigma CLI checks.
- Rule error checks.
- Condition error checks.
- Validation issue checks.

**Important:** Passing YAML parsing and CLI checks does not establish detection effectiveness. Broad sample matching, false-positive evaluation, missed-detection analysis, and coverage confirmation remain part of the testing phase.

## Project Progress

### Week 1: Technique Assessment and Telemetry Familiarization

- Assessed 20 MITRE ATT&CK techniques.
- Recorded 16 confirmed and 4 inconclusive technique assessments.
- Retained all 20 techniques within the project scope.
- Identified relevant telemetry sources and dataset limitations.
- Established the detection engineering workflow.

### Week 2: Detection Engineering

- Developed 15 Sigma detection candidates.
- Mapped each rule to a relevant MITRE ATT&CK technique.
- Investigated supporting telemetry before rule development.
- Created and organized Sigma YAML files.
- Completed available YAML and Sigma CLI checks for all 15 rules.

**Current position:** Initial rule-authoring milestone achieved. Broader detection testing and effectiveness evaluation are pending.

## Remaining Project Deliverables

| Deliverable | Target |
|---|---:|
| ATT&CK techniques assessed | 20 |
| Sigma detection rules | 15+ |
| Correlation-style rules | 3+ |
| Threat hunts | 2+ |
| Full incident case reports | 2+ |
| Incident response playbooks | 3+ |
| Telemetry source types | 3+ |
| Data dictionary | 1 |

### Upcoming Work

1. Test all 15 Sigma rules against relevant telemetry.
2. Evaluate true-positive candidates, false positives, and missed detections.
3. Develop at least three correlation-style detections.
4. Update the MITRE ATT&CK coverage matrix based on testing.
5. Conduct two or more hypothesis-driven threat hunts.
6. Investigate confirmed detections and prepare incident case reports.
7. Develop incident response playbooks.
8. Complete final project documentation and executive summary.

## Detection Evaluation Principles

The project distinguishes between:

- **Technique assessment:** Whether the technique was observed or investigated in the available evidence.
- **Rule authorship:** Whether a Sigma detection candidate has been created.
- **Rule validation:** Whether the rule passes available syntax and CLI checks.
- **Detection testing:** Whether the rule matches relevant telemetry as expected.
- **Coverage confirmation:** Whether testing supports the claimed detection coverage.

Coverage will be classified as:

- **Covered**
- **Partially Covered**
- **Not Covered**

A rule's existence alone is not sufficient to classify a technique as covered.

## Tools and Technologies

- Python
- Jupyter Notebook
- Pandas
- Sigma
- Sigma CLI
- Windows Event Logs (EVTX)
- Sysmon
- Zeek
- MITRE ATT&CK
- Git and GitHub

## Project Philosophy

The objective is not simply to write detection rules. It is to understand the telemetry behind attacker behaviour, build defensible detection logic, evaluate its limitations, and turn investigation findings into actionable security documentation.

**Evidence first. Detection second. Validation always.**

---

**Project:** Cyberion ThreatShield  
**Organization:** Cyberion Defense Labs  
**Engagement:** Detection Engineering & Threat Hunting  
**Project Code:** CDL-DET-V2  
**PRD Version:** 2.0  
**Duration:** 4 Weeks  
**Repository:** [Cyberion ThreatShield on GitHub](https://github.com/DaRkZ1177/Cyberion-ThreatShield)
