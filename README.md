# Cyberion ThreatShield

### Evidence-Based Detection Engineering | Threat Hunting | MITRE ATT&CK | Incident Response

Cyberion ThreatShield is a four-week, hands-on cybersecurity detection engineering and threat hunting engagement focused on analyzing real-world security telemetry, identifying attacker behaviours, developing evidence-based Sigma detections, conducting structured threat hunts, and documenting security investigations.

The project follows the **Cyberion Defense Labs Detection Engineering & Threat Hunting Engagement, PRD v2.0**.

Rather than building another security application or deploying a SIEM, this engagement focuses on practical detection engineering: understanding telemetry, developing detection logic, validating rules against available attack datasets, evaluating false-positive risks, and translating technical evidence into actionable security documentation.

---

## Project Objectives

The primary objectives of Cyberion ThreatShield are:

- Analyze publicly available security telemetry from multiple sources.
- Develop and validate Sigma detection rules against documented attack behaviours.
- Map detections to the MITRE ATT&CK framework.
- Develop correlation-based detections using sequences and combinations of security events.
- Conduct hypothesis-driven threat hunts.
- Investigate confirmed detection scenarios and document findings.
- Develop incident response playbooks for relevant attack behaviours.
- Evaluate detection effectiveness, telemetry limitations, and false-positive risks.
- Produce structured technical documentation and an executive-level project summary.

---

## Project Scope

Cyberion ThreatShield is an analytical and detection engineering engagement.

**Included:**
- Security telemetry analysis.
- Windows event log investigation.
- Network telemetry analysis.
- Sigma rule development and validation.
- MITRE ATT&CK mapping and coverage assessment.
- Correlation-based detection engineering.
- Hypothesis-driven threat hunting.
- Incident investigation and response documentation.
- Detection tuning and evaluation.

**Not included:**
- Building a custom security application or backend.
- Developing a database infrastructure.
- Deploying or operating a production SIEM.
- Implementing a production endpoint detection platform.
- Claiming production detection effectiveness based solely on laboratory datasets.

---

## Technology Stack

| Category | Technologies |
|---|---|
| Programming | Python |
| Analysis | Jupyter Notebook, Pandas |
| Detection Engineering | Sigma |
| Endpoint Telemetry | Windows Event Logs, Sysmon |
| Network Telemetry | Zeek |
| Threat Intelligence Framework | MITRE ATT&CK |
| Version Control | Git, GitHub |
| Operating Environment | Windows, Python Virtual Environment |

---

## Telemetry Sources

The project uses multiple publicly available datasets to evaluate detection logic and investigate attacker behaviour.

### 1. Windows Event Telemetry

Windows event telemetry is used to investigate authentication, privilege escalation, persistence, execution, credential access, and other security-relevant behaviours.

Key event sources include:

- Windows Security Event Logs.
- Sysmon process creation events.
- Sysmon network connection events.
- Sysmon image load events.
- Sysmon file creation events.
- Registry modification events.
- Windows service installation events.
- Authentication and logon events.

### 2. Network Telemetry

Zeek network logs provide network-level context for examining communication patterns, service activity, and potential reconnaissance behaviour.

The network dataset is used to assess whether existing host-based detections have supporting network evidence and to identify telemetry visibility gaps.

### Dataset Inventory

| Dataset | Records | Columns |
|---|---:|---:|
| EVTX Attack Samples | 4,633 | 326 |
| UWF Zeek Network Data | 10,260 | 23 |

**Note:** Dataset labels and laboratory attack scenarios are treated as contextual evidence. They are not automatically considered independent confirmation of malicious activity.

---

## Detection Engineering

Detection engineering is the central component of Cyberion ThreatShield.

The project uses Sigma as the primary detection rule format, with individual rules designed around observable attacker behaviours.

Each detection is evaluated against available telemetry and documented with:

- Detection objective.
- Relevant telemetry source.
- Event identifiers and field mappings.
- Detection conditions.
- MITRE ATT&CK technique.
- Severity.
- Validation results.
- Potential false-positive scenarios.
- Detection limitations.

### Sigma Detection Inventory

The initial detection inventory contains 15 Sigma rules.

| Rule ID | Detection Objective | ATT&CK Technique |
|---|---|---|
| CDL-001 | DCSync Activity | T1003.006 |
| CDL-002 | LSASS Memory Access | T1003.001 |
| CDL-003 | RDP Remote Logon | T1021.001 |
| CDL-004 | SMB/Admin Share Activity | T1021.002 |
| CDL-005 | Suspicious PowerShell Execution | T1059.001 |
| CDL-006 | Suspicious CMD Execution | T1059.003 |
| CDL-007 | Suspicious Remote Thread Creation | T1055 |
| CDL-008 | Network Service Discovery | T1046 |
| CDL-009 | Security Log Clearing | T1070.001 |
| CDL-010 | Scheduled Task Creation | T1053.005 |
| CDL-011 | Suspicious Service Installation | T1543.003 |
| CDL-012 | Registry Run Key Persistence | T1547.001 |
| CDL-013 | Winlogon Shell Modification | T1547.004 |
| CDL-014 | Service-Based Execution | T1569.002 |
| CDL-015 | WMI-Based Execution | T1047 |

The rule inventory is subject to continued validation and refinement.

### Correlation-Based Detection Engineering

Three correlation candidates have been investigated using Sysmon event sequences.

**Correlation 1: Process Creation → Network Connection**

- Sysmon Event ID 1: Process Creation.
- Sysmon Event ID 3: Network Connection.
- Correlation based on process identity, host and source dataset.
- Chronological validation within a 300-second window.

Initial evidence:
- 28 matched pairs.
- 22 chronologically valid pairs.
- 13 unique datasets.

**Correlation 2: Process Creation → File Creation**

- Sysmon Event ID 1: Process Creation.
- Sysmon Event ID 11: File Creation.
- Focus on potentially sensitive file creation, including DLLs, executables, memory dumps and driver files.

Initial evidence:
- 75 matched pairs.
- 74 chronologically valid pairs.
- 33 unique datasets.
- 26 high-interest sequences across 22 datasets.

**Correlation 3: Process Creation → Image Load**

- Sysmon Event ID 1: Process Creation.
- Sysmon Event ID 7: Image Load.
- Focus on unusual image-loading locations, signature context and potential DLL sideloading behaviour.

Initial evidence:
- 141 matched pairs.
- 136 chronologically valid pairs.
- 27 unique datasets.
- 14 unusual-path sequences across 11 datasets.

**Correlation methodology:**

The analytical correlation uses:

- Matching ProcessGuid.
- Matching Computer.
- Matching EVTX source file.
- Chronological event ordering.
- A maximum analytical time window of 300 seconds.

These results represent dataset-level correlation evidence, not independently confirmed malicious incidents.

The three correlation-style Sigma detections are being developed separately, with final ATT&CK mappings, detection conditions and validation still pending.

---

## MITRE ATT&CK Integration

MITRE ATT&CK provides the behavioural framework for organizing detection objectives and assessing technique coverage.

The project uses ATT&CK to:

- Identify relevant adversary techniques.
- Map Sigma detections to specific techniques.
- Identify detection coverage gaps.
- Organize detection coverage across tactics.
- Support hypothesis-driven threat hunting.
- Establish relationships between telemetry, detection logic and adversary behaviour.

The planned coverage matrix uses three statuses:

| Status | Meaning |
|---|---|
| Covered | A validated detection provides evidence for the technique. |
| Partially Covered | Detection exists but has incomplete visibility or limited coverage. |
| Not Covered | No suitable detection currently exists. |

Technique coverage will be determined through evidence and validation rather than simply counting rule mappings.

---

## Detection Validation Methodology

Detection rules are evaluated against the available datasets using a structured validation process.

### Validation workflow

1. Identify the relevant telemetry and event identifiers.
2. Inspect available event fields and data quality.
3. Map Sigma rule fields to the available dataset schema.
4. Evaluate detection conditions against the telemetry.
5. Identify matching and nonmatching records.
6. Review representative positive and negative evidence.
7. Investigate possible false positives and false negatives.
8. Document validation results and limitations.
9. Refine detection logic where evidence supports changes.

### Validation Considerations

A successful match does not automatically establish a confirmed attack.

Likewise, a nonmatching event is not automatically a false negative without appropriate ground truth.

The project distinguishes between:

- Dataset-level detection matches.
- Potential false-positive candidates.
- Potential false-negative candidates.
- Confirmed malicious activity.
- Unverified or incomplete evidence.

Production readiness is not claimed solely from laboratory validation.

---

## Project Structure

```text
Cyberion-ThreatShield/
│
├── datasets/
│   ├── raw/
│   │   ├── EVTX-ATTACK-SAMPLES/
│   │   └── UWF-ZeekData22/
│   └── processed/
│
├── documentation/
│   ├── data-dictionary/
│   ├── methodology/
│   └── telemetry-inventory.md
│
├── executive-summary/
│
├── incident-reports/
│
├── incident-response-playbooks/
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
├── threat-hunting/
│
├── .gitignore
├── LICENSE
└── README.md
```

The structure represents the project's working organization. Some directories are reserved for deliverables that will be completed during later project phases.

---

## Project Timeline

The engagement follows a four-week structure.

| Week | Focus | Key Activities |
|---|---|---|
| Week 1 | Foundation & Telemetry | Environment validation, telemetry assessment, data dictionary and technique selection |
| Week 2 | Detection Engineering | Sigma development, validation, correlation detections and ATT&CK coverage |
| Week 3 | Threat Hunting | Hypothesis-driven hunts and incident investigation |
| Week 4 | Response & Finalization | Incident response playbooks, detection tuning, executive summary and final presentation |

---

## Current Project Status

**Current Phase: Week 2 – Detection Engineering & Validation**

### Completed

- Initial telemetry assessment.
- EVTX and Zeek dataset analysis.
- Data dictionary development.
- Initial inventory of 15 Sigma detections.
- Dataset-based validation of existing detection rules.
- CDL-011 service installation field-mapping correction and revalidation.
- Sigma metadata audit for CDL-010 through CDL-014.
- Sigma CLI validation following metadata corrections.
- Initial correlation evidence analysis for all three candidate event combinations.

### In Progress

- Implementation of three correlation-style Sigma detections.
- Finalization of MITRE ATT&CK mappings for the correlation detections.
- ATT&CK detection coverage matrix.
- Further false-positive and false-negative assessment.

### Planned

- Hypothesis-driven threat hunting.
- Incident investigation and case reporting.
- Incident response playbook development.
- Detection tuning.
- Executive summary and final project presentation.

---

## Project Deliverables

The engagement is designed to produce:

- 15 or more Sigma detection rules.
- MITRE ATT&CK detection coverage matrix.
- At least two hypothesis-driven threat hunt reports.
- At least two incident investigation case reports.
- At least three incident response playbooks.
- IOC research and correlation notes.
- Detection engineering methodology.
- Executive summary.
- Final project presentation.

Deliverables will be added as the relevant project phases are completed.

---

## Repository

**GitHub:** [DaRkZ1177/Cyberion-ThreatShield](https://github.com/DaRkZ1177/Cyberion-ThreatShield)

This repository contains the detection engineering notebooks, Sigma rules, telemetry documentation, ATT&CK assessments and supporting project deliverables.

---

## Author

**Paarth Mandyal**

Cybersecurity | Detection Engineering | Threat Hunting | Security Analysis

GitHub: [@DaRkZ1177](https://github.com/DaRkZ1177)

---

*Cyberion ThreatShield is an individual, evidence-driven cybersecurity engagement conducted in accordance with the Cyberion Defense Labs Detection Engineering & Threat Hunting Engagement PRD v2.0.*
