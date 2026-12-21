# Analysis Methodology

**Project:** Cyberion ThreatShield  
**Engagement Reference:** CDL-DET-V2  
**PRD Version:** 2.0  
**Phase:** Week 1–2  
**Status:** Initial Assessment and Detection Authoring Completed

---

## 1. Purpose

This document describes the methodology followed during dataset familiarization, telemetry analysis, MITRE ATT&CK technique assessment, and initial Sigma detection engineering.

The objective is to establish a repeatable, evidence-driven approach that supports detection development, detection evaluation, threat hunting, and incident investigation.

The methodology prioritizes observable evidence, defensible detection logic, documented limitations, and reproducibility.

## 2. Analysis Environment

The analysis was conducted using:

- Python
- Jupyter Notebook
- Pandas
- PyYAML
- Sigma CLI
- Windows environment
- Git and GitHub for version control

The investigation notebooks are maintained in the repository's `notebooks/` directory.

Sigma detection candidates are maintained in `sigma/rules/`.

## 3. Dataset Selection

Two primary datasets were selected.

### 3.1 EVTX Attack Samples

Used to examine Windows endpoint and operating-system activity, including:

- Authentication and logon activity.
- Process creation and execution.
- Process access and remote thread creation.
- Registry modifications.
- Scheduled task activity.
- Windows service installation and execution.
- Security log clearing.
- WMI-related activity.

The dataset contains multiple EVTX attack scenarios and telemetry sources, including Windows Security logs and Sysmon events.

### 3.2 UWF-ZeekData22

Used to examine network communication metadata, including:

- Source and destination IP addresses.
- Destination ports.
- Network protocols.
- Connection states.
- Packet counts.
- Traffic volume.

The datasets were analyzed independently because a shared incident timeline or common environment was not established.

No cross-dataset incident correlation was assumed without supporting evidence.

## 4. Data Loading and Inspection

The datasets were loaded into Pandas DataFrames.

Initial inspection included:

- Record and column counts.
- Column names and data types.
- Missing-value examination.
- Event ID distribution.
- Log source and sample distribution.
- Network protocol and service distribution.
- Connection-state distribution.
- Relevant field availability.

Further inspection was conducted for individual ATT&CK techniques using relevant event IDs, process fields, registry paths, command lines, and network attributes.

The initial inventory established the telemetry available for subsequent investigations and detection development.

## 5. Technique Investigation Method

A proposed set of 20 MITRE ATT&CK techniques was assessed during Week 1.

For each technique, the investigation followed these steps:

1. Identify relevant Windows Event IDs, Sysmon events, or network fields.
2. Identify relevant attack samples and telemetry records.
3. Inspect available fields and supporting process or network context.
4. Distinguish direct evidence from supporting indicators.
5. Examine missing telemetry and alternative explanations.
6. Record the investigation outcome.
7. Record the technique scope decision.
8. Determine whether the observed behaviour supports Sigma detection development.

The initial assessment resulted in:

| Investigation Outcome | Techniques |
|---|---:|
| Confirmed | 16 |
| Inconclusive | 4 |
| Ruled Out | 0 |
| **Total Assessed** | **20** |

All 20 techniques were retained within the project scope.

An investigation outcome does not automatically establish final detection coverage.

## 6. Evidence Classification

Investigation conclusions used the following classifications.

### Confirmed

Technique-related behaviour was directly supported by records in the reviewed attack samples.

This classification does not automatically establish malicious intent in a production environment or confirm that a detection rule is effective.

### Inconclusive

Relevant telemetry or supporting indicators were available, but the evidence was insufficient to establish the specific behaviour.

### Ruled Out

Evidence sufficiently contradicted the investigation hypothesis within the examined scope.

No technique was classified as ruled out during the initial assessment.

## 7. Data Quality Considerations

### 7.1 Duplicate Zeek Records

Duplicate connection records were identified during Zeek analysis.

The dataset contained 10,260 rows and 8,211 unique connection UIDs after deduplication.

The analysis distinguished raw row counts from unique connection counts to avoid overstating network activity.

### 7.2 Missing Fields

Not all event records contained the same fields.

Missing command lines, process details, DNS payload information, or other event-specific fields were treated as telemetry limitations rather than proof that an activity did not occur.

### 7.3 Dataset Independence

EVTX and Zeek records were not automatically correlated.

Matching timestamps or IP addresses were not treated as proof of a shared incident without supporting context.

### 7.4 Event and Provider Context

Event IDs were interpreted alongside their providers, channels, and available event fields.

For example, Event ID 104 was not automatically classified as Windows event-log clearing because records from other providers represented different activity.

### 7.5 Field Normalization

Event identifiers and other relevant fields were normalized where necessary.

Missing values and inconsistent data types were handled before filtering, matching, or summarizing telemetry.

## 8. Detection Engineering Methodology

Detection engineering began after the initial technique assessment.

The process used for each Sigma candidate followed these stages:

1. **Evidence inspection:** Identify relevant telemetry and representative records.
2. **Behaviour identification:** Determine the observable attacker behaviour.
3. **Detection design:** Select event IDs, fields, conditions, and supporting context.
4. **Sigma development:** Create a YAML detection candidate mapped to MITRE ATT&CK.
5. **Syntax validation:** Parse the YAML using PyYAML.
6. **Available CLI checks:** Run Sigma CLI checks to identify rule, condition, and tagging issues.
7. **Documentation:** Record the evidence basis, detection logic, false-positive considerations, and limitations.

### 8.1 Initial Sigma Rule Inventory

Fifteen Sigma detection candidates were authored during Week 2.

| Rule | Detection | MITRE ATT&CK |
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
| CDL-014 | Suspicious Service-Based Execution | T1569.002 |
| CDL-015 | Suspicious WMI-Based Execution | T1047 |

### 8.2 Rule Validation

All 15 authored rule files passed the available YAML parsing and Sigma CLI checks.

The validation process examined:

- YAML parsing.
- Rule errors.
- Condition errors.
- Available MITRE ATT&CK tagging checks.
- CLI exit status.

A successful CLI check confirms that the rule passed the available checks. It does not establish that the rule detects every relevant attack or performs effectively against benign telemetry.

### 8.3 False-Positive Considerations

False-positive conditions were documented during rule development.

Examples include:

- Legitimate administrative log clearing.
- Authorized remote desktop activity.
- Normal Windows service operations.
- Legitimate scheduled task creation.
- Approved WMI-based administration.
- Normal process access to sensitive system processes.

Broader false-positive evaluation remains pending.

## 9. Detection Testing and ATT&CK Coverage Classification

Detection effectiveness will be assessed separately from rule authorship and syntax validation.

Testing will examine:

- Whether the rule matches relevant telemetry.
- Whether expected records are missed.
- Whether benign activity produces matching results.
- Whether the selected fields provide sufficient behavioural context.
- Whether the detection is limited by missing or incomplete telemetry.

Final ATT&CK coverage will use three classifications.

| Classification | Meaning |
|---|---|
| Covered | A tested detection rule identifies the relevant behaviour with sufficient evidence. |
| Partially Covered | A rule detects only part of the behaviour or has significant visibility limitations. |
| Not Covered | No validated detection rule provides sufficient coverage. |

Investigation outcomes, Sigma rule existence, syntax validation, and final coverage classifications are separate assessment dimensions.

The initial 15 rules have passed available syntax and CLI checks. Broad rule-to-dataset matching, false-positive evaluation, missed-detection analysis, and final coverage confirmation remain pending.

## 10. Correlation and Threat Hunting Methodology

Correlation-style detection development will focus on defensible relationships between related events.

Potential correlation dimensions include:

- Process creation and registry modification.
- Authentication and subsequent process activity.
- Service creation and service-hosted execution.
- Network connections and associated endpoint activity.
- Scheduled task creation and subsequent execution.

Events from unrelated datasets will not be combined without evidence of a shared environment and defensible correlation context.

Threat hunting will use hypothesis-driven investigation.

Each hunt will document:

1. Hypothesis.
2. Relevant telemetry sources.
3. Investigation queries and methods.
4. Observed evidence.
5. Alternative explanations.
6. Investigation outcome.
7. Limitations and recommended follow-up.

Planned hunt outcomes include Confirmed, Inconclusive, and Ruled Out.

## 11. Reproducibility and Version Control

The investigation notebooks preserve analysis code, intermediate findings, and evidence inspection workflows.

The methodology, telemetry inventory, and technique assessment register provide supporting documentation.

Sigma detection candidates are stored as individual YAML files within `sigma/rules/`.

Git and GitHub are used for:

- Version control.
- Tracking changes to notebooks and detection rules.
- Maintaining project documentation.
- Preserving the development history.

## 12. Limitations and Current Project Position

The analysis is constrained by the contents of the publicly available datasets.

Important limitations include:

- Incomplete event fields in some records.
- Uneven telemetry coverage across techniques.
- Limited DNS query-level visibility.
- Lack of guaranteed synchronization between endpoint and network datasets.
- The possibility of benign activity appearing in attack-oriented sample collections.
- Detection candidates that have not yet undergone broad effectiveness testing.
- Potential false positives and missed detections.

Conclusions are restricted to the evidence available in the reviewed data.

### Current Project Position

| Workstream | Status |
|---|---|
| Initial dataset familiarization | Completed |
| Assessment of 20 ATT&CK techniques | Completed |
| Initial Sigma rule authoring | 15 rules completed |
| YAML parsing | Passed for all 15 |
| Available Sigma CLI checks | Passed for all 15 |
| Broad detection testing | Pending |
| False-positive evaluation | Pending |
| Three or more correlation-style rules | Pending |
| Two or more threat hunts | Pending |
| Incident case reports | Pending |
| Incident response playbooks | Pending |

## 13. Conclusion

The methodology establishes a structured and reproducible foundation for Cyberion ThreatShield.

The initial assessment phase resulted in 20 techniques being investigated, with 16 confirmed and 4 inconclusive outcomes.

During Week 2, 15 Sigma detection candidates were developed using observed telemetry and mapped to MITRE ATT&CK techniques. All 15 passed the available YAML parsing and Sigma CLI checks.

The next phase will focus on broad detection testing, false-positive analysis, correlation-style detection development, and evidence-based ATT&CK coverage evaluation.

Subsequent project activities will include hypothesis-driven threat hunting, incident investigation, and incident response playbook development.

**Methodology Status:** Updated through Week 2  
**Detection Authoring Status:** 15 Sigma candidates completed  
**Detection Effectiveness:** Pending broader testing
