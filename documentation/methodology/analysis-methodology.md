# Analysis Methodology

**Project:** Cyberion ThreatShield  
**Engagement Reference:** CDL-DET-V2  
**Phase:** Week 1  
**Status:** Initial Methodology Documented

---

## 1. Purpose

This document describes the methodology followed during dataset familiarization, telemetry analysis, and MITRE ATT&CK technique assessment.

The objective is to establish a repeatable, evidence-driven approach that supports future detection engineering and threat hunting activities.

---

## 2. Analysis Environment

The analysis was conducted using:

- Python
- Jupyter Notebook
- Pandas
- Windows environment
- Git and GitHub for version control

The analysis notebooks are maintained in the repository's `notebooks/` directory.

---

## 3. Dataset Selection

Two primary datasets were selected:

### EVTX Attack Samples

Used for examining Windows endpoint and operating-system activity, including authentication, process execution, registry modifications, file operations, and persistence behaviours.

### UWF-ZeekData22

Used for examining network communication metadata, including IP addresses, ports, protocols, connection states, packet counts, and traffic volume.

The datasets were analyzed independently because a shared incident timeline or common environment was not established.

---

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

The initial inventory established the telemetry available for subsequent investigations.

---

## 5. Technique Investigation Method

A proposed set of 20 MITRE ATT&CK techniques was assessed.

For each technique, the investigation followed these steps:

1. Identify relevant Windows Event IDs, Sysmon events, or network fields.
2. Identify relevant attack samples and telemetry records.
3. Inspect available fields and supporting process or network context.
4. Distinguish direct evidence from supporting indicators.
5. Record missing telemetry and alternative explanations.
6. Assign an investigation outcome.
7. Record the scope decision.

---

## 6. Evidence Classification

Investigation conclusions used the following classifications:

### Confirmed

Technique-related behaviour was directly supported by records in the reviewed attack samples.

This classification does not automatically establish malicious intent in a production environment.

### Inconclusive

Relevant telemetry or supporting indicators were available, but the evidence was insufficient to establish the specific behaviour.

### Ruled Out

Evidence sufficiently contradicted the investigation hypothesis within the examined scope.

No technique was classified as ruled out during the initial assessment.

---

## 7. Data Quality Considerations

### Duplicate Zeek Records

Duplicate connection records were identified during Zeek analysis.

The dataset contained 10,260 rows and 8,211 unique connection UIDs after deduplication.

The analysis distinguished raw row counts from unique connection counts to avoid overstating network activity.

### Missing Fields

Not all event records contained the same fields.

Missing command lines, process details, DNS payload information, or other event-specific fields were treated as telemetry limitations rather than proof that an activity did not occur.

### Dataset Independence

EVTX and Zeek records were not automatically correlated.

Matching timestamps or IP addresses were not treated as proof of a shared incident without supporting context.

---

## 8. Detection Engineering Principles

The following principles will guide subsequent detection development:

- Detection logic must target observable attacker behaviour.
- Rules must use fields actually available in the selected telemetry.
- Event IDs alone must not be treated as proof of malicious activity.
- False-positive conditions must be documented.
- Correlation rules must rely on defensible event relationships.
- Every submitted rule must be tested against actual dataset records.
- ATT&CK coverage must be based on tested rules, not merely on investigated techniques.

---

## 9. ATT&CK Coverage Classification

Final coverage will use three classifications:

| Classification | Meaning |
|---|---|
| Covered | A tested detection rule identifies the relevant behaviour. |
| Partially Covered | A rule detects only part of the behaviour or has significant visibility limitations. |
| Not Covered | No validated detection rule provides sufficient coverage. |

Investigation outcomes and coverage classifications are separate.

---

## 10. Reproducibility

The investigation notebooks preserve the analysis code and findings.

The methodology, telemetry inventory, and technique assessment register provide supporting documentation.

The project uses GitHub for version control and documentation tracking.

---

## 11. Limitations

The analysis is constrained by the contents of the publicly available datasets.

Important limitations include:

- Incomplete event fields in some records.
- Uneven telemetry coverage across techniques.
- Limited DNS query-level visibility.
- Lack of guaranteed synchronization between endpoint and network datasets.
- The possibility of benign activity appearing in attack-oriented sample collections.

Conclusions are restricted to the evidence available in the reviewed data.

---

## 12. Conclusion

The methodology establishes a structured and reproducible foundation for Cyberion ThreatShield.

The initial assessment phase is complete, with 20 techniques reviewed and their investigation outcomes documented.

The next phase will focus on building and validating evidence-backed Sigma detection rules and developing the ATT&CK coverage matrix.

**Methodology Status:** Initial Version Complete
