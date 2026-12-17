# Cyberion ThreatShield

**Detection Engineering | Threat Hunting | MITRE ATT&CK | Incident Response**

A four-week, hands-on cybersecurity project focused on analyzing security telemetry, developing evidence-based Sigma detection rules, conducting threat hunts, and documenting investigations.

This project follows the Cyberion Defense Labs Detection Engineering & Threat Hunting requirements (CDL-DET-V2).

## Objectives

- Analyze Windows and other security telemetry.
- Identify suspicious activity and attacker behavior.
- Develop and test Sigma detection rules.
- Map detections to MITRE ATT&CK.
- Conduct hypothesis-driven threat hunts.
- Document investigations and response procedures.

## Key Deliverables

- 15+ tested Sigma detection rules.
- MITRE ATT&CK coverage matrix covering 20+ techniques.
- 2+ threat hunting reports.
- 2+ incident case reports.
- 3+ incident response playbooks.
- IOC research notes.
- Dataset methodology and executive summary.
- Final project presentation.

## Tools & Technologies

- Python
- Jupyter Notebook
- Pandas
- Sigma
- MITRE ATT&CK
- Git and GitHub

## Project Structure

```text
Cyberion-ThreatShield/
├── datasets/
├── documentation/
├── notebooks/
├── sigma-rules/
├── mitre-attack/
├── threat-hunting/
├── incident-reports/
├── incident-response-playbooks/
├── ioc-research/
└── executive-summary/
```

## Project Duration

Four weeks | December 15, 2026 – January 11, 2027

## Status

**Week 1: Data Familiarization | Completed**

- **Day 1:** Environment setup, dataset loading, initial exploration and ATT&CK technique selection.
- **Day 2:** Telemetry assessment, EVTX sample inventory, Zeek investigation, data-quality assessment and preliminary technique mapping.
- **Day 3:** Restored and finalized the initial data dictionary, refined six ATT&CK technique candidates with supporting evidence and limitations, validated the notebook and synchronized the latest changes with GitHub.

**Datasets:**
- EVTX-ATTACK-SAMPLES
- UWF-ZeekData22

**Current Project Status:** Week 1 documentation and familiarization completed. The selected techniques remain candidates pending detection engineering and testing.

**Upcoming Phase: Week 2: Detection Engineering**

- Learn and implement Sigma detection rules.
- Develop and test at least 10 initial detection rules.
- Begin the MITRE ATT&CK coverage matrix.
- Evaluate detection quality and false-positive considerations.
