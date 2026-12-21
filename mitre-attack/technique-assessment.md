# MITRE ATT&CK Technique Assessment Register

**Project:** Cyberion ThreatShield  
**Engagement:** CDL-DET-V2  
**PRD Version:** 2.0  
**Assessment Phase:** Completed  
**Detection Engineering Phase:** Week 2 (Ongoing)  
**Total Techniques Assessed:** 20  
**Scope Status:** Locked  
**Investigation Outcomes:** 16 Confirmed / 4 Inconclusive  
**Sigma Detection Candidates Authored:** 15  
**Rule Validation:** Available YAML parsing and Sigma CLI checks passed  
**Detection Testing and Final Coverage:** Pending  
**Last Assessment Update:** Week 2

---

## 1. Assessment Methodology

The 20 selected MITRE ATT&CK techniques were investigated against the available EVTX Attack Samples and UWF-ZeekData22 datasets.

Each investigation considered:

- Relevant Windows event IDs and Sysmon telemetry.
- Process execution and command-line evidence.
- Authentication and network activity.
- Registry, file, service, and scheduled-task activity.
- Sample context and available supporting evidence.
- Visibility limitations and alternative explanations.

### 1.1 Investigation Outcomes

- **Confirmed:** Technique-related behaviour was observed in the reviewed attack samples.
- **Inconclusive:** Relevant telemetry or related activity was available, but the evidence was insufficient to establish the specific technique behaviour.

These investigation outcomes describe the findings of the original technique assessments. They are separate from Sigma feasibility and final detection coverage.

### 1.2 Scope Decisions

All 20 techniques were retained in the assessment scope to satisfy the project assessment requirement.

Retention does not imply that a technique is currently detectable or that a corresponding detection rule has been validated.

### 1.3 Sigma Feasibility Classifications

- **Rule-ready:** Available evidence supports beginning focused Sigma rule development.
- **Further Investigation Required:** Suspicious or related behaviour was observed, but additional validation is needed before reliable rule development.
- **Not Currently Feasible:** Available telemetry is insufficient to support a reliable detection.

These classifications describe development feasibility. They do not mean that Sigma rules have already been authored or validated.

### 1.4 Detection Coverage Classifications

Final detection coverage will be assessed separately:

- **Covered:** A corresponding detection rule has been authored and successfully validated against relevant telemetry.
- **Partially Covered:** A detection rule covers only part of the observed technique behaviour or has limited validation.
- **Not Covered:** No sufficiently validated detection rule exists for the technique.

Passing YAML parsing and available Sigma CLI checks does not, by itself, establish detection coverage.

---

## 2. Credential Access

### T1110 - Brute Force

**Investigation Outcome:** Inconclusive  
**Scope Decision:** Keep  
**Sigma Feasibility:** Further Investigation Required

**Evidence:**

- Event ID 4625: 1 failed logon.
- Event ID 4771: 2 Kerberos pre-authentication failures.
- Event ID 4776: 10 credential validation records.
- The available failures did not establish a sufficient repeated authentication pattern to confirm brute-force activity.

**Limitation:**

Authentication failures were sparse, and most Event ID 4776 records had successful status codes.

**Assessment Decision:**

The available authentication telemetry was insufficient to establish brute-force behaviour. T1110 remains in scope as an inconclusive investigation.

### T1003.006 - DCSync

**Investigation Outcome:** Confirmed  
**Scope Decision:** Keep  
**Sigma Feasibility:** Rule-ready

**Evidence:**

- Event ID 4662 records in `CA_DCSync_4662.evtx`.
- Directory replication rights included:
  - DS-Replication-Get-Changes.
  - DS-Replication-Get-Changes-All.
- The records were associated with DC1.insecurebank.local and the Administrator account.
- The combination of replication rights in the dedicated DCSync sample supports DCSync behaviour.

**Limitation:**

The finding represents activity in a dedicated attack sample, not proof of compromise in a production environment.

### T1003.001 - LSASS Memory

**Investigation Outcome:** Confirmed  
**Scope Decision:** Keep  
**Sigma Feasibility:** Rule-ready

**Evidence:**

- Sysmon Event ID 10 process-access records targeting LSASS.
- Event ID 4656 and 4663 records showing access to LSASS.
- Supporting process activity in dedicated LSASS dumping samples.
- The evidence supports suspicious LSASS process-access and memory-dumping behaviour.

**Limitation:**

Process access to LSASS is not automatically malicious. Detection logic must consider the requesting process, access rights, and surrounding execution context.

---

## 3. Lateral Movement

### T1021.001 - Remote Desktop Protocol

**Investigation Outcome:** Confirmed  
**Scope Decision:** Keep  
**Sigma Feasibility:** Rule-ready

**Evidence:**

- 11 TerminalServices Event ID 1149 records.
- Event ID 4624 records containing RemoteInteractive Logon Type 10.
- Dedicated RDP tunnelling sample context.
- RDP-related authentication and connection activity was observed.

**Limitation:**

The available records do not establish that every RDP connection was malicious. Successful RemoteInteractive logons provide evidence of RDP activity but do not independently establish malicious remote access.

### T1021.002 - SMB/Windows Admin Shares

**Investigation Outcome:** Confirmed  
**Scope Decision:** Keep  
**Sigma Feasibility:** Rule-ready

**Evidence:**

- 950 Event ID 5145 records.
- 869 records in `LM_5145_Remote_FileCopy.evtx`.
- Access checks involving the C$ administrative share.
- Account EXAMPLE\Administrator.
- Source IP 10.0.2.15.
- The records establish SMB administrative-share access activity.

**Limitation:**

Event ID 5145 access checks alone do not prove successful file transfer or execution.

---

## 4. Execution

### T1059.001 - PowerShell

**Investigation Outcome:** Confirmed  
**Scope Decision:** Keep  
**Sigma Feasibility:** Rule-ready

**Evidence:**

- PowerShell Script Block Logging Event ID 4104.
- Script activity in phishing and LSASS memory-dumping samples.
- Sysmon process creation records containing PowerShell-related activity.
- The samples provide evidence of PowerShell execution associated with attacker behaviours.

**Limitation:**

Not all PowerShell execution is malicious. Detection logic must focus on suspicious command-line characteristics and execution context.

### T1059.003 - Windows Command Shell

**Investigation Outcome:** Confirmed  
**Scope Decision:** Keep  
**Sigma Feasibility:** Rule-ready

**Evidence:**

- Sysmon Event ID 1 process creation.
- Security Event ID 4688.
- Command-shell activity in Pass-the-Hash, scheduled-task, WMI, and persistence-related samples.
- The investigation identified command-shell execution in dedicated attack samples.

**Limitation:**

Command-shell execution is common in legitimate administration. Suspicious commands and parent-process relationships provide additional investigative context.

### T1053.005 - Scheduled Task

**Investigation Outcome:** Confirmed  
**Scope Decision:** Keep  
**Sigma Feasibility:** Rule-ready

**Evidence:**

- Event ID 4698: Scheduled task creation.
- Event ID 4699: Scheduled task deletion.
- Event ID 4702: Scheduled task updates.
- Supporting process activity involving `schtasks.exe`.
- 11 lifecycle records across 5 datasets.
- 9 schtasks-related process records across 6 datasets.
- The samples contain scheduled-task creation, modification, deletion, and execution behaviour.

**Limitation:**

Some scheduled-task modifications involve potentially legitimate Windows tasks. Task content was inconsistently populated, and process execution telemetry does not always provide the complete task lifecycle.

---

## 5. Defense Evasion

### T1055 - Process Injection

**Investigation Outcome:** Confirmed  
**Scope Decision:** Keep  
**Sigma Feasibility:** Rule-ready

**Evidence:**

- Sysmon Event ID 8 CreateRemoteThread.
- Sysmon Event ID 10 Process Access.
- Examples include PowerShell targeting Notepad and other dedicated injection samples.
- The records support process-injection-related behaviour.

**Limitation:**

Individual process-access or remote-thread events do not necessarily establish malicious injection. Source process, target process, access rights, and execution context must be considered.

### T1070.001 - Clear Windows Event Logs

**Investigation Outcome:** Confirmed  
**Scope Decision:** Keep  
**Sigma Feasibility:** Rule-ready

**Evidence:**

- 21 Event ID 1102 records across the dataset.
- Dedicated `DE_1102_security_log_cleared.evtx` sample.
- Event ID 1102 recorded on PC01.example.corp.
- The records confirm Security audit log clearing behaviour.

**Limitation:**

Attribution and malicious intent were not independently established.

### T1112 - Modify Registry

**Investigation Outcome:** Confirmed  
**Scope Decision:** Keep  
**Sigma Feasibility:** Rule-ready

**Evidence:**

- 242 Sysmon registry events.
- Registry modifications involving UAC settings, PowerShell logging policy, RDP configuration, service settings, and persistence-related locations.
- Dedicated attack samples demonstrate adversarial registry modification.
- Supporting process execution involving registry manipulation utilities.

**Limitation:**

Not all registry changes in the dataset are malicious. Detection logic should focus on distinct suspicious modification behaviours rather than broadly alerting on every registry operation.

---

## 6. Persistence

### T1547.001 - Registry Run Keys/Startup Folder

**Investigation Outcome:** Confirmed  
**Scope Decision:** Keep  
**Sigma Feasibility:** Rule-ready

**Evidence:**

- Sysmon Event IDs 12 and 13.
- Four Run/RunOnce-related records.
- Dedicated hidden Run-key persistence sample.
- Registry values referencing executable paths.
- Supporting registry manipulation commands.

**Limitation:**

Startup-folder evidence was not identified, and execution at startup was not independently established for every value.

### T1543.003 - Windows Service

**Investigation Outcome:** Confirmed  
**Scope Decision:** Keep  
**Sigma Feasibility:** Rule-ready

**Evidence:**

- Four Event ID 7045 service-installation records.
- Suspicious service names and image paths in dedicated attack samples.
- Supporting Sysmon service registry modifications.
- Examples include suspicious service image paths and services configured to execute unexpected binaries.

**Limitation:**

Only four direct service-installation records were identified. Registry modifications and process activity provide supporting context but do not independently establish service installation.

### T1569.002 - Service Execution

**Investigation Outcome:** Confirmed  
**Scope Decision:** Keep  
**Sigma Feasibility:** Rule-ready

**Evidence:**

- Event ID 7045 service installation records.
- Event ID 7036 service state-change records.
- Supporting process creation involving service execution.
- Service-related process activity across multiple datasets.
- Process relationships involving `services.exe` and suspicious service execution contexts.

**Limitation:**

Service state changes alone do not prove malicious execution. The presence of `services.exe` as a parent process is not independently malicious.

---

## 7. Discovery

### T1046 - Network Service Discovery

**Investigation Outcome:** Confirmed  
**Scope Decision:** Keep  
**Sigma Feasibility:** Rule-ready

**Evidence:**

- Zeek network connection telemetry.
- Multiple unique destination ports.
- Repeated connection attempts with unsuccessful connection states.
- Supporting Windows network telemetry.
- The evidence supports network service discovery-like probing.

**Limitation:**

Probing behaviour does not independently establish malicious intent. Individual connections to common service ports are not sufficient to establish scanning activity without considering the broader connection pattern.

### T1018 - Remote System Discovery

**Investigation Outcome:** Inconclusive  
**Scope Decision:** Keep  
**Sigma Feasibility:** Further Investigation Required

**Evidence:**

- Dedicated Invoke-UserHunter sample.
- LDAP communication over port 389 to an internal destination.
- Sysmon Event ID 3 network connection records showing SMB connections over port 445 to multiple internal destination hosts.
- Seven unique internal destination hosts were observed in the identified UserHunter sample.

**Limitation:**

The evidence supports remote-system discovery-like activity, but direct remote-host enumeration output was not established. Network connections alone are insufficient to confirm the specific technique or support a reliable general-purpose detection.

**Assessment Decision:**

Retain T1018 in scope as an inconclusive investigation. Further investigation is required before assigning confirmed technique-related behaviour.

### T1087.001 - Account Discovery: Local Account

**Investigation Outcome:** Confirmed  
**Scope Decision:** Keep  
**Sigma Feasibility:** Rule-ready

**Evidence:**

- `net user` execution in `LM_typical_IIS_webshell_sysmon_1_10_traces.evtx`.
- Process chain involving `w3wp.exe`, `cmd.exe`, `net.exe`, and `net1.exe`.
- Additional `whoami` execution involving account and user information enumeration.
- The evidence supports local account enumeration.

**Limitation:**

Some broader command matches involved unrelated account or system activity. Detection logic should focus on specific enumeration commands and execution context.

### T1069.001 - Permission Groups Discovery: Local Groups

**Investigation Outcome:** Inconclusive  
**Scope Decision:** Keep  
**Sigma Feasibility:** Further Investigation Required

**Evidence:**

- Two Sysmon Event ID 1 process creation records in `sysmon_exec_from_vss_persistence.evtx`.
- Both records contain `whoami /groups` execution.
- The execution sequence includes:
  - `cmd.exe /c whoami /groups`, launched by `notepad.exe`.
  - `whoami /groups`, launched by `cmd.exe`.

**Limitation:**

Both records originate from one dataset and the same execution sequence. No direct evidence was identified for `net localgroup`, `Get-LocalGroup`, or `Get-LocalGroupMember`.

Event ID 4732 represents group membership modification, not group enumeration, and is not treated as direct discovery evidence.

**Assessment Decision:**

The observed commands are relevant to group discovery, but the limited evidence does not establish a sufficiently validated technique-specific finding. Retain T1069.001 in scope as inconclusive.

---

## 8. Command and Control

### T1105 - Ingress Tool Transfer

**Investigation Outcome:** Confirmed  
**Scope Decision:** Keep  
**Sigma Feasibility:** Rule-ready

**Evidence:**

- Dedicated `smbmap_upload_exec_sysmon.evtx` sample.
- Sysmon Event ID 3 SMB connections over TCP port 445.
- Event ID 11 file creation.
- Event ID 1 command execution through WMI.
- Subsequent `rundll32.exe` activity.
- A broader process-command-line investigation identified 17 potential transfer-related records across 11 datasets.

Additional examples include:

- `sysmon_11_1_lolbas_downldr_desktopimgdownldr.evtx`: `desktopimgdownldr.exe` invoked with a remote HTTPS URL.
- `exec_sysmon_1_7_jscript9_defense_evasion.evtx`: `regsvr32.exe` invoked with a remote scriptlet URL.
- `exec_sysmon_1_lolbin_renamed_regsvr32_scrobj.evtx`: Renamed `regsvr32` executable invoked with a remote URL.
- `exec_sysmon_lobin_regsvr32_sct.evtx`: `regsvr32.exe` invoked with a remote scriptlet URL.
- `LM_sysmon_psexec_smb_meterpreter.evtx`: Suspicious PowerShell execution associated with remote execution activity.

**Limitation:**

URL presence and remote content execution do not independently prove successful file transfer. Some matches represent remote execution or content loading rather than a confirmed downloaded file. Network and file-creation telemetry should be used for further validation.

### T1071.004 - Application Layer Protocol: DNS

**Investigation Outcome:** Inconclusive  
**Scope Decision:** Keep  
**Sigma Feasibility:** Not Currently Feasible

**Evidence:**

- 7,973 DNS records in the Zeek dataset.
- 7,972 UDP records and 1 TCP record.
- 7,964 unique connection UIDs.
- DNS communication involving internal systems and external resolvers.
- The available dataset provides connection metadata but does not expose application-level DNS query details.

**Limitation:**

DNS query names, record types, answers, and response codes were unavailable. DNS-based command and control was not established.

The available telemetry is insufficient to investigate suspicious domain patterns, DNS tunnelling, or DNS-based command-and-control communication reliably.

**Assessment Decision:**

Retain T1071.004 in scope as an inconclusive investigation. The available DNS connection metadata does not provide sufficient visibility for a reliable DNS-based command-and-control detection.

---

## 9. Final Assessment Summary

| Category | Count |
|---|---:|
| Techniques assessed | 20 |
| Confirmed technique-related behaviour | 16 |
| Inconclusive investigations | 4 |
| Techniques retained in scope | 20 |
| Sigma feasibility: Rule-ready | 16 |
| Sigma feasibility: Further Investigation Required | 3 |
| Sigma feasibility: Not Currently Feasible | 1 |
| Sigma detection candidates authored | 15 |
| Candidates passing available YAML parsing and Sigma CLI checks | 15 |

### 9.1 Inconclusive Investigations

- T1110 - Brute Force.
- T1018 - Remote System Discovery.
- T1069.001 - Permission Groups Discovery: Local Groups.
- T1071.004 - Application Layer Protocol: DNS.

### 9.2 Further Investigation Required for Sigma Development

- T1110 - Brute Force.
- T1018 - Remote System Discovery.
- T1069.001 - Permission Groups Discovery: Local Groups.

### 9.3 Not Currently Feasible for Sigma Development

- T1071.004 - Application Layer Protocol: DNS.

The 16 Rule-ready classifications indicate potential for focused Sigma development. They do not represent completed or validated detections.

Fifteen Sigma detection candidates have since been authored. All 15 passed the available YAML parsing and Sigma CLI checks.

These checks establish that the rules passed the available validation checks. They do not establish broad detection effectiveness, false-positive performance, or final ATT&CK coverage.

Detection testing and final coverage classification remain pending.

---

## 10. Detection Engineering Progress

### 10.1 Sigma Detection Candidates

The following 15 detection candidates have been authored during Week 2:

| Rule ID | Detection Candidate | ATT&CK Technique |
|---|---|---|
| CDL-001 | DCSync | T1003.006 |
| CDL-002 | LSASS Memory Access | T1003.001 |
| CDL-003 | RDP Remote Logon | T1021.001 |
| CDL-004 | SMB/Admin Share Activity | T1021.002 |
| CDL-005 | Suspicious PowerShell | T1059.001 |
| CDL-006 | Suspicious CMD | T1059.003 |
| CDL-007 | Process Injection / Remote Thread | T1055 |
| CDL-008 | Network Service Discovery | T1046 |
| CDL-009 | Security Log Clearing | T1070.001 |
| CDL-010 | Scheduled Task Creation | T1053.005 |
| CDL-011 | Service Installation | T1543.003 |
| CDL-012 | Registry Run Key Persistence | T1547.001 |
| CDL-013 | Winlogon Shell Modification | T1547.004 |
| CDL-014 | Service-Based Execution | T1569.002 |
| CDL-015 | WMI-Based Execution | T1047 |

**Validation status:**

- 15 Sigma detection candidates authored.
- All 15 passed available YAML parsing checks.
- All 15 passed available Sigma CLI checks.
- Broad detection testing remains pending.
- False-positive and false-negative evaluation remains pending.
- Final ATT&CK coverage classifications remain pending.

**Mapping note:** CDL-013 (T1547.004) and CDL-015 (T1047) are additional detection candidates. They are not among the original 20 assessed techniques listed in this register. Their development does not change the original assessment total or its investigation outcome counts.

### 10.2 Validation Limitations

The available Sigma CLI checks provide an initial validation step. They must not be interpreted as complete production validation or proof that a rule detects every relevant instance of a technique.

Further work must assess:

- Whether the rule matches relevant attack telemetry.
- Whether expected events are missed.
- Whether benign activity generates alerts.
- Whether required fields are available in the target telemetry.
- Whether detection logic is sufficiently specific.
- Whether additional event correlation is necessary.

### 10.3 Current Project Position

Week 2 detection engineering is ongoing.

The 15 authored candidates represent progress in rule development, not completed ATT&CK coverage. Detection testing and final classification must be completed before coverage claims are assigned.

---

## 11. Scope Lock and Final Detection Coverage

All 20 techniques remain in the assessment scope.

The original investigation outcomes remain:

- **16 Confirmed**
- **4 Inconclusive**

These outcomes must not be changed simply because a Sigma candidate has subsequently been authored.

Final detection coverage will be assessed independently using the following classifications:

- **Covered:** A corresponding detection rule has been authored and successfully validated against relevant telemetry.
- **Partially Covered:** A detection rule covers only part of the observed technique behaviour or has limited validation.
- **Not Covered:** No sufficiently validated detection rule exists for the technique.

Every coverage claim must be supported by a corresponding tested detection rule.

### 11.1 Next Activities

1. Continue detection testing against the available telemetry.
2. Evaluate detection effectiveness and false-positive considerations.
3. Develop at least 3 correlation-style detection rules.
4. Document detection logic, required fields, severity rationale, and limitations.
5. Update the MITRE ATT&CK coverage matrix based on actual rule validation.
6. Conduct at least 2 hypothesis-driven threat hunts.
7. Prepare at least 2 full incident case reports.
8. Develop at least 3 incident response playbooks.

---

## 12. Assessment Conclusion

The original assessment investigated 20 MITRE ATT&CK techniques using the available EVTX Attack Samples and UWF-ZeekData22 telemetry.

The investigation identified 16 techniques with confirmed technique-related behaviour and 4 inconclusive investigations. All 20 techniques were retained in scope.

The assessment established evidence-backed opportunities for detection engineering while documenting visibility gaps and limitations that affect reliable detection.

During the subsequent detection engineering phase, 15 Sigma detection candidates were authored. All 15 passed the available YAML parsing and Sigma CLI checks.

However, passing these checks does not establish detection effectiveness or final ATT&CK coverage. Broad detection testing, false-positive and false-negative evaluation, correlation development, and final coverage mapping remain ongoing.

**Assessment Status:** Complete  
**Investigation Outcomes:** 16 Confirmed / 4 Inconclusive  
**Scope Status:** Locked  
**Sigma Detection Candidates:** 15 Authored  
**Available Rule Checks:** Passed for all 15 candidates  
**Detection Engineering Status:** Ongoing  
**Final ATT&CK Coverage:** Pending
