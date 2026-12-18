# MITRE ATT&CK Technique Assessment Register

**Project:** Cyberion ThreatShield  
**Engagement:** CDL-DET-V2  
**Assessment Phase:** Week 1  
**Total Techniques Assessed:** 20  
**Scope Status:** Locked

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

### Investigation Outcomes

- **Confirmed:** Technique-related behaviour was observed in the reviewed attack samples.
- **Inconclusive:** Relevant telemetry was available, but the evidence was insufficient to establish the specific behaviour.

These investigation outcomes are separate from final detection coverage.

### Scope Decisions

All 20 techniques were retained in the assessment scope to satisfy the project assessment requirement. Retention does not imply that a technique is currently detectable.

---

## 2. Credential Access

### T1110 - Brute Force

**Investigation Outcome:** Inconclusive  
**Scope Decision:** Keep

**Evidence:**
- Event ID 4625: 1 failed logon.
- Event ID 4771: 2 Kerberos pre-authentication failures.
- Event ID 4776: 10 credential validation records.

The available failures did not establish a sufficient repeated authentication pattern to confirm brute-force activity.

**Limitation:** Authentication failures were sparse, and most Event ID 4776 records had successful status codes.

### T1003.006 - DCSync

**Investigation Outcome:** Confirmed  
**Scope Decision:** Keep

**Evidence:**
- Event ID 4662 records in `CA_DCSync_4662.evtx`.
- Directory replication rights included:
  - DS-Replication-Get-Changes.
  - DS-Replication-Get-Changes-All.
- The records were associated with DC1.insecurebank.local and the Administrator account.

The combination of replication rights in the dedicated DCSync sample supports DCSync behaviour.

**Limitation:** The finding represents activity in a dedicated attack sample, not proof of compromise in a production environment.

### T1003.001 - LSASS Memory

**Investigation Outcome:** Confirmed  
**Scope Decision:** Keep

**Evidence:**
- Sysmon Event ID 10 process-access records targeting LSASS.
- Event ID 4656 and 4663 records showing access to LSASS.
- Supporting process activity in dedicated LSASS dumping samples.

The evidence supports suspicious LSASS process-access and memory-dumping behaviour.

---

## 3. Lateral Movement

### T1021.001 - Remote Desktop Protocol

**Investigation Outcome:** Confirmed activity  
**Scope Decision:** Keep

**Evidence:**
- 11 TerminalServices Event ID 1149 records.
- Event ID 4624 records containing RemoteInteractive Logon Type 10.
- Dedicated RDP tunnelling sample context.

RDP-related authentication and connection activity was observed.

**Limitation:** The available records do not establish that every RDP connection was malicious.

### T1021.002 - SMB/Windows Admin Shares

**Investigation Outcome:** Confirmed activity  
**Scope Decision:** Keep

**Evidence:**
- 950 Event ID 5145 records.
- 869 records in `LM_5145_Remote_FileCopy.evtx`.
- Access checks involving the C$ administrative share.
- Account `EXAMPLE\Administrator`.
- Source IP `10.0.2.15`.

The records establish SMB administrative-share access activity.

**Limitation:** Event ID 5145 access checks alone do not prove successful file transfer or execution.

---

## 4. Execution

### T1059.001 - PowerShell

**Investigation Outcome:** Confirmed  
**Scope Decision:** Keep

**Evidence:**
- PowerShell Script Block Logging Event ID 4104.
- Script activity in phishing and LSASS memory-dumping samples.
- Sysmon process creation records containing PowerShell-related activity.

The samples provide evidence of PowerShell execution associated with attacker behaviours.

### T1059.003 - Windows Command Shell

**Investigation Outcome:** Confirmed  
**Scope Decision:** Keep

**Evidence:**
- Sysmon Event ID 1 process creation.
- Security Event ID 4688.
- Command-shell activity in Pass-the-Hash, scheduled-task, WMI, and persistence-related samples.

The investigation identified command-shell execution in dedicated attack samples.

### T1053.005 - Scheduled Task

**Investigation Outcome:** Confirmed  
**Scope Decision:** Keep

**Evidence:**
- Event ID 4698: Scheduled task creation.
- Event ID 4699: Scheduled task deletion.
- Event ID 4702: Scheduled task updates.
- Supporting process activity involving `schtasks.exe`.

The samples contain scheduled-task creation and execution behaviour.

---

## 5. Defense Evasion

### T1055 - Process Injection

**Investigation Outcome:** Confirmed  
**Scope Decision:** Keep

**Evidence:**
- Sysmon Event ID 8 CreateRemoteThread.
- Sysmon Event ID 10 Process Access.
- Examples include PowerShell targeting Notepad and other dedicated injection samples.

The records support process-injection-related behaviour.

### T1070.001 - Clear Windows Event Logs

**Investigation Outcome:** Confirmed  
**Scope Decision:** Keep

**Evidence:**
- 21 Event ID 1102 records across the dataset.
- Dedicated `DE_1102_security_log_cleared.evtx` sample.
- Event ID 1102 recorded on PC01.example.corp.

The records confirm Security audit log clearing behaviour.

**Limitation:** Attribution and malicious intent were not independently established.

### T1112 - Modify Registry

**Investigation Outcome:** Confirmed  
**Scope Decision:** Keep

**Evidence:**
- 242 Sysmon registry events.
- Registry modifications involving UAC settings, PowerShell logging policy, RDP configuration, service settings, and persistence-related locations.

Dedicated attack samples demonstrate adversarial registry modification.

**Limitation:** Not all registry changes in the dataset are malicious.

---

## 6. Persistence

### T1547.001 - Registry Run Keys/Startup Folder

**Investigation Outcome:** Confirmed  
**Scope Decision:** Keep

**Evidence:**
- Sysmon Event IDs 12 and 13.
- Four Run/RunOnce-related records.
- Dedicated hidden Run-key persistence sample.
- Registry values referencing executable paths.

The evidence supports Run-key persistence configuration.

**Limitation:** Startup-folder evidence was not identified, and execution at startup was not independently established for every value.

### T1543.003 - Windows Service

**Investigation Outcome:** Confirmed  
**Scope Decision:** Keep

**Evidence:**
- Four Event ID 7045 service-installation records.
- Suspicious service names and image paths in dedicated attack samples.
- Supporting Sysmon service registry modifications.

The evidence supports service installation and suspicious service configuration behaviour.

---

## 7. Discovery

### T1046 - Network Service Discovery

**Investigation Outcome:** Confirmed probing behaviour  
**Scope Decision:** Keep

**Evidence:**
- Zeek network connection telemetry.
- Multiple unique destination ports.
- Repeated connection attempts with unsuccessful connection states.
- Supporting Windows network telemetry.

The evidence supports network service discovery-like probing.

**Limitation:** Probing behaviour does not independently establish malicious intent.

### T1018 - Remote System Discovery

**Investigation Outcome:** Inconclusive  
**Scope Decision:** Keep

**Evidence:**
- Dedicated Invoke-UserHunter sample.
- Supporting Sysmon network connection records.
- Zeek connection relationships.

**Limitation:** Direct remote-host enumeration output was not established. Network connections alone were insufficient to confirm remote-system discovery.

### T1087.001 - Account Discovery: Local Account

**Investigation Outcome:** Confirmed  
**Scope Decision:** Keep

**Evidence:**
- `net user` execution in `LM_typical_IIS_webshell_sysmon_1_10_traces.evtx`.
- Process chain involving `w3wp.exe`, `cmd.exe`, `net.exe`, and `net1.exe`.

The evidence supports local account enumeration.

### T1069.001 - Permission Groups Discovery: Local Groups

**Investigation Outcome:** Inconclusive  
**Scope Decision:** Keep

**Evidence:**
- Supporting `whoami` and group/privilege-related command activity.
- Event ID 4732 group membership modification records.

**Limitation:** Group membership modification is not group enumeration. Direct local-group discovery was not established.

---

## 8. Command and Control

### T1105 - Ingress Tool Transfer

**Investigation Outcome:** Confirmed  
**Scope Decision:** Keep

**Evidence:**
- Dedicated `smbmap_upload_exec_sysmon.evtx` sample.
- Sysmon Event ID 3 SMB connections over TCP port 445.
- Event ID 11 file creation.
- Event ID 1 command execution through WMI.
- Subsequent `rundll32.exe` activity.

The combined evidence supports ingress transfer behaviour in the dedicated SMBMap upload sample.

**Limitation:** The exact transfer operation and the relationship between the transferred content and every created file were not independently established.

### T1071.004 - Application Layer Protocol: DNS

**Investigation Outcome:** Inconclusive  
**Scope Decision:** Keep

**Evidence:**
- 7,973 DNS records in the Zeek dataset.
- 7,972 UDP records and 1 TCP record.
- DNS communication involving internal systems and external resolvers.

**Limitation:** DNS query names, record types, answers, and response codes were unavailable. DNS-based command and control was not established.

---

## 9. Final Assessment Summary

| Category | Count |
|---|---:|
| Techniques assessed | 20 |
| Confirmed technique-related behaviour | 16 |
| Inconclusive investigations | 4 |
| Techniques retained in scope | 20 |
| Sigma rules authored during assessment | 0 |

## 10. Scope Lock

All 20 techniques were retained for the assessment phase.

This scope decision does not imply that all techniques have detection coverage.

Final coverage classifications will be assigned after detection engineering and validation:

- Covered
- Partially Covered
- Not Covered

Every coverage claim must be supported by a corresponding tested detection rule.

**Assessment Status: Complete**  
**Scope Status: Locked**  
**Next Phase: Detection Engineering and ATT&CK Coverage Mapping**
