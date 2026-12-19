# TH-002 — LSASS Credential Dumping

| Field | Value |
|---|---|
| **ATT&CK** | T1003.001 — OS Credential Dumping: LSASS Memory |
| **Tactic** | Credential Access |
| **Hunt type** | Hypothesis-driven |
| **Data sources** | Sysmon EID 1 (process create), EID 10 (process access), EID 11 (file create) · MDE `DeviceProcessEvents`, `DeviceFileEvents`, `DeviceEvents` |
| **Platforms** | Splunk (SPL) · Microsoft Defender XDR (KQL) |
| **Lookback** | 30 days |
| **Status** | validated |

## 1. Hypothesis
> An adversary with local admin rights has read LSASS memory to harvest credentials for lateral movement.
> This shows up as a non-standard process opening `lsass.exe` with memory-read access, a LOLBin minidump
> command line, or a `.dmp` file named after LSASS.

## 2. Why it matters
LSASS dumping comes right before lateral movement in almost every hands-on-keyboard intrusion. Living-off-the-land
variants (`comsvcs.dll MiniDump`, `procdump -ma`, Task Manager "Create dump file") avoid dropping Mimikatz to disk.

## 3. Data check
```spl
index=<sysmon_index> sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=10 TargetImage="*\\lsass.exe" earliest=-7d
| stats count dc(host) AS hosts
```
Many Sysmon configs exclude or filter ProcessAccess events. If `hosts` is near zero, EID 10 is a **data gap**:
rely on Q2 and Q3 and record the gap.

## 4. Hunt queries

### Q1 — Unusual processes opening LSASS with read access (SPL)
```spl
index=<sysmon_index> sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=10 earliest=-30d
    TargetImage="*\\lsass.exe" GrantedAccess IN ("0x1010","0x1410","0x1438","0x143a","0x1fffff")
    NOT SourceImage IN ("*\\MsMpEng.exe","*\\csrss.exe","*\\wininit.exe","*\\svchost.exe","*\\lsm.exe",
                        "*\\MsSense.exe","*\\vmtoolsd.exe","C:\\Windows\\System32\\wbem\\WmiPrvSE.exe")
| stats count min(_time) AS first_seen dc(host) AS hosts values(host) AS host_list values(GrantedAccess) AS access
        BY SourceImage
| eval first_seen=strftime(first_seen,"%F %T")
| sort hosts
```
Add your EDR and AV agent paths to the exclusion list after the first run.

### Q2 — LOLBin and tool command lines (SPL)
```spl
index=<sysmon_index> sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 earliest=-30d
    ((CommandLine="*comsvcs*" CommandLine IN ("*MiniDump*","*#24*"))
     OR (Image IN ("*\\procdump.exe","*\\procdump64.exe") CommandLine="*lsass*")
     OR (OriginalFileName="procdump" CommandLine="*lsass*")
     OR CommandLine IN ("*sekurlsa::*","*lsadump::*","*privilege::debug*"))
| table _time host User ParentImage Image CommandLine Hashes
| sort - _time
```

### Q3 — LSASS dump files on disk (SPL)
```spl
index=<sysmon_index> sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=11 earliest=-30d
    (TargetFilename="*lsass*.dmp" OR TargetFilename="*lsass*.zip" OR
     (TargetFilename="*.dmp" (TargetFilename="*\\Temp\\*" OR TargetFilename="*\\Users\\Public\\*" OR TargetFilename="*\\ProgramData\\*")))
| table _time host Image TargetFilename
| sort - _time
```

### Equivalent (KQL, Microsoft Defender XDR)
```kql
// Q2 - LOLBin / tool command lines
DeviceProcessEvents
| where Timestamp > ago(30d)
| where (ProcessCommandLine has "comsvcs" and ProcessCommandLine has_any ("MiniDump", "#24"))
     or (FileName in~ ("procdump.exe","procdump64.exe") and ProcessCommandLine has "lsass")
     or ProcessCommandLine has_any ("sekurlsa::", "lsadump::", "privilege::debug")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine, SHA256
```
```kql
// Q3 - dump files
DeviceFileEvents
| where Timestamp > ago(30d)
| where ActionType == "FileCreated"
| where FileName endswith ".dmp" and (FileName has "lsass" or FolderPath has_any (@"\Temp\", @"\Users\Public\", @"\ProgramData\"))
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, FolderPath, FileName
```
```kql
// Q1 - LSASS handle access (MDE samples these events, so absence does not prove a clean host)
DeviceEvents
| where Timestamp > ago(30d)
| where ActionType == "OpenProcessApiCall" and FileName =~ "lsass.exe"
| summarize Count=count(), Hosts=dcount(DeviceName) by InitiatingProcessFileName, InitiatingProcessFolderPath
| order by Hosts asc
```

## 5. Triage guide
| Observation | Likely benign | Suspicious, investigate |
|---|---|---|
| Source process | Signed AV/EDR or backup agent in `Program Files` | `rundll32`, `powershell`, unsigned binary, anything in `Temp` / `AppData` |
| Access mask | `0x1000` (query limited) | `0x1010`, `0x1410`, `0x1fffff` from a non-security process |
| Dump file | WER crash dump in `\WER\` folders | `lsass*.dmp` anywhere, `.dmp` in `Temp` / `Public` followed by archive or exfil |
| Context | Approved forensic collection with a ticket | Preceded by new admin logon or RMM session (see TH-001) |

## 6. False positives & tuning
- Security products legitimately open LSASS. Build the exclusion list from Q1's first run and **match on full path**, not just file name.
- Windows Error Reporting writes crash dumps. Exclude `\WER\` paths in Q3 once reviewed.
- A credential-dumping hit is high severity. Hand it to IR quickly and keep the finding labeled **Suspicious** until confirmed.

## 7. Outcome
- [ ] No findings · [ ] Suspicious, handed to IR · [ ] Data gap (EID 10 coverage) · [ ] Promoted → [Sigma: comsvcs MiniDump](https://github.com/Bashrc-007/threat-detection-rules/blob/main/sigma/windows/proc_creation_win_lsass_dump_comsvcs.yml)

## References
- MITRE ATT&CK T1003.001 — https://attack.mitre.org/techniques/T1003/001/
- Microsoft Sysmon documentation — https://learn.microsoft.com/sysinternals/downloads/sysmon
