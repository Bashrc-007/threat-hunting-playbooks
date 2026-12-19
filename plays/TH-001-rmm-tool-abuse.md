# TH-001 — Remote Monitoring & Management (RMM) Tool Abuse

| Field | Value |
|---|---|
| **ATT&CK** | T1219 — Remote Access Software |
| **Tactic** | Command and Control, Persistence |
| **Hunt type** | Hypothesis-driven + baseline (rarity) |
| **Data sources** | Sysmon EID 1 (process create), EID 22 (DNS query) · MDE `DeviceProcessEvents`, `DeviceNetworkEvents` |
| **Platforms** | Splunk (SPL) · Microsoft Defender XDR (KQL) |
| **Lookback** | 30 days |
| **Status** | validated |

## 1. Hypothesis
> An adversary has installed a legitimate RMM tool (AnyDesk, ScreenConnect, RustDesk, Atera, NetSupport, ...)
> on hosts where it is not sanctioned, giving them signed, firewall-friendly remote access. This shows up as
> RMM binaries on **few** hosts, running from **user-writable paths**, or launched by unusual parents.

## 2. Why it matters
RMM abuse is a staple of ransomware affiliates and help-desk impersonation campaigns: the attacker calls or
Teams-messages a user, then has them install a remote-access tool. Because the tools are signed and commonly
allowed, antivirus rarely blocks them. See CISA AA23-025A and repeated DFIR reporting on Black Basta, Scattered Spider, and others.

## 3. Data check
```spl
index=<sysmon_index> sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode IN (1, 22) earliest=-30d
| stats count dc(host) AS hosts min(_time) AS first max(_time) AS last BY EventCode
| eval first=strftime(first,"%F"), last=strftime(last,"%F")
```
Compare `hosts` to your Windows asset count. A large gap means a coverage gap, so record it in the outcome.

## 4. Hunt queries

### Q1 — RMM inventory by rarity (SPL)
```spl
index=<sysmon_index> sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 earliest=-30d
    (Image IN ("*\\AnyDesk.exe","*\\ScreenConnect.ClientService.exe","*\\ScreenConnect.WindowsClient.exe",
               "*\\TeamViewer.exe","*\\TeamViewer_Service.exe","*\\rustdesk.exe","*\\AteraAgent.exe",
               "*\\SRService.exe","*\\SplashtopStreamer.exe","*\\MeshAgent.exe","*\\client32.exe")
     OR Product IN ("*AnyDesk*","*ScreenConnect*","*RustDesk*","*NetSupport*"))
| eval tool=coalesce(Product, mvindex(split(Image,"\\"),-1))
| stats min(_time) AS first_seen max(_time) AS last_seen dc(host) AS hosts values(host) AS host_list
        values(ParentImage) AS parents values(Image) AS paths BY tool
| eval first_seen=strftime(first_seen,"%F %T"), last_seen=strftime(last_seen,"%F %T")
| sort hosts
```
Start with the tools on the **fewest hosts**. Sanctioned tools are usually deployed widely and consistently.

### Q2 — RMM running from user-writable paths (SPL)
```spl
index=<sysmon_index> sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 earliest=-30d
    (Product IN ("*AnyDesk*","*ScreenConnect*","*RustDesk*","*NetSupport*","*TeamViewer*","*Splashtop*","*Atera*")
     OR Image IN ("*\\AnyDesk.exe","*\\rustdesk.exe","*\\client32.exe","*\\MeshAgent.exe"))
    (Image="*\\AppData\\*" OR Image="*\\Temp\\*" OR Image="*\\Users\\Public\\*" OR Image="*\\Downloads\\*")
| table _time host User ParentImage Image CommandLine Hashes
| sort - _time
```

### Q3 — RMM relay traffic from unexpected processes (SPL)
Catches renamed RMM binaries: the process name does not match, but the cloud relay does.
```spl
index=<sysmon_index> sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=22 earliest=-30d
    QueryName IN ("*.anydesk.com","*.screenconnect.com","*.teamviewer.com","*.rustdesk.com",
                  "*.splashtop.com","*.atera.com","*.netsupportsoftware.com")
| stats count min(_time) AS first_seen values(QueryName) AS queries BY host Image
| search NOT Image IN ("*\\AnyDesk.exe","*\\ScreenConnect.*","*\\TeamViewer*.exe","*\\rustdesk.exe",
                       "*\\AteraAgent.exe","*\\Splashtop*","*\\client32.exe","*\\chrome.exe","*\\msedge.exe","*\\firefox.exe")
```

### Q1–Q3 equivalent (KQL, Microsoft Defender XDR)
```kql
let rmm_names = dynamic(["anydesk.exe","screenconnect.clientservice.exe","screenconnect.windowsclient.exe",
    "teamviewer.exe","teamviewer_service.exe","rustdesk.exe","ateraagent.exe","srservice.exe",
    "splashtopstreamer.exe","meshagent.exe","client32.exe"]);
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName in~ (rmm_names)
    or ProcessVersionInfoProductName has_any ("AnyDesk","ScreenConnect","RustDesk","NetSupport")
| extend Tool = coalesce(ProcessVersionInfoProductName, FileName),
         UserWritable = FolderPath has_any (@"\AppData\", @"\Temp\", @"\Users\Public\", @"\Downloads\")
| summarize FirstSeen=min(Timestamp), LastSeen=max(Timestamp), Hosts=dcount(DeviceName),
            HostList=make_set(DeviceName, 50), Parents=make_set(InitiatingProcessFileName, 20),
            UserWritableHits=countif(UserWritable) by Tool
| order by Hosts asc
```
```kql
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteUrl has_any ("anydesk.com","screenconnect.com","teamviewer.com","rustdesk.com",
                           "splashtop.com","atera.com","netsupportsoftware.com")
| where not(InitiatingProcessFileName in~ ("anydesk.exe","screenconnect.clientservice.exe","teamviewer.exe",
        "teamviewer_service.exe","rustdesk.exe","ateraagent.exe","client32.exe","chrome.exe","msedge.exe","firefox.exe"))
| summarize Connections=count(), Urls=make_set(RemoteUrl, 20) by DeviceName, InitiatingProcessFileName, InitiatingProcessFolderPath
```

## 5. Triage guide
| Observation | Likely benign | Suspicious, investigate |
|---|---|---|
| Deployment footprint | Same tool and path on many IT-managed hosts | Tool on 1–3 hosts, especially servers |
| Path | `C:\Program Files\...` | `AppData`, `Temp`, `Downloads`, `Users\Public` |
| Parent | Software deployment agent (SCCM, Intune) | `explorer.exe` right after a browser download, `powershell.exe`, `cmd.exe`, Office apps |
| Timing | Business hours, matching a change ticket | Shortly after an inbound Teams or phone contact from "IT support", or off-hours |
| Server context | Jump host with an approved tool | Domain controller, database server, OT/ICS asset |

## 6. False positives & tuning
- Keep a lookup of **sanctioned RMM tools per host group** (`rmm_allowlist.csv`) and exclude it in Q1 and Q2.
- Browsers resolve vendor domains when users visit the vendor website, which is why Q3 excludes browser processes.
- Report hits as **Suspicious** until IR confirms unauthorized use.

## 7. Outcome
- [ ] No findings · [ ] Suspicious, handed to IR · [ ] Data gap · [ ] Promoted to detection → [Sigma rule](https://github.com/Bashrc-007/threat-detection-rules/blob/main/sigma/windows/proc_creation_win_rmm_tool_execution.yml)

## References
- MITRE ATT&CK T1219 — https://attack.mitre.org/techniques/T1219/
- CISA AA23-025A, Protecting Against Malicious Use of RMM Software — https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a
