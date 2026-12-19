# threat-hunting-playbooks

Hypothesis-driven threat hunting plays, mapped to **MITRE ATT&CK**, with ready-to-run queries for
**Splunk (SPL)** and **Microsoft Defender / Sentinel (KQL)**.

Each play is written the way I run hunts in production SOCs: data check first, hunt queries second,
triage table third, and an explicit outcome at the end. A hunt is not finished until it produces either a
finding, a detection, or a documented data gap.

## Methodology

```
 1. Hypothesis      What would the adversary do, and what would it look like in our data?
 2. Data check      Does the telemetry exist, and is it complete for the lookback?
 3. Hunt            Broad query → narrow query → corroborating signal
 4. Triage          Benign vs suspicious, using context (path, parent, timing, footprint)
 5. Outcome         Suspicious → IR · Data gap → owner · Repeatable → detection rule
```

**Language matters:** a hunt hit is reported as **Suspicious** until threat intelligence or incident response
confirms it. That keeps reports accurate and avoids false escalations.

## Play index

| ID | Play | ATT&CK | Data | Queries |
|---|---|---|---|---|
| [TH-001](plays/TH-001-rmm-tool-abuse.md) | RMM tool abuse | T1219 | Process + DNS | SPL · KQL |
| [TH-002](plays/TH-002-lsass-credential-dumping.md) | LSASS credential dumping | T1003.001 | Process, process access, file | SPL · KQL |
| [TH-003](plays/TH-003-dns-tunneling.md) | DNS tunneling & DNS C2 | T1071.004, T1572 | DNS (CIM / DnsEvents) | SPL · KQL |

New plays follow [`templates/hunt-play-template.md`](templates/hunt-play-template.md).

## Assumptions

- SPL uses `index=<sysmon_index>` placeholders and the standard Sysmon `XmlWinEventLog` sourcetype. Replace them
  with your own index and sourcetype.
- DNS plays use the Splunk **CIM `Network_Resolution`** data model (accelerated).
- KQL targets Microsoft Defender XDR advanced hunting tables (`Device*`) and Microsoft Sentinel `DnsEvents`.
- Thresholds are starting points. Baseline before you schedule anything.

## Related

- [threat-detection-rules](https://github.com/Bashrc-007/threat-detection-rules): detections promoted from these hunts
- [ioc2hunt](https://github.com/Bashrc-007/ioc2hunt): IoC sweep query generator for intel-driven hunts

## License

MIT
