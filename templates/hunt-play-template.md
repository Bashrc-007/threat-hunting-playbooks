# TH-XXX — <Hunt title>

| Field | Value |
|---|---|
| **ATT&CK** | Txxxx.xxx — <technique name> |
| **Tactic** | <tactic> |
| **Hunt type** | Hypothesis-driven / Intel-driven (IoC) / Baseline (anomaly) |
| **Data sources** | <e.g. Sysmon EID 1, EDR process telemetry, DNS logs> |
| **Platforms** | Splunk (SPL) · Microsoft Defender / Sentinel (KQL) |
| **Lookback** | <e.g. 30 days> |
| **Status** | draft / validated / promoted to detection |

## 1. Hypothesis
> An adversary is <doing X> in our environment to <achieve Y>, which would show up as <observable Z>.

## 2. Why it matters
<Threat context: which actors or malware use this, recent public reporting.>

## 3. Data check (run first)
<A quick query that proves the telemetry exists and is complete for the lookback. No data means a data gap, not a clean result.>

## 4. Hunt queries
### Q1 — <broad scope>
### Q2 — <narrow / high-fidelity>
### Q3 — <corroborating signal>

## 5. Triage guide
| Observation | Likely benign | Suspicious, investigate |
|---|---|---|

## 6. False positives & tuning

## 7. Outcome
- [ ] No findings (document coverage and data quality)
- [ ] Suspicious activity, handed to IR (ticket ref)
- [ ] Data gap found (owner, fix)
- [ ] Promoted to detection (rule link)

## References
