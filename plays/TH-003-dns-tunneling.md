# TH-003 — DNS Tunneling & DNS-based C2

| Field | Value |
|---|---|
| **ATT&CK** | T1071.004 — Application Layer Protocol: DNS · T1572 — Protocol Tunneling · T1048 — Exfiltration Over Alternative Protocol |
| **Tactic** | Command and Control, Exfiltration |
| **Hunt type** | Baseline (statistical anomaly) |
| **Data sources** | DNS resolver logs mapped to CIM `Network_Resolution` · Microsoft Sentinel `DnsEvents` |
| **Platforms** | Splunk (SPL) · Microsoft Sentinel (KQL) |
| **Lookback** | 7 days (high-volume data) |
| **Status** | validated |

## 1. Hypothesis
> A compromised host is encoding data into DNS queries (iodine, dnscat2, DNS beacons from Cobalt Strike or
> Sliver) to reach a C2 server or exfiltrate data through the corporate resolver. This shows up as **many unique,
> long subdomains under a single parent domain** from one client, often with TXT/NULL record types.

## 2. Why it matters
DNS is allowed almost everywhere and is rarely inspected beyond reputation. Tunneling tools, and DNS-mode
C2 beacons, give an attacker a covert channel even from segmented networks.

## 3. Data check
```spl
| tstats summariesonly=true count dc(DNS.src) AS clients from datamodel=Network_Resolution where nodename=DNS earliest=-7d by _time span=1d
```
Check that every day has data and that `clients` matches the expected number of hosts. If resolver logs only show
the forwarding DNS servers as `src`, you lose client attribution. Record this as a data gap and hunt on the resolver's upstream logs instead.

## 4. Hunt queries

### Q1 — High subdomain cardinality per parent domain (SPL)
```spl
| tstats summariesonly=true count from datamodel=Network_Resolution where nodename=DNS earliest=-7d
    by DNS.src DNS.query
| rename DNS.* AS *
| eval parts=split(query, "."), n=mvcount(parts)
| where n >= 3
| eval domain=mvindex(parts, -2) . "." . mvindex(parts, -1),
       sub_len=len(query) - len(domain) - 1
| stats sum(count) AS queries dc(query) AS unique_names avg(sub_len) AS avg_sub_len max(sub_len) AS max_sub_len
        BY src domain
| where unique_names > 300 AND avg_sub_len > 30
| sort - unique_names
```
> `domain` here is the last two labels, which is wrong for ccTLDs like `.co.id` or `.co.uk`. If the URL Toolbox app
> is installed, replace that `eval` with `ut_parse_extended(query)` and use `ut_domain`.

### Q2 — TXT / NULL record volume per client (SPL)
```spl
| tstats summariesonly=true count from datamodel=Network_Resolution where nodename=DNS earliest=-7d
    (DNS.record_type="TXT" OR DNS.record_type="NULL") by DNS.src DNS.query
| rename DNS.* AS *
| eval parts=split(query, "."), domain=mvindex(parts, -2) . "." . mvindex(parts, -1)
| stats sum(count) AS txt_queries dc(query) AS unique_names BY src domain
| where unique_names > 50
| sort - txt_queries
```

### Q3 — Regular beaconing to a single domain (SPL)
```spl
| tstats summariesonly=true count from datamodel=Network_Resolution where nodename=DNS earliest=-24h
    by DNS.src DNS.query _time span=1m
| rename DNS.* AS *
| eval parts=split(query, "."), domain=mvindex(parts, -2) . "." . mvindex(parts, -1)
| stats count AS active_minutes dc(query) AS unique_names BY src domain
| where active_minutes > 600 AND unique_names > 100
```
More than 600 of 1,440 minutes active, with constantly changing names, is beacon-like. Pair it with Q1 hits.

### Q1 equivalent (KQL, Microsoft Sentinel)
```kql
DnsEvents
| where TimeGenerated > ago(7d)
| extend parts = split(Name, ".")
| extend n = array_length(parts)
| where n >= 3
| extend Domain = strcat(tostring(parts[n-2]), ".", tostring(parts[n-1]))
| extend SubLen = strlen(Name) - strlen(Domain) - 1
| summarize Queries=count(), UniqueNames=dcount(Name), AvgSubLen=avg(SubLen), MaxSubLen=max(SubLen),
            RecordTypes=make_set(QueryType, 10) by ClientIP, Domain
| where UniqueNames > 300 and AvgSubLen > 30
| order by UniqueNames desc
```

## 5. Triage guide
| Observation | Likely benign | Suspicious, investigate |
|---|---|---|
| Parent domain | Security / CDN telemetry (AV reputation lookups, DNSBLs, cloud services) | Newly registered or low-reputation domain, no web presence |
| Subdomain shape | Readable labels, hashes from known vendors | Base32/base64/hex-looking labels close to the 63-char label limit |
| Clients | Many hosts (product-wide behavior) | One or two hosts |
| Record types | A / AAAA | TXT / NULL bursts, or a high NXDOMAIN rate |
| Process (if EDR DNS data exists) | Browser, AV agent | `powershell.exe`, `rundll32.exe`, unknown binary |

## 6. False positives & tuning
Expect noise from AV and EDR cloud lookups (for example file-reputation-over-DNS services), email security DNSBLs,
and some telemetry SDKs. Build a `dns_tunnel_allowlist.csv` of reviewed parent domains and exclude it in Q1–Q3.
Tune the thresholds (`300` unique names, `30` average chars) to your environment's baseline before scheduling anything.
Label hits **Suspicious** until the domain and process are confirmed.

## 7. Outcome
- [ ] No findings · [ ] Suspicious, handed to IR · [ ] Data gap (client attribution) · [ ] Promoted to detection

## References
- MITRE ATT&CK T1071.004 — https://attack.mitre.org/techniques/T1071/004/
- MITRE ATT&CK T1572 — https://attack.mitre.org/techniques/T1572/
