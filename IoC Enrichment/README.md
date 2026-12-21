# SOC CTI — Multi-Platform IOC Threat Intelligence Hub

Two tools in one folder:

| Tool | Where | What it does |
|---|---|---|
| **Web app** (Flask) | this folder | Enriches IPs (v4/v6), domains, URLs and file hashes, with a switch between **Open Source** and **Recorded Future**. Includes **Threat Actor Hunt**. Reports come as Excel, PDF, CSV, JSON and a YARA/Sigma rules ZIP. Every scan and hunt is kept in a master database. |
| **Excel workbook** | `excel_macro/SOC_CTI_IOC_Enrichment.xlsm` | The same enrichment inside Excel. It adds a Master sheet, a Dashboard and **Threat Actor Hunt**, which lists every IOC linked to an actor, split into Malicious and Suspicious sheets. See `excel_macro/README_Excel.md`. |

## Quick start (web app, Windows)

Double-click **`run.bat`**. It installs the dependencies, creates `.env` and opens http://127.0.0.1:5000.

To do it by hand:

```
cd "C:\Users\apatel511\OneDrive - PwC\Misc Folders AP\Desktop\IoC Enrichment"
pip install -r requirements.txt
copy .env.example .env
python app.py
```

Then open http://127.0.0.1:5000. After an update, stop the server (Ctrl+C), start it again, and press Ctrl+F5 in the browser.

## Navigation

A sidebar on the left switches between the workspaces:

| Section | Page | Purpose |
|---|---|---|
| Investigate | **Enrich IOCs** | Paste or upload IOCs and enrich them (Open Source or Recorded Future) |
| Investigate | **Threat Actor Hunt** | Actor name → attributed / associated IOCs |
| Respond | **Block Register** | Record IOCs the blocking team has confirmed blocked / unblocked (the badge shows the count) |
| Records | **History (Master DB)** | Re-open, search and export past scans |
| Settings | **API Keys & Sources** | Keys, platform coverage and the network check |

Click **« Collapse** to shrink the sidebar to icons. On narrow windows it collapses by itself. The app remembers the last page you had open.

## Threat Actor Hunt (web)

This is the same logic as the Excel workbook's Threat Actor Hunt, running in parallel.

1. Open **Threat Actor Hunt**. Type the actor and any aliases, comma-separated, e.g. `APT29, Cozy Bear, Nobelium`.
2. Pick the **Hunt source**:
   - **Open Source:** AlienVault OTX pulse search, plus ThreatFox, MalwareBazaar and URLhaus tags. The three abuse.ch services need `ABUSECH_AUTH_KEY`, and they match exact tag names only, so aliases help.
   - **Recorded Future:** Entity Match resolves the actor to its RF ID, then the Links API returns the IOCs linked to it, each with an RF risk score. You can set the link time window. If RF picks the wrong entity, paste the correct RF entity ID.
3. Results are split into **Malicious** and **Suspicious** tabs:
   - **Malicious:** RF risk ≥ 65, ThreatFox confidence ≥ 75, MalwareBazaar samples, online URLhaus URLs, and active IOCs from OTX pulses attributed to the actor.
   - **Suspicious:** RF risk 25–64, keyword-only OTX matches, offline URLs, and low-confidence ThreatFox entries.
   - RF links below risk 25 are counted but not listed.
   - IOCs found by several sources are merged.
4. Each IOC shows whether it was **checked before** and whether it is **already blocked**.
5. **Enrich malicious →** sends the malicious IOCs to Enrich IOCs for full multi-platform enrichment.
6. **Excel** exports a Hunt Summary sheet plus the Actor IOCs – Malicious / Suspicious sheets. **CSV** is also available.
7. Every hunt is saved in the master DB. Re-open it under **Past hunts**.

`HUNT_OTX_MAX_PULSES` (default 15) sets how many OTX pulses are read per actor name or alias.

## Enrichment source: Open Source vs Recorded Future

A switch at the top of the page, **Enrichment source**, chooses which set of sources a scan uses. The two sets never mix.

| Mode | What runs | Recorded Future quota used |
|---|---|---|
| **Open Source** | VirusTotal, AbuseIPDB, OTX, GreyNoise, Shodan (InternetDB + Host), URLScan, URLhaus / ThreatFox / MalwareBazaar, CIRCL, RDAP/WHOIS, DNS, crt.sh, IP Geo | none |
| **Recorded Future** | RF Connect API v2 (risk score, criticality, triggered risk rules and evidence, related malware / threat actors / MITRE, location / ASN, first and last seen) plus Insikt YARA / Sigma detection rules | yes |

- The browser remembers your choice. The dot on the RF button is green when an RF key is configured.
- The results table, report columns and report title follow the mode the scan ran in. Report files are named `..._RF_...` or `..._OSINT_...`.
- The mode is saved with every scan and shown in History.
- The **Rules (ZIP)** download only appears for Recorded Future scans.

## Recorded Future detection rules (YARA / Sigma)

In Recorded Future mode, every IOC that RF knows about triggers a call to the **Detection Rule API** (`POST /detection-rule/search`). The app searches for Insikt Group rules linked to:

1. **the IOC itself**, using its RF entity ID (`ip:`, `idn:`, `url:`, `hash:`);
2. **the malware families RF relates to the IOC** (top 3).

Every rule says what it matched on. Rules show up in the UI (a 🛡 badge, plus Copy/Download buttons), in an Excel "Detection Rules" sheet, in a PDF section, in the JSON, and in the **Rules (ZIP)** download (`yara/*.yar`, `sigma/*.yml`, `index.csv`). Rules are context only and never change the verdict.

| Setting | Default | Meaning |
|---|---|---|
| `RF_RULES` | `true` | Turn the rule lookup on or off |
| `RF_RULE_TYPES` | `yara,sigma` | Any of `yara`, `sigma`, `snort` |
| `RF_RULES_RELATED` | `true` | Also search rules for RF-related malware |
| `RF_RULES_MAX_MALWARE` | `3` | How many related malware families to search |
| `RF_RULES_LIMIT` | `10` | Rule sets returned per entity search |

The Detection Rule API is a separate RF entitlement. If your token lacks it, the card shows "access denied" and the rest of the RF data still works.

## Detection Pack: every rule once, the fewest QRadar queries

Recorded Future links the same Insikt rule sets to **every IOC** of a malware family. 300 IOCs from three families can therefore return 2,500 rule copies. Hand the SIEM team the **Detection Pack** instead:

| File | Contents |
|---|---|
| `SOC_CTI_Detection_Pack.yar` | **One** YARA file, with every rule once. Rule sets are split into rules and duplicates removed (same name and same strings/condition; metadata ignored). For a changed rule in the same rule set, the newest version wins. `import` lines are merged at the top. A *different* rule re-using an existing name becomes `NAME__2`, and references inside its own rule set are rewritten. |
| `SOC_CTI_Detection_Pack_sigma.yml` | **One** Sigma file with one YAML document per rule; sigma-cli and pySigma read them individually. Duplicates are removed by rule `id` **and** by identical logsource + detection. |
| `SOC_CTI_Detection_Pack_QRadar.aql` | The **fewest QRadar queries**: one per log-source platform. For example, *all* Windows rules become a single query, with each rule's EventID filter inside its own OR branch. Large groups are split at 50 rules or about 60,000 characters (`pack_max_rules_per_query` / `pack_max_query_chars` in `aql_field_map.json`). `count()` rules can't be OR-ed and stay as their own query. |
| `index.csv` | Every kept rule with its linked IOCs and the QRadar query number that covers it, so no context is lost. |

In a test with 300 IOCs, **2,500 rule copies became 5 YARA rules, 5 Sigma rules and 2 QRadar queries**.

Where to get it:
- **Detection Pack** in the sidebar builds from the **current scan** or from the **master DB** (last 7 / 30 / 90 days or all scans). Choose **All linked rules**, or **Only rules linked directly to the IOCs** for the smallest set. The page shows the reduction, the consolidated queries with Copy buttons, and downloads for everything or each file.
- On a scan, the **Detection Pack (ZIP)** button replaces the old per-rule ZIP.
- Reports: the Excel report has **Detection Pack** (one row per unique rule) and **QRadar AQL** (the consolidated queries) instead of one row per IOC × rule. The PDF lists the unique rules and the consolidated queries.
- The Excel workbook has the same feature on its **Detection Pack** sheet.

## Sigma → IBM QRadar AQL

Every **Sigma** rule returned by Recorded Future is converted automatically into an **IBM QRadar AQL** query you can paste into **Log Activity › Advanced Search**.

- **Results:** under each Sigma rule there is an *IBM QRadar AQL* panel with **Copy AQL**, **Copy (one line)** and **Download .aql**, plus notes on anything to review.
- **Reports:**
  - the Excel *Detection Rules* sheet has *QRadar AQL (Sigma)* and *AQL Notes* columns;
  - the PDF shows the query under each Sigma rule;
  - the **Rules (ZIP)** download adds `qradar_aql/<rule>.aql`, with the query in multi-line and single-line form.

  The `--` header lines in `.aql` files are notes for you. Paste only the query itself; the Copy buttons copy just the query.
- **Sigma → QRadar AQL page** (sidebar): paste any Sigma rule, choose a time window and convert. Ctrl+Enter also converts.
- **Converter:** `aql.py`, self-contained with no extra installs. It handles:
  - **detection:** maps and lists, keyword lists, and null values;
  - **conditions:** `and` / `or` / `not` / parentheses, and `1 of` / `any of` / `all of x*` / `them`;
  - **aggregations:** `count() [by f] > N` becomes GROUP BY / HAVING (`count(f)` becomes `UNIQUECOUNT`);
  - **time:** `timeframe` becomes `LAST n MINUTES/HOURS/DAYS`;
  - **modifiers:** `contains`, `startswith`, `endswith`, `all`, `re`, `i`, `cidr` (`INCIDR`), `exists`, `cased`, `windash`, `base64`, `base64offset`, `wide`/`utf16*`, `lt`/`lte`/`gt`/`gte`, `fieldref`.

  Anything it cannot express goes into the notes.
- **Field names: `aql_field_map.json`.** It is created on first use, next to `app.py`. QRadar custom event property names differ between deployments, so the file maps each Sigma field to your property name (e.g. `CommandLine → "Process CommandLine"`, `Image → "Process Path"`, `TargetFilename → "Filename"`).
  - Native Ariel columns (`sourceip`, `destinationip`, `username`, …) are written unquoted; everything else is a quoted custom property.
  - The file also holds the log-source filters (e.g. `product:windows → LOGSOURCETYPENAME(devicetype) ILIKE '%Windows%'`), Windows/Sysmon EventID hints per Sigma category, and defaults: `time_window`, `add_eventid_hints`, and `like_escape`, which escapes `\ % _`, the characters QRadar's LIKE treats specially.
  - Edits apply on the next conversion; no restart needed.
- The Excel workbook uses the **same converter logic and defaults**: the Sigma to AQL sheet, an editable AQL Field Map sheet, and the QRadar AQL column on Detection Rules.

Always review a generated query, especially the property names, before saving it as a QRadar search or rule.

## Hash support

| Hash type | Platforms (Open Source mode) |
|---|---|
| MD5 / SHA-256 | VirusTotal, MalwareBazaar, ThreatFox, URLhaus payload, OTX, CIRCL |
| SHA-1 | VirusTotal, MalwareBazaar, OTX, CIRCL |
| TLSH | MalwareBazaar (similar samples) |
| SHA-384 / SHA-512 | Recorded Future mode only |
| SHA-224 / SSDEEP | Detected and stored, but no public API does exact lookups |

Domains and URLs are resolved over DNS-over-HTTPS. The first public IP is also enriched, but only as context, so a domain on a shared CDN isn't flagged because of its neighbours.

## Verdict logic

- **Malicious**: VT ≥ 3 engines, RF risk ≥ 65, AbuseIPDB ≥ 75 %, a URLhaus URL that is online, ThreatFox confidence ≥ 50 %, a MalwareBazaar sample, or GreyNoise "malicious".
- **Suspicious**: VT 1–2 engines, RF risk 25–64, AbuseIPDB 25–74 %, ≥ 3 OTX pulses or pulses naming malware or an actor, a URLScan malicious scan, a domain < 30 days old, InternetDB/Shodan tags `c2`/`malware`/`compromised`, or GreyNoise noise.
- **Clean**: a reputation source explicitly says benign.
- **No Hits**: no signal either way.
- **Not Routable**: private, loopback or reserved IPs. No external lookups are made.

## Block tracking: "received before?" and "already blocked?"

Every scan is checked against the master database before it runs.

- **Results table**: each IOC shows **"Received before: N× · last <verdict> <date>"** and, if it was confirmed blocked, a red **🚫 BLOCKED <date> · Remedy <ticket>** badge.
- **Summary line above the results**: how many IOCs were received before, how many are already blocked, and how many are **malicious and NOT yet blocked**, with a **Copy them** button.
- **Filters**: the extra tiles **Checked before** and **Already blocked** filter the table.
- **Copy malicious (not blocked)** copies exactly the list to send to the blocking team.

When the blocking team confirms:

1. Open **Block Register** in the sidebar and paste the confirmed IOCs.
2. Enter the **BMC Remedy ticket #**. It is **required**, e.g. `INC000012345678`, `CRQ000000123456` or `WO0000001234567`. Then add who blocked them and an optional note.
   - The ticket is converted to uppercase with spaces removed.
   - If it doesn't match the Remedy format (2–5 letters followed by 5–15 digits), the app asks before accepting it.
3. Click **Mark as Blocked**, or **Mark as Unblocked** for a rollback.
   - The status is stored permanently in the `blocklist` table, separate from scan history, so **Delete all history** does not remove it.
   - Each IOC keeps its **latest Remedy ticket** (`ticket`) and **every Remedy ticket it was ever blocked or unblocked under** (`remedy_tickets`).
   - Every change, with its Remedy ticket, is written to the audit log (`block_events`). Click **history** next to an IOC to see it.
   - IOCs that were never scanned are still registered and flagged "never checked".
4. The **Block register** list can be searched by **IOC or Remedy ticket**, including partial numbers. **Export register (CSV)** includes *BMC Remedy Ticket (latest)*, *All BMC Remedy Tickets* and the full history.
5. **BMC Remedy tickets** lists every ticket with its IOC count, blocked and unblocked counts, first and last use, and team. Click a ticket, here or anywhere else it appears, to see every IOC actioned under it. **Copy IOCs** copies them.

Existing databases are upgraded automatically on start-up. Earlier block records get their Remedy ticket history back-filled from the audit log.

Block status also appears in the reports (a "Previously Seen" and "Block Status" column, plus a summary line), in the History search, and in the full history CSV export.

## Master database

`data/ioc_history.db` (SQLite) stores every scan. In the **History** tab you can browse and re-open scans, search any IOC across all scans, export the full history as CSV, or clear the cache and history. When an IOC was scanned before, its row shows a **"Seen N× before"** badge.

## Performance

- One global worker pool (`PLATFORM_WORKERS`) and an event-driven pipeline per IOC.
- A sliding window of IOCs in flight (`IOC_WINDOW`); results stream into the UI as they finish.
- A two-level cache (memory + SQLite, `CACHE_TTL`). Tick **Force refresh** to bypass it.
- Concurrent identical lookups are de-duplicated.
- Per-host concurrency caps, a circuit breaker and optional requests-per-minute caps (`VT_RPM`, `RATE_LIMITS`).

## Corporate network

- `USE_SYSTEM_CERTS=true` (the default) makes Python use the Windows certificate store, which fixes Zscaler/Netskope TLS inspection.
- If you need a proxy, set `HTTPS_PROXY` in `.env`.
- **API Keys & Sources → Test connectivity** checks every platform.
