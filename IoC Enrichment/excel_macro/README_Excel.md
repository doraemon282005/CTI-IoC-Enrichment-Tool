# SOC CTI – IOC Enrichment Workbook (Excel)

**File:** `SOC_CTI_IOC_Enrichment.xlsm`. The macros are already inside it, so there is nothing to import.

## First open

1. Open the file. If Excel shows a yellow bar, click **Enable Content**.
   - If it shows a red "Macros blocked" bar instead: close Excel, right-click the file → Properties → tick **Unblock** → OK, then open it again.
2. The buttons appear on the **IOC Input**, **Dashboard** and **Threat Actor Hunt** sheets automatically.
3. On the **Config** sheet, fill in your API keys (yellow cells). `RF_API_KEY` is only needed for Recorded Future mode.

## IOC enrichment

1. **IOC Input**: paste IOCs in column A from row 6. Defanged input such as `hxxp` and `[.]` is fine.
2. Pick the **Enrichment source** in B2 (Open Source or Recorded Future), or use the buttons.
3. Click **Enrich IOCs**, or press **Ctrl+Shift+E**.
   - Verdict, score and key findings appear next to each IOC.
   - Every result is appended to **Master**. The newest record of each IOC is marked `Latest = Yes`.
   - Each run adds one row to the **Run Log**.
   - Recorded Future YARA / Sigma rules go to **Detection Rules**. **Export Rules to Folder** writes them out as `.yar` / `.yml` files.

## Detection Pack: what to give the SIEM team

**Detection Rules** is the raw log, with one row per IOC × rule. The same Insikt rules repeat for every IOC of a malware family. The **Detection Pack** sheet consolidates them:

1. Pick **Rules** (B4): *All linked rules* or *Only rules linked directly to the IOCs* (smallest).
2. Pick **Runs** (B5): *All runs* or *Last run only*.
3. Click **Build Detection Pack**. You get:
   - **every YARA and Sigma rule once**, with the IOCs it was linked to (table on the right);
   - the **fewest QRadar AQL queries**: one per log-source platform, e.g. all Windows rules OR-ed into one query, split at 50 rules. `count()` rules stay separate (table on the left; **Copy selected QRadar query**).
4. Click **Export Detection Pack** to write `rules\SOC_CTI_Detection_Pack.yar`, `…_sigma.yml`, `…_QRadar.aql` and `…_index.csv`. That is one file per technology instead of thousands. **Export Rules to Folder** on IOC Input now writes the pack as well.

How duplicates are handled:
- **YARA:** same name with the same strings/condition counts as a duplicate (metadata ignored). For the same rule set, the newest version wins. A different rule with an existing name becomes `NAME__2`, and references to it are rewritten. Imports are merged.
- **Sigma:** duplicates are removed by `id`, or by identical logic.

## Sigma → IBM QRadar AQL

- Every **Sigma** rule that Recorded Future returns is converted automatically. Its query appears in the **QRadar AQL** column of **Detection Rules**, with an **AQL Notes** column for anything to review.
  - Select a rule row and click **Copy AQL of selected rule**, then paste it into QRadar › Log Activity › Advanced Search.
  - **Export Rules to Folder** also writes `rules\qradar_aql\<rule>.aql`.
- The **Sigma to AQL** sheet converts any Sigma rule:
  - **Convert from Clipboard**: copy the YAML first.
  - **Convert Sigma File...**: pick a `.yml` file.
  - **Convert B5**: type or paste the rule into B5.
  - The AQL lands in B35 and is copied to the clipboard. **Copy AQL (one line)** gives a single-line version. Notes appear in B58.
- The **AQL Field Map** sheet maps Sigma fields to QRadar properties, e.g. `CommandLine → Process CommandLine`, `Image → Process Path`. It also holds the log-source filters and the Windows EventID hints.
  - Rename the QRadar names to match **your** custom event properties (Admin › Custom Event Properties).
  - Then click **Regenerate all AQL** on Detection Rules.
  - Unmapped Sigma fields are used as-is and flagged in the notes.
- **Config** settings:
  - `AQL_TIME_WINDOW`: default `LAST 24 HOURS`.
  - `AQL_EVENTID_HINTS`: adds EventID filters such as 1/4688 for process_creation.
  - `AQL_LIKE_ESCAPE`: escapes `\`, `%` and `_` in ILIKE patterns, which QRadar requires.
- **What it handles:**
  - selections, lists and keywords;
  - `and` / `or` / `not` / parentheses, and `1 of` / `all of` / `them`;
  - the modifiers `contains`, `startswith`, `endswith`, `all`, `re`, `cidr`, `exists`, `cased`, `windash`, `base64`, `base64offset`, `wide`, `lt`/`gt` and `fieldref`;
  - `count() by … > N`, which becomes GROUP BY / HAVING;
  - `timeframe`.
- Anything it cannot express is listed in the notes. Always review a query before you schedule it.
- The converter is identical to the web app's, with the same field map defaults.

## Block tracking (received before / blocked)

- Every run checks each IOC against **Master** and **Blocked IOCs**. On the IOC Input sheet:
  - **Previously Seen** shows `Received 3x before - last Malicious 2026-12-01`, or `New - first time seen`.
  - **Block Status** shows `Blocked 2026-12-02 (CHG0012345)`, or `NOT blocked` for malicious IOCs.
  - The run summary tells you how many IOCs were received before, how many are already blocked, and how many are malicious but **not yet blocked**.
- **Copy Malicious (not blocked)** (IOC Input sheet) puts that list on the clipboard so you can paste it into your blocking request.
- When the blocking team confirms:
  1. Open **Block Register** and paste the IOCs in column A from row 9.
  2. Enter the **BMC Remedy ticket number** in B3. It is **required**, e.g. `INC000012345678` or `CRQ000000123456`. Then fill in who blocked them (B4) and a note (B5).
     - The macro removes spaces and converts the ticket to uppercase.
     - If it doesn't look like a Remedy ID (2–5 letters followed by 5–15 digits), the macro asks before using it.
  3. Click **Mark as Blocked**, or **Mark as Unblocked** for a rollback.
  - **Blocked IOCs** (`tblBlocked`) keeps the permanent register: status, first blocked, last updated, **BMC Remedy Ticket** (the latest), **All Remedy Tickets** (every ticket the IOC was ever blocked or unblocked under), blocked by, last verdict, times checked and a full **History** trail, e.g. `2026-12-03 11:20 Blocked (Remedy INC000012345678) by Network Security`.
  - Every Master record of that IOC gets its **Block Status / Blocked At / BMC Remedy Ticket** updated.
  - To find every IOC under a ticket, filter **All Remedy Tickets** on the Blocked IOCs sheet (Text Filters → Contains).
- **Upgrading an older copy of this workbook:** import the new `IOCEnrichment.bas` (see Notes). On the next open the macro renames *Ticket / Ref* and *Block Ticket* to *BMC Remedy Ticket* and adds the *All Remedy Tickets* column, back-filled from the existing tickets. Your data is kept.
- On the Dashboard, a **BLOCKED IOCs** tile and a "Malicious (latest) NOT yet blocked" count appear, and the Top-10 table has a **Block** column.

## Dashboard

- KPI tiles (unique IOCs, malicious, suspicious, clean, no hits, total lookups, runs, rules) and a summary of the last run.
- Charts: verdict mix, IOC types, Open Source vs Recorded Future.
- The last 10 runs and the top 10 highest-risk IOCs.
- Top malware families, threat actors and countries.

Everything is a live formula over Master, except the three "Top …" lists, which the macro rebuilds after each run. Click **Refresh Dashboard** to rebuild them by hand.

## Threat Actor Hunt

1. Open the **Threat Actor Hunt** sheet.
2. Type an actor name in **B3**, for example `APT29`. Add aliases separated by commas, such as `APT29, Cozy Bear, Nobelium`.
3. Pick the source in **B4**, then click **Hunt Threat Actor**.
   - **Open Source** searches AlienVault OTX pulses and the ThreatFox, MalwareBazaar and URLhaus tags. The three abuse.ch services need `ABUSECH_AUTH_KEY`, and they only match exact tag names, so aliases help.
   - **Recorded Future** matches the actor to its RF ID with Entity Match, then pulls the IOCs RF links to that actor through the Links API, each with a risk score. If it picks the wrong entity, put the correct RF ID in **B8**.
4. Results are de-duplicated and written to two sheets:
   - **Actor IOCs - Malicious**: RF risk ≥ 65, ThreatFox confidence ≥ 75, MalwareBazaar samples, online URLhaus URLs, and active IOCs from OTX pulses attributed to the actor.
   - **Actor IOCs - Suspicious**: RF risk 25–64, keyword-only OTX matches, offline URLs, and low-confidence ThreatFox entries. RF links below risk 25 are ignored.
5. **Copy Malicious to IOC Input** sends the malicious IOCs from the latest hunt to the IOC Input sheet for full enrichment.

## Sheets

| Sheet | Purpose |
|---|---|
| Dashboard | KPIs and charts |
| Block Register | Paste IOCs confirmed by the blocking team → Mark as Blocked / Unblocked |
| Blocked IOCs | Permanent block register with audit history (table `tblBlocked`) |
| IOC Input | Paste IOCs and run |
| Threat Actor Hunt | Actor name → IOCs |
| Actor IOCs - Malicious / Suspicious | Hunt output (tables `tblActorMal`, `tblActorSus`) |
| Master | Full history of every lookup (table `tblMaster`) |
| Detection Rules | Recorded Future Insikt YARA / Sigma rules (table `tblRules`), with a QRadar AQL query for each Sigma rule |
| Sigma to AQL | Convert any Sigma rule to IBM QRadar AQL |
| AQL Field Map | Sigma field → QRadar property, log-source filters, EventID hints (editable) |
| Run Log | One row per run (table `tblRuns`) |
| Config | API keys and options |

## Notes

- **VirusTotal free tier** allows 4 requests a minute. Set `VT_DELAY_SEC` to `15`.
- **Proxy:** set `PROXY` on the Config sheet if your network needs one. HTTPS uses the Windows certificate store.
- **API keys live inside the workbook.** Protect it and never share a copy with keys filled in.
- **If Excel ever reports a problem with the macros:** open the VBA editor (Alt+F11), import `IOCEnrichment.bas`, paste `ThisWorkbook_code.txt` into the ThisWorkbook module, and save.
- `build_tools/` holds the scripts that generate the workbook. You only need them to rebuild it from source.
