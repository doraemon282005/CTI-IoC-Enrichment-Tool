"""Build SOC_CTI_IOC_Enrichment.xlsm (XlsxWriter + VBA project compiled from IOCEnrichment.bas).

usage: python build_workbook.py <out.xlsm> <vbaProject.bin> [--sample]
--sample fills Master / Run Log / Rules with demo rows (verification copy only).
"""
import sys
from datetime import datetime, timedelta
import os
import xlsxwriter
sys.path.insert(0, os.environ.get("IOC_APP_DIR", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")))
import aql as _aql                      # web app's Sigma -> AQL converter: same defaults for the workbook
from xlsxwriter.utility import xl_col_to_name

out, vba_bin = sys.argv[1], sys.argv[2]
SAMPLE = "--sample" in sys.argv

NAVY, NAVY2, GRID = "#1F2A44", "#2B3A5C", "#D9DEE8"
VCOL = {"Malicious": "#C0392B", "Suspicious": "#E67E22", "Clean": "#27AE60", "No Hits": "#7F8C8D",
        "Not Routable": "#34495E", "Error": "#8E44AD"}
VERDICTS = list(VCOL)
FONT = "Arial"

MASTER_COLS = ["Scanned At", "Run ID", "Source", "IOC", "Type", "Verdict", "Score", "Latest", "Seen Before",
               "Block Status", "Blocked At", "BMC Remedy Ticket", "Country", "ASN / Org",
               "VirusTotal", "AbuseIPDB %", "GreyNoise", "OTX Pulses", "URLhaus", "ThreatFox", "MalwareBazaar",
               "Open Ports / CVEs", "Malware / Tags", "RF Criticality", "RF Risk Rules Triggered", "RF Top Risk Rules",
               "RF Related Malware", "RF Threat Actors", "RF First Seen", "RF Last Seen", "Detection Rules",
               "RF Evidence", "RF Intel Card", "Key Findings", "Errors", "Rank Key"]
MC = {n: i for i, n in enumerate(MASTER_COLS)}
ML = {n: xl_col_to_name(i) for n, i in MC.items()}          # column letters on Master
RULE_COLS = ["Scanned At", "Run ID", "IOC", "Rule Type", "Rule Set (Insikt Note)", "Rule Name", "File Name",
             "Matched On", "Updated", "RF Note Link", "Associated Entities", "Rule Content", "QRadar AQL", "AQL Notes"]
BLOCK_COLS = ["IOC", "Type", "Status", "First Blocked", "Last Updated", "BMC Remedy Ticket", "All Remedy Tickets",
              "Blocked By", "Note", "Last Verdict", "Times Checked", "History"]
RUN_COLS = ["Run ID", "Started", "Source", "IOCs", "Malicious", "Suspicious", "Clean", "No Hits", "Other",
            "Detection Rules", "Duration (s)"]

wb = xlsxwriter.Workbook(out)
wb.set_vba_name("ThisWorkbook")
wb.add_vba_project(vba_bin)
wb.set_properties({"title": "SOC CTI - IOC Enrichment Workbook", "subject": "IOC enrichment (Open Source / Recorded Future)",
                   "comments": "Paste IOCs on 'IOC Input' and click Enrich IOCs"})
wb.set_calc_mode("auto")
wb.formats[0].set_font_name(FONT)
wb.formats[0].set_font_size(10)


def F(**k):
    k.setdefault("font_name", FONT)
    k.setdefault("font_size", 10)
    return wb.add_format(k)


title = F(bold=True, font_size=20, font_color=NAVY)
subtitle = F(italic=True, font_color="#555555")
hdr = F(bold=True, font_color="white", bg_color=NAVY, border=1, border_color=GRID, text_wrap=True, valign="vcenter")
section = F(bold=True, font_size=12, font_color="white", bg_color=NAVY2, valign="vcenter")
cell = F(border=1, border_color=GRID, valign="top")
cellc = F(border=1, border_color=GRID, align="center")
pct = F(border=1, border_color=GRID, num_format="0%", align="center")
wrap = F(border=1, border_color=GRID, text_wrap=True, valign="top")
dtf = F(border=1, border_color=GRID, num_format="yyyy-mm-dd hh:mm", align="center")
inputf = F(bg_color="#FFF9C4", border=1, border_color="#E0C200")
note = F(italic=True, font_color="#666666", font_size=9)
bold = F(bold=True)
verdict_fmt = {v: F(bold=True, font_color="white", bg_color=c) for v, c in VCOL.items()}
dup_fmt = F(font_color="#666666", bg_color="#ECECEC")


def verdict_cf(ws, rng):
    for v in VERDICTS:
        ws.conditional_format(rng, {"type": "cell", "criteria": "==", "value": f'"{v}"', "format": verdict_fmt[v]})
    ws.conditional_format(rng, {"type": "cell", "criteria": "==", "value": '"Duplicate"', "format": dup_fmt})


# =====================================================================================================
# Sheets (order + VBA code names must match the compiled project: Sheet1..Sheet6)
# =====================================================================================================
dash = wb.add_worksheet("Dashboard");                  dash.set_vba_name("Sheet1")
inp = wb.add_worksheet("IOC Input");                   inp.set_vba_name("Sheet2")
binp = wb.add_worksheet("Block Register");             binp.set_vba_name("Sheet3")
blk = wb.add_worksheet("Blocked IOCs");                blk.set_vba_name("Sheet4")
hunt = wb.add_worksheet("Threat Actor Hunt");          hunt.set_vba_name("Sheet5")
hmal = wb.add_worksheet("Actor IOCs - Malicious");     hmal.set_vba_name("Sheet6")
hsus = wb.add_worksheet("Actor IOCs - Suspicious");    hsus.set_vba_name("Sheet7")
mst = wb.add_worksheet("Master");                      mst.set_vba_name("Sheet8")
rls = wb.add_worksheet("Detection Rules");             rls.set_vba_name("Sheet9")
pkw = wb.add_worksheet("Detection Pack");              pkw.set_vba_name("Sheet14")
sga = wb.add_worksheet("Sigma to AQL");                sga.set_vba_name("Sheet12")
amap = wb.add_worksheet("AQL Field Map");              amap.set_vba_name("Sheet13")
runs = wb.add_worksheet("Run Log");                    runs.set_vba_name("Sheet10")
cfg = wb.add_worksheet("Config");                      cfg.set_vba_name("Sheet11")
inp.activate()
for ws, col in ((dash, NAVY), (inp, "#F1C40F"), (binp, "#7F1D1D"), (blk, "#991B1B"), (hunt, "#D35400"), (hmal, "#C0392B"), (hsus, "#E67E22"),
                (mst, "#2E86C1"), (rls, "#8E44AD"), (pkw, "#4F46E5"), (sga, "#1F6FEB"), (amap, "#1F6FEB"), (runs, "#7F8C8D"), (cfg, "#555555")):
    ws.set_tab_color(col)
    ws.hide_gridlines(2)

# =====================================================================================================
# IOC Input
# =====================================================================================================
inp.set_column("A:A", 58)
inp.set_column("B:B", 10)
inp.set_column("C:C", 13)
inp.set_column("D:D", 8)
inp.set_column("E:E", 16)
inp.set_column("F:F", 34)
inp.set_column("G:G", 30)
inp.set_column("H:H", 70)
inp.set_column("I:I", 17)
for r in range(3):
    inp.set_row(r, 30)
inp.write("A1", "SOC CTI - IOC Enrichment", title)
inp.write("A2", "Enrichment source:", F(bold=True, align="right", valign="vcenter", font_size=11))
inp.merge_range("B2:D2", "Open Source", F(bold=True, font_size=12, bg_color="#FFF9C4", border=2, border_color="#E0C200",
                                         align="center", valign="vcenter"))
inp.data_validation("B2", {"validate": "list", "source": ["Open Source", "Recorded Future"],
                           "input_title": "Enrichment source",
                           "input_message": "Open Source = free OSINT platforms. Recorded Future = RF API only."})
inp.write("A3", "1) Paste IOCs in column A from row 6    2) Pick the source in B2    3) Click Enrich IOCs  (or Ctrl+Shift+E)",
          F(font_color="#333333", valign="vcenter"))
inp.write("A4", "Yellow cells are the ones you edit. Defanged IOCs (hxxp, [.]) are fine; duplicates are skipped. Every result is "
                "added to Master; 'Previously Seen' / 'Block Status' show whether the IOC was received before and confirmed blocked.", note)
inp.write_row("A5", ["IOC  (paste here)", "Type", "Verdict", "Score", "Source", "Previously Seen", "Block Status",
                     "Key Findings", "Scanned At"], hdr)
inp.set_row(4, 22)
for r in range(5, 1005):
    inp.write_blank(r, 0, None, inputf)
inp.write("A6", "8.8.8.8", inputf)
inp.write("A7", "hxxps://example[.]com/login", inputf)
inp.write_comment("A6", "Example IOCs - replace them with your own (one per row).")
inp.set_column("I:I", 17, F(num_format="yyyy-mm-dd hh:mm"))
verdict_cf(inp, "C6:C20000")
blocked_fmt = F(bold=True, font_color="white", bg_color="#7F1D1D")
inp.conditional_format("G6:G20000", {"type": "text", "criteria": "begins with", "value": "Blocked", "format": blocked_fmt})
inp.conditional_format("F6:F20000", {"type": "text", "criteria": "begins with", "value": "Received", "format": F(font_color="#3730A3", bold=True)})
inp.freeze_panes(5, 1)


# =====================================================================================================
# Threat Actor Hunt  +  Actor IOCs - Malicious / Suspicious
# =====================================================================================================
H = hunt
H.set_column("A:A", 34)
H.set_column("B:D", 16)
H.set_column("E:E", 3)
H.set_column("F:F", 20)
H.set_column("G:H", 13)
H.set_column("I:N", 12)
H.set_row(0, 34)
H.write("A1", "Threat Actor Hunt", title)
H.write("A2", "Find every IOC linked to a threat actor. Results are split into the 'Actor IOCs - Malicious' and "
              "'Actor IOCs - Suspicious' sheets. Yellow cells are the ones you edit.", note)
labels = [("Threat actor name(s):", "APT29", "Separate aliases with commas, e.g.  APT29, Cozy Bear, Nobelium"),
          ("Source:", "Open Source", "Open Source = OTX + ThreatFox + MalwareBazaar + URLhaus   |   Recorded Future = RF Links API"),
          ("Max IOCs per source:", 500, "Upper limit per platform / per actor name"),
          ("RF technical-link timeframe:", "-365d", "Recorded Future only, e.g. -90d, -365d, 2025-01-01 (max 5 years)"),
          ("Keep previous hunt results:", "FALSE", "FALSE = output sheets are cleared before each hunt"),
          ("RF actor entity ID (optional):", "", "Recorded Future only - skip name matching and use this RF ID")]
for k, (lbl, val, hint) in enumerate(labels):
    r = 2 + k
    H.set_row(r, 26)
    H.write(r, 0, lbl, F(bold=True, align="right", valign="vcenter"))
    big = k == 0
    H.merge_range(r, 1, r, 3, val, F(bg_color="#FFF9C4", border=2 if big else 1, border_color="#E0C200", valign="vcenter", align="left",
                                      bold=big or k == 1, font_size=12 if big else 10))
    H.write_comment(r, 1, hint, {"x_scale": 2.2})
H.data_validation("B4", {"validate": "list", "source": ["Open Source", "Recorded Future"]})
H.data_validation("B7", {"validate": "list", "source": ["TRUE", "FALSE"]})
H.write("F8", "Malicious = attributed / high-confidence (RF risk >= 65, ThreatFox conf >= 75, MalwareBazaar sample, "
              "online URLhaus URL, active IOC in an OTX pulse attributed to the actor).  Suspicious = everything weaker "
              "(RF risk 25-64, keyword-only OTX matches, offline URLs, low-confidence ThreatFox).", F(italic=True, font_size=8, font_color="#666666"))

H.merge_range("A10:N10", "  Last hunt", section)
for k, lbl in enumerate(["Hunt ID", "Threat actor", "Source", "Started", "Duration (s)", "Notes / RF match", "Warnings"]):
    r = 10 + k
    H.write(r, 0, lbl, F(bold=True, align="right"))
    fmt = F(border=1, border_color=GRID, num_format="yyyy-mm-dd hh:mm:ss" if lbl == "Started" else "General",
            text_wrap=lbl in ("Notes / RF match", "Warnings"), valign="top")
    H.merge_range(r, 1, r, 13, "", fmt)
H.set_row(15, 30)
H.set_row(16, 30)

H.merge_range("A19:C19", "  Unique IOCs from the last hunt", section)
H.write_row("A20", ["IOC type", "Malicious", "Suspicious"], hdr)
HM, HS = "'Actor IOCs - Malicious'!", "'Actor IOCs - Suspicious'!"
HT = ["IP", "IPV6", "DOMAIN", "URL", "MD5", "SHA1", "SHA256", "SHA512"]
for k, t in enumerate(HT):
    r = 20 + k
    H.write(r, 0, t, F(bold=True, border=1, border_color=GRID))
    H.write_formula(r, 1, f'=COUNTIFS({HM}$F:$F,$A{r + 1},{HM}$B:$B,$B$11)', F(border=1, border_color=GRID, align="center",
                                                                           font_color=VCOL["Malicious"], bold=True))
    H.write_formula(r, 2, f'=COUNTIFS({HS}$F:$F,$A{r + 1},{HS}$B:$B,$B$11)', F(border=1, border_color=GRID, align="center",
                                                                           font_color=VCOL["Suspicious"], bold=True))
H.write("A29", "Total", F(bold=True, border=1, border_color=GRID))
H.write_formula("B29", "=SUM(B21:B28)", F(bold=True, border=1, border_color=GRID, align="center"))
H.write_formula("C29", "=SUM(C21:C28)", F(bold=True, border=1, border_color=GRID, align="center"))

H.merge_range("F19:H19", "  Hits by platform (before de-dup)", section)
H.write_row("F20", ["Platform", "Malicious", "Suspicious"], hdr)
for k, pl in enumerate(["AlienVault OTX", "ThreatFox", "MalwareBazaar", "URLhaus", "Recorded Future"]):
    H.write(20 + k, 5, pl, F(bold=True, border=1, border_color=GRID))
    H.write_blank(20 + k, 6, None, cellc)
    H.write_blank(20 + k, 7, None, cellc)
ch = wb.add_chart({"type": "bar", "subtype": "stacked"})
ch.add_series({"name": "Malicious", "categories": "='Threat Actor Hunt'!$A$21:$A$28",
               "values": "='Threat Actor Hunt'!$B$21:$B$28", "fill": {"color": VCOL["Malicious"]}, "gap": 50})
ch.add_series({"name": "Suspicious", "categories": "='Threat Actor Hunt'!$A$21:$A$28",
               "values": "='Threat Actor Hunt'!$C$21:$C$28", "fill": {"color": VCOL["Suspicious"]}})
ch.set_title({"name": "Last hunt - IOCs by type", "overlay": False, "name_font": {"size": 11, "color": NAVY}})
ch.set_legend({"position": "bottom"})
ch.set_y_axis({"reverse": True})
ch.set_x_axis({"num_format": "0", "min": 0})
ch.set_chartarea({"border": {"none": True}})
ch.set_size({"width": 520, "height": 300})
H.insert_chart("J19", ch)
H.freeze_panes(9, 0)

HUNT_COLS = ["Hunted At", "Hunt ID", "Threat Actor", "Source", "IOC", "Type", "Verdict", "Score", "Malware Family",
             "First Seen", "Last Seen", "Found By", "Reference", "Context"]
for ws_, tname, style in ((hmal, "tblActorMal", "Table Style Light 10"), (hsus, "tblActorSus", "Table Style Light 14")):
    for i, w in enumerate((17, 17, 22, 15, 48, 9, 11, 7, 22, 11, 11, 26, 50, 60)):
        ws_.set_column(i, i, w, F(num_format="yyyy-mm-dd hh:mm") if i == 0 else None)
    ws_.add_table(0, 0, 1, len(HUNT_COLS) - 1, {"name": tname, "style": style,
                                               "columns": [{"header": h_, "header_format": hdr} for h_ in HUNT_COLS]})
    ws_.set_row(0, 30)
    ws_.freeze_panes(1, 5)
    verdict_cf(ws_, "G2:G200000")

# =====================================================================================================
# Block Register (input) + Blocked IOCs (tblBlocked)
# =====================================================================================================
B = binp
B.set_column("A:A", 50)
B.set_column("B:B", 34)
B.set_column("C:C", 40)
B.set_column("D:D", 14)
B.set_column("E:E", 3)
B.set_column("F:K", 13)
B.set_row(0, 34)
B.write("A1", "Block Register - confirm blocked IOCs", title)
B.write("A2", "When the blocking team confirms, paste those IOCs in column A (from row 9), enter the BMC Remedy ticket (required), then click "
              "Mark as Blocked. The status is stored in 'Blocked IOCs' and on every Master record of that IOC, and is shown "
              "whenever the IOC is checked again.", note)
for k, (lbl, hint) in enumerate([("BMC Remedy Ticket # (required):", "Required - the BMC Remedy ticket the IOCs were blocked / unblocked under, "
                                                                        "e.g. INC000012345678 or CRQ000000123456. Stored with every IOC."),
                                 ("Blocked by / team:", "e.g. Network Security"),
                                 ("Note:", "optional - firewall / proxy / EDR, scope...")]):
    r = 2 + k
    B.set_row(r, 26)
    req = k == 0
    B.write(r, 0, lbl, F(bold=True, align="right", valign="vcenter", font_color="#7F1D1D" if req else "#000000"))
    B.merge_range(r, 1, r, 3, "", F(bg_color="#FFF9C4", border=2 if req else 1, border_color="#B91C1C" if req else "#E0C200",
                                    valign="vcenter", bold=req, font_name="Consolas" if req else FONT, font_size=11 if req else 10))
    B.write_comment(r, 1, hint, {"x_scale": 2} if req else {})
B.write("A7", "Buttons: Mark as Blocked / Mark as Unblocked (top right). Results appear in columns B-C next to each IOC.", note)
B.write_row("A8", ["IOC confirmed by blocking team  (paste here)", "Result", "Checked Before / Last Verdict"], hdr)
B.set_row(7, 22)
for r in range(8, 1008):
    B.write_blank(r, 0, None, inputf)
B.freeze_panes(8, 1)
B.conditional_format("B9:B5000", {"type": "text", "criteria": "begins with", "value": "Blocked", "format": blocked_fmt})

for i, w in enumerate((42, 9, 11, 17, 17, 19, 32, 20, 30, 12, 9, 70)):
    blk.set_column(i, i, w, F(num_format="yyyy-mm-dd hh:mm") if i in (3, 4) else None)
sample_blocked = []
if SAMPLE:
    sample_blocked = [["185.220.101.4", "IP", "Blocked", datetime(2026, 12, 1, 12, 0), datetime(2026, 12, 1, 12, 0),
                       "INC000012345678", "CRQ000000123456; INC000012345678", "Network Security", "Perimeter firewall", "Malicious", 2,
                       "2026-11-20 09:00 Blocked (Remedy CRQ000000123456) | 2026-12-01 12:00 Blocked (Remedy INC000012345678)"]]
blk.add_table(0, 0, max(1, len(sample_blocked)), len(BLOCK_COLS) - 1,
              {"name": "tblBlocked", "style": "Table Style Light 10",
               "columns": [{"header": h, "header_format": hdr} for h in BLOCK_COLS],
               **({"data": sample_blocked} if sample_blocked else {})})
blk.set_row(0, 30)
blk.freeze_panes(1, 1)
blk.conditional_format("C2:C100000", {"type": "cell", "criteria": "==", "value": '"Blocked"', "format": blocked_fmt})

# =====================================================================================================
# Master (tblMaster)
# =====================================================================================================
widths = {"Scanned At": 17, "Run ID": 16, "Source": 15, "IOC": 42, "Type": 9, "Verdict": 12, "Score": 7, "Latest": 7,
          "Country": 14, "ASN / Org": 26, "Open Ports / CVEs": 24, "Malware / Tags": 26, "RF Top Risk Rules": 34,
          "RF Related Malware": 26, "RF Threat Actors": 22, "Detection Rules": 16, "RF Evidence": 50,
          "RF Intel Card": 30, "Key Findings": 60, "Errors": 28, "Rank Key": 9}
for name, i in MC.items():
    w = widths.get(name, 13)
    if name == "Scanned At":
        mst.set_column(i, i, w, F(num_format="yyyy-mm-dd hh:mm:ss"))
    elif name == "Rank Key":
        mst.set_column(i, i, w, None, {"hidden": True})
    else:
        mst.set_column(i, i, w)

sample_master, sample_runs, sample_rules = [], [], []
if SAMPLE:
    t = datetime(2026, 12, 1, 9, 30)
    demo = [
        ("Open Source", "185.220.101.4", "IP", "Malicious", 100, "DE (Germany)", "AS208294 Tor exit", "", "Tor, malware", ""),
        ("Open Source", "8.8.8.8", "IP", "Clean", 0, "US (United States)", "AS15169 Google LLC", "", "", ""),
        ("Open Source", "evil-login[.]example", "DOMAIN", "Suspicious", 40, "", "", "", "phishing", ""),
        ("Recorded Future", "5b8467a9a89d83d721d28fb45fbe0ce53a9ee284b7aad93bff178ed6ea26247a", "SHA256", "Malicious", 89,
         "", "", "FatDuke, MiniDuke", "", "APT29"),
        ("Recorded Future", "45.95.147.236", "IP", "Malicious", 75, "NL", "AS49870 Alsycon", "Cobalt Strike", "", "FIN7"),
        ("Recorded Future", "example.org", "DOMAIN", "No Hits", 0, "", "", "", "", ""),
        ("Open Source", "10.1.2.3", "IP", "Not Routable", 0, "", "", "", "", ""),
        ("Recorded Future", "185.220.101.4", "IP", "Malicious", 92, "DE", "AS208294", "Cobalt Strike", "", "FIN7"),
    ]
    for k, (src, ioc, typ, ver, sc, cty, asn, mal, tags, act) in enumerate(demo):
        row = [""] * len(MASTER_COLS)
        run = "20261201-093000" if k < 4 else "20261201-101500"
        row[MC["Scanned At"]] = t + timedelta(minutes=k)
        row[MC["Run ID"]] = run
        row[MC["Source"]] = src
        row[MC["IOC"]] = ioc
        row[MC["Type"]] = typ
        row[MC["Verdict"]] = ver
        row[MC["Score"]] = sc
        row[MC["Latest"]] = "" if (ioc == "185.220.101.4" and k == 0) else "Yes"
        row[MC["Country"]] = cty
        row[MC["ASN / Org"]] = asn
        row[MC["RF Related Malware"]] = mal
        row[MC["Malware / Tags"]] = tags
        row[MC["RF Threat Actors"]] = act
        row[MC["Key Findings"]] = f"demo finding for {ioc}"
        if ioc.startswith("5b84"):
            row[MC["Detection Rules"]] = "1 YARA, 1 Sigma/other"
        if ioc == "185.220.101.4":
            row[MC["Block Status"]] = "Blocked"
            row[MC["BMC Remedy Ticket"]] = "INC000012345678"
        if ioc == "185.220.101.4" and k > 0:
            row[MC["Seen Before"]] = "Received 1x before - last Malicious 2026-12-01 | Blocked 2026-12-01 (Remedy INC000012345678)"
        sample_master.append(row)
    sample_runs = [["20261201-093000", t, "Open Source", 3, 1, 1, 1, 0, 0, 0, 12.4],
                   ["20261201-101500", t + timedelta(minutes=45), "Recorded Future", 5, 3, 0, 0, 1, 1, 2, 20.1]]
    sample_rules = [[t, "20261201-101500", demo[3][1], "YARA", "Tracking APT29 Malware Families", "APT_FatDuke",
                     "APT_RU_APT29_FatDuke.yar", "IOC (direct)", "2021-07-20", "https://app.recordedfuture.com/portal/analyst-note/doc:jNHLEU",
                     "FatDuke", "rule APT_FatDuke { condition: true }"],
                    [t, "20261201-101500", demo[3][1], "SIGMA", "FatDuke Sigma", "", "fatduke_exec.yml",
                     "Related malware: FatDuke", "2023-02-01", "https://app.recordedfuture.com/portal/analyst-note/doc:SIG1",
                     "", "title: FatDuke loader execution\nlogsource:\n  category: process_creation\n  product: windows\n"
                         "detection:\n  selection:\n    Image|endswith: '\\\\rundll32.exe'\n    CommandLine|contains|all:\n"
                         "      - 'javascript:'\n      - 'RunHTMLApplication'\n  condition: selection\nlevel: high\n"]]

n_master = max(1, len(sample_master))
cols = []
for name in MASTER_COLS:
    c = {"header": name, "header_format": hdr}
    cols.append(c)
mst.add_table(0, 0, n_master, len(MASTER_COLS) - 1,
              dict({"name": "tblMaster", "columns": cols, "style": "Table Style Light 9", "autofilter": True},
                   **({"data": [r[:-1] + [None] for r in sample_master]} if sample_master else {})))
if sample_master:   # XlsxWriter writes table data as values; re-write datetimes with a format
    for r, row in enumerate(sample_master, start=1):
        mst.write_datetime(r, 0, row[0], F(num_format="yyyy-mm-dd hh:mm:ss"))
# Rank Key helper (hidden): plain A1 formulas per row - the macro writes the same formula for new rows
for r in range(1, n_master + 1):
    mst.write_formula(r, MC["Rank Key"], f'=IF(${ML["Latest"]}{r + 1}="Yes",N(${ML["Score"]}{r + 1})+ROW()/10000000,"")')
mst.set_row(0, 30)
verdict_cf(mst, f"{ML['Verdict']}2:{ML['Verdict']}200000")
mst.conditional_format(f"{ML['Block Status']}2:{ML['Block Status']}200000",
                       {"type": "cell", "criteria": "==", "value": '"Blocked"', "format": blocked_fmt})
mst.set_column(MC["Seen Before"], MC["Seen Before"], 40)
mst.set_column(MC["Blocked At"], MC["Blocked At"], 16, F(num_format="yyyy-mm-dd hh:mm"))
mst.set_column(MC["BMC Remedy Ticket"], MC["BMC Remedy Ticket"], 19)
mst.freeze_panes(1, 4)

# =====================================================================================================
# Detection Rules (tblRules) / Run Log (tblRuns)
# =====================================================================================================
for i, w in enumerate((17, 16, 42, 9, 36, 26, 28, 30, 11, 40, 28, 90, 95, 50)):
    rls.set_column(i, i, w, F(font_name="Consolas", font_size=9, text_wrap=True, valign="top") if i in (11, 12) else
                   (F(num_format="yyyy-mm-dd hh:mm") if i == 0 else None))
for r_ in sample_rules:                  # demo: Sigma rows get their AQL exactly like the macro would
    if r_[3] == "SIGMA":
        try:
            _c = _aql.convert(r_[11])
            r_ += [_c["aql_pretty"], " | ".join(_c["warnings"])]
        except Exception as _e:  # noqa: BLE001
            r_ += ["", f"Could not convert to AQL: {_e}"]
    else:
        r_ += ["", ""]
rls.write("A1", "Detection Rules - Recorded Future Insikt YARA / Sigma  (Sigma rules include a ready-to-paste IBM QRadar AQL query)",
          F(bold=True, font_size=13, font_color=NAVY))
rls.set_row(0, 30)
rls.set_row(1, 6)
rls.add_table(2, 0, 2 + max(1, len(sample_rules)), len(RULE_COLS) - 1,
              {"name": "tblRules", "columns": [{"header": h, "header_format": hdr} for h in RULE_COLS],
               "style": "Table Style Light 12", **({"data": sample_rules} if sample_rules else {})})
rls.set_row(2, 30)
rls.freeze_panes(3, 3)

# =====================================================================================================
# Detection Pack  (every YARA / Sigma rule once + consolidated QRadar AQL)
# =====================================================================================================
K = pkw
for col_, w_ in (("A:A", 18), ("B:B", 44), ("C:C", 8), ("D:D", 50), ("E:E", 100), ("F:F", 3), ("G:G", 8), ("H:H", 34),
                 ("I:I", 30), ("J:J", 11), ("K:K", 9), ("L:L", 9), ("M:M", 50), ("N:N", 40), ("O:O", 80)):
    K.set_column(col_, w_)
K.set_row(0, 32)
K.write("A1", "Detection Pack - every YARA / Sigma rule once + consolidated QRadar AQL", title)
K.write("A2", "Recorded Future links the same rule sets to every IOC of a malware family, so 'Detection Rules' repeats them. "
              "Build the pack to keep each rule ONCE (with its linked IOCs) and merge Sigma rules into the fewest QRadar "
              "queries; Export writes one .yar, one .yml, one .aql and index.csv to the 'rules' folder.", note)
K.write("A4", "Rules:", F(bold=True, align="right"))
K.write("B4", "All linked rules (IOC + related malware)", inputf)
K.data_validation("B4", {"validate": "list", "source": ["All linked rules (IOC + related malware)",
                                                        "Only rules linked directly to the IOCs"]})
K.write("A5", "Runs:", F(bold=True, align="right"))
K.write("B5", "All runs", inputf)
K.data_validation("B5", {"validate": "list", "source": ["All runs", "Last run only"]})
for k_, lbl_ in enumerate(["Rule copies in", "IOCs", "Unique YARA", "Unique Sigma", "QRadar queries", "Notes"]):
    K.write(7 + k_, 0, lbl_, F(bold=True, align="right"))
    K.write_blank(7 + k_, 1, None, F(bold=k_ < 5, font_size=12 if k_ < 5 else 9, text_wrap=k_ == 5,
                                      font_color=["#555555", "#2E86C1", "#4F46E5", "#0E7490", "#1F6FEB", "#92400E"][k_]))
K.add_table(14, 0, 15, 4, {"name": "tblPackAql", "style": "Table Style Light 9",
                           "columns": [{"header": h_, "header_format": hdr} for h_ in
                                       ("Query #", "Log source group", "Rules", "Rules covered", "QRadar AQL")]})
K.add_table(14, 6, 15, 14, {"name": "tblPack", "style": "Table Style Light 10",
                            "columns": [{"header": h_, "header_format": hdr} for h_ in
                                        ("Type", "Rule", "Rule Set (Insikt)", "Updated", "QRadar Query #", "Linked IOCs",
                                         "Linked IOC list", "Notes", "Rule Source")]})
K.set_column("E:E", 100, F(font_name="Consolas", font_size=9, text_wrap=True, valign="top"))
K.set_column("O:O", 80, F(font_name="Consolas", font_size=9, text_wrap=True, valign="top"))
K.set_row(14, 28)
K.freeze_panes(15, 0)

# =====================================================================================================
# Sigma to AQL  (converter sheet)  +  AQL Field Map
# =====================================================================================================
S = sga
S.set_column("A:A", 22)
S.set_column("B:J", 16)
S.set_row(0, 32)
S.set_row(2, 28)
S.write("A1", "Sigma -> IBM QRadar AQL", title)
S.write("A2", "Paste a Sigma rule into B5 (or use Convert from Clipboard / Convert Sigma File), then copy the AQL into "
              "QRadar > Log Activity > Advanced Search. Field names come from the 'AQL Field Map' sheet.", note)
S.write("A4", "Sigma rule (YAML):", F(bold=True, align="right"))
S.merge_range("B5:J30", "", F(bg_color="#FFF9C4", border=1, border_color="#E0C200", text_wrap=True, valign="top",
                              font_name="Consolas", font_size=9))
S.write("A32", "Time window:", F(bold=True, align="right"))
S.write("B32", "From rule / default", inputf)
S.data_validation("B32", {"validate": "list", "source": ["From rule / default", "LAST 15 MINUTES", "LAST 1 HOURS",
                                                         "LAST 24 HOURS", "LAST 7 DAYS", "LAST 30 DAYS"]})
S.write("A34", "QRadar AQL:", F(bold=True, align="right", font_color="#1F6FEB"))
S.merge_range("B35:J55", "", F(border=2, border_color="#1F6FEB", text_wrap=True, valign="top", font_name="Consolas",
                                font_size=9, bg_color="#F3F7FF"))
S.write("A57", "Notes:", F(bold=True, align="right"))
S.merge_range("B58:J64", "", F(border=1, border_color=GRID, text_wrap=True, valign="top", font_color="#92400E"))
S.write("A66", "Supported: and / or / not / ( ), 1|any|all of x*, them, count() by ... > N, modifiers contains startswith "
               "endswith all re cidr exists cased windash base64 base64offset wide lt/lte/gt/gte fieldref.", note)

A_ = amap
for col_, w_ in (("A:A", 30), ("B:B", 34), ("C:C", 3), ("D:D", 26), ("E:E", 58), ("F:F", 3), ("G:G", 26), ("H:H", 16)):
    A_.set_column(col_, w_)
A_.write("A1", "AQL Field Map - Sigma -> IBM QRadar", title)
A_.write("A2", "Rename the QRadar property names to match the custom event properties in YOUR QRadar (Admin > Custom "
               "Event Properties). Lower-case names are native Ariel columns. Then click 'Regenerate all AQL' on Detection Rules.", note)
_fields = [[k, v] for k, v in _aql.DEFAULT_MAP["fields"].items()]
A_.add_table(3, 0, 3 + len(_fields), 1, {"name": "tblAqlFields", "style": "Table Style Light 9", "data": _fields,
                                          "columns": [{"header": "Sigma Field", "header_format": hdr},
                                                      {"header": "QRadar Property", "header_format": hdr}]})
_ls = [[k, v] for k, v in _aql.DEFAULT_MAP["logsources"].items()]
A_.add_table(3, 3, 3 + len(_ls), 4, {"name": "tblAqlLogsources", "style": "Table Style Light 9", "data": _ls,
                                      "columns": [{"header": "Sigma Logsource", "header_format": hdr},
                                                  {"header": "AQL Filter (blank = none)", "header_format": hdr}]})
_ev = [[k, ", ".join(str(i) for i in v)] for k, v in _aql.DEFAULT_MAP["eventid_hints"].items()]
A_.add_table(3, 6, 3 + len(_ev), 7, {"name": "tblAqlEventIds", "style": "Table Style Light 9", "data": _ev,
                                      "columns": [{"header": "Sigma Category (Windows)", "header_format": hdr},
                                                  {"header": "EventIDs", "header_format": hdr}]})
A_.set_row(3, 28)
A_.freeze_panes(4, 0)

for i, w in enumerate((17, 17, 16, 8, 10, 11, 8, 9, 8, 15, 12)):
    runs.set_column(i, i, w, F(num_format="yyyy-mm-dd hh:mm:ss") if i == 1 else None)
runs.add_table(0, 0, max(1, len(sample_runs)), len(RUN_COLS) - 1,
               {"name": "tblRuns", "columns": [{"header": h, "header_format": hdr} for h in RUN_COLS],
                "style": "Table Style Light 15", **({"data": sample_runs} if sample_runs else {})})
runs.set_row(0, 30)
runs.freeze_panes(1, 0)

# =====================================================================================================
# Config
# =====================================================================================================
cfg.set_column("A:A", 26)
cfg.set_column("B:B", 52)
cfg.set_column("C:C", 62)
cfg.write("A1", "Configuration - API keys & options", title)
cfg.write("A2", "Edit the yellow cells only. Keys are stored inside this workbook - protect or encrypt it "
                "(File > Info > Protect Workbook) and never share a copy with keys filled in.", note)
cfg.write_row("A3", ["Setting", "Value", "Notes"], hdr)
settings = [
    ("VT_API_KEY", "", "Open Source - VirusTotal v3 (https://www.virustotal.com/gui/my-apikey)"),
    ("VT_DELAY_SEC", 0, "Seconds between VirusTotal calls (free tier = 4/min -> use 15)"),
    ("ABUSEIPDB_API_KEY", "", "Open Source - AbuseIPDB v2 (IP addresses)"),
    ("OTX_API_KEY", "", "Open Source - AlienVault OTX (optional, higher limits)"),
    ("GREYNOISE_API_KEY", "", "Open Source - GreyNoise Community (optional)"),
    ("ABUSECH_AUTH_KEY", "", "Open Source - URLhaus / ThreatFox / MalwareBazaar (https://auth.abuse.ch/)"),
    ("RF_API_KEY", "", "Recorded Future Connect API token (required for Recorded Future mode)"),
    ("RF_API_BASE", "https://api.recordedfuture.com", "Recorded Future API base URL"),
    ("RF_RULE_TYPES", "yara,sigma", "Detection rule types to fetch: yara, sigma, snort"),
    ("RF_RULES_RELATED", "TRUE", "Also fetch rules for malware RF relates to the IOC"),
    ("RF_RULES_MAX_MALWARE", 3, "How many related malware families to search for rules"),
    ("HUNT_OTX_MAX_PULSES", 15, "Threat Actor Hunt: how many OTX pulses to read per actor name"),
    ("HTTP_TIMEOUT_SEC", 20, "Per-request timeout (seconds)"),
    ("PROXY", "", "Optional proxy, e.g. proxy.company.com:8080 (leave blank to go direct)"),
    ("IGNORE_SSL_ERRORS", "FALSE", "TRUE only if corporate TLS inspection breaks HTTPS (last resort)"),
    ("AQL_TIME_WINDOW", "LAST 24 HOURS", "Sigma -> QRadar AQL: default search window (LAST n MINUTES / HOURS / DAYS)"),
    ("AQL_EVENTID_HINTS", "TRUE", "Sigma -> QRadar AQL: add Windows/Sysmon EventID filters per Sigma category"),
    ("AQL_LIKE_ESCAPE", "TRUE", "Sigma -> QRadar AQL: escape backslash, % and _ in ILIKE patterns (QRadar LIKE escape character)"),
]
for r, (k, v, n) in enumerate(settings, start=3):
    cfg.write(r, 0, k, F(bold=True, border=1, border_color=GRID))
    cfg.write(r, 1, v, inputf)
    cfg.write(r, 2, n, F(border=1, border_color=GRID, font_color="#555555"))
    if v in ("TRUE", "FALSE"):
        cfg.data_validation(r, 1, r, 1, {"validate": "list", "source": ["TRUE", "FALSE"]})
cfg.write(len(settings) + 4, 0, "Open Source mode", bold)
cfg.write(len(settings) + 4, 1, "VirusTotal, AbuseIPDB, GreyNoise, Shodan InternetDB, ipwho.is, OTX, URLhaus, ThreatFox, MalwareBazaar", note)
cfg.write(len(settings) + 5, 0, "Recorded Future mode", bold)
cfg.write(len(settings) + 5, 1, "RF Connect API v2 (risk, rules, evidence, related malware / actors) + Insikt YARA / Sigma rules", note)

# =====================================================================================================
# Dashboard
# =====================================================================================================
D = dash
D.set_column("A:A", 2)
D.set_column("B:Q", 12.5)
D.set_column("S:AC", 12, None, {"hidden": True})       # helper cells (top-10 keys, macro-filled top lists)
D.set_row(0, 36)
D.merge_range("B1:Q1", "SOC CTI - IOC Threat Intelligence Dashboard", F(bold=True, font_size=22, font_color=NAVY, valign="vcenter"))
M = "Master!"
# helper cells
D.write("AB1", "", F(num_format="yyyy-mm-dd hh:mm"))                        # dashRefreshed (macro)
D.write_formula("AB2", "=MAX(0,COUNTA('Run Log'!$A:$A)-1)")                # dashRuns
wb.define_name("dashRefreshed", "=Dashboard!$AB$1")
wb.define_name("dashRuns", "=Dashboard!$AB$2")
D.merge_range("B2:Q2", "", subtitle)
D.write_formula("B2", '="Last enrichment: "&IF(COUNT(Master!$A:$A)=0,"none yet",TEXT(MAX(Master!$A:$A),"yyyy-mm-dd hh:mm"))'
                      '&"     |     Dashboard top lists refreshed: "&IF(dashRefreshed="","not yet",TEXT(dashRefreshed,"yyyy-mm-dd hh:mm"))'
                      '&"     |     Unique IOCs = latest result per IOC across all runs"', subtitle)

# ---- KPI tiles (row 4-6), 8 tiles x 2 columns
tiles = [
    ("UNIQUE IOCs", f'=COUNTIF({M}$H:$H,"Yes")', NAVY, "tracked in Master"),
    ("MALICIOUS", f'=COUNTIFS({M}$H:$H,"Yes",{M}$F:$F,"Malicious")', VCOL["Malicious"], "pct"),
    ("SUSPICIOUS", f'=COUNTIFS({M}$H:$H,"Yes",{M}$F:$F,"Suspicious")', VCOL["Suspicious"], "pct"),
    ("CLEAN", f'=COUNTIFS({M}$H:$H,"Yes",{M}$F:$F,"Clean")', VCOL["Clean"], "pct"),
    ("NO HITS", f'=COUNTIFS({M}$H:$H,"Yes",{M}$F:$F,"No Hits")', VCOL["No Hits"], "pct"),
    ("TOTAL LOOKUPS", f'=MAX(0,COUNTA({M}$D:$D)-1)', "#2E86C1", "all runs, incl. re-scans"),
    ("BLOCKED IOCs", "=COUNTIF('Blocked IOCs'!$C:$C,\"Blocked\")", "#7F1D1D", "confirmed by blocking team"),
    ("DETECTION RULES", "=MAX(0,COUNTA('Detection Rules'!$C:$C)-1)", "#8E44AD", "RF YARA / Sigma"),
]
D.set_row(3, 20)
D.set_row(4, 40)
D.set_row(5, 18)
for k, (lbl, fml, color, sub) in enumerate(tiles):
    c0 = 1 + 2 * k
    D.merge_range(3, c0, 3, c0 + 1, lbl, F(bold=True, font_color="white", bg_color=color, align="center", valign="vcenter", font_size=9))
    D.merge_range(4, c0, 4, c0 + 1, "", F(bold=True, font_size=24, font_color=color, align="center", valign="vcenter",
                                          bg_color="#F7F9FC", left=1, right=1, left_color=GRID, right_color=GRID))
    D.write_formula(4, c0, fml, F(bold=True, font_size=24, font_color=color, align="center", valign="vcenter",
                                  bg_color="#F7F9FC", num_format="#,##0"))
    val = xl_col_to_name(c0) + "5"
    subf = (f'=IF($B$5=0,"",TEXT({val}/$B$5,"0%")&" of unique IOCs")' if sub == "pct" else f'="{sub}"')
    D.merge_range(5, c0, 5, c0 + 1, "", F(italic=True, font_size=8, font_color="#666666", align="center", bg_color="#F7F9FC",
                                          bottom=1, left=1, right=1, bottom_color=GRID, left_color=GRID, right_color=GRID))
    D.write_formula(5, c0, subf, F(italic=True, font_size=8, font_color="#666666", align="center", bg_color="#F7F9FC"))

# ---- last run strip (rows 8-9)
D.merge_range("B8:Q8", "", F(bold=True, font_color=NAVY, bg_color="#EAF2FB", valign="vcenter"))
RL = "'Run Log'!"
D.write_formula("B8", f'=IF(dashRuns=0,"No enrichment runs yet - paste IOCs on the IOC Input sheet and click Enrich IOCs.",'
                      f'"Last run "&INDEX({RL}$A:$A,dashRuns+1)&"   |   "&INDEX({RL}$C:$C,dashRuns+1)&"   |   "&TEXT(INDEX({RL}$B:$B,dashRuns+1),"yyyy-mm-dd hh:mm")'
                      f'&"   |   "&INDEX({RL}$D:$D,dashRuns+1)&" IOCs:  "&INDEX({RL}$E:$E,dashRuns+1)&" malicious, "&INDEX({RL}$F:$F,dashRuns+1)'
                      f'&" suspicious, "&INDEX({RL}$G:$G,dashRuns+1)&" clean   |   "&INDEX({RL}$J:$J,dashRuns+1)&" detection rules")',
                F(bold=True, font_color=NAVY, bg_color="#EAF2FB", valign="vcenter"))
D.set_row(7, 24)
D.merge_range("B9:Q9", "", F(font_color="#333333", bg_color="#F7F9FC"))
D.write_formula("B9", f'="Lookups by source:   Open Source "&COUNTIF({M}$C:$C,"Open Source")&"     |     Recorded Future "&COUNTIF({M}$C:$C,"Recorded Future")'
                      f'&"     |     Malicious (latest) NOT yet blocked: "&COUNTIFS({M}$H:$H,"Yes",{M}$F:$F,"Malicious",{M}${ML["Block Status"]}:${ML["Block Status"]},"<>Blocked")'
                      f'&"     |     Not Routable / Error (unique): "&(COUNTIFS({M}$H:$H,"Yes",{M}$F:$F,"Not Routable")+COUNTIFS({M}$H:$H,"Yes",{M}$F:$F,"Error"))',
                F(font_color="#333333", bg_color="#F7F9FC"))


def sec(rng, text):
    D.merge_range(rng, text, section)


# ---- verdict distribution (rows 11-26)
D.set_row(10, 22)
sec("B11:I11", "  Current verdicts  (latest result per IOC)")
D.write_row("B12", ["Verdict", "IOCs", "%"], hdr)
for k, v in enumerate(VERDICTS):
    r = 12 + k
    D.write(r, 1, v, F(bold=True, font_color="white", bg_color=VCOL[v], border=1, border_color=GRID))
    D.write_formula(r, 2, f'=COUNTIFS({M}$F:$F,$B{r + 1},{M}$H:$H,"Yes")', cellc)
    D.write_formula(r, 3, f'=IF(SUM($C$13:$C$18)=0,0,C{r + 1}/SUM($C$13:$C$18))', pct)
D.write("B19", "Total", F(bold=True, border=1, border_color=GRID))
D.write_formula("C19", "=SUM(C13:C18)", F(bold=True, border=1, border_color=GRID, align="center"))
ch = wb.add_chart({"type": "doughnut"})
ch.add_series({"name": "Verdicts", "categories": "=Dashboard!$B$13:$B$18", "values": "=Dashboard!$C$13:$C$18",
               "points": [{"fill": {"color": VCOL[v]}, "border": {"color": "white"}} for v in VERDICTS],
               "data_labels": {"value": True, "font": {"color": "white", "bold": True}}})
ch.set_hole_size(55)
ch.set_title({"name": "Verdict mix", "overlay": False, "name_font": {"size": 11, "color": NAVY}})
ch.set_legend({"position": "right", "font": {"size": 9}})
ch.set_chartarea({"border": {"none": True}})
ch.set_size({"width": 440, "height": 300})
D.insert_chart("E12", ch, {"x_offset": 8, "y_offset": 0})

# ---- IOC types (unique)
sec("J11:Q11", "  Unique IOCs by type")
TYPES = ["IP", "IPV6", "DOMAIN", "URL", "MD5", "SHA1", "SHA256", "SHA512"]
D.write_row("J12", ["Type", "IOCs"], hdr)
for k, t in enumerate(TYPES):
    r = 12 + k
    D.write(r, 9, t, F(bold=True, border=1, border_color=GRID))
    D.write_formula(r, 10, f'=COUNTIFS({M}$E:$E,$J{r + 1},{M}$H:$H,"Yes")', cellc)
ch = wb.add_chart({"type": "bar"})
ch.add_series({"name": "Unique IOCs", "categories": "=Dashboard!$J$13:$J$20", "values": "=Dashboard!$K$13:$K$20",
               "fill": {"color": "#2E86C1"}, "gap": 60, "data_labels": {"value": True}})
ch.set_title({"name": "IOC types", "overlay": False, "name_font": {"size": 11, "color": NAVY}})
ch.set_legend({"none": True})
ch.set_x_axis({"major_gridlines": {"visible": True, "line": {"color": "#EEEEEE"}}, "num_format": "0", "min": 0})
ch.set_y_axis({"reverse": True})
ch.set_chartarea({"border": {"none": True}})
ch.set_size({"width": 560, "height": 300})
D.insert_chart("L12", ch, {"x_offset": 8})

# ---- verdict by source (rows 28-43)
sec("B28:I28", "  Verdicts by enrichment source  (all lookups)")
D.write_row("B29", ["Verdict", "Open Source", "Recorded Future"], hdr)
for k, v in enumerate(VERDICTS):
    r = 29 + k
    D.write(r, 1, v, F(bold=True, font_color="white", bg_color=VCOL[v], border=1, border_color=GRID))
    D.write_formula(r, 2, f'=COUNTIFS({M}$C:$C,C$29,{M}$F:$F,$B{r + 1})', cellc)
    D.write_formula(r, 3, f'=COUNTIFS({M}$C:$C,D$29,{M}$F:$F,$B{r + 1})', cellc)
ch = wb.add_chart({"type": "column"})
ch.add_series({"name": "=Dashboard!$C$29", "categories": "=Dashboard!$B$30:$B$35", "values": "=Dashboard!$C$30:$C$35",
               "fill": {"color": "#27AE60"}})
ch.add_series({"name": "=Dashboard!$D$29", "categories": "=Dashboard!$B$30:$B$35", "values": "=Dashboard!$D$30:$D$35",
               "fill": {"color": "#1D4ED8"}})
ch.set_title({"name": "Open Source vs Recorded Future", "overlay": False, "name_font": {"size": 11, "color": NAVY}})
ch.set_legend({"position": "bottom"})
ch.set_y_axis({"major_gridlines": {"visible": True, "line": {"color": "#EEEEEE"}}, "num_format": "0", "min": 0})
ch.set_chartarea({"border": {"none": True}})
ch.set_size({"width": 440, "height": 300})
D.insert_chart("E29", ch, {"x_offset": 8})

# ---- last 10 runs
sec("J28:Q28", "  Last 10 enrichment runs")
D.write_row("J29", ["Run ID", "Source", "Started", "IOCs", "Malicious", "Suspicious", "Clean", "Rules"], hdr)
run_src = [("A", None), ("C", None), ("B", "dt"), ("D", None), ("E", None), ("F", None), ("G", None), ("J", None)]
for k in range(10):
    r = 29 + k
    for j, (col, kind) in enumerate(run_src):
        f = f'=IF(dashRuns-{k}<1,"",INDEX({RL}${col}:${col},dashRuns-{k}+1))'
        D.write_formula(r, 9 + j, f, F(border=1, border_color=GRID, font_size=9, num_format="mm-dd hh:mm", align="center")
                        if kind == "dt" else F(border=1, border_color=GRID, font_size=9, align="center"))

# ---- top 10 highest-risk IOCs (rows 45-56)
sec("B45:Q45", "  Top 10 highest-risk IOCs  (latest result per IOC, by score)")
D.merge_range("B46:E46", "IOC", hdr)
D.write("F46", "Type", hdr)
D.write("G46", "Verdict", hdr)
D.write("H46", "Score", hdr)
D.write("I46", "Source", hdr)
D.write("J46", "Block", hdr)
D.write("K46", "Scanned", hdr)
D.merge_range("L46:Q46", "Key Findings", hdr)
RK = f"{M}${ML['Rank Key']}:${ML['Rank Key']}"
for k in range(10):
    r = 46 + k
    x = r + 1
    D.write_formula(r, 18, f'=IFERROR(LARGE({RK},{k + 1}),"")')                  # S: key
    D.write_formula(r, 19, f'=IF(S{x}="","",MATCH(S{x},{RK},0))')                 # T: row
    g = lambda col: f'=IF($T{x}="","",INDEX({M}${col}:${col},$T{x}))'
    D.merge_range(r, 1, r, 4, "", F(border=1, border_color=GRID, font_size=9))
    D.write_formula(r, 1, g(ML["IOC"]), F(border=1, border_color=GRID, font_size=9))
    D.write_formula(r, 5, g(ML["Type"]), F(border=1, border_color=GRID, font_size=9, align="center"))
    D.write_formula(r, 6, g(ML["Verdict"]), F(border=1, border_color=GRID, font_size=9, align="center", bold=True))
    D.write_formula(r, 7, g(ML["Score"]), F(border=1, border_color=GRID, font_size=9, align="center", bold=True))
    D.write_formula(r, 8, g(ML["Source"]), F(border=1, border_color=GRID, font_size=9, align="center"))
    D.write_formula(r, 9, f'=IF($T{x}="","",INDEX({M}${ML["Block Status"]}:${ML["Block Status"]},$T{x})&"")', F(border=1, border_color=GRID, font_size=9, align="center", bold=True,
                                                   font_color="#7F1D1D"))
    D.write_formula(r, 10, g(ML["Scanned At"]), F(border=1, border_color=GRID, font_size=9, num_format="mm-dd hh:mm", align="center"))
    D.merge_range(r, 11, r, 16, "", F(border=1, border_color=GRID, font_size=9))
    D.write_formula(r, 11, g(ML["Key Findings"]), F(border=1, border_color=GRID, font_size=9))
verdict_cf(D, "G47:G56")

# ---- top lists (rows 58-69): macro fills hidden helpers V:W, X:Y, Z:AA; display cells mirror them
sec("B58:F58", "  Top malware families")
sec("H58:L58", "  Top threat actors (RF)")
sec("N58:Q58", "  Top countries")
for c0, label in ((1, "Malware / family"), (7, "Threat actor"), (13, "Country")):
    span = 3 if c0 != 13 else 2
    D.merge_range(58, c0, 58, c0 + span, label, hdr)
    D.write(58, c0 + span + 1, "IOCs", hdr)
helpers = {1: ("V", "W", 3), 7: ("X", "Y", 3), 13: ("Z", "AA", 2)}
for c0, (hn, hc, span) in helpers.items():
    for k in range(10):
        r = 59 + k
        x = r + 1
        D.merge_range(r, c0, r, c0 + span, "", F(border=1, border_color=GRID, font_size=9))
        D.write_formula(r, c0, f'=IF({hn}{x}="","",{hn}{x})', F(border=1, border_color=GRID, font_size=9))
        D.write_formula(r, c0 + span + 1, f'=IF({hc}{x}="","",{hc}{x})', F(border=1, border_color=GRID, font_size=9, align="center"))
wb.define_name("dashTopMalware", "=Dashboard!$V$60:$W$69")
wb.define_name("dashTopActors", "=Dashboard!$X$60:$Y$69")
wb.define_name("dashTopCountries", "=Dashboard!$Z$60:$AA$69")
D.merge_range("B70:Q70", "Top lists are recalculated by the macro after every run (or click Refresh Dashboard). "
                         "All other figures are live formulas over the Master sheet.", note)

ch = wb.add_chart({"type": "bar"})
ch.add_series({"name": "IOCs", "categories": "=Dashboard!$V$60:$V$69", "values": "=Dashboard!$W$60:$W$69",
               "fill": {"color": "#C0392B"}, "gap": 50, "data_labels": {"value": True}})
ch.set_title({"name": "Top malware families", "overlay": False, "name_font": {"size": 11, "color": NAVY}})
ch.set_legend({"none": True})
ch.set_y_axis({"reverse": True})
ch.set_x_axis({"num_format": "0", "min": 0})
ch.set_chartarea({"border": {"none": True}})
ch.set_size({"width": 560, "height": 300})
D.insert_chart("B72", ch)
ch = wb.add_chart({"type": "column"})
ch.add_series({"name": "IOCs", "categories": "=Dashboard!$Z$60:$Z$69", "values": "=Dashboard!$AA$60:$AA$69",
               "fill": {"color": "#2E86C1"}, "gap": 60, "data_labels": {"value": True}})
ch.set_title({"name": "Top countries", "overlay": False, "name_font": {"size": 11, "color": NAVY}})
ch.set_legend({"none": True})
ch.set_y_axis({"num_format": "0", "min": 0})
ch.set_chartarea({"border": {"none": True}})
ch.set_size({"width": 560, "height": 300})
D.insert_chart("J72", ch)
D.set_landscape()
D.fit_to_pages(1, 0)

if SAMPLE:   # demo hunt output (verification copy only)
    H.write("B11", "H20261201-120000")
    for r_, row_ in enumerate([["H20261201-120000", "APT29", "Open Source", "1.2.3.4", "IP", "Malicious", 90],
                               ["H20261201-120000", "APT29", "Open Source", "bad.example", "DOMAIN", "Malicious", 80]], start=1):
        hmal.write_row(r_, 1, row_)
    hsus.write_row(1, 1, ["H20261201-120000", "APT29", "Open Source", "x.example", "DOMAIN", "Suspicious", 50])
    hsus.write_row(2, 1, ["H-old", "APT29", "Open Source", "y.example", "DOMAIN", "Suspicious", 50])
if SAMPLE:   # what the macro's RefreshDashboard would write
    D.write("V60", "Cobalt Strike"); D.write("W60", 2)
    D.write("V61", "FatDuke"); D.write("W61", 1)
    D.write("V62", "MiniDuke"); D.write("W62", 1)
    D.write("X60", "FIN7"); D.write("Y60", 1)
    D.write("X61", "APT29"); D.write("Y61", 1)
    D.write("Z60", "DE"); D.write("AA60", 1)
    D.write("Z61", "US (United States)"); D.write("AA61", 1)
    D.write("Z62", "NL"); D.write("AA62", 1)

wb.close()
print("built", out)
