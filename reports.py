"""Report builders: Excel (.xlsx), PDF, CSV, JSON, and a ZIP of Recorded Future detection rules.

Reports contain ONLY information that was actually returned:
  * platforms that errored, were skipped (no key) or returned nothing are left out;
  * placeholder values ("Error", "Not found", "n/a") are blanked;
  * columns that are empty for every IOC are dropped.
"""
import csv
import io
import json
import re
import zipfile
from collections import Counter, OrderedDict
from xml.sax.saxutils import escape

COLUMNS = [("ioc", "IOC"), ("type", "Type"), ("verdict", "Verdict"), ("score", "Risk Score"),
           ("hash_type", "Hash Type"), ("country", "Country"), ("asn_org", "ASN / Org"),
           ("resolved_ips", "Resolved IPs"), ("vt", "VirusTotal"), ("rf", "Recorded Future"),
           ("detection_rules", "RF Detection Rules"), ("rf_rules_triggered", "RF Risk Rules Triggered"),
           ("rf_top_rules", "RF Top Risk Rules"), ("rf_malware", "RF Related Malware"),
           ("rf_actors", "RF Threat Actors"), ("rf_first_seen", "RF First Seen"), ("rf_last_seen", "RF Last Seen"),
           ("abuseipdb", "AbuseIPDB %"), ("otx_pulses", "OTX Pulses"), ("greynoise", "GreyNoise"),
           ("malwarebazaar", "MalwareBazaar"), ("urlhaus", "URLhaus"), ("threatfox", "ThreatFox"),
           ("circl", "CIRCL hashlookup"), ("malware_family", "Malware Family"), ("file_name", "File Name"),
           ("file_type", "File Type"), ("file_size", "File Size"), ("urlscan_hits", "URLScan Hits"),
           ("open_ports", "Open Ports"), ("cves", "CVEs"), ("registrar", "Registrar / Network Org"),
           ("created", "Created / First Seen"), ("domain_age_days", "Domain Age (days)"), ("tags", "Tags"),
           ("seen_before", "Previously Seen"), ("block_status", "Block Status"), ("findings", "Key Findings"),
           ("sources_with_data", "Sources w/ Data")]
ALWAYS = {"ioc", "type", "verdict", "score"}
EMPTY = {"", None, "Error", "Not found", "n/a", "n/a (no key)", "0/0"}
VERDICTS = ["Malicious", "Suspicious", "Clean", "No Hits", "Not Routable", "Error"]
COLORS = {"Malicious": "C0392B", "Suspicious": "E67E22", "Clean": "27AE60", "No Hits": "7F8C8D",
          "Not Routable": "34495E", "Error": "8E44AD",
          "malicious": "F5B7B1", "suspicious": "FAD7A0", "clean": "ABEBC6"}
RULE_EXT = {"yara": ".yar", "sigma": ".yml", "snort": ".rules"}
RULE_LABEL = {"yara": "YARA", "sigma": "Sigma", "snort": "Snort"}


def defang(s):
    s = str(s or "")
    if "://" in s:
        scheme, rest = s.split("://", 1)
        host, sep, path = rest.partition("/")
        scheme = scheme.lower().replace("http", "hxxp").replace("ftp", "fxp")
        return f"{scheme}://{host.replace('.', '[.]')}{sep}{path}"
    return s.replace(".", "[.]")


def useful(p):
    """A platform result worth reporting: it answered and said something."""
    return p.get("status") == "ok" and bool(p.get("summary") or p.get("data"))


def rules_of(r):
    """Detection rules (Recorded Future Insikt YARA/Sigma/Snort) attached to one IOC result."""
    for p in r.get("platforms", []):
        if p.get("key") == "rf_rules" and p.get("status") == "ok":
            return (p.get("data") or {}).get("rules") or []
    return []


def all_rules(results, dfg=False):
    """[(ioc_display, result, rule)] sorted like the master table. Sigma rules carry their QRadar AQL."""
    import aql
    out = []
    for x in _sorted(results):
        ioc = defang(x["ioc"]) if dfg and x["type"] != "hash" else x["ioc"]
        out += [(ioc, x, aql.annotate_rule(rule)) for rule in rules_of(x)]
    return out


def _pack(results):
    """Detection Pack (every YARA / Sigma rule once + consolidated QRadar AQL) for a set of results."""
    import rulepack
    return rulepack.build(rulepack.entries_from_results(results))


def aql_note(ru):
    if ru.get("aql_error"):
        return "Could not convert to AQL: " + ru["aql_error"]
    return " | ".join(ru.get("aql_warnings") or [])


def _seen(r):
    h = r.get("history")
    if not h or not h.get("times_seen"):
        return ""
    return f"{h['times_seen']}x (last {h.get('last_verdict')} {str(h.get('last_seen'))[:10]})"


def _block(r):
    b = r.get("block") or {}
    if not b.get("status"):
        return ""
    when = str(b.get("first_blocked") if b["status"] == "Blocked" else b.get("updated_at") or "")[:10]
    return f"{b['status']} {when}" + (f" (Remedy {b['ticket']})" if b.get("ticket") else "")


def _row(r, dfg):
    f = r.get("facts") or {}
    typ = r["type"].upper()
    row = {"ioc": defang(r["ioc"]) if dfg and r["type"] != "hash" else r["ioc"], "type": typ,
           "verdict": r.get("verdict"), "score": r.get("score", 0), "seen_before": _seen(r), "block_status": _block(r)}
    for k, _ in COLUMNS:
        if k in row:
            continue
        v = f.get(k, "")
        row[k] = "" if v in EMPTY else v
    if dfg and row.get("resolved_ips"):
        row["resolved_ips"] = defang(row["resolved_ips"])
    return row


def _prepare(results, dfg):
    """Rows + the columns that actually carry data (single pass over results)."""
    rows = [_row(r, dfg) for r in _sorted(results)]
    cols = [(k, lbl) for k, lbl in COLUMNS if k in ALWAYS or any(row[k] not in EMPTY for row in rows)]
    return rows, cols


def summarize(results):
    v = Counter(r.get("verdict") for r in results)
    t = Counter(r.get("type") for r in results)
    plat = Counter()
    for r in results:
        for name in {p["platform"].split(" - ")[0] for p in r.get("platforms", []) if useful(p)}:
            plat[name] += 1
    rules = Counter()
    rule_iocs = 0
    for r in results:
        rr = rules_of(r)
        rule_iocs += bool(rr)
        rules.update(x.get("type") or "other" for x in rr)
    seen = sum(1 for r in results if (r.get("history") or {}).get("times_seen"))
    blocked = sum(1 for r in results if (r.get("block") or {}).get("status") == "Blocked")
    mal_unblocked = sum(1 for r in results if r.get("verdict") == "Malicious"
                        and (r.get("block") or {}).get("status") != "Blocked")
    return {"total": len(results), "verdicts": {k: v[k] for k in VERDICTS if v.get(k)},
            "previously_seen": seen, "already_blocked": blocked, "malicious_not_blocked": mal_unblocked,
            "types": {k: t[k] for k in ("ip", "domain", "url", "hash") if t.get(k)},
            "platforms": dict(plat.most_common()),
            "detection_rules": {"total": sum(rules.values()), "iocs_with_rules": rule_iocs,
                                "by_type": dict(rules.most_common())}}


def _prior_line(s):
    return (f"Previously checked: {s.get('previously_seen', 0)} of {s['total']}   |   Already blocked: "
            f"{s.get('already_blocked', 0)}   |   Malicious and NOT yet blocked: {s.get('malicious_not_blocked', 0)}")


def _rules_line(s):
    d = s.get("detection_rules") or {}
    if not d.get("total"):
        return ""
    by = ", ".join(f"{n} {RULE_LABEL.get(k, k)}" for k, n in d["by_type"].items())
    return f"{d['total']} Recorded Future detection rule(s) ({by}) across {d['iocs_with_rules']} IOC(s)"


def _sorted(results):
    order = {k: i for i, k in enumerate(VERDICTS)}
    return sorted(results, key=lambda r: (order.get(r.get("verdict"), 9), -(r.get("score") or 0)))


def _title(meta):
    return f"SOC CTI - IOC Threat Intelligence Report ({meta.get('mode_label') or 'Open Source'})"


def _types_line(s):
    return ", ".join(f"{n} {k.upper() if k in ('ip', 'url') else k}" for k, n in s["types"].items())


# --------------------------------------------------------------------------- CSV / JSON
def to_csv(results, meta, dfg=True):
    rows, cols = _prepare(results, dfg)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([lbl for _, lbl in cols])
    w.writerows([row[k] for k, _ in cols] for row in rows)
    return buf.getvalue().encode("utf-8-sig")


def to_json(results, meta, dfg=False):
    slim = []
    for r in results:
        f = {k: v for k, v in (r.get("facts") or {}).items() if v not in EMPTY}
        plats = [{k: p.get(k) for k in ("platform", "verdict", "score", "summary", "data", "link")}
                 for p in r.get("platforms", []) if useful(p)]
        slim.append({k: v for k, v in {**r, "facts": f, "platforms": plats}.items()
                     if k not in ("host", "elapsed_ms") and v not in (None, "", [])})
    return json.dumps({"report": meta, "summary": summarize(results), "results": slim},
                      indent=2, default=str).encode("utf-8")


# --------------------------------------------------------------------------- Excel (streaming write-only mode)
def to_xlsx(results, meta, dfg=True):
    from openpyxl import Workbook
    from openpyxl.cell import WriteOnlyCell
    from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    def clean(v):
        if isinstance(v, (int, float)) or v is None:
            return v
        return ILLEGAL_CHARACTERS_RE.sub("", str(v))[:32000]

    fills = {k: PatternFill("solid", start_color=c, end_color=c) for k, c in COLORS.items()}
    hdr_fill = PatternFill("solid", start_color="1F2A44", end_color="1F2A44")
    hdr_font, white_b = Font(bold=True, color="FFFFFF"), Font(bold=True, color="FFFFFF")
    wrap = Alignment(wrap_text=True, vertical="top")

    s = summarize(results)
    rows, cols = _prepare(results, dfg)
    wb = Workbook(write_only=True)

    def cell(ws, v, font=None, fill=None, align=None):
        c = WriteOnlyCell(ws, value=clean(v))
        if font:
            c.font = font
        if fill:
            c.fill = fill
        if align:
            c.alignment = align
        return c

    def header(ws, labels):
        ws.append([cell(ws, h, hdr_font, hdr_fill, Alignment(vertical="center", wrap_text=True)) for h in labels])

    # Executive Summary
    ws = wb.create_sheet("Executive Summary")
    for col, wdt in zip("ABCDE", (48, 16, 14, 12, 110)):
        ws.column_dimensions[col].width = wdt
    ws.append([cell(ws, _title(meta), Font(bold=True, size=16, color="1F2A44"))])
    ws.append([cell(ws, f"Enrichment source: {meta.get('mode_label') or 'Open Source'}   |   "
                        f"Generated: {meta.get('generated')}   |   Job: {meta.get('job_id')}   |   "
                        f"{s['total']} IOC(s): {_types_line(s)}", Font(italic=True, color="555555"))])
    ws.append([cell(ws, _prior_line(s), Font(bold=True, color="C0392B"))])
    ws.append([])
    header(ws, ["Verdict", "Count"])
    for k, n in s["verdicts"].items():
        ws.append([cell(ws, k, white_b, fills[k]), cell(ws, n)])
    ws.append([])
    header(ws, ["Platform", "IOCs with data"])
    for name, n in s["platforms"].items():
        ws.append([cell(ws, name), cell(ws, n)])
    if _rules_line(s):
        ws.append([])
        ws.append([cell(ws, "Detection Rules: " + _rules_line(s) + "  -  consolidated in the 'Detection Pack' and "
                            "'QRadar AQL' sheets",
                        Font(bold=True, color="1F2A44"))])
    flagged = [r for r in rows if r["verdict"] in ("Malicious", "Suspicious")][:25]
    if flagged:
        ws.append([])
        ws.append([cell(ws, "Top Risk IOCs", Font(bold=True, size=12))])
        header(ws, ["IOC", "Type", "Verdict", "Score", "Key Findings", "Block Status"])
        for r in flagged:
            ws.append([cell(ws, r["ioc"], align=wrap), cell(ws, r["type"]),
                       cell(ws, r["verdict"], white_b, fills[r["verdict"]]), cell(ws, r["score"]),
                       cell(ws, r["findings"], align=wrap), cell(ws, r["block_status"] or "Not blocked")])

    # IOC Master Table
    ws = wb.create_sheet("IOC Master Table")
    widths = {"ioc": 45, "findings": 80, "asn_org": 30, "registrar": 28, "tags": 30, "cves": 30, "open_ports": 22,
              "resolved_ips": 28, "country": 18, "file_name": 30, "malware_family": 24, "seen_before": 26,
              "rf_top_rules": 40, "rf_malware": 30, "rf_actors": 26, "detection_rules": 18, "block_status": 26}
    for i, (k, _) in enumerate(cols, 1):
        ws.column_dimensions[get_column_letter(i)].width = widths.get(k, 14)
    ws.freeze_panes = "B2"
    ws.auto_filter.ref = f"A1:{get_column_letter(len(cols))}{max(2, len(rows) + 1)}"
    header(ws, [lbl for _, lbl in cols])
    for r in rows:
        ws.append([cell(ws, r[k], white_b, fills.get(r[k])) if k == "verdict" else cell(ws, r[k], align=wrap)
                   for k, _ in cols])

    # Platform Details - only sources that returned data
    ws = wb.create_sheet("Platform Details")
    for col, wdt in zip("ABCDEFGH", (42, 9, 14, 34, 14, 70, 40, 80)):
        ws.column_dimensions[col].width = wdt
    ws.freeze_panes = "A2"
    header(ws, ["IOC", "Type", "Overall Verdict", "Platform", "Platform Verdict", "Summary", "Link", "Details"])
    n = 1
    for x in _sorted(results):
        ioc = defang(x["ioc"]) if dfg and x["type"] != "hash" else x["ioc"]
        for p in x.get("platforms", []):
            if not useful(p):
                continue
            n += 1
            pdata = p.get("data") or {}
            if p.get("key") == "rf_rules":         # full source lives in the 'Detection Rules' sheet
                pdata = {**pdata, "rules": [f"[{x_.get('type')}] {x_.get('file_name') or x_.get('rule_name') or ''} "
                                            f"- {x_.get('title')}" for x_ in pdata.get("rules") or []]}
            det = json.dumps(pdata, default=str, ensure_ascii=False, separators=(",", ":"))
            ws.append([cell(ws, ioc, align=wrap), cell(ws, x["type"].upper()), cell(ws, x.get("verdict")),
                       cell(ws, p["platform"]), cell(ws, p["verdict"], fill=fills.get(p["verdict"])),
                       cell(ws, p.get("summary"), align=wrap), cell(ws, p.get("link") or ""),
                       cell(ws, det[:4000], align=wrap)])
    ws.auto_filter.ref = f"A1:H{max(2, n)}"

    # Detection Pack - every YARA / Sigma rule ONCE (deduplicated across IOCs) + consolidated QRadar AQL
    pk = _pack(results)
    if pk["yara"] or pk["sigma"]:
        st = pk["stats"]
        mono = Font(name="Consolas", size=9)
        dl = (lambda v: defang(v)) if dfg else (lambda v: v)
        ws = wb.create_sheet("Detection Pack")
        for col, wdt in zip("ABCDEFGHI", (8, 34, 36, 11, 10, 9, 60, 50, 110)):
            ws.column_dimensions[col].width = wdt
        ws.append([cell(ws, f"Detection Pack: {st['yara_unique']} YARA + {st['sigma_unique']} Sigma unique rule(s) "
                            f"(from {st['input_rules']} per-IOC rule copies for {st['iocs']} IOC(s)) -> "
                            f"{st['aql_queries']} consolidated QRadar AQL quer{'y' if st['aql_queries'] == 1 else 'ies'} "
                            f"(see 'QRadar AQL' sheet). Deployable files: Detection Pack download.",
                        Font(bold=True, color="1F2A44"))])
        for n_ in pk["notes"]:
            ws.append([cell(ws, "Note: " + n_, Font(italic=True, color="92400E"))])
        ws.append([])
        header(ws, ["Type", "Rule", "Rule Set (Insikt)", "Updated", "QRadar Query #", "Linked IOCs", "Linked IOC list",
                    "Notes", "Rule Source"])
        for r_ in pk["yara"]:
            ws.append([cell(ws, "YARA"), cell(ws, r_["name"], align=wrap), cell(ws, r_["set"], align=wrap),
                       cell(ws, r_["updated"]), cell(ws, ""), cell(ws, len(r_["iocs"])),
                       cell(ws, ", ".join(dl(i) for i in sorted(r_["iocs"])[:200]), align=wrap),
                       cell(ws, f"renamed from {r_['orig']}" if r_["name"] != r_["orig"] else "", align=wrap),
                       cell(ws, r_["text"], mono, align=wrap)])
        for s_ in pk["sigma"]:
            ws.append([cell(ws, "Sigma"), cell(ws, s_["title"], align=wrap), cell(ws, s_["set"], align=wrap),
                       cell(ws, s_["updated"]), cell(ws, s_.get("aql_query") or ""), cell(ws, len(s_["iocs"])),
                       cell(ws, ", ".join(dl(i) for i in sorted(s_["iocs"])[:200]), align=wrap),
                       cell(ws, ("AQL failed: " + s_["aql_error"]) if s_.get("aql_error")
                            else " | ".join(s_.get("aql_warnings") or []), align=wrap),
                       cell(ws, s_["text"], mono, align=wrap)])
        if pk["queries"]:
            ws = wb.create_sheet("QRadar AQL")
            for col, wdt in zip("ABCDE", (9, 40, 9, 60, 120)):
                ws.column_dimensions[col].width = wdt
            ws.append([cell(ws, f"{len(pk['queries'])} consolidated IBM QRadar AQL quer"
                                f"{'y' if len(pk['queries']) == 1 else 'ies'} covering {st['sigma_unique']} Sigma rule(s) - "
                                "paste one query at a time into Log Activity > Advanced Search", Font(bold=True, color="1F2A44"))])
            ws.append([])
            header(ws, ["Query #", "Log source group", "Rules", "Rules covered", "QRadar AQL"])
            for q in pk["queries"]:
                ws.append([cell(ws, q["n"]), cell(ws, q["group"], align=wrap), cell(ws, len(q["rules"])),
                           cell(ws, "; ".join(q["rules"]), align=wrap), cell(ws, q["aql_pretty"], mono, align=wrap)])

    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


# --------------------------------------------------------------------------- PDF
_PDF_COLS = [("ioc", "IOC", 52), ("type", "Type", 13), ("verdict", "Verdict", 19), ("score", "Score", 11),
             ("geo", "Country / ASN / File", 40), ("vt", "VirusTotal", 15), ("rf", "Recorded Future", 19),
             ("abuseipdb", "AbuseIPDB", 15), ("otx_pulses", "OTX", 10), ("greynoise", "GreyNoise", 17),
             ("abusech", "abuse.ch", 28), ("rf_context", "RF Malware / Actors / Rules", 44),
             ("prior", "Seen Before / Block", 24),
             ("findings", "Key Findings", 34)]


def to_pdf(results, meta, dfg=True):
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import CondPageBreak, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    ss = getSampleStyleSheet()
    cell = ParagraphStyle("cell", parent=ss["Normal"], fontSize=6.6, leading=8, wordWrap="CJK")
    cellb = ParagraphStyle("cellb", parent=cell, fontName="Helvetica-Bold", textColor=colors.white,
                           alignment=TA_CENTER)
    head = ParagraphStyle("head", parent=cell, fontName="Helvetica-Bold", textColor=colors.white)
    h1 = ParagraphStyle("h1", parent=ss["Title"], fontSize=18, textColor=colors.HexColor("#1F2A44"), spaceAfter=4)
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], textColor=colors.HexColor("#1F2A44"), spaceBefore=8)
    h3 = ParagraphStyle("h3", parent=ss["Heading4"], fontSize=9, spaceBefore=8, spaceAfter=3, wordWrap="CJK")
    code = ParagraphStyle("code", parent=ss["Code"], fontName="Courier", fontSize=6.3, leading=7.4, leftIndent=4,
                          rightIndent=4, firstLineIndent=0,
                          backColor=colors.HexColor("#F4F6FA"), borderColor=colors.HexColor("#CCD3E0"),
                          borderWidth=0.4, borderPadding=4, wordWrap="CJK", spaceBefore=3, spaceAfter=8)

    def P(v, st=cell):
        return Paragraph(escape(str("" if v is None else v)), st)

    def col(v):
        return colors.HexColor("#" + COLORS.get(v, "7F8C8D"))

    base = [("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#BBBBBB")),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1F2A44")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3)]

    s = summarize(results)
    rows, _ = _prepare(results, dfg)
    story = [Paragraph(escape(_title(meta)), h1),
             Paragraph(escape(f"Source: {meta.get('mode_label') or 'Open Source'}  |  "
                              f"Generated {meta.get('generated')}  |  Job {meta.get('job_id')}  |  "
                              f"{s['total']} IOC(s): {_types_line(s)}" + ("  |  IOCs defanged" if dfg else "")),
                       ss["Normal"]),
             Paragraph("<b>" + escape(_prior_line(s)) + "</b>", ss["Normal"]), Spacer(1, 6)]
    if s["verdicts"]:
        vt = Table([[P(k, head) for k in s["verdicts"]], [P(n) for n in s["verdicts"].values()]],
                   colWidths=[38 * mm] * len(s["verdicts"]), hAlign="LEFT")
        vt.setStyle(TableStyle(base + [("BACKGROUND", (i, 0), (i, 0), col(k)) for i, k in enumerate(s["verdicts"])]
                               + [("FONTSIZE", (0, 1), (-1, 1), 12)]))
        story += [vt, Spacer(1, 4)]
    if s["platforms"]:
        pt = Table([[P("Platform", head), P("IOCs with data", head)]] +
                   [[P(k), P(n)] for k, n in s["platforms"].items()], colWidths=[70 * mm, 28 * mm], hAlign="LEFT")
        pt.setStyle(TableStyle(base))
        story += [Paragraph("Sources that returned intelligence", h2), pt]
    if _rules_line(s):
        story += [Spacer(1, 4), Paragraph("<b>Detection rules:</b> " + escape(_rules_line(s)) +
                                          " - full source in the 'Detection Rules' section", ss["Normal"])]

    # Master table - keep only columns with data in at least one row
    for r in rows:
        r["geo"] = " | ".join(str(v) for v in (r["country"], r["asn_org"], r["file_name"], r["file_type"],
                                               r["malware_family"]) if v)
        r["prior"] = " | ".join(v for v in (r.get("seen_before"), r.get("block_status")) if v)
        r["rf_context"] = " | ".join(f"{lbl}: {r[k]}" for k, lbl in (
            ("rf_malware", "Malware"), ("rf_actors", "Actors"), ("rf_top_rules", "Risk rules"),
            ("rf_last_seen", "Last seen")) if r.get(k))
        if r.get("detection_rules"):
            r["rf"] = f"{r['rf']} | Rules: {r['detection_rules']}" if r.get("rf") else f"Rules: {r['detection_rules']}"
        r["abusech"] = " / ".join(f"{lbl}: {r[k]}" for k, lbl in (("malwarebazaar", "MB"), ("urlhaus", "URLhaus"),
                                                                   ("threatfox", "TF")) if r[k])
        if len(str(r["findings"])) > 300:
            r["findings"] = str(r["findings"])[:300] + " ..."
    pcols = [c for c in _PDF_COLS if c[0] in ALWAYS or any(r.get(c[0]) not in EMPTY for r in rows)]
    fixed = sum(w for k, _, w in pcols if k != "findings")
    pcols = [(k, lbl, max(24, 273 - fixed) if k == "findings" else w) for k, lbl, w in pcols]
    trows, styles = [[P(lbl, head) for _, lbl, _ in pcols]], list(base)
    vi = [k for k, _, _ in pcols].index("verdict")
    for i, r in enumerate(rows, 1):
        trows.append([P(r[k], cellb) if k == "verdict" else P(r.get(k)) for k, _, _ in pcols])
        styles.append(("BACKGROUND", (vi, i), (vi, i), col(r["verdict"])))
    mt = Table(trows, colWidths=[w * mm for _, _, w in pcols], repeatRows=1)
    mt.setStyle(TableStyle(styles))
    story += [Paragraph("IOC Master Table", h2), mt]

    details = []
    for x in _sorted(results):
        plats = [p for p in x.get("platforms", []) if useful(p)]
        if not plats:
            continue
        ioc = defang(x["ioc"]) if dfg and x["type"] != "hash" else x["ioc"]
        ips = ", ".join(x.get("resolved_ips", [])[:4])
        extra = f" - resolves to {defang(ips) if dfg else ips}" if ips and x["type"] not in ("ip", "hash") else ""
        sub = f" {x.get('hash_type', '').upper()}" if x["type"] == "hash" else ""
        details.append(Paragraph(escape(f"{ioc}  [{x['type'].upper()}{sub}]  -  {x.get('verdict')} "
                                        f"(score {x.get('score', 0)}){extra}"), h3))
        t_rows, st = [[P(h, head) for h in ("Platform", "Verdict", "Summary")]], list(base)
        for j, p in enumerate(plats, 1):
            t_rows.append([P(p["platform"]), P(p["verdict"]), P(p.get("summary"))])
            if p["verdict"] in ("malicious", "suspicious", "clean"):
                st.append(("BACKGROUND", (1, j), (1, j), col(p["verdict"])))
        t = Table(t_rows, colWidths=[60 * mm, 20 * mm, 193 * mm], repeatRows=1)
        t.setStyle(TableStyle(st))
        details.append(t)
    if details:
        story += [PageBreak(), Paragraph("Detailed Platform Findings", h2)] + details

    pk = _pack(results)
    if pk["yara"] or pk["sigma"]:
        st = pk["stats"]
        story += [PageBreak(), Paragraph("Detection Pack (Recorded Future Insikt Group - YARA / Sigma, deduplicated)", h2),
                  Paragraph(escape(f"{st['input_rules']} per-IOC rule copies for {st['iocs']} IOC(s) consolidated into "
                                   f"{st['yara_unique']} unique YARA and {st['sigma_unique']} unique Sigma rule(s), and "
                                   f"{st['aql_queries']} IBM QRadar AQL quer{'y' if st['aql_queries'] == 1 else 'ies'}. "
                                   "Deployable files (.yar / .yml / .aql) are in the Detection Pack download."), ss["Normal"])]
        for n_ in pk["notes"]:
            story.append(Paragraph(escape("Note: " + n_), ss["Normal"]))
        rows_ = [[P("Type", head), P("Rule", head), P("Rule set", head), P("Linked IOCs", head), P("QRadar query", head)]]
        for r_ in pk["yara"]:
            rows_.append([P("YARA"), P(r_["name"]), P(r_["set"]), P(len(r_["iocs"])), P("")])
        for s_ in pk["sigma"]:
            rows_.append([P("Sigma"), P(s_["title"]), P(s_["set"]), P(len(s_["iocs"])),
                          P(f"#{s_['aql_query']}" if s_.get("aql_query") else ("failed" if s_.get("aql_error") else ""))])
        t = Table(rows_, colWidths=[16 * mm, 90 * mm, 120 * mm, 22 * mm, 25 * mm], repeatRows=1)
        t.setStyle(TableStyle(base))
        story += [Spacer(1, 4), t]
        for q in pk["queries"]:
            story += [CondPageBreak(50 * mm),
                      Paragraph(escape(f"QRadar AQL query #{q['n']} - {q['group']} - covers {len(q['rules'])} rule(s)"), h3),
                      Paragraph(escape("Rules: " + "; ".join(q["rules"])), ss["Normal"]),
                      Paragraph(escape(q["aql_pretty"]).replace(" ", "&nbsp;").replace("\n", "<br/>"), code)]

    def footer(canv, doc):
        canv.saveState()
        canv.setFont("Helvetica", 7)
        canv.setFillColor(colors.HexColor("#777777"))
        canv.drawString(12 * mm, 7 * mm, "SOC CTI - Multi-Platform IOC Threat Intelligence Hub")
        canv.drawRightString(landscape(A4)[0] - 12 * mm, 7 * mm, f"Page {doc.page}")
        canv.restoreState()

    buf = io.BytesIO()
    SimpleDocTemplate(buf, pagesize=landscape(A4), leftMargin=12 * mm, rightMargin=12 * mm, topMargin=12 * mm,
                      bottomMargin=13 * mm, title=_title(meta)).build(story, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()


# --------------------------------------------------------------------------- detection rules ZIP
def _safe_name(s, default="rule"):
    s = re.sub(r"[^A-Za-z0-9._-]+", "_", str(s or "")).strip("._")
    return s[:90] or default


def to_rules_zip(results, meta, dfg=True):
    """Consolidated Detection Pack ZIP: ONE .yar, ONE Sigma .yml, ONE .aql (merged queries) + index.csv."""
    import rulepack
    pk = _pack(results)
    return rulepack.to_zip(pk, {"generated": meta.get("generated"),
                                "source": f"scan {meta.get('job_id')}" + (f" ({meta['label']})" if meta.get("label") else "")})


# --------------------------------------------------------------------------- master DB export
def history_csv_stream(rows_iter):
    """Stream the whole master database as CSV without loading it into memory."""
    fact_cols = [k for k, _ in COLUMNS if k not in ALWAYS and k not in ("seen_before", "hash_type", "block_status")]
    head = ["Scanned At", "Job ID", "Label", "Mode", "IOC", "Type", "Hash Type", "Verdict", "Score",
            "Block Status (current)", "First Blocked", "BMC Remedy Ticket"] + \
           [lbl for k, lbl in COLUMNS if k in fact_cols]
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(head)
    yield "﻿" + buf.getvalue()
    for base, facts in rows_iter:
        buf.seek(0)
        buf.truncate()
        w.writerow(list(base) + ["" if facts.get(k) in EMPTY else facts.get(k) for k in fact_cols])
        yield buf.getvalue()


def blocklist_csv_stream(rows_iter):
    """Stream the block register (current status + full audit trail) as CSV."""
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["IOC", "Type", "Status", "First Blocked", "Last Updated", "BMC Remedy Ticket (latest)", "Blocked By",
                "Note", "Last Verdict (Master)", "Times Checked", "History", "All BMC Remedy Tickets"])
    yield "\ufeff" + buf.getvalue()
    for row in rows_iter:
        buf.seek(0)
        buf.truncate()
        w.writerow(["" if v is None else v for v in row])
        yield buf.getvalue()


# --------------------------------------------------------------------------- threat actor hunt exports
HUNT_COLUMNS = [("ioc", "IOC", 48), ("type", "Type", 9), ("verdict", "Verdict", 12), ("score", "Score", 8),
                ("family", "Malware Family", 24), ("first_seen", "First Seen", 12), ("last_seen", "Last Seen", 12),
                ("found_by", "Found By", 26), ("seen", "Previously Checked", 24), ("block", "Block Status", 22),
                ("context", "Context", 60), ("reference", "Reference", 50)]


def _hunt_row(it, dfg):
    h, b = it.get("history") or {}, it.get("block") or {}
    typ = it["type"].upper() + (f" ({it['hash_type'].upper()})" if it.get("hash_type") else "")
    return {"ioc": defang(it["ioc"]) if dfg and it["type"] != "hash" else it["ioc"], "type": typ,
            "verdict": it["verdict"], "score": it.get("score", 0), "family": it.get("family") or "",
            "first_seen": it.get("first_seen") or "", "last_seen": it.get("last_seen") or "",
            "found_by": it.get("found_by") or "", "context": it.get("context") or "", "reference": it.get("reference") or "",
            "seen": f"{h['times_seen']}x (last {h.get('last_verdict')} {str(h.get('last_seen'))[:10]})" if h.get("times_seen") else "",
            "block": f"{b['status']} {str(b.get('first_blocked') or b.get('updated_at') or '')[:10]}"
                     + (f" (Remedy {b['ticket']})" if b.get("ticket") else "")
            if b.get("status") else ""}


def hunt_csv(meta, items, dfg=True):
    rows = [_hunt_row(i, dfg) for i in items]
    cols = [c for c in HUNT_COLUMNS if c[0] in ("ioc", "type", "verdict", "score") or any(r[c[0]] for r in rows)]
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Hunt ID", "Threat Actor", "Source"] + [lbl for _, lbl, _ in cols])
    for r in rows:
        w.writerow([meta["hunt_id"], meta["actor"], meta.get("mode_label") or meta["mode"]] + [r[k] for k, _, _ in cols])
    return buf.getvalue().encode("utf-8-sig")


def hunt_xlsx(meta, items, dfg=True):
    from openpyxl import Workbook
    from openpyxl.cell import WriteOnlyCell
    from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    hdr_fill, hdr_font = PatternFill("solid", start_color="1F2A44", end_color="1F2A44"), Font(bold=True, color="FFFFFF")
    fills = {k: PatternFill("solid", start_color=COLORS[k], end_color=COLORS[k]) for k in ("Malicious", "Suspicious")}
    wrap, white_b = Alignment(wrap_text=True, vertical="top"), Font(bold=True, color="FFFFFF")
    rows = [_hunt_row(i, dfg) for i in items]
    wb = Workbook(write_only=True)

    def cell(ws, v, font=None, fill=None, align=None):
        c = WriteOnlyCell(ws, value=v if isinstance(v, (int, float)) or v is None
                          else ILLEGAL_CHARACTERS_RE.sub("", str(v))[:32000])
        if font:
            c.font = font
        if fill:
            c.fill = fill
        if align:
            c.alignment = align
        return c

    ws = wb.create_sheet("Hunt Summary")
    ws.column_dimensions["A"].width, ws.column_dimensions["B"].width = 26, 110
    ws.append([cell(ws, "Threat Actor Hunt", Font(bold=True, size=16, color="1F2A44"))])
    for k, v in (("Threat actor / aliases", meta["actor"]), ("Source", meta.get("mode_label") or meta["mode"]),
                 ("Hunt ID", meta["hunt_id"]), ("Started", str(meta["created"]).replace("T", " ")),
                 ("Duration (s)", meta.get("elapsed_s")), ("Malicious IOCs", meta.get("n_mal")),
                 ("Suspicious IOCs", meta.get("n_sus")), ("RF timeframe", meta.get("timeframe")),
                 ("Info", " | ".join(meta.get("info") or []) or "-"), ("Warnings", " | ".join(meta.get("errors") or []) or "none")):
        if v not in (None, ""):
            ws.append([cell(ws, k, Font(bold=True)), cell(ws, v, align=wrap)])
    ws.append([])
    ws.append([cell(ws, h, hdr_font, hdr_fill) for h in ("Platform", "Malicious", "Suspicious")])
    for p, c in (meta.get("stats") or {}).items():
        if c.get("Malicious") or c.get("Suspicious"):
            ws.append([cell(ws, p), cell(ws, c.get("Malicious", 0)), cell(ws, c.get("Suspicious", 0))])

    for verdict in ("Malicious", "Suspicious"):
        sub = [r for r in rows if r["verdict"] == verdict]
        cols = [c for c in HUNT_COLUMNS if c[0] in ("ioc", "type", "verdict", "score") or any(r[c[0]] for r in sub)]
        ws = wb.create_sheet(f"Actor IOCs - {verdict}")
        for i, (_, _, w) in enumerate(cols, 1):
            ws.column_dimensions[get_column_letter(i)].width = w
        ws.freeze_panes = "B2"
        ws.auto_filter.ref = f"A1:{get_column_letter(len(cols))}{max(2, len(sub) + 1)}"
        ws.append([cell(ws, lbl, hdr_font, hdr_fill) for _, lbl, _ in cols])
        for r in sub:
            ws.append([cell(ws, r[k], white_b, fills[verdict]) if k == "verdict" else cell(ws, r[k], align=wrap)
                       for k, _, _ in cols])
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()
