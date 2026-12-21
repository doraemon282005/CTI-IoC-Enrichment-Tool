"""Detection Pack: consolidate thousands of per-IOC YARA / Sigma rules into the smallest deployable set.

Why there are so many: Recorded Future links the same Insikt rule sets to every IOC of a malware family, so
100 IOCs x 3 families -> the same rules hundreds of times. The pack keeps every rule exactly once:

  YARA   one .yar file
         - rule sets are split into individual rules, duplicates removed (same name + same strings/condition,
           metadata ignored; for the same rule set the newest version wins)
         - all `import` lines merged at the top; `include` lines dropped (noted)
         - a different rule that re-uses an existing name is renamed NAME__2 (references inside its own
           rule set are rewritten so private/helper rules keep working)
  Sigma  one multi-document .yml file (pySigma / sigma-cli read it as separate rules)
         - duplicates removed by rule id and by identical logsource + detection
  AQL    one QRadar query per log-source group (e.g. all Windows process_creation rules OR-ed together),
         chunked to stay manageable; count()-aggregation rules stay individual
Each kept rule lists the IOCs it was linked to (index.csv / comments), so nothing is lost.
"""
import csv
import hashlib
import io
import json
import re
import zipfile
from collections import OrderedDict
from datetime import datetime

import yaml

import aql

_RULE_HDR = re.compile(r"\b((?:(?:private|global)\s+)*)rule\s+([A-Za-z_][A-Za-z0-9_]*)\s*(:[^{]*)?\{")
_IMPORT = re.compile(r'^\s*import\s+"([^"]+)"\s*$', re.M)
_INCLUDE = re.compile(r'^\s*include\s+"[^"]+"\s*$', re.M)


# --------------------------------------------------------------------------- YARA parsing
def _strip_comments(src):
    """Remove // and /* */ comments outside strings / regexes (keeps offsets roughly by replacing with spaces)."""
    out, i, n = [], 0, len(src)
    in_str = False
    while i < n:
        c = src[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(src[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
            i += 1
        elif src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(re.sub(r"[^\n]", " ", src[i:j]))
            i = j
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _match_brace(src, start):
    """Index just after the '}' matching the '{' at src[start] - skips strings, regexes and comments."""
    depth, i, n = 0, start, len(src)
    while i < n:
        c = src[i]
        if c == '"':
            i += 1
            while i < n and src[i] != '"':
                i += 2 if src[i] == "\\" else 1
        elif c == "/" and i + 1 < n and src[i + 1] == "/":
            j = src.find("\n", i)
            i = n if j < 0 else j
            continue
        elif c == "/" and i + 1 < n and src[i + 1] == "*":
            j = src.find("*/", i + 2)
            i = n if j < 0 else j + 2
            continue
        elif c == "/" and re.search(r"=\s*$", src[max(0, i - 40):i]):      # regex string: $a = /.../
            i += 1
            while i < n and src[i] != "/" and src[i] != "\n":
                i += 2 if src[i] == "\\" else 1
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


def split_yara(src):
    """-> (imports, includes_found, [ {name, modifiers, text, body_key} ])"""
    src = str(src or "")
    imports = _IMPORT.findall(src)
    includes = bool(_INCLUDE.search(src))
    clean = _strip_comments(src)
    rules, pos = [], 0
    while True:
        m = _RULE_HDR.search(clean, pos)
        if not m:
            break
        brace = m.end() - 1
        end = _match_brace(src, brace)
        start = m.start()
        # keep a comment block directly above the rule
        pre = src[:start]
        cm = re.search(r"((?:[ \t]*//[^\n]*\n|[ \t]*/\*.*?\*/[ \t]*\n)+)[ \t]*$", pre, re.S)
        text_start = start - (len(cm.group(1)) if cm else 0)
        text = src[text_start:end].strip()
        body = clean[brace:end]
        body_wo_meta = re.sub(r"\bmeta\s*:.*?(?=\b(?:strings|condition)\s*:)", "", body, flags=re.S)
        key = hashlib.sha1(re.sub(r"\s+", " ", body_wo_meta).strip().encode("utf-8", "ignore")).hexdigest()
        rules.append({"name": m.group(2), "modifiers": (m.group(1) or "").strip(), "text": text, "body_key": key})
        pos = end
    return imports, includes, rules


# --------------------------------------------------------------------------- pack builder
def _norm(v):
    return json.dumps(v, sort_keys=True, default=str, separators=(",", ":"))


def build(entries, scope="all"):
    """entries: iterable of (ioc, rule_dict). rule_dict = RF detection-rule record (type, content, title, ...).
    scope: 'all' or 'direct' (only rules linked to the IOC itself, not via related malware)."""
    stats = {"input_rules": 0, "yara_sources": 0, "yara_rules_seen": 0, "yara_unique": 0, "sigma_seen": 0,
             "sigma_unique": 0, "aql_queries": 0, "aql_failed": 0, "iocs": 0, "renamed": 0, "includes_dropped": 0}
    yara_imports, yara_rules = [], OrderedDict()       # name -> {...}
    yara_by_key = {}                                    # (name, body_key) -> name
    sigma = OrderedDict()                               # key -> {...}
    sigma_alias = {}
    iocs_all = set()
    notes = []

    for ioc, ru in entries:
        typ = (ru.get("type") or "").lower()
        if scope == "direct" and "IOC (direct)" not in (ru.get("matched_on") or ""):
            continue
        stats["input_rules"] += 1
        iocs_all.add(ioc)
        content = str(ru.get("content") or "")
        meta = {"set": ru.get("title") or "", "link": ru.get("link") or "", "updated": ru.get("updated") or
                ru.get("created") or "", "doc": ru.get("doc_id") or ""}
        if typ == "yara":
            stats["yara_sources"] += 1
            imps, inc, rules = split_yara(content)
            if inc:
                stats["includes_dropped"] += 1
            for imp in imps:
                if imp not in yara_imports:
                    yara_imports.append(imp)
            renames = {}
            for r in rules:
                stats["yara_rules_seen"] += 1
                k = (r["name"], r["body_key"])
                if k in yara_by_key:                       # exact duplicate (metadata ignored)
                    yara_rules[yara_by_key[k]]["iocs"].add(ioc)
                    continue
                name = r["name"]
                ex = yara_rules.get(name)
                if ex and ex["doc"] == meta["doc"] and meta["doc"]:
                    # same rule set, changed rule -> keep the newest version only
                    if str(meta["updated"]) > str(ex["updated"]):
                        ex.update(text=r["text"], updated=meta["updated"], body_key=r["body_key"])
                        yara_by_key[k] = name
                    ex["iocs"].add(ioc)
                    continue
                if ex:                                     # different rule, same name -> rename
                    n = 2
                    while f"{name}__{n}" in yara_rules:
                        n += 1
                    renames[name] = f"{name}__{n}"
                    stats["renamed"] += 1
                    name = renames[r["name"]]
                yara_rules[name] = {"name": name, "orig": r["name"], "text": r["text"], "set": meta["set"],
                                    "link": meta["link"], "updated": meta["updated"], "doc": meta["doc"],
                                    "body_key": r["body_key"], "iocs": {ioc}, "renames": renames}
                yara_by_key[k] = name
            if renames:   # rewrite header + references inside the rules that came from this rule set
                for nm, rr in yara_rules.items():
                    if rr.get("renames") is renames:
                        t = rr["text"]
                        for old, new in renames.items():
                            t = re.sub(rf"\b{re.escape(old)}\b", new, t)
                        rr["text"] = t
        elif typ == "sigma":
            stats["sigma_seen"] += 1
            try:
                docs = [d for d in yaml.safe_load_all(content) if isinstance(d, dict)]
            except yaml.YAMLError:
                docs = []
            doc = docs[0] if docs else {}
            rid = str(doc.get("id") or "").strip().lower()
            logic = hashlib.sha1(_norm([doc.get("logsource"), doc.get("detection")]).encode()).hexdigest() \
                if doc else hashlib.sha1(re.sub(r"\s+", " ", content).encode()).hexdigest()
            key = sigma_alias.get(("id", rid)) if rid else None
            key = key or sigma_alias.get(("logic", logic))
            if key:
                sigma[key]["iocs"].add(ioc)
                if rid:
                    sigma_alias[("id", rid)] = key
                continue
            key = rid or logic
            sigma[key] = {"title": doc.get("title") or ru.get("file_name") or ru.get("rule_name") or "Sigma rule",
                          "id": doc.get("id"), "level": doc.get("level"), "logsource": doc.get("logsource"),
                          "text": content.strip(), "set": meta["set"], "link": meta["link"],
                          "updated": meta["updated"], "iocs": {ioc}}
            if rid:
                sigma_alias[("id", rid)] = key
            sigma_alias[("logic", logic)] = key

    # ---- AQL: convert each unique Sigma rule once, then merge per log-source group
    parts, agg_queries, used_labels = [], [], {}
    for key, s in sigma.items():
        base = str(s["title"])
        used_labels[base] = used_labels.get(base, 0) + 1
        s["label"] = base if used_labels[base] == 1 else f"{base} ({used_labels[base]})"
        try:
            c = aql.convert(s["text"])
            s["aql_warnings"] = c["warnings"]
            if c["parts"]["agg"]:
                agg_queries.append({"group": "aggregation (count) - cannot be merged", "rules": [s["label"]],
                                    "aql": c["aql"], "aql_pretty": c["aql_pretty"], "agg": True})
            else:
                parts.append((s["label"], c["parts"]))
        except Exception as e:  # noqa: BLE001
            s["aql_error"] = str(e)[:200]
            stats["aql_failed"] += 1
    queries = aql.combine(parts) + agg_queries
    for n, q in enumerate(queries, 1):
        q["n"] = n
    qn = {}
    for q in queries:
        for t in q["rules"]:
            qn.setdefault(t, q["n"])
    for s in sigma.values():
        s["aql_query"] = qn.get(s["label"])

    stats.update(yara_unique=len(yara_rules), sigma_unique=len(sigma), aql_queries=len(queries), iocs=len(iocs_all))
    if stats["includes_dropped"]:
        notes.append(f"{stats['includes_dropped']} YARA rule set(s) used 'include' - dropped (rules are inlined)")
    if stats["renamed"]:
        notes.append(f"{stats['renamed']} YARA rule(s) renamed NAME__n because a different rule already used the name")
    if stats["aql_failed"]:
        notes.append(f"{stats['aql_failed']} Sigma rule(s) could not be converted to AQL - see index.csv")
    return {"stats": stats, "notes": notes, "yara_imports": yara_imports, "yara": list(yara_rules.values()),
            "sigma": list(sigma.values()), "queries": queries}


# --------------------------------------------------------------------------- renderers
def _iocs_line(iocs, limit=12):
    l = sorted(iocs)
    return ", ".join(l[:limit]) + (f" (+{len(l) - limit} more)" if len(l) > limit else "")


def yara_text(pack, meta=None):
    meta = meta or {}
    st = pack["stats"]
    out = ["/*",
           " SOC CTI Detection Pack - YARA (consolidated)",
           f" Generated : {meta.get('generated') or datetime.now().strftime('%Y-%m-%d %H:%M')}",
           f" Source    : Recorded Future Insikt Group detection rules ({meta.get('source', 'scan')})",
           f" Rules     : {st['yara_unique']} unique (from {st['yara_rules_seen']} rule copies in {st['yara_sources']} rule set(s))",
           " Compile   : yarac SOC_CTI_Detection_Pack.yar pack.yarc   (or load directly in your scanner / EDR)",
           "*/", ""]
    out += [f'import "{i}"' for i in pack["yara_imports"]]
    if pack["yara_imports"]:
        out.append("")
    for r in pack["yara"]:
        out.append(f"// {r['set']}  |  updated {r['updated']}  |  linked IOCs: {_iocs_line(r['iocs'])}")
        if r["name"] != r["orig"]:
            out.append(f"// renamed from {r['orig']} (name clash with a different rule)")
        out.append(r["text"])
        out.append("")
    return "\n".join(out)


def sigma_text(pack, meta=None):
    meta = meta or {}
    st = pack["stats"]
    out = [f"# SOC CTI Detection Pack - Sigma (consolidated): {st['sigma_unique']} unique rule(s) from {st['sigma_seen']} copies",
           f"# Generated {meta.get('generated', '')} - one YAML document per rule (sigma-cli / pySigma read them individually)"]
    for s in pack["sigma"]:
        out += ["---", f"# {s['set']}  |  linked IOCs: {_iocs_line(s['iocs'])}"
                       + (f"  |  QRadar query #{s['aql_query']}" if s.get("aql_query") else ""),
                _one_doc(s["text"])]
    return "\n".join(out) + "\n"


def _one_doc(t):
    t = t.strip()
    if t.startswith("---"):
        t = t[3:].strip()
    return t


def aql_text(pack, meta=None):
    meta = meta or {}
    out = [f"-- SOC CTI Detection Pack - IBM QRadar AQL ({len(pack['queries'])} consolidated quer"
           f"{'y' if len(pack['queries']) == 1 else 'ies'} covering {pack['stats']['sigma_unique']} Sigma rule(s))",
           f"-- Generated {meta.get('generated', '')}. Paste ONE query at a time into Log Activity > Advanced Search.",
           "-- Lines starting with -- are notes for you and are not part of the query.", ""]
    for q in pack["queries"]:
        out += [f"-- ===== Query {q['n']} : {q['group']}",
                f"-- Covers {len(q['rules'])} rule(s): " + "; ".join(q["rules"][:40]) + (" ..." if len(q["rules"]) > 40 else ""),
                "", q["aql_pretty"], ""]
    return "\n".join(out)


def index_csv(pack):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Type", "Rule", "Rule Set (Insikt)", "Updated", "QRadar Query #", "Linked IOCs (count)", "Linked IOCs",
                "RF Note", "Notes"])
    for r in pack["yara"]:
        w.writerow(["YARA", r["name"], r["set"], r["updated"], "", len(r["iocs"]), " | ".join(sorted(r["iocs"])),
                    r["link"], f"renamed from {r['orig']}" if r["name"] != r["orig"] else ""])
    for s in pack["sigma"]:
        w.writerow(["Sigma", s["title"], s["set"], s["updated"], s.get("aql_query") or "", len(s["iocs"]),
                    " | ".join(sorted(s["iocs"])), s["link"],
                    ("AQL failed: " + s["aql_error"]) if s.get("aql_error") else " | ".join(s.get("aql_warnings") or [])])
    return "﻿" + buf.getvalue()


def to_zip(pack, meta=None):
    meta = meta or {}
    st = pack["stats"]
    readme = (f"SOC CTI Detection Pack\n======================\nGenerated: {meta.get('generated', '')}\n"
              f"Source   : {meta.get('source', '')}\n\n"
              f"Input    : {st['input_rules']} rule records for {st['iocs']} IOC(s)\n"
              f"YARA     : {st['yara_unique']} unique rules (from {st['yara_rules_seen']} copies)  -> SOC_CTI_Detection_Pack.yar\n"
              f"Sigma    : {st['sigma_unique']} unique rules (from {st['sigma_seen']} copies)  -> SOC_CTI_Detection_Pack_sigma.yml\n"
              f"QRadar   : {st['aql_queries']} consolidated AQL quer{'y' if st['aql_queries'] == 1 else 'ies'}  -> SOC_CTI_Detection_Pack_QRadar.aql\n"
              f"Index    : index.csv (every rule -> linked IOCs, QRadar query number)\n\n"
              + ("Notes:\n" + "\n".join("- " + n for n in pack["notes"]) + "\n" if pack["notes"] else "")
              + "\nReview the QRadar property names (aql_field_map.json) before saving the queries as searches / rules.\n")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        if pack["yara"]:
            z.writestr("SOC_CTI_Detection_Pack.yar", yara_text(pack, meta))
        if pack["sigma"]:
            z.writestr("SOC_CTI_Detection_Pack_sigma.yml", sigma_text(pack, meta))
        if pack["queries"]:
            z.writestr("SOC_CTI_Detection_Pack_QRadar.aql", aql_text(pack, meta))
        z.writestr("index.csv", index_csv(pack))
        z.writestr("README.txt", readme)
    return buf.getvalue()


def summary(pack):
    """JSON-friendly view for the UI (no full rule sources)."""
    return {"stats": pack["stats"], "notes": pack["notes"],
            "queries": [{k: q[k] for k in ("n", "group", "rules", "aql", "aql_pretty", "agg")} for q in pack["queries"]],
            "yara": [{"name": r["name"], "set": r["set"], "iocs": len(r["iocs"]), "renamed": r["name"] != r["orig"]}
                     for r in pack["yara"]],
            "sigma": [{"title": s["title"], "set": s["set"], "level": s.get("level"), "iocs": len(s["iocs"]),
                       "query": s.get("aql_query"), "error": s.get("aql_error")} for s in pack["sigma"]]}


def entries_from_results(results):
    """(ioc, rule) pairs from enrichment results (RF detection-rules platform)."""
    for r in results:
        for p in r.get("platforms") or []:
            if p.get("key") == "rf_rules" and p.get("status") == "ok":
                for ru in (p.get("data") or {}).get("rules") or []:
                    yield r["ioc"], ru
