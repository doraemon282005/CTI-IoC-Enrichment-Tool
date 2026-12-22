"""Sigma rule -> IBM QRadar AQL (Ariel Query Language) converter.

Self-contained (PyYAML only). Produces a query you can paste into QRadar > Log Activity > Advanced Search.

Supported Sigma features
  detection   : maps (AND), lists of maps (OR), value lists (OR / AND with |all), keyword lists, null values
  condition   : and / or / not / parentheses, '1 of x*', 'any of x*', 'all of x*', '1 of them', 'all of them',
                multiple conditions (OR), aggregation 'count() [by f] > N' / 'count(f) by g > N' -> GROUP BY / HAVING
  modifiers   : contains startswith endswith all re (i) cidr exists cased windash base64 base64offset
                wide / utf16le / utf16be / utf16 lt lte gt gte fieldref
  logsource   : product / service / category -> QRadar log source filters (editable)
  timeframe   : -> LAST n MINUTES / HOURS / DAYS (default from the map file)
Everything that cannot be expressed is reported in `warnings` - always review before scheduling.

Field names: QRadar custom event property names differ per environment, so the Sigma -> QRadar mapping
lives in aql_field_map.json (created next to this file on first use - edit it to match your QRadar).
"""
import base64
import copy
import fnmatch
import json
import os
import re
import threading

import yaml

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MAP_PATH = os.path.join(BASE_DIR, "aql_field_map.json")

# Native (non-quoted) Ariel event columns; anything else is a custom event property and gets double quotes.
NATIVE = {"sourceip", "destinationip", "sourceport", "destinationport", "username", "protocolid", "sourcemac",
          "destinationmac", "eventcount", "eventdirection", "magnitude", "severity", "credibility", "relevance",
          "qid", "category", "highlevelcategory", "logsourceid", "devicetype", "starttime", "endtime", "devicetime",
          "identityip", "identityusername", "identityhostname", "sourcev6", "destinationv6", "payload", "hasidentity",
          "postnatsourceip", "postnatdestinationip", "prenatsourceip", "prenatdestinationip", "domainid"}
NUMERIC_NATIVE = {"sourceport", "destinationport", "protocolid", "eventcount", "magnitude", "severity", "credibility",
                  "relevance", "qid", "category", "highlevelcategory", "logsourceid", "devicetype"}

DEFAULT_MAP = {
    "_readme": "Sigma field -> QRadar event property. Lower-case names are native Ariel columns; anything else is a "
               "custom event property (quoted). Rename values to match the custom properties in YOUR QRadar "
               "(Admin > Custom Event Properties). Unmapped Sigma fields are used as-is and listed as warnings.",
    "defaults": {"time_window": "LAST 24 HOURS", "add_eventid_hints": True, "max_extra_columns": 8,
                 "pack_max_rules_per_query": 50, "pack_max_query_chars": 60000, "pack_max_extra_columns": 12,
                 "_like_escape_note": "QRadar treats backslash as the LIKE escape character: literal \\ % _ in "
                                      "values are written as \\\\ \\% \\_ . Set like_escape to false if your "
                                      "QRadar version matches backslashes literally.",
                 "like_escape": True},
    "fields": {
        # --- Windows / Sysmon process
        "CommandLine": "Process CommandLine", "Image": "Process Path", "OriginalFileName": "Original File Name",
        "ParentImage": "Parent Process Path", "ParentCommandLine": "Parent Process CommandLine",
        "CurrentDirectory": "Current Directory", "IntegrityLevel": "Integrity Level", "Product": "Product",
        "Company": "Company", "Description": "File Description", "Hashes": "File Hash", "Imphash": "IMP Hash",
        "md5": "MD5 Hash", "sha1": "SHA1 Hash", "sha256": "SHA256 Hash", "ProcessId": "Process ID",
        "ParentProcessId": "Parent Process ID", "ParentUser": "Parent User",
        "User": "username", "SubjectUserName": "username", "TargetUserName": "username", "AccountName": "username",
        "LogonId": "Logon ID", "LogonType": "Logon Type", "IpAddress": "sourceip", "WorkstationName": "Workstation Name",
        "Computer": "Machine Identifier", "ComputerName": "Machine Identifier", "Hostname": "Machine Identifier",
        "EventID": "EventID", "Provider_Name": "Provider Name", "Channel": "Channel",
        # --- files / registry / modules / pipes / services / WMI
        "TargetFilename": "Filename", "SourceFilename": "Source Filename", "ImageLoaded": "Loaded Image",
        "Signed": "Signed", "Signature": "Signature", "SignatureStatus": "Signature Status",
        "TargetObject": "Registry Key", "Details": "Registry Value Data", "NewName": "Registry New Name",
        "EventType": "Registry Event Type", "PipeName": "Pipe Name", "ServiceName": "Service Name",
        "ServiceFileName": "Service File Name", "ImagePath": "Service File Name", "StartType": "Start Type",
        "TaskName": "Task Name", "ScriptBlockText": "Script Block Text", "Payload": "Payload Data",
        "ContextInfo": "Context Info", "HostApplication": "Host Application", "SourceImage": "Source Process Path",
        "TargetImage": "Target Process Path", "GrantedAccess": "Granted Access", "CallTrace": "Call Trace",
        "StartAddress": "Start Address", "StartModule": "Start Module", "Destination": "WMI Destination",
        "Query": "WMI Query", "ShareName": "Share Name", "RelativeTargetName": "Relative Target Name",
        "ObjectName": "Object Name", "ObjectType": "Object Type", "AccessMask": "Access Mask",
        "PrivilegeList": "Privilege List", "Status": "Status", "FailureCode": "Failure Code",
        "TicketEncryptionType": "Ticket Encryption Type", "ServiceSid": "Service SID",
        # --- network / DNS / proxy / web
        "DestinationIp": "destinationip", "dst_ip": "destinationip", "DestinationIP": "destinationip",
        "SourceIp": "sourceip", "src_ip": "sourceip", "SourceIP": "sourceip", "c-ip": "sourceip",
        "DestinationPort": "destinationport", "dst_port": "destinationport", "SourcePort": "sourceport",
        "src_port": "sourceport", "Protocol": "Protocol", "Initiated": "Initiated",
        "DestinationHostname": "Destination Host Name", "SourceHostname": "Source Host Name",
        "QueryName": "DNS Query", "query": "DNS Query", "QueryResults": "DNS Response", "answer": "DNS Response",
        "record_type": "DNS Record Type", "c-uri": "URL", "cs-uri": "URL", "c-uri-query": "URL Query",
        "c-uri-extension": "URL Extension", "cs-host": "URL Host", "r-dns": "URL Host", "c-useragent": "User Agent",
        "cs-method": "HTTP Method", "sc-status": "HTTP Response Code", "cs-referrer": "HTTP Referrer",
        "cs-cookie": "HTTP Cookie", "url": "URL", "uri": "URL",
        # --- Linux / auditd
        "exe": "Process Path", "comm": "Process Name", "a0": "Argument 0", "a1": "Argument 1", "a2": "Argument 2",
        "a3": "Argument 3", "type": "Audit Type", "key": "Audit Key", "name": "Filename", "pam_user": "username",
        # --- cloud (generic)
        "eventName": "Event Name", "eventSource": "Event Source", "userIdentity.arn": "User ARN",
        "Operation": "Operation", "Workload": "Workload", "ResultStatus": "Result Status",
        "OperationName": "Operation Name", "CategoryValue": "Category", "ActivityDisplayName": "Activity Name",
        "eventType": "Event Type", "displayMessage": "Display Message",
    },
    # Sigma logsource -> extra AQL filters (AND-ed). Empty string = no filter for that key.
    "logsources": {
        "product:windows": "LOGSOURCETYPENAME(devicetype) ILIKE '%Windows%'",
        "product:linux": "LOGSOURCETYPENAME(devicetype) ILIKE '%Linux%'",
        "product:macos": "LOGSOURCETYPENAME(devicetype) ILIKE '%Mac OS%'",
        "product:azure": "LOGSOURCETYPENAME(devicetype) ILIKE '%Azure%'",
        "product:aws": "LOGSOURCETYPENAME(devicetype) ILIKE '%Amazon AWS%'",
        "product:gcp": "LOGSOURCETYPENAME(devicetype) ILIKE '%Google%'",
        "product:m365": "LOGSOURCETYPENAME(devicetype) ILIKE '%Office 365%'",
        "product:okta": "LOGSOURCETYPENAME(devicetype) ILIKE '%Okta%'",
        "product:zeek": "LOGSOURCETYPENAME(devicetype) ILIKE '%Zeek%'",
        "service:sysmon": "", "service:security": "", "service:system": "", "service:powershell": "",
        "category:proxy": "", "category:firewall": "", "category:webserver": "", "category:dns": "",
    },
    # Windows / Sysmon EventID hints per Sigma category (only used when add_eventid_hints is true)
    "eventid_hints": {
        "process_creation": [1, 4688], "network_connection": [3], "driver_load": [6], "image_load": [7],
        "create_remote_thread": [8], "raw_access_thread": [9], "process_access": [10], "file_event": [11],
        "registry_add": [12], "registry_delete": [12], "registry_set": [13], "registry_rename": [14],
        "registry_event": [12, 13, 14], "create_stream_hash": [15], "pipe_created": [17, 18],
        "wmi_event": [19, 20, 21], "dns_query": [22], "file_delete": [23, 26], "process_tampering": [25],
        "ps_script": [4104], "ps_module": [4103], "ps_classic_start": [400],
    },
}

for _c in ("process_creation", "network_connection", "file_event", "registry_event", "registry_set", "registry_add",
           "registry_delete", "image_load", "driver_load", "dns_query", "pipe_created", "process_access",
           "create_remote_thread", "wmi_event", "ps_script", "ps_module", "file_delete", "antivirus"):
    DEFAULT_MAP["logsources"].setdefault(f"category:{_c}", "")

_map_lock = threading.Lock()
_map_cache = {"mtime": None, "map": None}


def load_map():
    """Field map: defaults overlaid with aql_field_map.json (created on first use). Re-read when the file changes."""
    with _map_lock:
        try:
            if not os.path.exists(MAP_PATH) and not os.getenv("VERCEL") and not os.getenv("VERCEL_ENV"):
                with open(MAP_PATH, "w", encoding="utf-8") as f:
                    json.dump(DEFAULT_MAP, f, indent=2)
            mt = os.path.getmtime(MAP_PATH)
            if _map_cache["mtime"] == mt and _map_cache["map"]:
                return _map_cache["map"]
            with open(MAP_PATH, encoding="utf-8") as f:
                user = json.load(f)
        except (OSError, ValueError):
            user, mt = {}, None
        m = copy.deepcopy(DEFAULT_MAP)
        for k in ("defaults", "fields", "logsources", "eventid_hints"):
            if isinstance(user.get(k), dict):
                m[k].update(user[k])
        m["_lower"] = {k.lower(): v for k, v in m["fields"].items()}
        _map_cache.update(mtime=mt, map=m)
        return m


class SigmaError(ValueError):
    pass


# --------------------------------------------------------------------------- value helpers
def _q(s):
    return "'" + str(s).replace("'", "''") + "'"


_ESC = {"on": True}


def _lit(c):
    """A literal character inside a LIKE pattern."""
    if _ESC["on"] and c in "\\%_":
        return "\\" + c
    return c


def _like(v):
    """Sigma wildcards -> SQL LIKE: * -> %, ? -> _ ; Sigma escapes \\* \\? \\\\ are literal; LIKE specials escaped."""
    s, out, i = str(v), [], 0
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s) and s[i + 1] in "*?\\":
            out.append(_lit(s[i + 1]))
            i += 2
            continue
        out.append("%" if c == "*" else "_" if c == "?" else _lit(c))
        i += 1
    return "".join(out)


def _has_wild(v):
    return bool(re.search(r"(?<!\\)[*?]", str(v)))


def _encode(v, enc):
    s = str(v)
    if enc == "utf16le":
        return s.encode("utf-16-le")
    if enc == "utf16be":
        return s.encode("utf-16-be")
    if enc == "utf16":
        return b"\xff\xfe" + s.encode("utf-16-le")
    return s.encode("utf-8")


def _b64(b):
    return base64.b64encode(b).decode()


def _b64offsets(b):
    """Sigma base64offset: the 3 encodings of the value at byte offsets 0..2, trimmed to the stable middle."""
    out = []
    for i in range(3):
        enc = base64.b64encode(b" " * i + b).decode()
        start = (0, 2, 3)[i]
        end = len(enc) - (0, 3, 2)[(len(b) + i) % 3]
        out.append(enc[start:end])
    return list(dict.fromkeys(out))


def _windash(v):
    s = str(v)
    vs = [s]
    for a, b in (("-", "/"), ("/", "-")):
        if re.search(r"(^|\s)" + re.escape(a), s):
            vs.append(re.sub(r"(^|\s)" + re.escape(a), lambda m: m.group(1) + b, s))
    for d in ("–", "—", "―"):           # en / em / horizontal-bar dash
        if re.search(r"(^|\s)-", s):
            vs.append(re.sub(r"(^|\s)-", lambda m: m.group(1) + d, s))
    return list(dict.fromkeys(vs))


# --------------------------------------------------------------------------- converter
class _Ctx:
    def __init__(self, m):
        self.m = m
        self.warnings = []
        self.used = []          # rendered column expressions referenced by the rule
        self.unmapped = []

    def warn(self, w):
        if w not in self.warnings:
            self.warnings.append(w)

    def col(self, sigma_field):
        f = self.m["fields"].get(sigma_field) or self.m["_lower"].get(sigma_field.lower())
        if not f:
            f = sigma_field
            if sigma_field not in self.unmapped:
                self.unmapped.append(sigma_field)
        expr = f if ("(" in f or f.lower() in NATIVE) else '"' + f.replace('"', "") + '"'
        if expr not in self.used:
            self.used.append(expr)
        return expr

    def numeric(self, expr):
        return expr.lower() in NUMERIC_NATIVE


def _field_cond(key, values, ctx):
    parts = str(key).split("|")
    fname, mods = parts[0], [p.lower() for p in parts[1:] if p]
    known = {"contains", "startswith", "endswith", "all", "re", "i", "m", "s", "cidr", "exists", "cased", "windash",
             "base64", "base64offset", "wide", "utf16le", "utf16be", "utf16", "lt", "lte", "gt", "gte", "fieldref",
             "expand"}
    for x in mods:
        if x not in known:
            ctx.warn(f"Unsupported modifier '|{x}' on {fname} - ignored")
    if "expand" in mods:
        ctx.warn(f"'|expand' placeholders on {fname} must be replaced manually")
    if not fname:                                     # keyword search with modifiers ('|contains': ...)
        col = "UTF8(payload)"
        if col not in ctx.used:
            ctx.used.append(col)
    else:
        col = ctx.col(fname)
    vals = values if isinstance(values, list) else [values]
    if "exists" in mods:
        want = str(vals[0]).lower() in ("true", "yes", "1")
        return f"{col} IS NOT NULL" if want else f"{col} IS NULL"

    # value transformation chain (windash -> encoding -> base64)
    enc = next((e for e in ("utf16le", "utf16be", "utf16") if e in mods), "utf16le" if "wide" in mods else None)
    tv = []
    for v in vals:
        if v is None or isinstance(v, (bool, int, float)):
            tv.append(v)
            continue
        vs = _windash(v) if "windash" in mods else [v]
        if "base64" in mods or "base64offset" in mods:
            out = []
            for x in vs:
                b = _encode(x, enc)
                out += _b64offsets(b) if "base64offset" in mods else [_b64(b)]
            vs = out
        elif enc:
            ctx.warn(f"'|{enc if enc != 'utf16le' else 'wide'}' on {fname} without base64 - matched as plain text")
        tv += vs

    op = "LIKE" if "cased" in mods else "ILIKE"
    exprs = []
    for v in tv:
        if v is None:
            exprs.append(f"{col} IS NULL")
        elif "cidr" in mods:
            exprs.append(f"INCIDR({_q(v)}, {col})")
        elif "re" in mods:
            rx = str(v)
            exprs.append(f"{col} {'IMATCHES' if 'i' in mods else 'MATCHES'} {_q(rx)}")
        elif any(c in mods for c in ("lt", "lte", "gt", "gte")):
            sym = {"lt": "<", "lte": "<=", "gt": ">", "gte": ">="}[next(c for c in ("lte", "lt", "gte", "gt") if c in mods)]
            exprs.append(f"{col} {sym} {v}")
        elif "fieldref" in mods:
            exprs.append(f"{col} = {ctx.col(str(v))}")
        elif isinstance(v, bool):
            exprs.append(f"{col} ILIKE {_q(str(v).lower())}")
        elif isinstance(v, (int, float)) and not any(c in mods for c in ("contains", "startswith", "endswith")):
            exprs.append(f"{col} = {v}")
        else:
            s = str(v)
            pat = _like(s)
            if "contains" in mods:
                pat = f"%{pat}%"
            elif "startswith" in mods:
                pat = f"{pat}%"
            elif "endswith" in mods:
                pat = f"%{pat}"
            if ctx.numeric(col) and re.fullmatch(r"\d+", s) and pat == s:
                exprs.append(f"{col} = {s}")
            else:
                exprs.append(f"{col} {op} {_q(pat)}")
    if not exprs:
        return "1=1"
    if len(exprs) == 1:
        return exprs[0]
    if all(re.fullmatch(re.escape(col) + r" = -?\d+(\.\d+)?", e) for e in exprs) and "all" not in mods:
        return f"{col} IN ({', '.join(e.split(' = ', 1)[1] for e in exprs)})"
    return "(" + (" AND " if "all" in mods else " OR ").join(exprs) + ")"


def _keywords(vals, ctx):
    col = "UTF8(payload)"
    if col not in ctx.used:
        ctx.used.append(col)
    ex = [f"{col} ILIKE {_q('%' + _like(v) + '%')}" for v in vals if v is not None]
    return ex[0] if len(ex) == 1 else "(" + " OR ".join(ex) + ")"


def _selection(sel, ctx, name):
    if isinstance(sel, dict):
        if not sel:
            return "1=1"
        ex = [_field_cond(k, v, ctx) for k, v in sel.items()]
        return ex[0] if len(ex) == 1 else "(" + " AND ".join(ex) + ")"
    if isinstance(sel, list):
        if all(isinstance(x, dict) for x in sel):
            ex = [_selection(x, ctx, name) for x in sel]
            return ex[0] if len(ex) == 1 else "(" + " OR ".join(ex) + ")"
        if all(not isinstance(x, (dict, list)) for x in sel):
            return _keywords(sel, ctx)
        raise SigmaError(f"Unsupported structure in '{name}'")
    if isinstance(sel, (str, int, float)):
        return _keywords([sel], ctx)
    raise SigmaError(f"Unsupported structure in '{name}'")


_TOK = re.compile(r"\(|\)|[^\s()]+")


def _parse_condition(cond, det, ctx):
    names = [k for k in det if k not in ("condition", "timeframe")]
    toks = _TOK.findall(cond)
    pos = [0]

    def peek():
        return toks[pos[0]].lower() if pos[0] < len(toks) else None

    def take():
        t = toks[pos[0]]
        pos[0] += 1
        return t

    def ref(n):
        if n not in det:
            raise SigmaError(f"Condition references unknown selection '{n}'")
        return _selection(det[n], ctx, n)

    def expr():
        left = [term()]
        while peek() == "or":
            take()
            left.append(term())
        return left[0] if len(left) == 1 else "(" + " OR ".join(left) + ")"

    def term():
        left = [factor()]
        while peek() == "and":
            take()
            left.append(factor())
        return left[0] if len(left) == 1 else "(" + " AND ".join(left) + ")"

    def factor():
        t = peek()
        if t is None:
            raise SigmaError("Unexpected end of condition")
        if t == "not":
            take()
            inner = factor()
            return f"NOT {inner}" if inner.startswith("(") and inner.endswith(")") else f"NOT ({inner})"
        if t == "(":
            take()
            e = expr()
            if peek() != ")":
                raise SigmaError("Missing ')' in condition")
            take()
            return e
        if t in ("1", "any", "all") and pos[0] + 1 < len(toks) and toks[pos[0] + 1].lower() == "of":
            q = take().lower()
            take()
            pat = take()
            matched = names if pat.lower() == "them" else [n for n in names if fnmatch.fnmatchcase(n, pat)]
            if not matched:
                raise SigmaError(f"'{q} of {pat}' matches no selection")
            parts = [ref(n) for n in matched]
            return parts[0] if len(parts) == 1 else "(" + (" AND " if q == "all" else " OR ").join(parts) + ")"
        name = take()
        if any(c in name for c in "*?"):
            matched = [n for n in names if fnmatch.fnmatchcase(n, name)]
            if not matched:
                raise SigmaError(f"'{name}' matches no selection")
            parts = [ref(n) for n in matched]
            return parts[0] if len(parts) == 1 else "(" + " OR ".join(parts) + ")"
        return ref(name)

    e = expr()
    if pos[0] != len(toks):
        raise SigmaError(f"Could not parse condition near '{' '.join(toks[pos[0]:])}'")
    return e


_AGG = re.compile(r"^\s*count\(\s*([\w.\-]*)\s*\)\s*(?:by\s+([\w.\-,\s]+?))?\s*(>=|<=|>|<|==|=)\s*(\d+)\s*$", re.I)


def _timeframe(tf, default):
    m = re.fullmatch(r"\s*(\d+)\s*([smhdM])\s*", str(tf or ""))
    if not m:
        return default
    n, u = int(m.group(1)), m.group(2)
    if u == "s":
        return f"LAST {max(1, (n + 59) // 60)} MINUTES"
    if u == "M":
        return f"LAST {n * 30} DAYS"
    return f"LAST {n} {dict(m='MINUTES', h='HOURS', d='DAYS')[u]}"


def _logsource(ls, ctx):
    ls = ls or {}
    out = []
    for k in ("product", "service", "category"):
        v = str(ls.get(k) or "").strip().lower()
        if not v:
            continue
        flt = ctx.m["logsources"].get(f"{k}:{v}")
        if flt is None:
            ctx.warn(f"No QRadar log source mapping for {k}: {v} - add 'logsources' -> '{k}:{v}' in aql_field_map.json")
        elif flt:
            out.append(flt)
    cat = str(ls.get("category") or "").lower()
    prod = str(ls.get("product") or "").lower()
    if ctx.m["defaults"].get("add_eventid_hints") and prod in ("windows", "") and cat in ctx.m["eventid_hints"]:
        ids = ctx.m["eventid_hints"][cat]
        col = ctx.col("EventID")
        out.append(f"{col} IN ({', '.join(str(i) for i in ids)})" if len(ids) > 1 else f"{col} = {ids[0]}")
    return out


def convert(sigma_text, time_window=None):
    """-> {aql, aql_pretty, title, id, level, logsource, warnings, unmapped_fields, fields}. Raises SigmaError."""
    m = load_map()
    _ESC["on"] = bool(m["defaults"].get("like_escape", True))
    try:
        docs = [d for d in yaml.safe_load_all(sigma_text) if isinstance(d, dict)]
    except yaml.YAMLError as e:
        raise SigmaError(f"Not valid YAML: {str(e).splitlines()[0]}")
    if not docs:
        raise SigmaError("No Sigma rule found")
    rule = docs[0]
    for extra in docs[1:]:                      # Sigma collections: global part + rule parts
        for k, v in extra.items():
            if isinstance(v, dict) and isinstance(rule.get(k), dict):
                rule[k] = {**rule[k], **v}
            else:
                rule.setdefault(k, v)
    det = rule.get("detection")
    if not isinstance(det, dict) or "condition" not in det:
        raise SigmaError("Sigma rule has no 'detection' / 'condition'")
    ctx = _Ctx(m)
    if len(docs) > 1:
        ctx.warn("Rule collection (multiple YAML documents) merged into one query - review")

    conds = det["condition"] if isinstance(det["condition"], list) else [det["condition"]]
    wheres, agg = [], None
    for c in conds:
        c = str(c)
        if "|" in c:
            c, a = c.split("|", 1)
            am = _AGG.match(a)
            if am:
                agg = am.groups()
            else:
                ctx.warn(f"Aggregation '{a.strip()}' not supported - only the filter part was converted")
        wheres.append(_parse_condition(c, det, ctx))
    det_where = wheres[0] if len(wheres) == 1 else "(" + " OR ".join(wheres) + ")"
    ls_filters = _logsource(rule.get("logsource"), ctx)
    window = time_window or _timeframe(det.get("timeframe"), m["defaults"].get("time_window", "LAST 24 HOURS"))
    if det.get("timeframe") and not agg:
        ctx.warn(f"Sigma timeframe {det.get('timeframe')} used as the search window ({window})")

    where_parts = ls_filters + [det_where]
    where = " AND ".join(where_parts)

    base_cols = ["DATEFORMAT(devicetime, 'yyyy-MM-dd HH:mm:ss') AS \"Event Time\"",
                 "LOGSOURCENAME(logsourceid) AS \"Log Source\"", "QIDNAME(qid) AS \"Event Name\"",
                 "sourceip", "destinationip", "username"]
    extra = [c for c in ctx.used if c not in ("sourceip", "destinationip", "username", "UTF8(payload)")
             and "(" not in c][: int(m["defaults"].get("max_extra_columns", 8))]
    if agg:
        cf, by, op, n = agg
        op = "=" if op == "==" else op
        group = [ctx.col(g.strip()) for g in (by or "").split(",") if g.strip()]
        measure = f"UNIQUECOUNT({ctx.col(cf)})" if cf else "COUNT(*)"
        cols = group + [f"{measure} AS \"Match Count\"", "MIN(devicetime) AS \"First Seen\"",
                        "MAX(devicetime) AS \"Last Seen\""]
        tail = (f" GROUP BY {', '.join(group)}" if group else "") + f" HAVING {measure} {op} {n}"
        if not group:
            ctx.warn("count() without 'by' returns a single total row")
    else:
        cols = base_cols + extra
        tail = " ORDER BY devicetime DESC"
    aql = f"SELECT {', '.join(cols)} FROM events WHERE {where}{tail} {window}"
    pretty = "SELECT\n  " + ",\n  ".join(cols) + "\nFROM events\nWHERE " + \
             "\n  AND ".join(where_parts) + tail.replace(" GROUP BY", "\nGROUP BY").replace(" HAVING", "\nHAVING") \
             .replace(" ORDER BY", "\nORDER BY") + "\n" + window
    for f in ctx.unmapped:
        ctx.warn(f"Sigma field '{f}' is not in aql_field_map.json - used as custom property \"{f}\"; "
                 f"map it to your QRadar property name")
    if not _ESC["on"] and re.search(r"ILIKE '[^']*(?<!%)_", det_where):
        ctx.warn("Values containing '_' act as single-character wildcards in ILIKE (slightly broader match)")
    return {"aql": aql, "aql_pretty": pretty, "title": rule.get("title"), "id": rule.get("id"),
            "level": rule.get("level"), "status": rule.get("status"), "logsource": rule.get("logsource"),
            "warnings": ctx.warnings, "unmapped_fields": ctx.unmapped,
            "fields": [c for c in ctx.used if c != "UTF8(payload)"],
            # building blocks used to merge many rules into one query (see combine())
            "parts": {"ls": ls_filters, "det": det_where, "cols": [c for c in ctx.used if c not in
                      ("sourceip", "destinationip", "username", "UTF8(payload)") and "(" not in c],
                      "agg": bool(agg), "window": window}}


def combine(parts_list, max_rules=None, max_chars=None, window=None):
    """Merge converted Sigma rules into as few AQL queries as possible.

    parts_list: [(label, parts)] where parts = convert(...)["parts"]. Rules with the same log-source filters are
    OR-ed into one query (chunked by max_rules / max_chars). Aggregation rules (count() ... > N) cannot be OR-ed
    and stay as individual queries. Returns [{group, rules, aql, aql_pretty, agg}].
    """
    m = load_map()
    d = m["defaults"]
    max_rules = int(max_rules or d.get("pack_max_rules_per_query", 50))
    max_chars = int(max_chars or d.get("pack_max_query_chars", 60000))
    window = window or d.get("time_window", "LAST 24 HOURS")
    groups, order = {}, []
    for label, p in parts_list:
        if p.get("agg"):
            continue
        ls = list(p.get("ls") or [])
        # group on the platform filter (LOGSOURCETYPENAME ...); category filters such as EventID hints move
        # into each rule's own branch, so e.g. all Windows rules fit in ONE query
        key = tuple(f for f in ls if f.startswith("LOGSOURCETYPENAME"))
        rest = [f for f in ls if not f.startswith("LOGSOURCETYPENAME")]
        det = p["det"] if not rest else "(" + " AND ".join(rest + [p["det"]]) + ")"
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append((label, {**p, "det": det}))
    base_cols = ["DATEFORMAT(devicetime, 'yyyy-MM-dd HH:mm:ss') AS \"Event Time\"",
                 "LOGSOURCENAME(logsourceid) AS \"Log Source\"", "QIDNAME(qid) AS \"Event Name\"",
                 "sourceip", "destinationip", "username"]
    max_cols = int(d.get("pack_max_extra_columns", 12))
    out = []

    def emit(key, chunk):
        dets, seen = [], set()
        labels = []
        for label, p in chunk:
            labels.append(label)
            if p["det"] not in seen:                 # identical logic from different rules -> once
                seen.add(p["det"])
                dets.append(p["det"])
        cols = list(base_cols)
        for _, p in chunk:
            for c in p.get("cols") or []:
                if c not in cols and len(cols) < len(base_cols) + max_cols:
                    cols.append(c)
        det = dets[0] if len(dets) == 1 else "(\n    " + "\n    OR ".join(dets) + "\n  )"
        where_parts = list(key) + [det]
        pretty = "SELECT\n  " + ",\n  ".join(cols) + "\nFROM events\nWHERE " + "\n  AND ".join(where_parts) + \
                 "\nORDER BY devicetime DESC\n" + window
        one = re.sub(r"\s*\n\s*", " ", pretty)
        out.append({"group": " AND ".join(key) or "(no log source filter)", "rules": labels, "aql": one,
                    "aql_pretty": pretty, "agg": False})

    for key in order:
        chunk, size = [], 0
        for item in groups[key]:
            ln = len(item[1]["det"])
            if chunk and (len(chunk) >= max_rules or size + ln > max_chars):
                emit(key, chunk)
                chunk, size = [], 0
            chunk.append(item)
            size += ln
        if chunk:
            emit(key, chunk)
    return out


def annotate_rule(rule):
    """Add aql / aql_pretty / aql_warnings (or aql_error) to a Sigma rule dict in place. Returns the rule."""
    if (rule.get("type") or "").lower() != "sigma" or rule.get("aql") or rule.get("aql_error"):
        return rule
    try:
        r = convert(rule.get("content") or "")
        rule.update(aql=r["aql"], aql_pretty=r["aql_pretty"], aql_warnings=r["warnings"])
    except Exception as e:  # noqa: BLE001
        rule["aql_error"] = str(e)[:300]
    return rule


def annotate_result(res):
    """Convert every Sigma rule attached to an enrichment result (RF detection rules) - idempotent."""
    for p in res.get("platforms") or []:
        if p.get("key") == "rf_rules":
            for ru in (p.get("data") or {}).get("rules") or []:
                annotate_rule(ru)
    return res
