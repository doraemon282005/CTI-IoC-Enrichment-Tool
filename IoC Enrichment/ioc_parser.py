"""IOC extraction: IPs (v4/v6), domains, URLs and file hashes from free text / uploaded files.

Handles common defanging: hxxp, [.], (.), {.}, [dot], [:], [://]
"""
import io
import ipaddress
import re

_REFANG = [(re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", re.I), "."),
           (re.compile(r"\[:\]"), ":"), (re.compile(r"\[://\]"), "://"),
           (re.compile(r"\bhxxp", re.I), "http"), (re.compile(r"\bfxp", re.I), "ftp")]

URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`]+", re.I)
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
IPV6_RE = re.compile(r"(?<![\w:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:])", re.I)
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}\b", re.I)
HEX_RE = re.compile(r"\b[a-f0-9]{32,128}\b", re.I)
TLSH_RE = re.compile(r"\bT1[0-9A-F]{70}\b", re.I)
SSDEEP_RE = re.compile(r"(?<![\w:])\d{1,10}:[A-Za-z0-9/+]{6,}:[A-Za-z0-9/+]{6,}(?![\w:])")

HASH_LEN = {32: "md5", 40: "sha1", 56: "sha224", 64: "sha256", 96: "sha384", 128: "sha512"}
# "domains" that are really file names / code
NOT_TLD = {"exe", "dll", "bat", "ps1", "vbs", "js", "jar", "zip", "rar", "7z", "doc", "docx", "xls", "xlsx", "xlsm",
           "pdf", "txt", "log", "csv", "json", "xml", "html", "htm", "php", "asp", "aspx", "png", "jpg", "jpeg", "gif",
           "py", "sh", "tmp", "dat", "bin", "iso", "img", "lnk", "msi", "sys", "cfg", "ini", "yml", "yaml", "md"}


def refang(text):
    for rx, rep in _REFANG:
        text = rx.sub(rep, text)
    return text


def _valid_hash(h):
    return not (h.isdigit() or h.isalpha())


def extract_iocs(text):
    """-> ordered, de-duplicated list of {"ioc", "type": ip|domain|url|hash, ["hash_type"]}."""
    text = refang(text or "")
    out, seen = [], set()

    def add(ioc, typ, **extra):
        keep_case = typ == "url" or extra.get("hash_type") == "ssdeep"     # base64 / paths are case-sensitive
        val = ioc if keep_case else ioc.lower()
        key = (typ, val)
        if key in seen:
            return
        seen.add(key)
        out.append({"ioc": val, "type": typ, **extra})

    spans = []
    for m in URL_RE.finditer(text):
        url = m.group(0).rstrip(".,;:)]}>'\"")
        add(url, "url")
        spans.append((m.start(), m.start() + len(url)))
    rest = "".join(" " if any(a <= i < b for a, b in spans) else ch for i, ch in enumerate(text)) if spans else text

    for m in TLSH_RE.finditer(rest):
        add(m.group(0).upper(), "hash", hash_type="tlsh")
    for m in SSDEEP_RE.finditer(rest):
        add(m.group(0), "hash", hash_type="ssdeep")
    for m in HEX_RE.finditer(rest):
        h = m.group(0)
        if len(h) in HASH_LEN and _valid_hash(h):
            add(h, "hash", hash_type=HASH_LEN[len(h)])
    for m in IPV4_RE.finditer(rest):
        add(m.group(0), "ip")
    for m in IPV6_RE.finditer(rest):
        cand = m.group(0)
        if cand.count(":") >= 2:
            try:
                add(str(ipaddress.IPv6Address(cand)), "ip")
            except ValueError:
                pass
    for m in DOMAIN_RE.finditer(rest):
        d = m.group(0).lower().strip(".")
        tld = d.rsplit(".", 1)[-1]
        if tld in NOT_TLD or IPV4_RE.fullmatch(d):
            continue
        add(d, "domain")
    return out


def count_types(iocs):
    c = {"ip": 0, "domain": 0, "url": 0, "hash": 0}
    for i in iocs:
        c[i["type"]] = c.get(i["type"], 0) + 1
    return c


def read_file(filename, data):
    """Uploaded .txt/.csv/.tsv/.log/.xlsx/.xlsm -> plain text."""
    name = (filename or "").lower()
    if name.endswith((".xlsx", ".xlsm")):
        from openpyxl import load_workbook
        wb = load_workbook(io.BytesIO(data), read_only=True, data_only=True)
        parts = []
        for ws in wb.worksheets:
            for row in ws.iter_rows(values_only=True):
                parts.extend(str(v) for v in row if v not in (None, ""))
        return "\n".join(parts)
    if name.endswith((".txt", ".csv", ".tsv", ".log", ".ioc", ".md", ".json")) or "." not in name:
        for enc in ("utf-8-sig", "utf-16", "latin-1"):
            try:
                return data.decode(enc)
            except UnicodeDecodeError:
                continue
    raise ValueError("Unsupported file type - use .txt, .csv, .tsv, .log or .xlsx")
