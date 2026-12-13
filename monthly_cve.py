#!/usr/bin/env python3
"""
cve_monthly.py  -  Monthly CVE report in Excel (for learning / tracking)
=========================================================================

What it does
------------
1. Downloads every CVE PUBLISHED (new) in a time window from the NIST
   National Vulnerability Database (NVD) API 2.0.
   Optionally also grabs older CVEs UPDATED in that window (--include-updated).
2. Pulls CISA's "Known Exploited Vulnerabilities" (KEV) list and flags any CVE
   that attackers are actively exploiting in the wild.
3. Works out what each CVE affects from its CPE data: vendor, product, versions,
   and TYPE (Application / Operating system / Hardware device), plus a best-guess
   device category (router, firewall, camera, printer, browser, WordPress plugin...).
4. Saves ONE organized Excel workbook with tabs:
      Summary | Actively Exploited | Critical & High | All CVEs |
      Applications | Operating Systems | Hardware Devices | Not Analyzed Yet |
      Affected Products | Device Categories | Top Vendors | Weakness Types (CWE) | Guide

Run it in VS Code
-----------------
  1. pip install -r requirements.txt     (or: pip install requests openpyxl)
  2. Press F5 and pick "Last month (recommended)", or click the Run button.
  The Excel file opens automatically when it's done (Windows).

Command line
------------
  python cve_monthly.py                      # last 30 days
  python cve_monthly.py --last-month --include-updated   # best for a monthly run
  python cve_monthly.py --month 2026-11      # a specific month
  python cve_monthly.py --min-severity HIGH  # only HIGH and CRITICAL
  python cve_monthly.py --csv                # also save CSV files + summary.txt

Optional: set a free NVD API key (NVD_API_KEY) to download ~10x faster:
  https://nvd.nist.gov/developers/request-an-api-key
"""

import argparse
import csv
import os
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

missing = []
try:
    import requests
except ImportError:
    missing.append("requests")
try:
    from openpyxl import Workbook, load_workbook
    from openpyxl.worksheet.datavalidation import DataValidation
    from openpyxl.chart import BarChart, PieChart, Reference
    from openpyxl.chart.label import DataLabelList
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter
    from openpyxl.worksheet.table import Table, TableStyleInfo
except ImportError:
    missing.append("openpyxl")
if missing:
    sys.exit("Missing packages. In the VS Code terminal run:\n"
             f"    pip install {' '.join(missing)}")

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
PAGE_SIZE = 2000          # NVD maximum per request
MAX_RANGE_DAYS = 120      # NVD maximum date range per query

TRACKER_FILE = "CVE_Tracker.xlsx"
STATUS_CHOICES = ["Open", "In Progress", "Closed", "Ignored"]
# Anything you type in the Status column that matches one of these = never show again
CLOSED_STATUSES = {"closed", "ignored", "ignore", "done", "fixed", "patched",
                   "resolved", "n/a", "na", "not applicable", "not relevant"}

PART_NAMES = {"a": "Application", "o": "Operating system", "h": "Hardware/device"}
SEVERITY_ORDER = {"UNSCORED": -1, "NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

# Keyword -> category guess, checked against product names + description (lowercase).
DEVICE_KEYWORDS = [
    ("Router / modem",             ["router", "modem", "gateway", "tp-link", "d-link", "netgear", "tenda", "totolink", "linksys", "draytek"]),
    ("Firewall / VPN",             ["firewall", "vpn", "fortigate", "fortios", "palo alto", "pan-os", "asa ", "sonicwall", "globalprotect", "ivanti connect"]),
    ("Network switch / AP",        ["switch", "access point", "wireless controller", "aruba", "ubiquiti", "unifi", "cisco ios", "junos"]),
    ("Camera / NVR / DVR",         ["camera", "ip cam", "nvr", "dvr", "hikvision", "dahua", "surveillance"]),
    ("Printer",                    ["printer", "print server", "laserjet", "cups"]),
    ("NAS / storage",              [" nas", "synology", "qnap", "storage", "backup"]),
    ("Industrial (ICS/PLC/SCADA)", ["plc", "scada", " ics", "hmi", "simatic", "schneider", "rockwell", "modbus"]),
    ("Medical device",             ["medical", "infusion", "patient monitor", "dicom"]),
    ("Mobile (Android/iOS)",       ["android", "ios ", "iphone", "ipad", "mobile app"]),
    ("Desktop/server OS",          ["windows", "linux kernel", "macos", "ubuntu", "red hat", "debian", "freebsd"]),
    ("Web browser",                ["chrome", "firefox", "safari", " edge", "chromium", "webkit"]),
    ("WordPress / CMS plugin",     ["wordpress", "plugin", "joomla", "drupal", "woocommerce"]),
    ("Database",                   ["database", "mysql", "postgresql", "sql server", "oracle database", "mongodb", "redis"]),
    ("Virtualization / cloud",     ["vmware", "esxi", "hypervisor", "kubernetes", "docker", "virtualbox"]),
    ("IoT / smart device",         ["iot", "smart ", "firmware", "embedded"]),
    ("Library / dev package",      ["library", "npm", "pypi", "package", "sdk", "framework"]),
]

# Plain-English names for common CWE weakness IDs (for the CWE tab)
CWE_NAMES = {
    "CWE-20": "Improper input validation", "CWE-22": "Path traversal",
    "CWE-74": "Injection", "CWE-77": "Command injection",
    "CWE-78": "OS command injection", "CWE-79": "Cross-site scripting (XSS)",
    "CWE-80": "Basic XSS", "CWE-89": "SQL injection", "CWE-94": "Code injection",
    "CWE-119": "Memory buffer bounds error", "CWE-120": "Classic buffer overflow",
    "CWE-121": "Stack-based buffer overflow", "CWE-122": "Heap-based buffer overflow",
    "CWE-125": "Out-of-bounds read", "CWE-190": "Integer overflow",
    "CWE-200": "Sensitive information exposure", "CWE-269": "Improper privilege management",
    "CWE-276": "Incorrect default permissions", "CWE-284": "Improper access control",
    "CWE-287": "Improper authentication", "CWE-306": "Missing authentication for critical function",
    "CWE-352": "Cross-site request forgery (CSRF)", "CWE-362": "Race condition",
    "CWE-400": "Uncontrolled resource consumption (DoS)", "CWE-401": "Memory leak",
    "CWE-416": "Use after free", "CWE-427": "Uncontrolled search path",
    "CWE-434": "Unrestricted file upload", "CWE-476": "NULL pointer dereference",
    "CWE-502": "Insecure deserialization", "CWE-601": "Open redirect",
    "CWE-611": "XML external entity (XXE)", "CWE-639": "Authorization bypass via user-controlled key (IDOR)",
    "CWE-732": "Incorrect permission assignment", "CWE-770": "Resource allocation without limits",
    "CWE-787": "Out-of-bounds write", "CWE-798": "Hard-coded credentials",
    "CWE-862": "Missing authorization", "CWE-863": "Incorrect authorization",
    "CWE-918": "Server-side request forgery (SSRF)", "CWE-1321": "Prototype pollution",
}


# =========================================================================== download

def nvd_time(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000")


def split_range(start, end, max_days=MAX_RANGE_DAYS):
    chunks, cur = [], start
    while cur < end:
        nxt = min(cur + timedelta(days=max_days), end)
        chunks.append((cur, nxt))
        cur = nxt
    return chunks


def get_json(session, url, params, delay, retries=6):
    for attempt in range(retries):
        try:
            r = session.get(url, params=params, timeout=60)
            if r.status_code == 200:
                time.sleep(delay)
                return r.json()
            if r.status_code in (403, 429, 500, 502, 503, 504):
                wait = 10 * (attempt + 1)
                print(f"   NVD returned {r.status_code}, waiting {wait}s and retrying...")
                time.sleep(wait)
                continue
            r.raise_for_status()
        except requests.RequestException as e:
            wait = 10 * (attempt + 1)
            print(f"   Network error ({e}); retrying in {wait}s...")
            time.sleep(wait)
    sys.exit("Gave up after several retries. Check your internet connection or try later.")


def fetch_nvd(start, end, date_field, api_key=None):
    """date_field: 'pub' (published) or 'lastMod' (last modified)"""
    session = requests.Session()
    if api_key:
        session.headers["apiKey"] = api_key
    delay = 0.7 if api_key else 6.5   # NVD: 50 req/30s with key, 5 req/30s without

    results = []
    for s, e in split_range(start, end):
        start_index = 0
        while True:
            params = {
                f"{date_field}StartDate": nvd_time(s),
                f"{date_field}EndDate": nvd_time(e),
                "resultsPerPage": PAGE_SIZE,
                "startIndex": start_index,
            }
            data = get_json(session, NVD_URL, params, delay)
            vulns = data.get("vulnerabilities", [])
            total = data.get("totalResults", 0)
            results.extend(vulns)
            start_index += len(vulns)
            print(f"   {s.date()} -> {e.date()}: downloaded {start_index}/{total}")
            if start_index >= total or not vulns:
                break
    return results


def fetch_cve_ids(ids, api_key=None):
    """Download specific CVEs by ID (used for older CVEs CISA newly flagged as exploited)."""
    session = requests.Session()
    if api_key:
        session.headers["apiKey"] = api_key
    delay = 0.7 if api_key else 6.5
    out = []
    for i, cid in enumerate(ids, 1):
        data = get_json(session, NVD_URL, {"cveId": cid}, delay)
        out.extend(data.get("vulnerabilities", []))
        print(f"   {i}/{len(ids)} {cid}")
    return out


def fetch_kev():
    try:
        r = requests.get(KEV_URL, timeout=60)
        r.raise_for_status()
        return {v["cveID"]: v for v in r.json().get("vulnerabilities", [])}
    except Exception as e:
        print(f"   Warning: could not download CISA KEV list ({e}). Continuing without it.")
        return {}


# =========================================================================== parse

def english_description(cve):
    for d in cve.get("descriptions", []):
        if d.get("lang") == "en":
            return d.get("value", "").strip()
    return ""


def best_cvss(cve):
    """(score, severity, version, vector) - newest CVSS version, NVD's Primary score preferred."""
    metrics = cve.get("metrics", {})
    for key, ver in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"),
                     ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        entries = metrics.get(key) or []
        if not entries:
            continue
        m = sorted(entries, key=lambda x: x.get("type") != "Primary")[0]
        data = m.get("cvssData", {})
        severity = (data.get("baseSeverity") or m.get("baseSeverity") or "").upper()
        return data.get("baseScore", ""), severity, ver, data.get("vectorString", "")
    return "", "UNSCORED", "", ""


def cwes(cve):
    out = []
    for w in cve.get("weaknesses", []):
        for d in w.get("description", []):
            val = d.get("value", "")
            if val and val not in out and not val.startswith("NVD-CWE"):
                out.append(val)
    return out


def version_text(match, cpe_version):
    parts = []
    if match.get("versionStartIncluding"):
        parts.append(f">= {match['versionStartIncluding']}")
    if match.get("versionStartExcluding"):
        parts.append(f"> {match['versionStartExcluding']}")
    if match.get("versionEndIncluding"):
        parts.append(f"<= {match['versionEndIncluding']}")
    if match.get("versionEndExcluding"):
        parts.append(f"< {match['versionEndExcluding']}")
    if parts:
        return ", ".join(parts)
    if cpe_version in ("*", ""):
        return "all versions"
    if cpe_version == "-":
        return "n/a"
    return cpe_version


def affected_products(cve):
    seen, out = set(), []
    for config in cve.get("configurations", []):
        for node in config.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable"):
                    continue   # non-vulnerable entries are just "runs on" context
                cpe = m.get("criteria", "")
                p = cpe.split(":")
                if len(p) < 6:
                    continue
                row = {
                    "type": PART_NAMES.get(p[2], p[2]),
                    "vendor": p[3].replace("_", " "),
                    "product": p[4].replace("_", " "),
                    "versions": version_text(m, p[5]),
                    "cpe": cpe,
                }
                key = (row["vendor"], row["product"], row["versions"])
                if key not in seen:
                    seen.add(key)
                    out.append(row)
    return out


def guess_categories(text):
    text = " " + text.lower() + " "
    return [name for name, words in DEVICE_KEYWORDS if any(w in text for w in words)]


def build_rows(vulns, kev, reason_by_id):
    cve_rows, product_rows = [], []
    for v in vulns:
        cve = v["cve"]
        cid = cve["id"]
        desc = english_description(cve)
        score, sev, cvss_ver, vector = best_cvss(cve)
        prods = affected_products(cve)
        k = kev.get(cid)

        if not prods and k:   # NVD hasn't analyzed it yet -> use KEV's vendor/product
            prods = [{"type": "Unknown (from CISA KEV)", "vendor": k.get("vendorProject", ""),
                      "product": k.get("product", ""), "versions": "see advisory", "cpe": ""}]

        types = sorted({p["type"] for p in prods}) or ["Not analyzed yet"]
        vendors = sorted({p["vendor"] for p in prods})
        products = sorted({f"{p['vendor']} {p['product']}" for p in prods})
        cats = guess_categories(" ".join(products) + " " + desc)
        if any(p["type"] == "Hardware/device" for p in prods) and not cats:
            cats = ["Hardware device (other)"]
        if not cats:
            cats = ["Other / unknown"]

        row = {
            "cve_id": cid,
            "severity": sev,
            "cvss_score": score,
            "actively_exploited_KEV": "YES" if k else "",
            "affects_type": "; ".join(types),
            "device_category_guess": "; ".join(cats),
            "vendors": "; ".join(vendors),
            "products_affected": "; ".join(products[:15]) + (" ..." if len(products) > 15 else ""),
            "weakness_cwe": "; ".join(cwes(cve)),
            "description": desc,
            "published": cve.get("published", "")[:10],
            "last_modified": cve.get("lastModified", "")[:10],
            "nvd_status": cve.get("vulnStatus", ""),
            "included_because": reason_by_id.get(cid, "New"),
            "kev_date_added": k.get("dateAdded", "") if k else "",
            "kev_ransomware_use": k.get("knownRansomwareCampaignUse", "") if k else "",
            "cvss_version": cvss_ver,
            "cvss_vector": vector,
            "nvd_link": f"https://nvd.nist.gov/vuln/detail/{cid}",
        }
        cve_rows.append(row)
        for p in prods:
            product_rows.append({
                "cve_id": cid, "severity": sev, "cvss_score": score,
                "actively_exploited_KEV": row["actively_exploited_KEV"],
                "type": p["type"], "vendor": p["vendor"], "product": p["product"],
                "versions": p["versions"], "device_category_guess": row["device_category_guess"],
                "cpe": p["cpe"],
            })
    return cve_rows, product_rows


# =========================================================================== Excel

CVE_COLUMNS = [  # (key, header, width)
    ("cve_id", "CVE ID", 17), ("severity", "Severity", 11), ("cvss_score", "CVSS", 7),
    ("actively_exploited_KEV", "Exploited (KEV)", 11), ("affects_type", "Affects Type", 20),
    ("device_category_guess", "Device / Category (guess)", 28), ("vendors", "Vendor(s)", 22),
    ("products_affected", "Products Affected", 40), ("weakness_cwe", "Weakness (CWE)", 15),
    ("description", "Description", 90), ("published", "Published", 12),
    ("last_modified", "Last Modified", 13), ("nvd_status", "NVD Status", 18),
    ("included_because", "Included Because", 19), ("kev_date_added", "KEV Date Added", 13),
    ("kev_ransomware_use", "Ransomware Use", 14), ("cvss_version", "CVSS Ver", 9),
    ("cvss_vector", "CVSS Vector", 45),
]
PRODUCT_COLUMNS = [
    ("cve_id", "CVE ID", 17), ("severity", "Severity", 11), ("cvss_score", "CVSS", 7),
    ("actively_exploited_KEV", "Exploited (KEV)", 11), ("type", "Type", 18),
    ("vendor", "Vendor", 22), ("product", "Product", 32), ("versions", "Affected Versions", 28),
    ("device_category_guess", "Device / Category (guess)", 28), ("cpe", "CPE", 60),
]

SEV_STYLE = {   # fill colour, font colour
    "CRITICAL": ("7B0000", "FFFFFF"), "HIGH": ("E65100", "FFFFFF"),
    "MEDIUM": ("FFD54F", "000000"), "LOW": ("81C784", "000000"),
    "NONE": ("E0E0E0", "000000"), "UNSCORED": ("BDBDBD", "000000"),
}
FILLS = {k: PatternFill("solid", start_color=f) for k, (f, _) in SEV_STYLE.items()}
FONTS = {k: Font(color=c, bold=True) for k, (_, c) in SEV_STYLE.items()}
KEV_FILL = PatternFill("solid", start_color="C62828")
KEV_FONT = Font(color="FFFFFF", bold=True)
LINK_FONT = Font(color="0563C1", underline="single")
TITLE_FONT = Font(size=20, bold=True, color="1F3864")
SECTION_FONT = Font(size=13, bold=True, color="1F3864")
HEADER_FILL = PatternFill("solid", start_color="1F3864")
HEADER_FONT = Font(color="FFFFFF", bold=True)
_table_count = [0]


def to_date(s):
    try:
        return datetime.strptime(s, "%Y-%m-%d").date()
    except (TypeError, ValueError):
        return s


def add_data_sheet(wb, title, rows, columns, note=None):
    """A tab with a filterable Excel table, frozen header, colours and NVD links."""
    ws = wb.create_sheet(title)
    start_row = 1
    if note:
        ws.cell(row=1, column=1, value=note).font = Font(italic=True, color="555555")
        start_row = 3

    for c, (_, header, width) in enumerate(columns, 1):
        cell = ws.cell(row=start_row, column=c, value=header)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
        cell.alignment = Alignment(wrap_text=True, vertical="center")
        ws.column_dimensions[get_column_letter(c)].width = width
    ws.row_dimensions[start_row].height = 30

    if not rows:
        ws.cell(row=start_row + 1, column=1, value="(none in this period)")
        return ws

    keys = [k for k, _, _ in columns]
    for r_i, row in enumerate(rows, start_row + 1):
        for c_i, key in enumerate(keys, 1):
            val = row.get(key, "")
            if key in ("published", "last_modified", "kev_date_added"):
                val = to_date(val)
            cell = ws.cell(row=r_i, column=c_i, value=val)
            if key in ("published", "last_modified", "kev_date_added") and val:
                cell.number_format = "yyyy-mm-dd"
            elif key == "cve_id":
                cell.hyperlink = f"https://nvd.nist.gov/vuln/detail/{val}"
                cell.font = LINK_FONT
            elif key == "severity" and val in FILLS:
                cell.fill, cell.font = FILLS[val], FONTS[val]
                cell.alignment = Alignment(horizontal="center")
            elif key == "actively_exploited_KEV" and val:
                cell.fill, cell.font = KEV_FILL, KEV_FONT
                cell.alignment = Alignment(horizontal="center")
            elif key == "cvss_score":
                cell.alignment = Alignment(horizontal="center")

    last = f"{get_column_letter(len(columns))}{start_row + len(rows)}"
    _table_count[0] += 1
    tbl = Table(displayName=f"T{_table_count[0]}_{''.join(ch for ch in title if ch.isalnum())}",
                ref=f"A{start_row}:{last}")
    tbl.tableStyleInfo = TableStyleInfo(name="TableStyleLight9", showRowStripes=True)
    ws.add_table(tbl)
    ws.freeze_panes = ws.cell(row=start_row + 1, column=2)
    return ws


def add_count_sheet(wb, title, rows, headers, widths, note=None):
    """Simple ranked table (categories, vendors, CWEs)."""
    cols = [(h, h, w) for h, w in zip(headers, widths)]
    dict_rows = [dict(zip(headers, r)) for r in rows]
    return add_data_sheet(wb, title, dict_rows, cols, note)


def write_section(ws, row, title, pairs, header=("Item", "Count")):
    """Write a small 2-column table on the Summary tab; returns (first_data_row, last_data_row)."""
    ws.cell(row=row, column=1, value=title).font = SECTION_FONT
    for c, h in enumerate(header, 1):
        cell = ws.cell(row=row + 1, column=c, value=h)
        cell.font, cell.fill = HEADER_FONT, HEADER_FILL
    r = row + 2
    for name, count in pairs:
        ws.cell(row=r, column=1, value=name)
        ws.cell(row=r, column=2, value=count)
        if name in FILLS:
            ws.cell(row=r, column=1).fill = FILLS[name]
            ws.cell(row=r, column=1).font = FONTS[name]
        r += 1
    return row + 1, r - 1


def add_bar(ws, title, header_row, last_row, anchor, color="1F3864", horizontal=False):
    if last_row <= header_row:
        return
    ch = BarChart()
    ch.type = "bar" if horizontal else "col"
    ch.title, ch.legend = title, None
    ch.height, ch.width = 7.5, 15
    ch.add_data(Reference(ws, min_col=2, min_row=header_row, max_row=last_row), titles_from_data=True)
    ch.set_categories(Reference(ws, min_col=1, min_row=header_row + 1, max_row=last_row))
    ch.series[0].graphicalProperties.solidFill = color
    ch.dataLabels = DataLabelList()
    ch.dataLabels.showVal = True
    ch.dataLabels.showSerName = ch.dataLabels.showCatName = ch.dataLabels.showLegendKey = False
    ch.x_axis.delete = ch.y_axis.delete = False   # openpyxl 3.1 hides axes by default
    if horizontal:
        ch.y_axis.majorGridlines = None
        ch.x_axis.scaling.orientation = "maxMin"   # biggest at top
        ch.height = 9
    ws.add_chart(ch, anchor)


def write_excel(path, cve_rows, product_rows, start, end):
    wb = Workbook()
    ws = wb.active
    ws.title = "Summary"
    ws.sheet_view.showGridLines = False
    ws.column_dimensions["A"].width = 34
    ws.column_dimensions["B"].width = 12

    kev_rows = [r for r in cve_rows if r["actively_exploited_KEV"]]
    crit_high = [r for r in cve_rows if r["severity"] in ("CRITICAL", "HIGH")]
    sev = Counter(r["severity"] for r in cve_rows)

    def has_type(r, t):
        return t in r["affects_type"].split("; ")

    # ---------- Summary tab
    ws["A1"] = "CVE Monthly Report"
    ws["A1"].font = TITLE_FONT
    ws["A2"] = f"Period: {start:%B %d, %Y}  to  {(end - timedelta(seconds=1)):%B %d, %Y}"
    ws["A3"] = f"Generated: {datetime.now():%Y-%m-%d %H:%M}   |   Sources: NIST NVD, CISA KEV"
    ws["A3"].font = Font(italic=True, color="555555")

    key_numbers = [
        ("Total CVEs", len(cve_rows)),
        ("Actively exploited (CISA KEV)", len(kev_rows)),
        ("Critical", sev.get("CRITICAL", 0)),
        ("High", sev.get("HIGH", 0)),
        ("Affect hardware/devices", sum(has_type(r, "Hardware/device") for r in cve_rows)),
        ("Not analyzed by NVD yet", sum(has_type(r, "Not analyzed yet") for r in cve_rows)),
    ]
    h, last = write_section(ws, 5, "Key numbers", key_numbers, ("Metric", "Value"))
    for r in range(h + 1, last + 1):
        ws.cell(row=r, column=2).font = Font(bold=True, size=12)
    ws.cell(row=h + 2, column=2).font = Font(bold=True, size=12, color="C62828")

    sev_pairs = [(s, sev.get(s, 0)) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNSCORED")]
    h, last = write_section(ws, 14, "By severity", sev_pairs, ("Severity", "CVEs"))
    add_bar(ws, "CVEs by severity", h, last, "D5", color="C62828")

    types = Counter(t for r in cve_rows for t in r["affects_type"].split("; "))
    h, last = write_section(ws, 22, "By what it affects", types.most_common(), ("Type", "CVEs"))
    if last > h:
        pie = PieChart()
        pie.title, pie.height, pie.width = "What the CVEs affect", 7.5, 15
        pie.add_data(Reference(ws, min_col=2, min_row=h, max_row=last), titles_from_data=True)
        pie.set_categories(Reference(ws, min_col=1, min_row=h + 1, max_row=last))
        pie.dataLabels = DataLabelList()
        pie.dataLabels.showPercent = True
        pie.dataLabels.showVal = pie.dataLabels.showSerName = pie.dataLabels.showCatName = False
        pie.dataLabels.showLegendKey = False
        ws.add_chart(pie, "D21")

    cats = Counter(c for r in cve_rows for c in r["device_category_guess"].split("; ") if c)
    h, last = write_section(ws, 37, "Top device / categories (guess)", cats.most_common(10), ("Category", "CVEs"))
    add_bar(ws, "Top device categories", h, last, "D37", horizontal=True)

    vendor_cves = defaultdict(set)
    for p in product_rows:
        vendor_cves[p["vendor"]].add(p["cve_id"])
    vendor_counts = Counter({v: len(s) for v, s in vendor_cves.items()})
    h, last = write_section(ws, 53, "Top 10 vendors", vendor_counts.most_common(10), ("Vendor", "CVEs"))
    add_bar(ws, "Top vendors", h, last, "D53", color="2E7D32", horizontal=True)

    ws.cell(row=69, column=1, value="Tip: click any tab below. Every table can be filtered with the arrows "
            "in its header row, and every CVE ID links to its NVD page.").font = Font(italic=True, color="555555")

    # ---------- Data tabs
    by_score = lambda rows: sorted(rows, key=lambda r: -float(r["cvss_score"] or 0))
    add_data_sheet(wb, "Actively Exploited", by_score(kev_rows), CVE_COLUMNS,
                   "CISA says attackers are using these in the wild. Patch these first.")
    add_data_sheet(wb, "Critical & High", by_score(crit_high), CVE_COLUMNS)
    add_data_sheet(wb, "All CVEs", cve_rows, CVE_COLUMNS)
    add_data_sheet(wb, "Applications", by_score([r for r in cve_rows if has_type(r, "Application")]),
                   CVE_COLUMNS, "Software: apps, web apps, plugins, libraries.")
    add_data_sheet(wb, "Operating Systems", by_score([r for r in cve_rows if has_type(r, "Operating system")]),
                   CVE_COLUMNS, "Operating systems AND device firmware (router/camera firmware is listed as an OS in CPE).")
    add_data_sheet(wb, "Hardware Devices", by_score([r for r in cve_rows if has_type(r, "Hardware/device")]),
                   CVE_COLUMNS, "Physical devices: routers, cameras, PLCs, printers, etc.")
    add_data_sheet(wb, "Not Analyzed Yet", [r for r in cve_rows if has_type(r, "Not analyzed yet")],
                   CVE_COLUMNS, "NVD hasn't added product data yet. Re-run next month with --include-updated.")
    add_data_sheet(wb, "Affected Products", product_rows, PRODUCT_COLUMNS,
                   "One row per CVE x product. Filter by Vendor, Product or Type.")

    # Device categories tab
    cat_stats = defaultdict(lambda: Counter())
    for r in cve_rows:
        for c in r["device_category_guess"].split("; "):
            cat_stats[c]["total"] += 1
            cat_stats[c][r["severity"]] += 1
            if r["actively_exploited_KEV"]:
                cat_stats[c]["kev"] += 1
    rows = sorted(([c, s["total"], s["CRITICAL"], s["HIGH"], s["MEDIUM"], s["LOW"], s["kev"]]
                   for c, s in cat_stats.items()), key=lambda x: -x[1])
    add_count_sheet(wb, "Device Categories", rows,
                    ["Category", "Total CVEs", "Critical", "High", "Medium", "Low", "Exploited (KEV)"],
                    [30, 12, 10, 10, 10, 10, 15], "Best guess from product names and descriptions.")

    # Vendors tab
    sev_by_id = {r["cve_id"]: r for r in cve_rows}
    rows = []
    for v, ids in vendor_cves.items():
        rs = [sev_by_id[i] for i in ids if i in sev_by_id]
        rows.append([v, len(ids), sum(x["severity"] == "CRITICAL" for x in rs),
                     sum(x["severity"] == "HIGH" for x in rs),
                     sum(bool(x["actively_exploited_KEV"]) for x in rs)])
    rows.sort(key=lambda x: -x[1])
    add_count_sheet(wb, "Top Vendors", rows,
                    ["Vendor", "Total CVEs", "Critical", "High", "Exploited (KEV)"], [30, 12, 10, 10, 15])

    # CWE tab
    cwe_count = Counter(c for r in cve_rows for c in r["weakness_cwe"].split("; ") if c)
    rows = [[c, CWE_NAMES.get(c, ""), n, f"https://cwe.mitre.org/data/definitions/{c.split('-')[-1]}.html"]
            for c, n in cwe_count.most_common()]
    add_count_sheet(wb, "Weakness Types (CWE)", rows, ["CWE", "What it means", "CVEs", "Learn more"],
                    [12, 50, 10, 55], "The type of bug behind each CVE. Great for learning common flaw types.")

    # Guide tab
    g = wb.create_sheet("Guide")
    g.column_dimensions["A"].width = 26
    g.column_dimensions["B"].width = 100
    g["A1"] = "How to read this report"
    g["A1"].font = TITLE_FONT
    guide = [
        ("CVE", "Common Vulnerabilities and Exposures - a unique ID for one publicly known security flaw."),
        ("CVSS score", "0-10 severity score. 9.0-10 Critical, 7.0-8.9 High, 4.0-6.9 Medium, 0.1-3.9 Low."),
        ("Exploited (KEV)", "YES = on CISA's Known Exploited Vulnerabilities list: attackers are actively using it."),
        ("Ransomware Use", "'Known' = CISA has seen ransomware groups use this CVE."),
        ("Affects Type", "From CPE data. Application = software. Operating system = OS or device firmware. Hardware/device = the physical device."),
        ("Device / Category", "A keyword-based GUESS (router, camera, browser...). Always confirm with the vendor advisory."),
        ("Weakness (CWE)", "The kind of bug, e.g. CWE-79 = XSS, CWE-89 = SQL injection. See the Weakness Types tab."),
        ("CPE", "Common Platform Enumeration - the standard ID for a product: cpe:2.3:type:vendor:product:version:..."),
        ("NVD Status", "Analyzed = NVD finished. Awaiting Analysis / Received = product data may be missing for now."),
        ("Included Because", "New = published this period. Updated = older CVE that changed this period."),
        ("Filtering", "Each tab is an Excel table: click the arrows in the header row to filter or sort."),
        ("Links", "Click a CVE ID to open its NVD page with references and vendor advisories."),
    ]
    for i, (term, text) in enumerate(guide, 3):
        g.cell(row=i, column=1, value=term).font = Font(bold=True)
        g.cell(row=i, column=2, value=text).alignment = Alignment(wrap_text=True, vertical="top")

    # Tab colours
    colors = {"Summary": "1F3864", "Actively Exploited": "C62828", "Critical & High": "E65100",
              "Guide": "757575"}
    for name, col in colors.items():
        wb[name].sheet_properties.tabColor = col

    # Save (if the file is open in Excel, Windows locks it -> save under a new name)
    try:
        wb.save(path)
    except PermissionError:
        base, ext = os.path.splitext(path)
        path = f"{base}_{datetime.now():%H%M%S}{ext}"
        print("   The report was open in Excel, so saving a copy with a new name instead.")
        wb.save(path)
    return path


# =========================================================================== tracker

TRACKER_COLUMNS = [
    ("cve_id", "CVE ID", 17), ("status", "Status", 13), ("notes", "My Notes", 40),
    ("first_seen", "First Reported", 14), ("severity", "Severity", 11), ("cvss_score", "CVSS", 7),
    ("actively_exploited_KEV", "Exploited (KEV)", 11), ("affects_type", "Affects Type", 20),
    ("device_category_guess", "Device / Category (guess)", 28), ("vendors", "Vendor(s)", 22),
    ("products_affected", "Products Affected", 40), ("weakness_cwe", "Weakness (CWE)", 15),
    ("nvd_status", "NVD Status", 18), ("last_change", "Last Change Noticed", 34),
    ("last_checked", "Last Checked", 13), ("description", "Description", 90),
]


def is_closed(status):
    return str(status or "").strip().lower() in CLOSED_STATUSES


def check_tracker_writable(path):
    """Fail early (before a long download) if Excel has the tracker open."""
    if not os.path.exists(path):
        return
    try:
        with open(path, "r+b"):
            pass
    except PermissionError:
        sys.exit(f"\n{os.path.basename(path)} is open in Excel. Save and close it, then run again.")


def load_tracker(path):
    """Read the tracker workbook -> {cve_id: {key: value}}. Works even if you sorted/filtered it."""
    if not os.path.exists(path):
        return {}
    wb = load_workbook(path)
    ws = wb["Tracker"] if "Tracker" in wb.sheetnames else wb.active
    header_to_key = {h.lower(): k for k, h, _ in TRACKER_COLUMNS}
    header_row, col_keys = None, {}
    for row in ws.iter_rows(min_row=1, max_row=10):
        names = [str(c.value).strip().lower() if c.value is not None else "" for c in row]
        if "cve id" in names:
            header_row = row[0].row
            col_keys = {i: header_to_key[n] for i, n in enumerate(names) if n in header_to_key}
            break
    if header_row is None:
        print(f"   Warning: couldn't find the header row in {path}; starting a fresh tracker.")
        return {}
    data = {}
    for row in ws.iter_rows(min_row=header_row + 1, values_only=True):
        rec = {col_keys[i]: ("" if v is None else v) for i, v in enumerate(row) if i in col_keys}
        cid = str(rec.get("cve_id", "")).strip().upper()
        if cid.startswith("CVE-"):
            rec["cve_id"] = cid
            data[cid] = rec
    return data


def detect_changes(old, new):
    """Things worth re-alerting you about for a CVE you're still tracking."""
    changes = []
    if old.get("actively_exploited_KEV") != "YES" and new["actively_exploited_KEV"] == "YES":
        changes.append("NOW ACTIVELY EXPLOITED (CISA KEV)")
    o_sev, n_sev = str(old.get("severity") or "UNSCORED"), new["severity"]
    if o_sev == "UNSCORED" and n_sev != "UNSCORED":
        changes.append(f"Now scored: {n_sev}")
    elif SEVERITY_ORDER.get(n_sev, -1) > SEVERITY_ORDER.get(o_sev, -1):
        changes.append(f"Severity raised {o_sev} -> {n_sev}")
    if "Not analyzed yet" in str(old.get("affects_type", "")) and "Not analyzed yet" not in new["affects_type"]:
        changes.append("Affected products now identified")
    return changes


def apply_tracker(cve_rows, tracker):
    """
    Split this run's CVEs into:
      new      - never reported before        -> main report
      changed  - still open, got worse/updated -> 'Changed Since Last Run' tab
      skipped  - you marked Closed/Ignored, or already reported with no important change
    """
    new, changed = [], []
    stats = Counter()
    for r in cve_rows:
        t = tracker.get(r["cve_id"])
        if t is None:
            # An old CVE that was merely edited by NVD isn't "new" - unless it's now exploited
            if r["included_because"].startswith("Updated") and r["actively_exploited_KEV"] != "YES":
                stats["old_updates_ignored"] += 1
                continue
            new.append(r)
        elif is_closed(t.get("status")):
            stats["closed_skipped"] += 1
        else:
            ch = detect_changes(t, r)
            if ch:
                r = dict(r, what_changed="; ".join(ch),
                         tracker_status=t.get("status") or "Open", tracker_notes=t.get("notes", ""))
                changed.append(r)
            else:
                stats["already_reported"] += 1
    stats["open_in_tracker"] = sum(1 for t in tracker.values() if not is_closed(t.get("status")))
    stats["closed_in_tracker"] = len(tracker) - stats["open_in_tracker"]
    return new, changed, stats


def save_tracker(path, tracker, new_rows, seen_rows, changed_rows, label):
    """Add new CVEs (Status = Open), refresh details for ones seen again, keep your Status/Notes."""
    today = datetime.now().strftime("%Y-%m-%d")
    changed_map = {r["cve_id"]: r["what_changed"] for r in changed_rows}
    refresh_keys = ["severity", "cvss_score", "actively_exploited_KEV", "affects_type",
                    "device_category_guess", "vendors", "products_affected", "weakness_cwe",
                    "nvd_status", "description"]
    for r in seen_rows:
        t = tracker.get(r["cve_id"])
        if t is not None:
            t.update({k: r[k] for k in refresh_keys})
            t["last_checked"] = today
            if r["cve_id"] in changed_map:
                t["last_change"] = f"{today}: {changed_map[r['cve_id']]}"
    for r in new_rows:
        tracker[r["cve_id"]] = {**{k: r.get(k, "") for k, _, _ in TRACKER_COLUMNS},
                                "status": "Open", "notes": "", "first_seen": label,
                                "last_change": "", "last_checked": today}

    def sort_key(t):
        closed = is_closed(t.get("status"))
        try:
            score = float(t.get("cvss_score") or 0)
        except (TypeError, ValueError):
            score = 0
        return (closed, t.get("actively_exploited_KEV") != "YES", -score, t["cve_id"])
    rows = sorted(tracker.values(), key=sort_key)

    wb = Workbook()
    wb.remove(wb.active)
    note = ("Set Status to Closed or Ignored and that CVE will never show up in future reports. "
            "Open / In Progress = keep watching (you'll be alerted if it gets worse).")
    ws = add_data_sheet(wb, "Tracker", rows, TRACKER_COLUMNS, note)
    ws.sheet_properties.tabColor = "1F3864"
    if rows:
        dv = DataValidation(type="list", formula1='"' + ",".join(STATUS_CHOICES) + '"',
                            allow_blank=True, showErrorMessage=False)
        dv.add(f"B4:B{3 + len(rows) + 2000}")   # room for future rows
        ws.add_data_validation(dv)
        status_fill = {"open": "FFF3E0", "in progress": "E3F2FD"}
        for i in range(4, 4 + len(rows)):
            c = ws.cell(row=i, column=2)
            s = str(c.value or "").strip().lower()
            if s in status_fill:
                c.fill = PatternFill("solid", start_color=status_fill[s])
            elif is_closed(s):
                c.fill = PatternFill("solid", start_color="E8F5E9")
    try:
        wb.save(path)
        return path
    except PermissionError:
        alt = path.replace(".xlsx", f"_NEW_{datetime.now():%H%M%S}.xlsx")
        wb.save(alt)
        print(f"   {os.path.basename(path)} was open, so the update was saved as {os.path.basename(alt)}.\n"
              f"   Close Excel, delete the old tracker and rename the new one to {TRACKER_FILE}.")
        return alt


# =========================================================================== CSV / text (optional)

def write_csv(path, rows):
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        if rows:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)


def summary_text(cve_rows, start, end):
    sev = Counter(r["severity"] for r in cve_rows)
    kev = [r for r in cve_rows if r["actively_exploited_KEV"]]
    types = Counter(t for r in cve_rows for t in r["affects_type"].split("; "))
    lines = [f"CVE REPORT {start.date()} to {end.date()}", "=" * 44,
             f"Total CVEs: {len(cve_rows)}   Actively exploited: {len(kev)}",
             "Severity: " + ", ".join(f"{s} {sev.get(s, 0)}" for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNSCORED")),
             "Affects:  " + ", ".join(f"{t} {n}" for t, n in types.most_common()),
             "", "Actively exploited (patch first):"]
    for r in kev[:20]:
        lines.append(f"  {r['cve_id']:<17} {r['severity']:<9} {r['products_affected'][:60]}")
    if not kev:
        lines.append("  (none in this period)")
    return "\n".join(lines)


# =========================================================================== main

def parse_args():
    ap = argparse.ArgumentParser(description="Download a month of CVEs into an organized Excel report.")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--month", help="Calendar month, e.g. 2026-11")
    g.add_argument("--last-month", action="store_true", help="Previous calendar month")
    g.add_argument("--days", type=int, default=30, help="Last N days (default 30)")
    ap.add_argument("--include-updated", action="store_true",
                    help="Also include older CVEs that were modified in the period")
    ap.add_argument("--min-severity", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                    help="Only keep CVEs at or above this severity")
    ap.add_argument("--kev-only", action="store_true", help="Only keep actively exploited CVEs")
    ap.add_argument("--csv", action="store_true", help="Also save CSV files and summary.txt")
    ap.add_argument("--no-open", action="store_true", help="Don't open the Excel file when done")
    ap.add_argument("--out", default="cve_reports", help="Output folder (default cve_reports)")
    return ap.parse_args()


def main():
    args = parse_args()
    now = datetime.now(timezone.utc).replace(tzinfo=None)

    if args.month or args.last_month:
        if args.month:
            try:
                start = datetime.strptime(args.month, "%Y-%m")
            except ValueError:
                sys.exit("Use the format YYYY-MM for --month, e.g. --month 2026-11")
        else:
            first_this = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
            start = (first_this - timedelta(days=1)).replace(day=1)
        end = min((start + timedelta(days=32)).replace(day=1), now)
        label = start.strftime("%Y-%m")
    else:
        end = now
        start = now - timedelta(days=args.days)
        label = f"{start:%Y-%m-%d}_to_{end:%Y-%m-%d}"

    api_key = os.environ.get("NVD_API_KEY")
    print(f"CVE report for {start.date()} -> {end.date()} "
          f"({'with' if api_key else 'without'} NVD API key)")
    if not api_key:
        print("   Tip: a free NVD API key makes this ~10x faster (see README).")

    print("Downloading newly published CVEs from NVD...")
    vulns = fetch_nvd(start, end, "pub", api_key)
    reason = {v["cve"]["id"]: "New" for v in vulns}

    if args.include_updated:
        print("Downloading CVEs updated in this period...")
        for v in fetch_nvd(start, end, "lastMod", api_key):
            cid = v["cve"]["id"]
            if cid not in reason:
                reason[cid] = "Updated (older CVE)"
                vulns.append(v)

    print("Downloading CISA Known Exploited Vulnerabilities list...")
    kev = fetch_kev()

    vulns = [v for v in vulns if v["cve"].get("vulnStatus") != "Rejected"]
    cve_rows, product_rows = build_rows(vulns, kev, reason)

    if args.min_severity:
        floor = SEVERITY_ORDER[args.min_severity]
        cve_rows = [r for r in cve_rows if SEVERITY_ORDER.get(r["severity"], -1) >= floor]
    if args.kev_only:
        cve_rows = [r for r in cve_rows if r["actively_exploited_KEV"]]
    keep = {r["cve_id"] for r in cve_rows}
    product_rows = [p for p in product_rows if p["cve_id"] in keep]

    cve_rows.sort(key=lambda r: (r["actively_exploited_KEV"] != "YES", -float(r["cvss_score"] or 0)))

    os.makedirs(args.out, exist_ok=True)
    print("Building Excel report...")
    xlsx = write_excel(os.path.join(args.out, f"CVE_Report_{label}.xlsx"),
                       cve_rows, product_rows, start, end)

    if args.csv:
        folder = os.path.join(args.out, label)
        os.makedirs(folder, exist_ok=True)
        write_csv(os.path.join(folder, "cves.csv"), cve_rows)
        write_csv(os.path.join(folder, "affected_products.csv"), product_rows)
        with open(os.path.join(folder, "summary.txt"), "w", encoding="utf-8") as f:
            f.write(summary_text(cve_rows, start, end))

    print("\n" + summary_text(cve_rows, start, end))
    print(f"\nExcel report saved to: {os.path.abspath(xlsx)}")

    if not args.no_open and sys.platform == "win32":
        try:
            os.startfile(os.path.abspath(xlsx))   # opens in Excel
        except OSError:
            pass


if __name__ == "__main__":
    main()
