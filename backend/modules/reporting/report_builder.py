"""
PDF report export - turns one target's saved result files into a clean,
scannable PDF instead of a raw dump of every tool's text output.

Layout:
  1. Cover page.
  2. Executive Summary - a stats grid (counts at a glance) + the AI
     executive summary paragraph, if an AI report has been run.
  3. Key Findings - every actionable line across all tools, pulled together
     and sorted by severity (Critical/High/Medium first), plus every CVE.
     This is the "read this if you read nothing else" page.
  4. CVE Lookup - a proper table (severity, CVE id, score, affected, summary)
     instead of raw text lines.
  5. Appendix - full per-tool output, grouped under Recon / Vulnerability
     Scan headings, rendered as lightly-striped tables (not a plain text
     dump), each line colour-coded by severity.

Only tools that actually have a result on disk are included.
"""
import io
import os
import re
from datetime import datetime, timezone

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import (
    HRFlowable, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle,
)

from modules.vuln_scan import cve_common

ACCENT = colors.HexColor("#1f3d2b")
ACCENT_SOFT = colors.HexColor("#eaf2ec")
DANGER = colors.HexColor("#b3261e")
WARNING = colors.HexColor("#9a5b00")
SAFE = colors.HexColor("#1f7a3d")
MUTED = colors.HexColor("#5b625f")
INK = colors.HexColor("#1c1f1e")
RULE = colors.HexColor("#d7dad8")
ROW_ALT = colors.HexColor("#f5f6f5")

SEV_COLORS = {
    "CRITICAL": colors.HexColor("#7a1414"),
    "HIGH": DANGER,
    "MEDIUM": WARNING,
    "LOW": MUTED,
}
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

# (result filename, section title, category) - in report order. Only files
# that exist and are non-empty are rendered. "default_sev" marks files where
# every line IS a finding (no OK/safe lines mixed in), so lines that don't
# otherwise match a keyword still get classified instead of falling through
# as neutral.
SECTIONS = [
    ("subdomains.txt", "Subdomain Enumeration", "Recon", None),
    ("live_hosts.txt", "Live Host Probe", "Recon", None),
    ("waf.txt", "WAF Detection", "Recon", None),
    ("ports.txt", "Port Scan", "Recon", None),
    ("dns_records.txt", "DNS Records", "Recon", None),
    ("whois.txt", "WHOIS / RDAP Lookup", "Recon", None),
    ("endpoints.txt", "Directory / Endpoint Discovery", "Recon", None),
    ("wayback.txt", "Wayback Machine URLs", "Recon", None),
    ("js_files.txt", "JS Files Extracted", "Recon", None),
    ("jsluice_urls.txt", "JS URLs (jsluice)", "Recon", None),
    ("jsluice_secrets.txt", "JS Secrets (jsluice)", "Recon", "HIGH"),
    ("url_patterns.txt", "URL Pattern Filter", "Recon", None),
    ("techinfo.txt", "Tech Fingerprint + TLS", "Recon", None),
    ("xss_probe.txt", "XSS Reflection Prober", "Vulnerability Scan", None),
    ("open_redirect_probe.txt", "Open Redirect Prober", "Vulnerability Scan", None),
    ("sqli_probe.txt", "SQL Injection Error-Based Prober", "Vulnerability Scan", None),
    ("lfi_probe.txt", "LFI / Path Traversal Prober", "Vulnerability Scan", None),
    ("tls_checks.txt", "TLS / SSL Deep Checks", "Vulnerability Scan", None),
    ("web_misconfig.txt", "Web Misconfiguration Checker", "Vulnerability Scan", None),
    ("nse_vuln.txt", "Nmap Vuln Scripts", "Vulnerability Scan", "MEDIUM"),
    ("subdomain_takeover.txt", "Subdomain Takeover Checker", "Vulnerability Scan", None),
]

MAX_LINES_PER_SECTION = 40  # keeps one noisy tool from turning the appendix into a wall of text
MAX_KEY_FINDINGS = 40

# keyword -> severity. Checked top to bottom; first match wins. "SAFE_MARKERS"
# short-circuits to "no finding" even if a weaker keyword also appears.
SAFE_MARKERS = ("header-ok", "verified cleanly", "likely safe", "looks claimed/active")
HIGH_MARKERS = ("vulnerable", "possible sqli", "unescaped (investigate)", "dirlisting-exposed")
MEDIUM_MARKERS = ("header-missing", "issue:", "\trejected", "possible ")


def _classify(line: str, default=None):
    low = line.lower()
    if any(m in low for m in SAFE_MARKERS):
        return None
    if "critical" in low:
        return "CRITICAL"
    if any(m in low for m in HIGH_MARKERS):
        return "HIGH"
    if any(m in low for m in MEDIUM_MARKERS):
        return "MEDIUM"
    return default


def _styles():
    ss = getSampleStyleSheet()
    ss.add(ParagraphStyle("ReportTitle", parent=ss["Title"], fontSize=24, leading=28,
                           textColor=ACCENT, alignment=TA_CENTER, spaceAfter=6))
    ss.add(ParagraphStyle("ReportSubtitle", parent=ss["Normal"], fontSize=12, leading=16,
                           textColor=MUTED, alignment=TA_CENTER))
    ss.add(ParagraphStyle("Section", parent=ss["Heading2"], fontSize=14, leading=18,
                           textColor=ACCENT, spaceBefore=18, spaceAfter=8))
    ss.add(ParagraphStyle("Category", parent=ss["Heading1"], fontSize=11, leading=14,
                           textColor=colors.white, spaceBefore=0, spaceAfter=0,
                           alignment=TA_CENTER))
    ss.add(ParagraphStyle("SubSection", parent=ss["Heading3"], fontSize=11, leading=14,
                           textColor=INK, spaceBefore=10, spaceAfter=4))
    ss.add(ParagraphStyle("AISection", parent=ss["Heading3"], fontSize=12, leading=15,
                           textColor=ACCENT, spaceBefore=12, spaceAfter=4))
    ss.add(ParagraphStyle("Cell", parent=ss["Normal"], fontSize=8.5, leading=11.5,
                           textColor=INK, fontName="Helvetica"))
    ss.add(ParagraphStyle("CellMuted", parent=ss["Cell"], textColor=MUTED))
    ss.add(ParagraphStyle("StatNum", parent=ss["Normal"], fontSize=17, leading=20,
                           textColor=ACCENT, alignment=TA_CENTER, fontName="Helvetica-Bold"))
    ss.add(ParagraphStyle("StatLabel", parent=ss["Normal"], fontSize=7.5, leading=10,
                           textColor=MUTED, alignment=TA_CENTER))
    ss.add(ParagraphStyle("Body", parent=ss["Normal"], fontSize=10, leading=14))
    ss.add(ParagraphStyle("Footer", parent=ss["Normal"], fontSize=8, textColor=MUTED))
    return ss


def _escape(text) -> str:
    return (str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


def _read_lines(path):
    if not os.path.isfile(path):
        return []
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        return [line.strip() for line in f if line.strip()]


def _sev_chip(sev, styles):
    """A small colour-filled, rounded-looking badge - a 1x1 table so it gets
    its own background colour instead of just coloured text."""
    label = sev or "INFO"
    bg = SEV_COLORS.get(sev, MUTED)
    p = Paragraph(f"<font color='white'><b>{label}</b></font>",
                  ParagraphStyle("chip", parent=styles["Cell"], alignment=TA_CENTER,
                                 fontSize=7.5, textColor=colors.white))
    t = Table([[p]], colWidths=[1.7 * cm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), bg),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
    ]))
    return t


def _category_banner(text, styles):
    t = Table([[Paragraph(text.upper(), styles["Category"])]], colWidths=[17 * cm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), ACCENT),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    return t


def _striped_table(rows, col_widths, styles, header=None):
    """rows: list of lists of Flowables/strings. Builds a bordered, lightly
    zebra-striped table instead of one Paragraph per line."""
    data = [header] if header else []
    data += rows
    t = Table(data, colWidths=col_widths, repeatRows=1 if header else 0)
    style = [
        ("GRID", (0, 0), (-1, -1), 0.4, RULE),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]
    start = 1 if header else 0
    for i in range(start, len(data)):
        if (i - start) % 2 == 1:
            style.append(("BACKGROUND", (0, i), (-1, i), ROW_ALT))
    if header:
        style.append(("BACKGROUND", (0, 0), (-1, 0), ACCENT_SOFT))
        style.append(("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"))
    t.setStyle(TableStyle(style))
    return t


def _stats_grid(stats, styles):
    """stats: [(value, label), ...]. Rendered 4-per-row, like the app's own
    stat chips, so the PDF opens with a risk-at-a-glance view."""
    cells = []
    for value, label in stats:
        cell = Table(
            [[Paragraph(str(value), styles["StatNum"])], [Paragraph(label, styles["StatLabel"])]],
            colWidths=[4.1 * cm],
        )
        cell.setStyle(TableStyle([
            ("TOPPADDING", (0, 0), (-1, -1), 2),
            ("BOTTOMPADDING", (0, 0), (-1, 0), 0),
            ("BOTTOMPADDING", (0, 1), (-1, 1), 8),
        ]))
        cells.append(cell)
    rows = [cells[i:i + 4] for i in range(0, len(cells), 4)]
    if rows and len(rows[-1]) < 4:
        rows[-1] += [""] * (4 - len(rows[-1]))
    grid = Table(rows, colWidths=[4.25 * cm] * 4)
    grid.setStyle(TableStyle([
        ("BOX", (0, 0), (-1, -1), 0.6, RULE),
        ("INNERGRID", (0, 0), (-1, -1), 0.4, RULE),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
    ]))
    return grid


def _ai_summary_text(ai_report_text: str):
    if not ai_report_text:
        return None
    m = re.search(r"##\s*Summary\s*\n(.+?)(?=\n##|\Z)", ai_report_text, re.S)
    return m.group(1).strip() if m else None


def _markdown_lite_flowables(md_text: str, styles):
    """Very small Markdown -> Paragraph converter for the AI report body:
    ## headings, **bold**, - bullets. Matches the same subset the frontend's
    renderMarkdownLite() understands, just rendered as PDF flowables here."""
    flowables = []
    for raw in md_text.split("\n"):
        line = raw.strip()
        if not line:
            continue
        inline = _escape(line)
        inline = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", inline)
        if line.startswith("## "):
            flowables.append(Paragraph(inline[3:], styles["AISection"]))
        elif line.startswith("# "):
            flowables.append(Paragraph(inline[2:], styles["Section"]))
        elif line.startswith("- "):
            flowables.append(Paragraph(f"&bull;&nbsp; {inline[2:]}", styles["Body"]))
        else:
            flowables.append(Paragraph(inline, styles["Body"]))
    return flowables


def _footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(MUTED)
    canvas.drawString(2 * cm, 1.2 * cm, "Penetration Testing Framework - generated report")
    canvas.drawRightString(A4[0] - 2 * cm, 1.2 * cm, f"Page {doc.page}")
    canvas.restoreState()


def _count_marker(lines, *markers):
    low_markers = [m.lower() for m in markers]
    return sum(1 for ln in lines if any(m in ln.lower() for m in low_markers))


def build_pdf(meta: dict, target_path: str) -> bytes:
    styles = _styles()
    story = []

    section_lines = {fn: _read_lines(os.path.join(target_path, fn)) for fn, _, _, _ in SECTIONS}
    cve_records = cve_common.read_json(target_path, "cve_merged") or []

    # --- Cover ---
    story.append(Spacer(1, 3 * cm))
    story.append(Paragraph("Penetration Test Report", styles["ReportTitle"]))
    story.append(Paragraph(meta.get("name", ""), styles["ReportSubtitle"]))
    story.append(Spacer(1, 1 * cm))
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    info = Table(
        [["Target domain", meta.get("domain", "")], ["Generated", generated]],
        colWidths=[4 * cm, 10 * cm],
    )
    info.setStyle(TableStyle([
        ("TEXTCOLOR", (0, 0), (0, -1), MUTED),
        ("FONTSIZE", (0, 0), (-1, -1), 10),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("LINEBELOW", (0, 0), (-1, -1), 0.5, RULE),
    ]))
    story.append(info)
    story.append(PageBreak())

    # --- Executive Summary: stats grid + AI summary paragraph ---
    story.append(Paragraph("Executive Summary", styles["Section"]))
    story.append(HRFlowable(width="100%", color=RULE, thickness=0.75))
    story.append(Spacer(1, 8))

    high_crit_cves = sum(1 for r in cve_records if r.get("severity") in ("CRITICAL", "HIGH"))
    stats = [
        (len(section_lines["subdomains.txt"]), "Subdomains"),
        (len(section_lines["live_hosts.txt"]), "Live Hosts"),
        (len(section_lines["ports.txt"]), "Open Ports"),
        (len(section_lines["endpoints.txt"]), "Endpoints"),
        (len(cve_records), "CVEs Found"),
        (high_crit_cves, "Critical/High CVEs"),
        (_count_marker(section_lines["xss_probe.txt"], "unescaped (investigate)"), "XSS Findings"),
        (_count_marker(section_lines["sqli_probe.txt"], "possible sqli"), "SQLi Findings"),
        (_count_marker(section_lines["lfi_probe.txt"], "vulnerable"), "LFI Findings"),
        (_count_marker(section_lines["open_redirect_probe.txt"], "vulnerable"), "Open Redirect Findings"),
        (_count_marker(section_lines["web_misconfig.txt"], "header-missing"), "Missing Headers"),
        (_count_marker(section_lines["web_misconfig.txt"], "dirlisting-exposed"), "Dir Listings Exposed"),
        (_count_marker(section_lines["subdomain_takeover.txt"], "vulnerable"), "Subdomain Takeovers"),
        (len(section_lines["nse_vuln.txt"]), "Nmap Vuln Hits"),
    ]
    story.append(_stats_grid(stats, styles))

    ai_report_path = os.path.join(target_path, "ai_report.txt")
    ai_text = ""
    if os.path.isfile(ai_report_path):
        with open(ai_report_path, "r", encoding="utf-8", errors="ignore") as f:
            ai_text = f.read().strip()

    summary_text = _ai_summary_text(ai_text) if ai_text else None
    if summary_text:
        story.append(Spacer(1, 14))
        story.append(Paragraph("AI Summary", styles["SubSection"]))
        story.append(Paragraph(_escape(summary_text), styles["Body"]))
    story.append(PageBreak())

    # --- Key Findings: every actionable line + every CVE, sorted by severity ---
    findings = []  # (severity, tool, detail)
    for filename, title, _category, default_sev in SECTIONS:
        for line in section_lines[filename]:
            sev = _classify(line, default_sev)
            if sev:
                detail = line.replace("\t", "  -  ")
                findings.append((sev, title, detail))
    for rec in cve_records:
        sev = rec.get("severity") or "LOW"
        summary = rec.get("summary", "")
        detail = f"{rec['id']} ({', '.join(rec.get('affects', []))}): {summary[:160]}"
        findings.append((sev, "CVE Lookup", detail))

    findings.sort(key=lambda f: SEV_ORDER.get(f[0], 9))

    story.append(Paragraph(
        f"Key Findings <font color='#5b625f' size=9>({len(findings)} total)</font>", styles["Section"]))
    story.append(HRFlowable(width="100%", color=RULE, thickness=0.75))
    story.append(Spacer(1, 6))
    if findings:
        rows = []
        for sev, tool, detail in findings[:MAX_KEY_FINDINGS]:
            rows.append([_sev_chip(sev, styles), Paragraph(_escape(tool), styles["Cell"]),
                         Paragraph(_escape(detail), styles["Cell"])])
        story.append(_striped_table(
            rows, [2 * cm, 3.3 * cm, 11.7 * cm], styles,
            header=["Severity", "Tool", "Finding"]))
        if len(findings) > MAX_KEY_FINDINGS:
            story.append(Spacer(1, 4))
            story.append(Paragraph(
                f"... {len(findings) - MAX_KEY_FINDINGS} more finding(s) - see the full results below "
                "or in the app.", styles["Footer"]))
    else:
        story.append(Paragraph(
            "No actionable findings were flagged by the probes that have been run so far.",
            styles["Body"]))
    story.append(PageBreak())

    # --- AI Analysis (full) ---
    if ai_text:
        story.append(Paragraph("AI Findings Analysis", styles["Section"]))
        story.append(HRFlowable(width="100%", color=RULE, thickness=0.75))
        story.extend(_markdown_lite_flowables(ai_text, styles))
        story.append(PageBreak())

    # --- CVE Lookup table ---
    if cve_records:
        story.append(Paragraph(
            f"CVE Lookup <font color='#5b625f' size=9>({len(cve_records)} result(s))</font>",
            styles["Section"]))
        story.append(HRFlowable(width="100%", color=RULE, thickness=0.75))
        story.append(Spacer(1, 6))
        rows = []
        for rec in cve_common.sort_records(cve_records):
            sev = rec.get("severity") or "LOW"
            score = f"{rec['score']:.1f}" if isinstance(rec.get("score"), (int, float)) else "-"
            affects = ", ".join(rec.get("affects", []))
            summary = rec.get("summary", "")
            rows.append([
                _sev_chip(sev, styles),
                Paragraph(_escape(rec["id"]), styles["Cell"]),
                Paragraph(score, styles["Cell"]),
                Paragraph(_escape(affects), styles["CellMuted"]),
                Paragraph(_escape(summary[:200]), styles["Cell"]),
            ])
        story.append(_striped_table(
            rows, [2 * cm, 2.7 * cm, 1.3 * cm, 3.3 * cm, 7.7 * cm], styles,
            header=["Severity", "CVE ID", "Score", "Affects", "Summary"]))
        story.append(PageBreak())

    # --- Appendix: full per-tool output, grouped by category ---
    any_section = any(section_lines[fn] for fn, _, _, _ in SECTIONS)
    if any_section:
        story.append(Paragraph("Appendix - Full Tool Output", styles["Section"]))
        story.append(HRFlowable(width="100%", color=RULE, thickness=0.75))
        story.append(Spacer(1, 8))

        current_category = None
        for filename, title, category, default_sev in SECTIONS:
            lines = section_lines[filename]
            if not lines:
                continue
            if category != current_category:
                story.append(Spacer(1, 4) if current_category else Spacer(1, 0))
                story.append(_category_banner(category, styles))
                story.append(Spacer(1, 6))
                current_category = category

            shown = lines[:MAX_LINES_PER_SECTION]
            rows = []
            for line in shown:
                sev = _classify(line, default_sev)
                style = styles["Cell"] if sev in (None, "LOW") else ParagraphStyle(
                    f"line-{sev}", parent=styles["Cell"], textColor=SEV_COLORS.get(sev, INK))
                rows.append([Paragraph(_escape(line.replace("\t", "   ")), style)])

            story.append(Paragraph(
                f"{title} <font color='#5b625f' size=9>({len(lines)} result(s))</font>",
                styles["SubSection"]))
            story.append(_striped_table(rows, [17 * cm], styles))
            if len(lines) > MAX_LINES_PER_SECTION:
                story.append(Paragraph(
                    f"... {len(lines) - MAX_LINES_PER_SECTION} more line(s) omitted - see the full "
                    "result in the app.", styles["Footer"]))
            story.append(Spacer(1, 8))

    if not any_section and not ai_text and not cve_records:
        story.append(Paragraph("No Recon or Vulnerability Scan tools have been run for this "
                                "target yet.", styles["Body"]))

    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf, pagesize=A4,
        leftMargin=2 * cm, rightMargin=2 * cm, topMargin=2 * cm, bottomMargin=2.2 * cm,
        title=f"Pentest Report - {meta.get('name', '')}",
    )
    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return buf.getvalue()
