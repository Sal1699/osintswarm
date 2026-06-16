import os
import json
from datetime import datetime
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.lib import colors
from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer,
                                HRFlowable, Table, TableStyle,
                                PageBreak, KeepTogether)
from reportlab.lib.enums import TA_LEFT, TA_CENTER, TA_RIGHT
from reportlab.platypus import ListFlowable, ListItem

# Colori tema dark/professional
COLOR_PRIMARY = colors.HexColor("#1a1a2e")
COLOR_ACCENT = colors.HexColor("#e94560")
COLOR_SECONDARY = colors.HexColor("#16213e")
COLOR_TEXT = colors.HexColor("#2d2d2d")
COLOR_MUTED = colors.HexColor("#6c757d")
COLOR_CRITICAL = colors.HexColor("#dc3545")
COLOR_HIGH = colors.HexColor("#fd7e14")
COLOR_MEDIUM = colors.HexColor("#ffc107")
COLOR_LOW = colors.HexColor("#28a745")
COLOR_INFO = colors.HexColor("#17a2b8")
COLOR_BG_LIGHT = colors.HexColor("#f8f9fa")
COLOR_BG_DARK = colors.HexColor("#e9ecef")

SEVERITY_COLORS = {
    "CRITICAL": COLOR_CRITICAL,
    "HIGH": COLOR_HIGH,
    "MEDIUM": COLOR_MEDIUM,
    "LOW": COLOR_LOW,
    "INFO": COLOR_INFO,
}

def generate_technical_pdf(target: str, state: dict,
                           pdf_path: str) -> str:
    doc = SimpleDocTemplate(
        pdf_path, pagesize=A4,
        leftMargin=2*cm, rightMargin=2*cm,
        topMargin=2.5*cm, bottomMargin=2*cm
    )

    styles = _build_styles()
    story = []

    # Cover page
    story += _build_cover(target, state, styles)
    story.append(PageBreak())

    # Table of Contents
    story += _build_toc(styles)
    story.append(PageBreak())

    # 1. Executive Summary
    story += _build_executive_summary(target, state, styles)
    story.append(PageBreak())

    # 2. Scope e Metodologia
    story += _build_methodology(target, state, styles)
    story.append(Spacer(1, 0.5*cm))

    # 3. Risk Score e OWASP Mapping
    story += _build_risk_section(state, styles)
    story.append(PageBreak())

    # 4. Finding Tecnici per categoria
    story += _build_technical_findings(state, styles)
    story.append(PageBreak())

    # 5. CVE Correlation
    story += _build_cve_section(state, styles)
    story.append(PageBreak())

    # 6. Remediation Prioritizzata
    story += _build_remediation(state, styles)
    story.append(PageBreak())

    # 7. Appendice tecnica (raw data)
    story += _build_appendix(state, styles)

    doc.build(story, onFirstPage=_add_header_footer,
             onLaterPages=_add_header_footer)
    return pdf_path


def _build_styles():
    styles = getSampleStyleSheet()

    custom = {
        "cover_title": ParagraphStyle("cover_title",
            fontSize=32, fontName="Helvetica-Bold",
            textColor=colors.white, alignment=TA_CENTER,
            spaceAfter=12),
        "cover_subtitle": ParagraphStyle("cover_subtitle",
            fontSize=16, fontName="Helvetica",
            textColor=colors.HexColor("#adb5bd"),
            alignment=TA_CENTER, spaceAfter=8),
        "cover_meta": ParagraphStyle("cover_meta",
            fontSize=11, fontName="Helvetica",
            textColor=colors.HexColor("#6c757d"),
            alignment=TA_CENTER),
        "section_title": ParagraphStyle("section_title",
            fontSize=18, fontName="Helvetica-Bold",
            textColor=COLOR_PRIMARY, spaceBefore=16,
            spaceAfter=8, borderPadding=(0, 0, 4, 0)),
        "subsection_title": ParagraphStyle("subsection_title",
            fontSize=13, fontName="Helvetica-Bold",
            textColor=COLOR_SECONDARY, spaceBefore=10,
            spaceAfter=4),
        "body": ParagraphStyle("body",
            fontSize=10, fontName="Helvetica",
            textColor=COLOR_TEXT, leading=16,
            spaceAfter=6),
        "body_bold": ParagraphStyle("body_bold",
            fontSize=10, fontName="Helvetica-Bold",
            textColor=COLOR_TEXT),
        "code": ParagraphStyle("code",
            fontSize=8, fontName="Courier",
            textColor=colors.HexColor("#495057"),
            backColor=colors.HexColor("#f8f9fa"),
            borderPadding=6, leading=12),
        "finding_title": ParagraphStyle("finding_title",
            fontSize=11, fontName="Helvetica-Bold",
            textColor=COLOR_PRIMARY, spaceAfter=3),
        "toc_entry": ParagraphStyle("toc_entry",
            fontSize=11, fontName="Helvetica",
            textColor=COLOR_TEXT, leading=18),
        "label": ParagraphStyle("label",
            fontSize=9, fontName="Helvetica-Bold",
            textColor=COLOR_MUTED),
        "caption": ParagraphStyle("caption",
            fontSize=9, fontName="Helvetica",
            textColor=COLOR_MUTED, alignment=TA_CENTER),
    }

    for name, style in custom.items():
        styles.add(style)

    return styles


def _add_header_footer(canvas, doc):
    """Aggiunge header e footer a ogni pagina."""
    canvas.saveState()
    w, h = A4

    # Header
    canvas.setFillColor(COLOR_PRIMARY)
    canvas.rect(0, h - 1.2*cm, w, 1.2*cm, fill=1, stroke=0)
    canvas.setFillColor(colors.white)
    canvas.setFont("Helvetica-Bold", 9)
    canvas.drawString(2*cm, h - 0.75*cm, "OSINTSwarm — Penetration Testing Report")
    canvas.setFont("Helvetica", 9)
    canvas.drawRightString(w - 2*cm, h - 0.75*cm,
                          f"CONFIDENTIAL — {datetime.now().strftime('%Y-%m-%d')}")

    # Footer
    canvas.setFillColor(COLOR_BG_DARK)
    canvas.rect(0, 0, w, 1*cm, fill=1, stroke=0)
    canvas.setFillColor(COLOR_MUTED)
    canvas.setFont("Helvetica", 8)
    canvas.drawString(2*cm, 0.35*cm,
                     "github.com/Sal1699/osintswarm")
    canvas.drawCentredString(w/2, 0.35*cm,
                            f"Pagina {doc.page}")
    canvas.drawRightString(w - 2*cm, 0.35*cm,
                          "TLP: WHITE — Per uso interno")

    canvas.restoreState()


def _build_cover(target: str, state: dict, styles) -> list:
    risk = state.get("risk", {})
    risk_color = SEVERITY_COLORS.get(risk.get("level", "LOW"), COLOR_LOW)
    story = []

    story.append(Spacer(1, 3*cm))

    # Titolo
    story.append(Paragraph("OSINT & VULNERABILITY", styles["cover_title"]))
    story.append(Paragraph("ASSESSMENT REPORT", styles["cover_title"]))
    story.append(Spacer(1, 0.5*cm))

    # Target
    story.append(Paragraph(f"Target: {target}", styles["cover_subtitle"]))
    story.append(Spacer(1, 2*cm))

    # Risk badge
    risk_table = Table([[
        Paragraph(f"RISK SCORE: {risk.get('score', 0)}/100",
                 ParagraphStyle("rs", fontSize=14,
                               fontName="Helvetica-Bold",
                               textColor=colors.white,
                               alignment=TA_CENTER)),
        Paragraph(f"{risk.get('level', 'N/A')} {risk.get('color', '')}",
                 ParagraphStyle("rl", fontSize=14,
                               fontName="Helvetica-Bold",
                               textColor=colors.white,
                               alignment=TA_CENTER))
    ]], colWidths=[8*cm, 8*cm])
    risk_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, 0), risk_color),
        ("BACKGROUND", (1, 0), (1, 0), COLOR_PRIMARY),
        ("PADDING", (0, 0), (-1, -1), 16),
        ("ROUNDEDCORNERS", [8]),
    ]))
    story.append(risk_table)
    story.append(Spacer(1, 2*cm))

    # Metadata
    meta_data = [
        ["Data Report:", datetime.now().strftime("%d/%m/%Y %H:%M")],
        ["Classificazione:", "CONFIDENTIAL — TLP:WHITE"],
        ["Tool:", "OSINTSwarm v3.0"],
        ["Agenti eseguiti:", "26 agenti specializzati"],
        ["Autore:", "github.com/Sal1699"],
    ]
    meta_table = Table(meta_data, colWidths=[5*cm, 11*cm])
    meta_table.setStyle(TableStyle([
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTNAME", (1, 0), (1, -1), "Helvetica"),
        ("FONTSIZE", (0, 0), (-1, -1), 10),
        ("TEXTCOLOR", (0, 0), (0, -1), COLOR_MUTED),
        ("TEXTCOLOR", (1, 0), (1, -1), COLOR_TEXT),
        ("ROWBACKGROUNDS", (0, 0), (-1, -1),
         [COLOR_BG_LIGHT, colors.white]),
        ("PADDING", (0, 0), (-1, -1), 8),
        ("LINEBELOW", (0, -1), (-1, -1), 0.5, COLOR_MUTED),
    ]))
    story.append(meta_table)

    return story


def _build_toc(styles) -> list:
    story = [Paragraph("INDICE", styles["section_title"])]
    story.append(HRFlowable(width="100%", thickness=2,
                           color=COLOR_ACCENT))
    story.append(Spacer(1, 0.3*cm))

    toc_entries = [
        ("1.", "Executive Summary", "3"),
        ("2.", "Scope e Metodologia", "4"),
        ("3.", "Risk Assessment e OWASP Mapping", "5"),
        ("4.", "Finding Tecnici", "6"),
        ("  4.1", "Network & Port Scanning", "6"),
        ("  4.2", "Web Application Vulnerabilities", "7"),
        ("  4.3", "SSL/TLS Analysis", "8"),
        ("  4.4", "Security Headers", "8"),
        ("  4.5", "Cloud Security", "9"),
        ("  4.6", "Banking/API Security", "10"),
        ("  4.7", "IoT/OT Devices", "11"),
        ("  4.8", "DNS & Subdomain Analysis", "11"),
        ("  4.9", "Social Media Footprint", "12"),
        ("5.", "CVE Correlation", "13"),
        ("6.", "Remediation Prioritizzata", "14"),
        ("7.", "Appendice Tecnica", "15"),
    ]

    for num, title, page in toc_entries:
        is_sub = num.startswith("  ")
        style = ParagraphStyle(
            "toc_sub" if is_sub else "toc_main",
            fontSize=10 if is_sub else 11,
            fontName="Helvetica",
            textColor=COLOR_MUTED if is_sub else COLOR_TEXT,
            leftIndent=20 if is_sub else 0,
            leading=18
        )
        row = Table([[
            Paragraph(f"{num} {title}", style),
            Paragraph(page, ParagraphStyle(
                "toc_page", fontSize=10,
                fontName="Helvetica", textColor=COLOR_MUTED,
                alignment=TA_RIGHT))
        ]], colWidths=[14*cm, 2*cm])
        row.setStyle(TableStyle([
            ("LINEBELOW", (0, 0), (-1, -1), 0.3,
             colors.HexColor("#dee2e6")),
            ("PADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(row)

    return story


def _build_executive_summary(target: str, state: dict,
                             styles) -> list:
    story = [Paragraph("1. EXECUTIVE SUMMARY", styles["section_title"])]
    story.append(HRFlowable(width="100%", thickness=2,
                           color=COLOR_ACCENT))
    story.append(Spacer(1, 0.3*cm))

    risk = state.get("risk", {})
    results = state.get("results", [])

    # Statistiche aggregate
    nuclei = next((r for r in results
                  if r.get("agent") == "nuclei"), {})
    ssl = next((r for r in results
               if r.get("agent") == "ssl"), {})
    headers = next((r for r in results
                   if r.get("agent") == "headers"), {})
    banking = next((r for r in results
                   if r.get("agent") == "banking_web"), {})
    cloud = next((r for r in results
                 if r.get("agent") == "cloud"), {})
    js = next((r for r in results
              if r.get("agent") == "js_analyzer"), {})
    cors = next((r for r in results
                if r.get("agent") == "cors"), {})

    # Conteggio per severity
    all_findings = []
    for r in results:
        all_findings += r.get("findings", [])
        all_findings += r.get("vulnerabilities", [])
        all_findings += r.get("issues", [])

    severity_count = {}
    for f in all_findings:
        if isinstance(f, dict):
            sev = f.get("severity", "INFO")
            severity_count[sev] = severity_count.get(sev, 0) + 1

    # Tabella severity summary
    sev_data = [
        ["Severity", "Count", "Descrizione"],
        ["CRITICAL", str(severity_count.get("CRITICAL", 0)),
         "Vulnerabilità critiche — remediation immediata"],
        ["HIGH", str(severity_count.get("HIGH", 0)),
         "Vulnerabilità alte — remediation entro 7 giorni"],
        ["MEDIUM", str(severity_count.get("MEDIUM", 0)),
         "Vulnerabilità medie — remediation entro 30 giorni"],
        ["LOW", str(severity_count.get("LOW", 0)),
         "Vulnerabilità basse — remediation nel prossimo ciclo"],
        ["INFO", str(severity_count.get("INFO", 0)),
         "Informazioni — nessuna azione immediata"],
    ]

    sev_table = Table(sev_data, colWidths=[3*cm, 2*cm, 11*cm])
    sev_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), COLOR_PRIMARY),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("BACKGROUND", (0, 1), (0, 1), COLOR_CRITICAL),
        ("BACKGROUND", (0, 2), (0, 2), COLOR_HIGH),
        ("BACKGROUND", (0, 3), (0, 3), COLOR_MEDIUM),
        ("BACKGROUND", (0, 4), (0, 4), COLOR_LOW),
        ("BACKGROUND", (0, 5), (0, 5), COLOR_INFO),
        ("TEXTCOLOR", (0, 1), (0, 5), colors.white),
        ("FONTNAME", (0, 1), (0, 5), "Helvetica-Bold"),
        ("ROWBACKGROUNDS", (1, 1), (-1, -1),
         [COLOR_BG_LIGHT, colors.white]),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#dee2e6")),
        ("PADDING", (0, 0), (-1, -1), 8),
        ("ALIGN", (1, 0), (1, -1), "CENTER"),
    ]))
    story.append(sev_table)
    story.append(Spacer(1, 0.5*cm))

    # Summary testuale
    summary_text = state.get("summary", "N/A")
    # Primo paragrafo del summary
    first_para = summary_text.split("\n\n")[0] if summary_text else ""
    if first_para:
        story.append(Paragraph(first_para[:500], styles["body"]))

    return story


def _build_methodology(target: str, state: dict,
                       styles) -> list:
    story = [Paragraph("2. SCOPE E METODOLOGIA",
                       styles["section_title"])]
    story.append(HRFlowable(width="100%", thickness=2,
                           color=COLOR_ACCENT))
    story.append(Spacer(1, 0.3*cm))

    # Scope table
    scope_data = [
        ["Parametro", "Valore"],
        ["Target primario", target],
        ["Data esecuzione",
         datetime.now().strftime("%d/%m/%Y %H:%M:%S")],
        ["Tipo assessment", "Black-box OSINT + Vulnerability Scan"],
        ["Standard di riferimento",
         "OWASP Testing Guide v4, PTES, NIST SP 800-115"],
        ["Tool framework", "OSINTSwarm v3.0"],
        ["Agenti eseguiti", "26 agenti specializzati"],
        ["Scope IoT/OT", "Modbus, S7, DNP3, MQTT, SNMP, BACnet"],
        ["Scope Cloud", "AWS S3, Azure Blob, GCP Storage, SSRF"],
        ["Scope Banking", ("JWT, IDOR, CORS, session, "
                          "rate limiting, MFA, business logic")],
    ]

    scope_table = Table(scope_data, colWidths=[6*cm, 10*cm])
    scope_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), COLOR_PRIMARY),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTNAME", (0, 1), (0, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("TEXTCOLOR", (0, 1), (0, -1), COLOR_MUTED),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1),
         [COLOR_BG_LIGHT, colors.white]),
        ("GRID", (0, 0), (-1, -1), 0.5,
         colors.HexColor("#dee2e6")),
        ("PADDING", (0, 0), (-1, -1), 8),
    ]))
    story.append(scope_table)
    story.append(Spacer(1, 0.4*cm))

    # Fasi metodologia
    story.append(Paragraph("Fasi di Assessment", styles["subsection_title"]))
    phases = [
        ("Fase 1 — Passive Recon",
         "Certificate Transparency (crt.sh), DNS recon, "
         "Wayback Machine, Social media footprint, Shodan"),
        ("Fase 2 — Active Discovery",
         "Subdomain enumeration (Subfinder), HTTP probing "
         "(httpx-toolkit), Port scanning (nmap -sV -sC)"),
        ("Fase 3 — Vulnerability Assessment",
         "Web vuln scan (Nuclei), SSL/TLS analysis (sslscan), "
         "Directory bruteforce (ffuf), JS analysis"),
        ("Fase 4 — Specialized Testing",
         "Banking/API security, CORS bypass, IoT/OT discovery, "
         "Cloud security, MFA bypass, Business logic"),
        ("Fase 5 — Reporting",
         "CVE correlation (NVD API), Risk scoring, "
         "OWASP mapping, Dashboard HTML, PDF tecnico"),
    ]

    for title, desc in phases:
        phase_table = Table([[
            Paragraph(title, ParagraphStyle(
                "ph", fontSize=10, fontName="Helvetica-Bold",
                textColor=colors.white)),
            Paragraph(desc, ParagraphStyle(
                "pd", fontSize=9, fontName="Helvetica",
                textColor=COLOR_TEXT))
        ]], colWidths=[5*cm, 11*cm])
        phase_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, 0), COLOR_SECONDARY),
            ("BACKGROUND", (1, 0), (1, 0), COLOR_BG_LIGHT),
            ("PADDING", (0, 0), (-1, -1), 8),
            ("LINEBELOW", (0, 0), (-1, -1), 0.5,
             colors.HexColor("#dee2e6")),
        ]))
        story.append(phase_table)

    return story


def _build_risk_section(state: dict, styles) -> list:
    story = [Paragraph("3. RISK ASSESSMENT E OWASP MAPPING",
                       styles["section_title"])]
    story.append(HRFlowable(width="100%", thickness=2,
                           color=COLOR_ACCENT))
    story.append(Spacer(1, 0.3*cm))

    risk = state.get("risk", {})
    risk_color = SEVERITY_COLORS.get(risk.get("level", "LOW"), COLOR_LOW)

    # Risk score visuale
    score = risk.get("score", 0)
    risk_data = [[
        Paragraph(f"{score}", ParagraphStyle(
            "rs", fontSize=48, fontName="Helvetica-Bold",
            textColor=risk_color, alignment=TA_CENTER)),
        Paragraph("/100", ParagraphStyle(
            "rs2", fontSize=20, fontName="Helvetica",
            textColor=COLOR_MUTED, alignment=TA_LEFT)),
        Paragraph(f"{risk.get('level', 'N/A')}\n{risk.get('color', '')}",
                 ParagraphStyle(
                     "rl", fontSize=20, fontName="Helvetica-Bold",
                     textColor=risk_color, alignment=TA_CENTER)),
    ]]
    risk_table = Table(risk_data, colWidths=[4*cm, 2*cm, 10*cm])
    risk_table.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("PADDING", (0, 0), (-1, -1), 12),
        ("LINEBELOW", (0, 0), (-1, -1), 2, risk_color),
    ]))
    story.append(risk_table)
    story.append(Spacer(1, 0.4*cm))

    # Risk factors
    factors = risk.get("factors", [])
    if factors:
        story.append(Paragraph("Fattori di Rischio Identificati",
                               styles["subsection_title"]))
        for factor in factors:
            story.append(Paragraph(f"• {factor}", styles["body"]))
        story.append(Spacer(1, 0.3*cm))

    # OWASP mapping
    story.append(Paragraph("OWASP Top 10 Mapping",
                           styles["subsection_title"]))

    owasp_full = {
        "A01:2021": "Broken Access Control",
        "A02:2021": "Cryptographic Failures",
        "A03:2021": "Injection",
        "A04:2021": "Insecure Design",
        "A05:2021": "Security Misconfiguration",
        "A06:2021": "Vulnerable and Outdated Components",
        "A07:2021": "Identification and Authentication Failures",
        "A08:2021": "Software and Data Integrity Failures",
        "A09:2021": "Security Logging and Monitoring Failures",
        "A10:2021": "Server-Side Request Forgery",
    }

    owasp_data = [["OWASP ID", "Categoria", "Rilevato"]]
    summary_text = state.get("summary", "").lower()
    for owasp_id, category in owasp_full.items():
        found = any(kw in summary_text for kw in
                   [owasp_id.lower(), category.lower().split()[0]])
        owasp_data.append([
            owasp_id,
            category,
            "✓" if found else "—"
        ])

    owasp_table = Table(owasp_data, colWidths=[3*cm, 10*cm, 3*cm])
    owasp_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), COLOR_PRIMARY),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1),
         [COLOR_BG_LIGHT, colors.white]),
        ("GRID", (0, 0), (-1, -1), 0.5,
         colors.HexColor("#dee2e6")),
        ("PADDING", (0, 0), (-1, -1), 7),
        ("ALIGN", (2, 0), (2, -1), "CENTER"),
        ("TEXTCOLOR", (2, 1), (2, -1), COLOR_LOW),
        ("FONTNAME", (0, 1), (0, -1), "Helvetica-Bold"),
    ]))
    story.append(owasp_table)

    return story


def _build_technical_findings(state: dict, styles) -> list:
    story = [Paragraph("4. FINDING TECNICI",
                       styles["section_title"])]
    story.append(HRFlowable(width="100%", thickness=2,
                           color=COLOR_ACCENT))
    story.append(Spacer(1, 0.3*cm))

    results = state.get("results", [])

    # Raggruppa finding per categoria
    categories = {
        "🌐 Network & Port Scanning": ["nmap", "subdomain", "httpx"],
        "🔒 SSL/TLS Analysis": ["ssl"],
        "🛡️ Security Headers": ["headers"],
        "🎯 Nuclei Scan": ["nuclei"],
        "📁 Directory Discovery": ["ffuf"],
        "📜 JavaScript Analysis": ["js_analyzer"],
        "🔗 CORS Analysis": ["cors"],
        "☁️ Cloud Security": ["cloud"],
        "🏦 Banking/API Security": ["banking_web"],
        "📡 DNS Recon": ["dns", "crt"],
        "🏭 IoT/OT Devices": ["iot_ot"],
        "⏱️ Rate Limiting": ["ratelimit"],
        "🔐 MFA/2FA Analysis": ["mfa"],
        "🧠 Business Logic": ["business_logic"],
        "👤 Social Footprint": ["social"],
        "⏰ Wayback Machine": ["wayback"],
    }

    for cat_name, agent_names in categories.items():
        cat_results = [r for r in results
                      if r.get("agent") in agent_names]
        if not cat_results:
            continue

        story.append(Paragraph(cat_name, styles["subsection_title"]))

        for result in cat_results:
            # Findings generici
            for finding_key in ["findings", "vulnerabilities",
                               "issues", "secrets"]:
                findings = result.get(finding_key, [])
                if not findings:
                    continue

                for f in findings[:10]:  # max 10 per categoria
                    if not isinstance(f, dict):
                        continue
                    _add_finding_block(f, story, styles)

            # Dati speciali per alcuni agenti
            if result.get("agent") == "nmap":
                for host in result.get("results", []):
                    if host.get("ports"):
                        story.append(Paragraph(
                            f"Host: {host.get('host', 'N/A')}",
                            styles["body_bold"]))
                        port_data = [["Porta", "Protocollo",
                                     "Servizio", "Versione"]]
                        for p in host["ports"]:
                            port_data.append([
                                str(p.get("port", "")),
                                p.get("protocol", ""),
                                p.get("service", ""),
                                p.get("version", "")[:30]
                            ])
                        pt = Table(port_data,
                                  colWidths=[2*cm, 3*cm, 4*cm, 7*cm])
                        pt.setStyle(TableStyle([
                            ("BACKGROUND", (0, 0), (-1, 0),
                             COLOR_SECONDARY),
                            ("TEXTCOLOR", (0, 0), (-1, 0),
                             colors.white),
                            ("FONTNAME", (0, 0), (-1, 0),
                             "Helvetica-Bold"),
                            ("FONTSIZE", (0, 0), (-1, -1), 8),
                            ("ROWBACKGROUNDS", (0, 1), (-1, -1),
                             [COLOR_BG_LIGHT, colors.white]),
                            ("GRID", (0, 0), (-1, -1), 0.3,
                             colors.HexColor("#dee2e6")),
                            ("PADDING", (0, 0), (-1, -1), 5),
                        ]))
                        story.append(pt)
                        story.append(Spacer(1, 0.2*cm))

            if result.get("agent") == "headers":
                missing = result.get("missing_security_headers", [])
                disclosure = result.get("info_disclosure", [])
                if missing:
                    story.append(Paragraph(
                        "Header di sicurezza mancanti:",
                        styles["body_bold"]))
                    for h in missing:
                        story.append(Paragraph(
                            f"  ✗ {h}", styles["body"]))
                if disclosure:
                    story.append(Paragraph(
                        "Information disclosure:", styles["body_bold"]))
                    for d in disclosure:
                        story.append(Paragraph(
                            f"  ⚠ {d}", styles["body"]))

        story.append(Spacer(1, 0.3*cm))

    return story


def _add_finding_block(finding: dict, story: list, styles):
    """Aggiunge un blocco finding formattato."""
    severity = finding.get("severity", "INFO")
    sev_color = SEVERITY_COLORS.get(severity, COLOR_INFO)
    title = (finding.get("type") or finding.get("name") or
             finding.get("description", "Finding")[:60])
    desc = finding.get("description", "")
    cve = finding.get("cve", "")
    endpoint = finding.get("endpoint", "")

    finding_data = [[
        Paragraph(severity, ParagraphStyle(
            "sev", fontSize=8, fontName="Helvetica-Bold",
            textColor=colors.white, alignment=TA_CENTER)),
        Paragraph(title, styles["finding_title"])
    ]]

    ft = Table(finding_data, colWidths=[2*cm, 14*cm])
    ft.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, 0), sev_color),
        ("BACKGROUND", (1, 0), (1, 0), COLOR_BG_LIGHT),
        ("PADDING", (0, 0), (-1, -1), 7),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LINEBELOW", (0, 0), (-1, -1), 0.5,
         colors.HexColor("#dee2e6")),
    ]))
    story.append(ft)

    # Dettagli finding
    details = []
    if desc and desc != title:
        details.append(f"<b>Descrizione:</b> {desc[:200]}")
    if endpoint:
        details.append(f"<b>Endpoint:</b> {endpoint}")
    if cve:
        details.append(f"<b>CVE/CWE:</b> {cve}")
    impact = finding.get("impact", "")
    if impact:
        details.append(f"<b>Impatto:</b> {impact[:150]}")

    if details:
        detail_text = "<br/>".join(details)
        story.append(Paragraph(detail_text, ParagraphStyle(
            "det", fontSize=9, fontName="Helvetica",
            textColor=COLOR_TEXT, leftIndent=10,
            spaceBefore=3, spaceAfter=6, leading=14,
            backColor=colors.white,
            borderPadding=(4, 8, 4, 8))))


def _build_cve_section(state: dict, styles) -> list:
    story = [Paragraph("5. CVE CORRELATION",
                       styles["section_title"])]
    story.append(HRFlowable(width="100%", thickness=2,
                           color=COLOR_ACCENT))
    story.append(Spacer(1, 0.3*cm))

    cve_data = state.get("cve_correlations", {})
    if not cve_data:
        story.append(Paragraph(
            "CVE correlation non disponibile per questo run.",
            styles["body"]))
        return story

    table_data = [["Finding", "CVE ID", "CVSS", "Severity"]]
    for finding_name, cves in list(cve_data.items())[:30]:
        for cve in cves[:2]:
            table_data.append([
                finding_name[:40],
                cve.get("id", "N/A"),
                str(cve.get("cvss", "N/A")),
                cve.get("severity", "N/A")
            ])

    if len(table_data) > 1:
        cve_table = Table(table_data,
                         colWidths=[7*cm, 4*cm, 2*cm, 3*cm])
        cve_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), COLOR_PRIMARY),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1),
             [COLOR_BG_LIGHT, colors.white]),
            ("GRID", (0, 0), (-1, -1), 0.3,
             colors.HexColor("#dee2e6")),
            ("PADDING", (0, 0), (-1, -1), 6),
        ]))
        story.append(cve_table)

    return story


def _build_remediation(state: dict, styles) -> list:
    story = [Paragraph("6. REMEDIATION PRIORITIZZATA",
                       styles["section_title"])]
    story.append(HRFlowable(width="100%", thickness=2,
                           color=COLOR_ACCENT))
    story.append(Spacer(1, 0.3*cm))

    # Remediation per severity
    remediation_map = {
        "CRITICAL": {
            "timeframe": "Immediata (entro 24-48h)",
            "color": COLOR_CRITICAL,
            "items": []
        },
        "HIGH": {
            "timeframe": "Breve termine (entro 7 giorni)",
            "color": COLOR_HIGH,
            "items": []
        },
        "MEDIUM": {
            "timeframe": "Medio termine (entro 30 giorni)",
            "color": COLOR_MEDIUM,
            "items": []
        },
        "LOW": {
            "timeframe": "Lungo termine (prossimo ciclo)",
            "color": COLOR_LOW,
            "items": []
        },
    }

    for result in state.get("results", []):
        for f in (result.get("findings", []) +
                 result.get("vulnerabilities", []) +
                 result.get("issues", [])):
            if not isinstance(f, dict):
                continue
            sev = f.get("severity", "LOW")
            if sev in remediation_map:
                desc = (f.get("description", "") or
                       f.get("type", ""))[:100]
                if desc and desc not in remediation_map[sev]["items"]:
                    remediation_map[sev]["items"].append(desc)

    for severity, data in remediation_map.items():
        if not data["items"]:
            continue

        header = Table([[
            Paragraph(f"{severity} — {data['timeframe']}",
                     ParagraphStyle(
                         "rh", fontSize=10,
                         fontName="Helvetica-Bold",
                         textColor=colors.white))
        ]], colWidths=[16*cm])
        header.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), data["color"]),
            ("PADDING", (0, 0), (-1, -1), 8),
        ]))
        story.append(header)

        for i, item in enumerate(data["items"][:8], 1):
            story.append(Paragraph(
                f"  {i}. {item}",
                ParagraphStyle(
                    "ri", fontSize=9, fontName="Helvetica",
                    textColor=COLOR_TEXT, leftIndent=10,
                    spaceBefore=2, spaceAfter=2)))

        story.append(Spacer(1, 0.3*cm))

    return story


def _build_appendix(state: dict, styles) -> list:
    story = [Paragraph("7. APPENDICE TECNICA",
                       styles["section_title"])]
    story.append(HRFlowable(width="100%", thickness=2,
                           color=COLOR_ACCENT))
    story.append(Spacer(1, 0.3*cm))

    story.append(Paragraph("Raw Data (JSON)", styles["subsection_title"]))

    raw = json.dumps(
        [{"agent": r.get("agent"), "summary": {
            k: v for k, v in r.items()
            if k not in ["raw", "findings"] and
            not isinstance(v, (list, dict))
        }} for r in state.get("results", [])],
        indent=2, default=str
    )

    story.append(Paragraph(
        raw[:3000] + ("..." if len(raw) > 3000 else ""),
        styles["code"]))

    return story
