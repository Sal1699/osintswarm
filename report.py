import os
import json
from datetime import datetime
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.lib import colors
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, HRFlowable, Table, TableStyle

def save_report(target: str, state: dict):
    os.makedirs("reports", exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    base = f"reports/{target}_{ts}_report"

    # Salva Markdown
    md_path = base + ".md"
    with open(md_path, "w") as f:
        f.write(f"# OSINT Report — {target}\n")
        f.write(f"**Data:** {datetime.now().strftime('%Y-%m-%d %H:%M')}\n\n")
        f.write("---\n\n## Executive Summary\n\n")
        f.write(state["summary"] + "\n\n")
        f.write("---\n\n## Raw Data\n\n```json\n")
        f.write(json.dumps(state["results"], indent=2, default=str))
        f.write("\n```\n")

    # Salva PDF
    pdf_path = base + ".pdf"
    doc = SimpleDocTemplate(pdf_path, pagesize=A4,
                            leftMargin=2*cm, rightMargin=2*cm,
                            topMargin=2*cm, bottomMargin=2*cm)

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle('Title', parent=styles['Title'],
                                  fontSize=20, textColor=colors.HexColor('#1a1a2e'),
                                  spaceAfter=6)
    heading_style = ParagraphStyle('Heading', parent=styles['Heading2'],
                                    fontSize=13, textColor=colors.HexColor('#16213e'),
                                    spaceBefore=12, spaceAfter=4)
    body_style = ParagraphStyle('Body', parent=styles['Normal'],
                                 fontSize=10, leading=14,
                                 textColor=colors.HexColor('#2d2d2d'))
    meta_style = ParagraphStyle('Meta', parent=styles['Normal'],
                                  fontSize=9, textColor=colors.gray)

    story = []

    # Header
    story.append(Paragraph(f"OSINT Report", title_style))
    story.append(Paragraph(f"Target: {target}", heading_style))
    story.append(Paragraph(f"Data: {datetime.now().strftime('%Y-%m-%d %H:%M')} | Generato da OSINTSwarm", meta_style))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor('#1a1a2e')))
    story.append(Spacer(1, 0.4*cm))

    # Executive Summary
    story.append(Paragraph("Executive Summary", heading_style))
    for line in state["summary"].split("\n"):
        line = line.strip()
        if not line:
            story.append(Spacer(1, 0.2*cm))
        elif line.startswith("**") and line.endswith("**"):
            story.append(Paragraph(f"<b>{line.strip('*')}</b>", heading_style))
        elif line.startswith("*"):
            story.append(Paragraph(f"• {line.lstrip('* ')}", body_style))
        else:
            story.append(Paragraph(line, body_style))

    story.append(Spacer(1, 0.5*cm))
    story.append(HRFlowable(width="100%", thickness=0.5, color=colors.lightgrey))
    story.append(Spacer(1, 0.3*cm))

    # Scope
    story.append(Paragraph("Scope & Metadata", heading_style))
    scope_data = [
        ["Target", target],
        ["Data esecuzione", datetime.now().strftime("%Y-%m-%d %H:%M")],
        ["Agenti eseguiti", "subdomain, httpx, shodan, fingerprint, email"],
        ["LLM", "llama3.2:3b (Ollama locale)"],
    ]
    t = Table(scope_data, colWidths=[4*cm, 13*cm])
    t.setStyle(TableStyle([
        ('FONTSIZE', (0,0), (-1,-1), 9),
        ('TEXTCOLOR', (0,0), (0,-1), colors.HexColor('#16213e')),
        ('FONTNAME', (0,0), (0,-1), 'Helvetica-Bold'),
        ('ROWBACKGROUNDS', (0,0), (-1,-1), [colors.HexColor('#f8f9fa'), colors.white]),
        ('GRID', (0,0), (-1,-1), 0.25, colors.lightgrey),
        ('PADDING', (0,0), (-1,-1), 6),
    ]))
    story.append(t)

    doc.build(story)

    print(f"[+] Markdown salvato: {md_path}")
    print(f"[+] PDF salvato: {pdf_path}")
    return pdf_path
