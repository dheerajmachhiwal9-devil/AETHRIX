"""PDF Investigation Report Generator using ReportLab."""

import io
from typing import Any, Dict, List

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def generate_investigation_pdf(report_data: Dict[str, Any]) -> bytes:
    """Build a downloadable PDF report from actual stored investigation/scan data."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=40,
        leftMargin=40,
        topMargin=40,
        bottomMargin=40,
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "AethrixTitle",
        parent=styles["Heading1"],
        fontSize=18,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=4,
    )
    subtitle_style = ParagraphStyle(
        "AethrixSub",
        parent=styles["Normal"],
        fontSize=10,
        textColor=colors.HexColor("#0284C7"),
        spaceAfter=14,
    )
    h2_style = ParagraphStyle(
        "AethrixH2",
        parent=styles["Heading2"],
        fontSize=12,
        textColor=colors.HexColor("#0F172A"),
        spaceBefore=10,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "AethrixBody",
        parent=styles["Normal"],
        fontSize=9.5,
        leading=13,
        textColor=colors.HexColor("#1E293B"),
    )

    elements: List[Any] = []

    elements.append(Paragraph("AETHRIX — AI Cyber Threat Intelligence Platform", title_style))
    elements.append(Paragraph("DETECT. ANALYZE. DEFEND. | Official Investigation Report", subtitle_style))

    meta_rows = [
        ["Investigation / Report ID", str(report_data.get("report_id", "N/A"))],
        ["Generated Timestamp (UTC)", str(report_data.get("created_at", "N/A"))],
        ["Submitted Indicator", str(report_data.get("subject", "N/A"))[:90]],
        ["Risk Score", f"{report_data.get('risk_score', 'N/A')} / 100"],
        ["Risk Classification", str(report_data.get("risk_level", "N/A"))],
    ]
    meta_table = Table(meta_rows, colWidths=[170, 340])
    meta_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F1F5F9")),
                ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#0F172A")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    elements.append(meta_table)
    elements.append(Spacer(1, 12))

    # Detected Evidence
    elements.append(Paragraph("Detected Evidence & Indicators", h2_style))
    evidence = report_data.get("evidence", [])
    if evidence:
        for item in evidence[:15]:
            if isinstance(item, dict):
                name = item.get("name") or item.get("title") or "Indicator"
                expl = item.get("explanation") or ""
                sev = str(item.get("severity", "")).upper()
                elements.append(Paragraph(f"• <b>[{sev}] {name}:</b> {expl}", body_style))
            else:
                elements.append(Paragraph(f"• {str(item)}", body_style))
    else:
        elements.append(Paragraph("No specific threat indicators were flagged in the submitted data.", body_style))

    # AI Summary
    ai_summary = report_data.get("ai_summary")
    elements.append(Paragraph("Gemini AI Investigation Summary", h2_style))
    if ai_summary and isinstance(ai_summary, dict):
        elements.append(Paragraph(f"<b>Threat Type:</b> {ai_summary.get('threat_type', 'N/A')}", body_style))
        elements.append(Paragraph(f"<b>AI Severity:</b> {ai_summary.get('severity', 'N/A')}", body_style))
        elements.append(Paragraph(f"<b>Summary:</b> {ai_summary.get('summary', '')}", body_style))
    else:
        elements.append(
            Paragraph(
                "AI investigation summary was not attached or Gemini API was unavailable during this investigation.",
                body_style,
            )
        )

    # Limitations
    elements.append(Paragraph("Data Source & Analysis Limitations", h2_style))
    limitations = report_data.get("limitations", []) or [
        "Static and pattern-based analysis does not guarantee complete safety or prove malicious intent.",
    ]
    for lim in limitations:
        elements.append(Paragraph(f"• {str(lim)}", body_style))

    # Recommended Safety Actions
    elements.append(Paragraph("Recommended Safety Actions", h2_style))
    actions = report_data.get("recommended_actions", []) or [
        "Never share OTPs, UPI PINs, passwords, or remote-access permissions.",
    ]
    for act in actions:
        elements.append(Paragraph(f"• {str(act)}", body_style))

    # Official Reporting Resources
    elements.append(Paragraph("Official Indian Cyber Safety Resources", h2_style))
    resources = [
        "National Cyber Crime Reporting Portal: https://cybercrime.gov.in/",
        "National Cyber Fraud Helpline: 1930 (Call immediately for financial fraud)",
        "CERT-In (Indian Computer Emergency Response Team): https://www.cert-in.org.in/",
        "Cyber Swachhta Kendra: https://www.csk.gov.in/",
    ]
    for res in resources:
        elements.append(Paragraph(f"• {res}", body_style))

    doc.build(elements)
    buffer.seek(0)
    return buffer.read()
