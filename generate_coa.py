#!/usr/bin/env python3
"""
generate_coa.py - Create an official Certificate of Authorization (COA) PDF
Usage:
  python3 generate_coa.py --name "Pain" --org "Nexora" --scope "Web PenTest" --days 90
"""

import argparse
import datetime
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from reportlab.lib.units import inch
from reportlab.lib.colors import HexColor
import hashlib

def generate_signature(data: str):
    """Generate pseudo digital signature hash."""
    return hashlib.sha256(data.encode()).hexdigest()[:32].upper()

def generate_coa_pdf(name, org, scope, days, output):
    issued = datetime.datetime.now()
    expires = issued + datetime.timedelta(days=days)
    signature_data = f"{name}-{org}-{scope}-{issued.strftime('%Y%m%d')}"
    signature = generate_signature(signature_data)

    c = canvas.Canvas(output, pagesize=A4)
    width, height = A4

    # Watermark background
    c.setFont("Helvetica-Bold", 70)
    c.setFillGray(0.9)
    c.saveState()
    c.translate(width / 6, height / 2)
    c.rotate(30)
    c.drawString(0, 0, "AUTHORIZED")
    c.restoreState()

    # Header
    c.setFillColor(HexColor("#000000"))
    c.setFont("Helvetica-Bold", 20)
    c.drawCentredString(width / 2, height - 100, "Certificate of Authorization (COA)")

    c.setFont("Helvetica", 12)
    text = c.beginText(80, height - 150)
    lines = [
        f"This document certifies that:",
        "",
        f"Name: {name}",
        f"Organization: {org}",
        f"Role: CEO and Authorized Security Operator",
        "",
        f"Authorization Scope: {scope}",
        f"Issued Date: {issued.strftime('%B %d, %Y')}",
        f"Expiration Date: {expires.strftime('%B %d, %Y')}",
        "",
        "Purpose:",
        "This certificate grants the holder permission to perform authorized security testing",
        "and penetration testing activities within the defined scope under Nexora supervision.",
        "",
        "By holding this certificate, the bearer agrees to comply with all applicable laws,",
        "ethical hacking standards, and confidentiality agreements.",
        "",
        f"Digital Signature: {signature}",
        "",
        "Issued by:",
        f"Nexora Cyber Security Directorate",
    ]
    for line in lines:
        text.textLine(line)
    c.drawText(text)

    # Footer
    c.setFont("Helvetica-Oblique", 10)
    c.drawString(80, 80, f"Generated on {issued.strftime('%Y-%m-%d %H:%M:%S')} by Nexora COA Generator © 2025")
    c.showPage()
    c.save()

    print(f"[✔] COA generated successfully: {output}")
    print(f"[ℹ] Digital Signature: {signature}")
    print(f"[ℹ] Valid from {issued.strftime('%Y-%m-%d')} to {expires.strftime('%Y-%m-%d')}")

def main():
    p = argparse.ArgumentParser(description="Generate official Certificate of Authorization (COA) PDF for Nexora")
    p.add_argument("--name", required=True, help="Name of the authorized person")
    p.add_argument("--org", required=True, help="Organization name (e.g., Nexora)")
    p.add_argument("--scope", required=True, help="Testing scope (e.g., Web Application PenTest)")
    p.add_argument("--days", type=int, default=90, help="Validity duration in days (default: 90)")
    p.add_argument("--output", default="coa.pdf", help="Output PDF file name (default: coa.pdf)")
    args = p.parse_args()

    generate_coa_pdf(args.name, args.org, args.scope, args.days, args.output)

if __name__ == "__main__":
    main()
