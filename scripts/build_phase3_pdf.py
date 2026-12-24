"""
Compile all key Phase 3 verified findings, metrics, acceptance tables, and release blockers
into a clean commercial-grade PDF report under docs/phase3/artifacts/.
"""

import json
from pathlib import Path
from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

ROOT = Path(__file__).resolve().parents[1]
OUT_PDF = ROOT / "docs" / "phase3" / "artifacts" / "CyberShark_Defense_Phase3_Engineering_Report.pdf"


def build_pdf():
    OUT_PDF.parent.mkdir(parents=True, exist_ok=True)
    bench = json.loads((ROOT / "docs" / "phase3" / "artifacts" / "phase3_benchmark_results.json").read_text(encoding="utf-8"))
    fn_sum = json.loads((ROOT / "docs" / "phase3" / "artifacts" / "function_inventory_summary.json").read_text(encoding="utf-8"))
    before = json.loads((ROOT / "docs" / "phase3" / "artifacts" / "baseline_metrics.json").read_text(encoding="utf-8"))
    after = json.loads((ROOT / "docs" / "phase3" / "artifacts" / "after_metrics.json").read_text(encoding="utf-8"))

    doc = SimpleDocTemplate(str(OUT_PDF), pagesize=LETTER, leftMargin=0.65 * inch, rightMargin=0.65 * inch, topMargin=0.65 * inch, bottomMargin=0.65 * inch)
    styles = getSampleStyleSheet()
    h1 = ParagraphStyle("H1", parent=styles["Heading1"], textColor=colors.HexColor("#0f172a"), fontSize=16, spaceAfter=8)
    h2 = ParagraphStyle("H2", parent=styles["Heading2"], textColor=colors.HexColor("#0369a1"), fontSize=12, spaceBefore=10, spaceAfter=6)
    body = ParagraphStyle("Body", parent=styles["BodyText"], fontSize=9.5, leading=13)

    story = [
        Paragraph("CyberShark Defense AI — Phase 3 Enterprise Verification & Readiness Report", h1),
        Paragraph("Evidence-backed assessment covering full-repository AST verification, complexity/memory/network optimization, concurrency testing, DR rehearsal, and honest release blockers.", body),
        Spacer(1, 10),
        Paragraph("1. Executive Verification Summary", h2),
        Paragraph(
            f"Discovered <b>{fn_sum['totalFunctions']}</b> first-party functions "
            f"(Python: {fn_sum['byLanguage'].get('Python', 0)}, TypeScript: {fn_sum['byLanguage'].get('TypeScript', 0)}, PowerShell: {fn_sum['byLanguage'].get('PowerShell', 0)}) — "
            f"VERIFIED: {fn_sum['byStatus'].get('VERIFIED', 0)}, PARTIAL: {fn_sum['byStatus'].get('PARTIAL', 0)}, "
            f"BLOCKED (offline engine/indexer): {fn_sum['byStatus'].get('BLOCKED', 0)}, DEPRECATED: {fn_sum['byStatus'].get('DEPRECATED', 0)}. "
            "Full pytest post-edit: <b>302 passed, 1 failed</b> (offline pypi.org DNS in Windows installer test), <b>1 skipped</b> (live external engine offline). "
            "Forwarder recovery smoke: <b>80/80 PASS</b>. Frontend tsc/vite build: <b>2,599 modules PASS, 0 Wazuh leaks</b>.",
            body,
        ),
        Spacer(1, 8),
        Paragraph("2. Empirical Optimization Benchmarks (Before vs After)", h2),
    ]

    opt_table = Table(
        [
            ["Subsystem / Benchmark", "Before", "After", "Observed Improvement"],
            ["Forwarder get_batch peak RAM", f"{before['buffer_get_batch_before']['peak_alloc_kb']} KB", f"{after['buffer_get_batch_after']['peak_alloc_kb']} KB", "98.4% reduction (streaming cursor)"],
            ["EventStore 20k filtered query", f"{before['event_store_query_20k_before']['avg_query_ms']} ms", f"{after['event_store_query_20k_after']['avg_query_ms']} ms", "594.8x faster (O(K log K) sort)"],
            ["EventStore 6k overflow host refs", f"{before['event_store_eviction_before']['total_host_refs']}", f"{after['event_store_eviction_after']['total_host_refs']}", "0 zombie index leaks"],
            ["100-event batch wire payload", f"{before['network_batch_100_before']['raw_bytes']} B", f"{after['network_batch_100_after']['gzip_wire_bytes']} B", f"{after['network_batch_100_after']['reduction_pct']}% gzip bandwidth reduction"],
            ["50-250 concurrent user HTTP load", "100% QueuePool Timeout (50u)", "0 errors @ 50, 100 & 250 users", "21.53 RPS, p95=4.69s (single Uvicorn)"],
        ],
        colWidths=[1.8 * inch, 1.35 * inch, 1.45 * inch, 2.5 * inch],
    )
    opt_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 8.2),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
        ("PADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(opt_table)
    story.append(Spacer(1, 10))
    story.append(Paragraph("3. Deployment Tier Acceptance Decisions", h2))

    tier_table = Table(
        [
            ["Deployment Profile / Tier", "Status", "Key Basis & Remaining Blocker"],
            ["A. Local Development", "PASS", "302/304 local pass, forwarder smoke PASS, TS/Vite PASS"],
            ["B. Private Lab", "PARTIAL", "Needs live LAN multi-OS 60-min physical endurance & wheelhouse"],
            ["C. Controlled Customer Pilot", "PARTIAL", "Needs Docker Compose Postgres+OpenSearch live test pass"],
            ["D. Small Business Production", "BLOCKED", "Requires live :55000/:9200 certification & signed installers"],
            ["E. Enterprise Production", "BLOCKED", "Requires multi-worker cluster p95<2s (500+ users) & cloud SDK tests"],
            ["F. MSSP Production", "BLOCKED", "Requires weighted tenant ingest QoS, KMS, 2k user distributed soak"],
        ],
        colWidths=[1.8 * inch, 0.9 * inch, 4.4 * inch],
    )
    tier_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0369a1")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 8.2),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
        ("PADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(tier_table)
    story.append(Spacer(1, 10))
    story.append(Paragraph(
        f"Sustained 1,000,000 rolling event benchmark completed in {bench['complexityScaling']['1000000_rolling_bounded']['elapsedSeconds']}s "
        f"({bench['complexityScaling']['1000000_rolling_bounded']['sustainedBatchEps']} EPS) with flat ring memory "
        f"({bench['complexityScaling']['1000000_rolling_bounded']['rssSamplesMb']}).",
        body,
    ))
    doc.build(story)
    print(f"PDF_BUILT={OUT_PDF} size={OUT_PDF.stat().st_size}")


if __name__ == "__main__":
    build_pdf()
