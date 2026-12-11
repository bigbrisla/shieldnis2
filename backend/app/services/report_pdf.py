"""Audit-ready PDF report: executive summary for management + technical remediation checklist."""

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from io import BytesIO
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from app.models.enums import SEVERITY_ORDER, Severity
from app.services.scoring import score_band

SEVERITY_LABELS = {
    Severity.CRITICAL: "Critica",
    Severity.HIGH: "Alta",
    Severity.MEDIUM: "Media",
    Severity.LOW: "Bassa",
    Severity.INFO: "Informativa",
}
SEVERITY_COLORS = {
    Severity.CRITICAL: colors.HexColor("#b91c1c"),
    Severity.HIGH: colors.HexColor("#ea580c"),
    Severity.MEDIUM: colors.HexColor("#ca8a04"),
    Severity.LOW: colors.HexColor("#2563eb"),
    Severity.INFO: colors.HexColor("#6b7280"),
}
BAND_COLORS = {
    "red": colors.HexColor("#b91c1c"),
    "amber": colors.HexColor("#d97706"),
    "green": colors.HexColor("#15803d"),
}
BRAND = colors.HexColor("#0f172a")


@dataclass
class ReportFinding:
    title: str
    severity: Severity
    nis2_article: str
    nis2_article_title: str
    business_impact: str
    remediation_steps: list[str]
    asset: str


@dataclass
class ReportData:
    organization_name: str
    partner_name: str
    hostname: str
    scan_date: datetime
    score: int
    severity_counts: dict[str, int]
    findings: Sequence[ReportFinding]


def _styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle("t", parent=base["Title"], textColor=BRAND, fontSize=22),
        "h1": ParagraphStyle("h1", parent=base["Heading1"], textColor=BRAND, fontSize=16),
        "h2": ParagraphStyle("h2", parent=base["Heading2"], textColor=BRAND, fontSize=12),
        "body": ParagraphStyle("b", parent=base["BodyText"], fontSize=9.5, leading=13),
        "small": ParagraphStyle("s", parent=base["BodyText"], fontSize=8, leading=10,
                                textColor=colors.HexColor("#475569")),
        "score": ParagraphStyle("sc", parent=base["Title"], fontSize=40, leading=44,
                                alignment=TA_CENTER),
        "center": ParagraphStyle("c", parent=base["BodyText"], alignment=TA_CENTER),
    }  # fmt: skip


def _p(text: str, style: ParagraphStyle) -> Paragraph:
    return Paragraph(escape(text), style)


def _executive_text(data: ReportData) -> list[str]:
    c = data.severity_counts
    urgent = c.get("critical", 0) + c.get("high", 0)
    _, band_label = score_band(data.score)
    paragraphs = [
        f"La valutazione esterna del dominio {data.hostname} ha prodotto un NIS2 Readiness "
        f"Score di {data.score}/100 (livello: {band_label}). Il punteggio misura la postura "
        "di sicurezza visibile da Internet rispetto alle misure tecniche richieste dall'art. 21 "
        "della Direttiva (UE) 2022/2555 (NIS2).",
    ]
    if urgent:
        subject = (
            "una problematica a priorità alta o critica che espone"
            if urgent == 1
            else f"{urgent} problematiche a priorità alta o critica che espongono"
        )
        start_from = (
            "dalle voci critiche" if c.get("critical", 0) else "dalle voci ad alta priorità"
        )
        paragraphs.append(
            f"È stata individuata {subject} l'organizzazione a rischi concreti "
            if urgent == 1
            else f"Sono state individuate {subject} l'organizzazione a rischi concreti "
        )
        paragraphs[-1] += (
            "(truffe via email, ransomware, interruzione dei servizi online). Si raccomanda di "
            f"avviare le azioni correttive entro 30 giorni, partendo {start_from}."
        )
    else:
        paragraphs.append(
            "Non sono emerse criticità di livello alto o critico. Le raccomandazioni residue "
            "riguardano il rafforzamento delle configurazioni e possono essere pianificate "
            "nella normale manutenzione."
        )
    paragraphs.append(
        "Questa analisi è non intrusiva e copre solo la superficie esterna: non sostituisce "
        "la valutazione dei rischi complessiva, le policy organizzative e la gestione degli "
        "incidenti richieste dalla normativa."
    )
    return paragraphs


def _severity_table(data: ReportData, st: dict[str, ParagraphStyle]) -> Table:
    header = [_p("Severità", st["body"]), _p("N.", st["body"])]
    rows: list[list[Any]] = [header]
    for sev in SEVERITY_ORDER:
        rows.append([_p(SEVERITY_LABELS[sev], st["body"]), str(data.severity_counts.get(sev, 0))])
    table = Table(rows, colWidths=[60 * mm, 20 * mm])
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
        ("ALIGN", (1, 0), (1, -1), "CENTER"),
    ]
    for i, sev in enumerate(SEVERITY_ORDER, start=1):
        style.append(("TEXTCOLOR", (1, i), (1, i), SEVERITY_COLORS[sev]))
    table.setStyle(TableStyle(style))
    return table


def _article_table(data: ReportData, st: dict[str, ParagraphStyle]) -> Table:
    actionable = [f for f in data.findings if f.severity != Severity.INFO]
    counts = Counter((f.nis2_article, f.nis2_article_title) for f in actionable)
    rows: list[list[Any]] = [
        [_p("Articolo NIS2", st["body"]), _p("Ambito", st["body"]), _p("Rilievi", st["body"])]
    ]
    for (article, title), n in sorted(counts.items()):
        rows.append([_p(article, st["body"]), _p(title, st["body"]), str(n)])
    if len(rows) == 1:
        rows.append([_p("-", st["body"]), _p("Nessun rilievo", st["body"]), "0"])
    table = Table(rows, colWidths=[30 * mm, 115 * mm, 20 * mm])
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("ALIGN", (2, 0), (2, -1), "CENTER"),
            ]
        )
    )
    return table


def _finding_block(idx: int, f: ReportFinding, st: dict[str, ParagraphStyle]) -> KeepTogether:
    color = SEVERITY_COLORS[f.severity].hexval()[2:]
    head = Paragraph(
        f"[ &nbsp; ] &nbsp;<b>{idx}. {escape(f.title)}</b> &nbsp;"
        f"<font color='#{color}'>[{SEVERITY_LABELS[f.severity]}]</font>",
        st["h2"],
    )
    meta = _p(f"{f.nis2_article} - {f.nis2_article_title} · Asset: {f.asset}", st["small"])
    impact = Paragraph(f"<b>Impatto:</b> {escape(f.business_impact)}", st["body"])
    steps = [
        Paragraph(f"{n}. {escape(step)}", st["body"])
        for n, step in enumerate(f.remediation_steps, start=1)
    ]
    return KeepTogether([head, meta, Spacer(1, 2), impact, Spacer(1, 2), *steps, Spacer(1, 8)])


def build_report_pdf(data: ReportData) -> bytes:
    st = _styles()
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title=f"ShieldNIS2 - Report {data.organization_name}",
        author="ShieldNIS2",
    )
    band_key, band_label = score_band(data.score)
    date_str = data.scan_date.strftime("%d/%m/%Y %H:%M UTC")

    story: list[Any] = [
        _p("Report di valutazione NIS2 - superficie esterna", st["title"]),
        _p(f"{data.organization_name} · dominio {data.hostname}", st["center"]),
        _p(f"Scansione del {date_str} · redatto da {data.partner_name}", st["small"]),
        Spacer(1, 10),
        _p("Executive summary", st["h1"]),
        Paragraph(
            f"<font color='#{BAND_COLORS[band_key].hexval()[2:]}'>{data.score}/100</font>",
            st["score"],
        ),
        _p(f"NIS2 Readiness Score - {band_label}", st["center"]),
        Spacer(1, 8),
    ]
    story += [_p(text, st["body"]) for text in _executive_text(data)]
    story += [Spacer(1, 8), _p("Distribuzione dei rilievi", st["h2"]), _severity_table(data, st)]
    story += [Spacer(1, 8), _p("Mappatura sugli obblighi NIS2 (art. 21.2)", st["h2"]),
              _article_table(data, st)]  # fmt: skip

    priority = [f for f in data.findings if f.severity in (Severity.CRITICAL, Severity.HIGH)]
    if priority:
        story += [Spacer(1, 8), _p("Rischi prioritari per la direzione", st["h2"])]
        for f in priority[:8]:
            story.append(
                Paragraph(f"• <b>{escape(f.title)}</b>: {escape(f.business_impact)}", st["body"])
            )

    story += [PageBreak(), _p("Checklist tecnica dei rimedi", st["h1"]),
              _p("Spuntare ogni voce una volta completata e conservare il documento come evidenza "
                 "delle misure adottate.", st["small"]), Spacer(1, 6)]  # fmt: skip
    ordered = sorted(data.findings, key=lambda f: f.severity.rank)
    for idx, f in enumerate(ordered, start=1):
        story.append(_finding_block(idx, f, st))

    def _footer(canvas: Any, document: Any) -> None:
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(colors.HexColor("#64748b"))
        canvas.drawString(
            18 * mm, 10 * mm, f"ShieldNIS2 · {data.organization_name} · Documento riservato"
        )
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Pagina {document.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return buffer.getvalue()
