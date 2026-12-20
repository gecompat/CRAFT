"""Build the German synthetic PDF corpus for local demonstrations."""

from io import BytesIO
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont
from reportlab.lib.pagesizes import letter
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen.canvas import Canvas


def _scan() -> bytes:
    """Render a text-free PDF image layer at the extraction resolution."""
    for name in ("DejaVuSans.ttf", "arial.ttf"):
        try:
            font = ImageFont.truetype(name, 80)
            break
        except OSError:
            continue
    else:
        raise RuntimeError("The scan requires DejaVu Sans or Arial")

    with Image.new("RGB", (2550, 3300), "white") as image, BytesIO() as buffer:
        draw = ImageDraw.Draw(image)
        draw.text((225, 300), "NORD-417", font=font, fill="black")
        draw.text(
            (225, 455),
            "Bei Frost schließt das Einlassventil selbsttätig.",
            font=font,
            fill="black",
        )
        image.save(buffer, format="PNG")
        return buffer.getvalue()


def _heading(pdf: Canvas, title: str) -> None:
    pdf.setFillColorRGB(0.06, 0.18, 0.28)
    pdf.setFont("Helvetica-Bold", 26)
    pdf.drawString(54, 706, title)
    pdf.setStrokeColorRGB(0.05, 0.48, 0.47)
    pdf.setLineWidth(2)
    pdf.line(54, 686, 558, 686)
    pdf.setFont("Helvetica", 16)


def _document(*, scan: bytes | None, cover: bool = False, title: str = "Werkstatt Nord") -> bytes:
    with BytesIO() as buffer:
        pdf = Canvas(buffer, pagesize=letter, invariant=1, pageCompression=1)
        if cover:
            _heading(pdf, "Deckblatt")
            pdf.showPage()
        if scan is None:
            _heading(pdf, "Werkstatt Süd")
            pdf.drawString(54, 636, "SUED-417")
            pdf.drawString(54, 606, "Bei Frost bleibt das Einlassventil der Werkstatt Süd offen.")
        else:
            _heading(pdf, title)
            pdf.drawString(54, 636, "Ventilprüfung")
            pdf.drawString(54, 606, "erfolgreich")
            rows = (("Januar", 850), ("Februar", 120), ("März", 640))
            for index, (month, amount) in enumerate(rows):
                y = 538 - 42 * index
                pdf.setLineWidth(0.6)
                pdf.line(54, y - 12, 300, y - 12)
                pdf.drawString(54, y, month)
                pdf.drawRightString(300, y, f"{amount} EUR")
            pdf.showPage()
            pdf.drawImage(ImageReader(BytesIO(scan)), 0, 0, width=letter[0], height=letter[1])
        pdf.showPage()
        pdf.save()
        return buffer.getvalue()


def write_fixtures(directory: Path) -> None:
    """Write four PDFs into a new or empty directory without overwriting files."""
    directory.mkdir(parents=True, exist_ok=True)
    if any(directory.iterdir()):
        raise FileExistsError("The fixture directory must be empty")
    scan = _scan()
    documents = {
        "nord.pdf": _document(scan=scan),
        "sued.pdf": _document(scan=None),
        "nord-v2.pdf": _document(scan=scan, cover=True),
        "nord-title.pdf": _document(scan=scan, title="Werkstatt Nord – Wartung"),
    }
    for name, data in documents.items():
        with (directory / name).open("xb") as target:
            target.write(data)
