"""Verify the synthetic PDFs with a real renderer, independent of OCR setup."""

import hashlib
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from pypdfium2 import PdfDocument

from craft_app.fixtures import write_fixtures


def _pages(path: Path) -> list[tuple[list[str], str]]:
    result = []
    with closing(PdfDocument(path.read_bytes())) as document:
        for index in range(len(document)):
            with closing(document[index]) as page:
                with closing(page.get_textpage()) as layer:
                    lines = layer.get_text_bounded().splitlines()
                with closing(page.render(scale=1)) as bitmap, closing(bitmap.to_pil()) as image:
                    digest = hashlib.sha256(image.tobytes()).hexdigest()
                    if not lines and image.convert("L").getextrema()[0] == 255:
                        raise AssertionError("Expected visible scan content")
                result.append((lines, digest))
    return result


class FixtureTests(unittest.TestCase):
    def test_native_pages_and_scan_reuse(self):
        with TemporaryDirectory(prefix="fixtures-") as work:
            folder = Path(work) / "corpus"
            write_fixtures(folder)
            self.assertEqual(
                {p.name for p in folder.iterdir()},
                {"nord.pdf", "nord-v2.pdf", "nord-title.pdf", "sued.pdf"},
            )
            north, scan = _pages(folder / "nord.pdf")
            self.assertEqual(north[0], [
                "Werkstatt Nord",
                "Ventilprüfung",
                "erfolgreich",
                "Januar 850 EUR",
                "Februar 120 EUR",
                "März 640 EUR",
            ])
            self.assertEqual(scan[0], [])
            cover, moved, moved_scan = _pages(folder / "nord-v2.pdf")
            self.assertEqual(cover[0], ["Deckblatt"])
            self.assertEqual(moved, north)
            self.assertEqual(moved_scan, scan)
            title, title_scan = _pages(folder / "nord-title.pdf")
            self.assertNotEqual(title[0][0], north[0][0])
            self.assertEqual(title[0][1:], north[0][1:])
            self.assertEqual(title_scan, scan)
            south, = _pages(folder / "sued.pdf")
            self.assertEqual(south[0], [
                "Werkstatt Süd",
                "SUED-417",
                "Bei Frost bleibt das Einlassventil der Werkstatt Süd offen.",
            ])

    def test_existing_directory_and_no_overwrite(self):
        with TemporaryDirectory(prefix="fixtures-") as work:
            folder = Path(work)
            write_fixtures(folder)
            before = {p.name: p.read_bytes() for p in folder.iterdir()}
            with self.assertRaises(FileExistsError):
                write_fixtures(folder)
            self.assertEqual(before, {p.name: p.read_bytes() for p in folder.iterdir()})
