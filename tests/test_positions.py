"""Row-level filtering and reconciliation for the synthetic monthly table."""

import unittest
from contextlib import closing
from decimal import Decimal
from pathlib import Path
from tempfile import TemporaryDirectory

from pypdfium2 import PdfDocument

from craft_app.fixtures import write_fixtures
from craft_app.positions import monthly_totals


class PositionTests(unittest.TestCase):
    def test_synthetic_pdf(self):
        with TemporaryDirectory(prefix="positions-") as work:
            folder = Path(work)
            write_fixtures(folder)
            with closing(PdfDocument((folder / "nord.pdf").read_bytes())) as document:
                with closing(document[0]) as page, closing(page.get_textpage()) as layer:
                    blocks = layer.get_text_bounded().splitlines()

        totals = monthly_totals(blocks)
        self.assertEqual((totals["count"], totals["sum"]), (3, "1610.00"))
        self.assertEqual(totals["excluded"], [])
        self.assertEqual(totals["positions"][1], {
            "anchor": "block:5", "month": "Februar", "date": None,
            "currency": "EUR", "amount": "120.00",
        })
        result = monthly_totals(blocks, month="Februar", minimum=500)
        self.assertEqual((result["count"], result["sum"]), (0, "0.00"))
        self.assertEqual(result["excluded"][1], {"anchor": "block:5", "reason": "minimum"})
        self.assertEqual(monthly_totals(blocks, minimum=500)["sum"], "1490.00")

    def test_decimal_amounts_and_strict_threshold(self):
        blocks = ["Januar 0,10 EUR", "Februar 0.20 EUR", "März\u00a00,30\u00a0EUR"]
        self.assertEqual(monthly_totals(blocks)["sum"], "0.60")
        self.assertEqual(monthly_totals(blocks, minimum=Decimal("0.20"))["sum"], "0.30")

    def test_distinct_currencies_and_identical_duplicates(self):
        blocks = ["März 12,5 EUR", "März 12.50 EUR", "März 12.50 CHF"]
        eur = monthly_totals(blocks)
        self.assertEqual((eur["count"], eur["sum"]), (1, "12.50"))
        self.assertEqual(eur["excluded"], [
            {"anchor": "block:2", "reason": "duplicate"},
            {"anchor": "block:3", "reason": "currency"},
        ])
        chf = monthly_totals(blocks, "CHF")
        self.assertEqual(chf["positions"][0]["anchor"], "block:3")
        self.assertEqual(chf["sum"], "12.50")

    def test_conflicts_before_filtering_and_no_cross_row_join(self):
        blocks = [
            "Januar 700 EUR", "Januar 100 EUR", "Februar", "840 EUR",
            "März 5,400 EUR", "Mai 11 EUR Juni 12 EUR", "August 65\nEUR",
        ]
        result = monthly_totals(blocks, minimum=500)
        self.assertEqual(result["positions"], [])
        self.assertEqual([row["reason"] for row in result["excluded"]], ["ambiguous"] * 7)

    def test_original_calendar_dates_only(self):
        blocks = [
            "29.02.2024 19 EUR", "2024-02-29 19.00 EUR",
            "29.02.2025 40 EUR", "2023-02-28 19 EUR", "01.03.2024 9 EUR",
        ]
        result = monthly_totals(blocks, month="Februar")
        self.assertEqual(result["sum"], "38.00")
        self.assertEqual([item["date"] for item in result["positions"]],
                         ["2024-02-29", "2023-02-28"])
        self.assertEqual([item["reason"] for item in result["excluded"]],
                         ["duplicate", "ambiguous", "month"])

    def test_empty_and_invalid_inputs(self):
        self.assertEqual(monthly_totals([])["sum"], "0.00")
        for options in ({"month": "unknown"}, {"currency": ""},
                        {"minimum": "NaN"}, {"minimum": "infinite"}, {"minimum": float("inf")}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                monthly_totals([], **options)
        with self.assertRaises(TypeError):
            monthly_totals("März 200 EUR")
