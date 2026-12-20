"""Parse the synthetic monthly table, keeping each amount tied to its source row."""

import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import date
from decimal import Decimal, InvalidOperation, localcontext

_MONTHS = (
    "Januar", "Februar", "März", "April", "Mai", "Juni",
    "Juli", "August", "September", "Oktober", "November", "Dezember",
)
_PERIOD = r"(?:[0-9]{2}\.[0-9]{2}\.[0-9]{4}|[0-9]{4}-[0-9]{2}-[0-9]{2}|" + "|".join(_MONTHS) + ")"
_ROW = re.compile(
    rf"(?P<period>{_PERIOD})[ \t]+(?P<amount>[+-]?[0-9]{{1,16}}(?:[,.][0-9]{{1,2}})?)"
    r"[ \t]+(?P<currency>[A-Z]{3})"
)
_CANDIDATE = re.compile(rf"\b{_PERIOD}\b|[0-9]\s*(?:[A-Z]{{3}}\b|€)")


@dataclass(frozen=True)
class _Position:
    anchor: str
    month: str
    amount: Decimal
    currency: str
    day: date | None

    def as_dict(self):
        return {
            "anchor": self.anchor,
            "month": self.month,
            "amount": format(self.amount, ".2f"),
            "currency": self.currency,
            "date": self.day.isoformat() if self.day else None,
        }


def _parse(anchor: str, line: str) -> _Position | None:
    match = _ROW.fullmatch(line)
    if not match:
        return None
    period = match["period"]
    day = None
    if period not in _MONTHS:
        try:
            if "." in period:
                d, m, y = period.split(".")
                day = date(int(y), int(m), int(d))
            else:
                day = date.fromisoformat(period)
        except ValueError:
            return None
        period = _MONTHS[day.month - 1]
    amount = Decimal(match["amount"].replace(",", "."))
    return _Position(anchor, period, amount, match["currency"], day)


def monthly_totals(blocks: list[str], currency="EUR", *, month=None, minimum=None) -> dict:
    """Sum confirmed rows on one page, with a strict lower bound when given.

    Anchors are one-based block numbers within the supplied page. A German
    month alone has no known day or year. Only an explicit calendar date can
    supply these fields. No file or import date participates in the calculation.

    The synthetic table permits one monthly amount per currency. Conflicting
    monthly amounts are excluded before filtering. Identical rows count once.
    Unrelated headings and prose do not count as table rows.
    """
    if not isinstance(blocks, list) or not all(isinstance(line, str) for line in blocks):
        raise TypeError("Expected a list of page blocks")
    if not isinstance(currency, str) or not re.fullmatch("[A-Z]{3}", currency):
        raise ValueError("Expected a three-letter uppercase currency code")
    if month is not None and month not in _MONTHS:
        raise ValueError("Expected a German month name")
    if minimum is not None:
        try:
            minimum = Decimal(str(minimum))
        except InvalidOperation:
            raise ValueError("Expected a finite minimum") from None
        if not minimum.is_finite():
            raise ValueError("Expected a finite minimum")

    candidates = {}
    monthly_amounts = defaultdict(set)
    for index, block in enumerate(blocks, start=1):
        line = block.strip().replace("\u00a0", " ").replace("\u202f", " ")
        if not _CANDIDATE.search(line):
            continue
        anchor = f"block:{index}"
        row = _parse(anchor, line)
        candidates[anchor] = row
        if row and row.day is None:
            monthly_amounts[row.month, row.currency].add(row.amount)

    positions = []
    excluded = []
    seen = set()
    for anchor, row in candidates.items():
        if row is None:
            reason = "ambiguous"
        elif row.day is None and len(monthly_amounts[row.month, row.currency]) > 1:
            reason = "ambiguous"
        elif (row.day, row.month, row.amount, row.currency) in seen:
            reason = "duplicate"
        elif row.currency != currency:
            reason = "currency"
        elif month is not None and row.month != month:
            reason = "month"
        elif minimum is not None and row.amount <= minimum:
            reason = "minimum"
        else:
            seen.add((row.day, row.month, row.amount, row.currency))
            positions.append(row)
            continue
        excluded.append({"anchor": anchor, "reason": reason})

    with localcontext() as context:
        context.prec = 40
        total = sum((row.amount for row in positions), start=Decimal(0))
    return {
        "count": len(positions),
        "sum": format(total, ".2f"),
        "currency": currency,
        "positions": [row.as_dict() for row in positions],
        "excluded": excluded,
    }
