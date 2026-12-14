"""Очищення, зведення та обчислення."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from datetime import date
from typing import Any

import numpy as np
import pandas as pd
from scipy import stats

from labs.lab05.parsing import RAW_COLUMNS

VALID_GROUPS = ("group-1", "group-2", "group-3", "group-4")
MISSING_MARKERS = ("", "—")
MIN_PAIRS = 3

_DATE_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_NUMBER_RE = re.compile(r"[0-9]+(?:[.,][0-9]+)?")
_NEGATIVE_RE = re.compile(r"-[0-9]+(?:[.,][0-9]+)?")

CLEAN_COLUMNS = [
    "source_file",
    "card_index",
    "record_id",
    "observed_at",
    "group",
    "x",
    "y",
]


@dataclass(frozen=True)
class VariantSettings:
    number: int
    threshold: float


# Реалізовано лише власний варіант (12: якість повітря, y = PM2.5, мкг/м³).
VARIANT_SETTINGS = {12: VariantSettings(number=12, threshold=35)}


class CalculationError(ArithmeticError):
    """Помилка обчислення (NaN або нескінченність)."""


class NoCleanRowsError(ValueError):
    """Після очищення не лишилося придатних рядків."""


def _parse_number(text: str) -> tuple[float | None, str | None]:
    """Повертає (число, None) або (None, причина). Пробіли по краях прибираються."""
    value = text.strip()
    if _NEGATIVE_RE.fullmatch(value):
        return None, "від'ємне число"
    if not _NUMBER_RE.fullmatch(value):
        return None, f"неправильний числовий текст: {text.strip()!r}"
    number = float(value.replace(",", "."))
    if not math.isfinite(number):
        return None, "нескінченне число"
    return number, None


def _parse_date(text: str) -> date | None:
    if not _DATE_RE.fullmatch(text):
        return None
    try:
        return date.fromisoformat(text)
    except ValueError:
        return None


def _validate_row(row: pd.Series) -> tuple[dict[str, Any] | None, str | None]:
    """Перевіряє один первинний рядок за правилами 3.3."""
    record_id = str(row["record_id"]).strip()
    if not record_id:
        return None, "порожній record_id"

    observed_at = _parse_date(str(row["observed_at"]).strip())
    if observed_at is None:
        return None, f"неправильна дата: {str(row['observed_at'])!r}"

    group = str(row["group"]).strip()
    if group not in VALID_GROUPS:
        return None, f"невідома група: {group!r}"

    x, error = _parse_number(str(row["x"]))
    if error:
        return None, f"x: {error}"

    y_text = str(row["y"]).strip()
    if y_text in MISSING_MARKERS:
        y = float("nan")  # дозволений пропуск
    else:
        y, error = _parse_number(y_text)
        if error:
            return None, f"y: {error}"

    return {
        "source_file": row["source_file"],
        "card_index": int(row["card_index"]),
        "record_id": record_id,
        "observed_at": observed_at,
        "group": group,
        "x": x,
        "y": y,
    }, None


def clean_data(raw: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame, dict[str, int]]:
    """Повертає (clean, rejected, quality)."""
    valid_rows: list[dict[str, Any]] = []
    rejected_rows: list[dict[str, Any]] = []

    for _, row in raw.iterrows():
        parsed, reason = _validate_row(row)
        if parsed is None:
            rejected_rows.append({**row.to_dict(), "reason": reason})
        else:
            valid_rows.append(parsed)

    valid = pd.DataFrame(valid_rows, columns=CLEAN_COLUMNS)
    # Порядок рядків уже page_1 -> page_2, тож keep="first" лишає першу появу.
    clean = valid.drop_duplicates(subset="record_id", keep="first").reset_index(
        drop=True
    )
    clean["x"] = clean["x"].astype("float64")
    clean["y"] = clean["y"].astype("float64")
    clean["observed_at"] = pd.to_datetime(clean["observed_at"])

    rejected = pd.DataFrame(rejected_rows, columns=[*RAW_COLUMNS, "reason"])

    quality = {
        "raw_count": len(raw),
        "rejected_count": len(rejected),
        "duplicate_count": len(valid) - len(clean),
        "clean_count": len(clean),
        "missing_y_count": int(clean["y"].isna().sum()),
    }
    if quality["raw_count"] != (
        quality["rejected_count"] + quality["duplicate_count"] + quality["clean_count"]
    ):
        raise CalculationError("raw_count не дорівнює rejected + duplicate + clean")
    return clean, rejected, quality


def group_summary(clean: pd.DataFrame, threshold: float) -> pd.DataFrame:
    """Зведення за групами (рядки, відомі/пропущені y, середнє, медіана, above_count)."""
    columns = [
        "group",
        "rows",
        "known_y",
        "missing_y",
        "mean_y",
        "median_y",
        "above_count",
    ]
    records = []
    for group, part in clean.groupby("group", sort=True):
        known = part["y"].dropna()
        records.append(
            {
                "group": group,
                "rows": len(part),
                "known_y": int(known.count()),
                "missing_y": int(len(part) - known.count()),
                "mean_y": float(known.mean()) if len(known) else None,
                "median_y": float(known.median()) if len(known) else None,
                "above_count": int((known >= threshold).sum()),
            }
        )
    return pd.DataFrame(records, columns=columns)


def numpy_summary(clean: pd.DataFrame) -> dict[str, float | None]:
    """Середнє та std (ddof=0) усіх відомих y."""
    values = clean["y"].dropna().to_numpy(dtype=float)
    if values.size == 0:
        return {"mean_y": None, "std_y": None}
    mean = float(np.mean(values))
    std = float(np.std(values, ddof=0))
    if not (math.isfinite(mean) and math.isfinite(std)):
        raise CalculationError(
            "середнє або стандартне відхилення не є скінченним числом"
        )
    return {"mean_y": mean, "std_y": std}


def correlate(x: pd.Series, y: pd.Series) -> dict[str, Any]:
    """Пірсон за повними парами (одна маска для x та y)."""
    mask = x.notna() & y.notna()
    xs = x[mask].to_numpy(dtype=float)
    ys = y[mask].to_numpy(dtype=float)
    pairs = int(mask.sum())

    if pairs < MIN_PAIRS:
        return {"pairs": pairs, "r": None, "status": "insufficient_data"}
    if np.all(xs == xs[0]) or np.all(ys == ys[0]):
        return {"pairs": pairs, "r": None, "status": "constant_input"}

    r = float(stats.pearsonr(xs, ys).statistic)
    if not math.isfinite(r):
        raise CalculationError("коефіцієнт кореляції не є скінченним числом")
    return {"pairs": pairs, "r": r, "status": "ok"}


def build_summary(
    clean: pd.DataFrame, quality: dict[str, int], settings: VariantSettings
) -> dict[str, Any]:
    """Структура summary.json (зразок із розділу 6.2)."""
    by_group = {
        str(group): correlate(part["x"], part["y"])
        for group, part in clean.groupby("group", sort=True)
    }
    return {
        "variant": settings.number,
        "threshold": settings.threshold,
        "quality": quality,
        "numpy_summary": numpy_summary(clean),
        "correlation": {
            "overall": correlate(clean["x"], clean["y"]),
            "by_group": by_group,
        },
    }
