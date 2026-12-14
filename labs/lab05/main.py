"""Аргументи та послідовність виконання лабораторної роботи №5."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import pandas as pd

from labs.lab05.analysis import (
    VARIANT_SETTINGS,
    CalculationError,
    NoCleanRowsError,
    build_summary,
    clean_data,
    group_summary,
)
from labs.lab05.parsing import RAW_COLUMNS, PageStructureError, parse_page
from shared.student import VARIANT_NUMBER

PAGES = ("page_1.html", "page_2.html")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Лабораторна №5: HTML -> аналітичний звіт"
    )
    parser.add_argument(
        "--input-dir", required=True, type=Path, help="каталог зі сторінками"
    )
    parser.add_argument(
        "--output-dir", required=True, type=Path, help="каталог для результатів"
    )
    return parser


def _fail(message: str) -> int:
    print(f"Помилка: {message}", file=sys.stderr)
    return 1


def run(input_dir: Path, output_dir: Path) -> int:
    settings = VARIANT_SETTINGS.get(VARIANT_NUMBER)
    if settings is None:
        return _fail(f"для варіанта {VARIANT_NUMBER} немає налаштувань")

    if output_dir.exists() and (not output_dir.is_dir() or any(output_dir.iterdir())):
        return _fail(
            f"каталог результатів не порожній або не є каталогом: {output_dir}"
        )

    # 1. Читання та розбір усіх вхідних даних.
    records: list[dict[str, object]] = []
    for name in PAGES:
        path = input_dir / name
        try:
            html = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return _fail(f"не знайдено файл {path}")
        except UnicodeDecodeError:
            return _fail(f"файл {path} не є коректним UTF-8")
        except OSError as exc:
            return _fail(f"не вдалося прочитати {path}: {exc.strerror or exc}")
        try:
            records.extend(parse_page(html, name))
        except PageStructureError as exc:
            return _fail(f"неправильна структура сторінки: {exc}")

    raw = pd.DataFrame(records, columns=RAW_COLUMNS)

    # 2. Очищення та аналіз (нічого ще не записано).
    try:
        clean, rejected, quality = clean_data(raw)
        if clean.empty:
            raise NoCleanRowsError("після очищення немає придатних рядків")
        summary_table = group_summary(clean, settings.threshold)
        summary = build_summary(clean, quality, settings)
    except NoCleanRowsError as exc:
        return _fail(str(exc))
    except CalculationError as exc:
        return _fail(f"помилка обчислення: {exc}")

    # 3. Запис результатів.
    clean_out = clean.copy()
    clean_out["observed_at"] = clean_out["observed_at"].dt.strftime("%Y-%m-%d")
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        clean_out.to_csv(output_dir / "clean.csv", index=False, encoding="utf-8")
        rejected.to_csv(output_dir / "rejected.csv", index=False, encoding="utf-8")
        summary_table.to_csv(
            output_dir / "group_summary.csv", index=False, encoding="utf-8"
        )
        with (output_dir / "summary.json").open("w", encoding="utf-8") as file:
            json.dump(summary, file, ensure_ascii=False, indent=2, allow_nan=False)
            file.write("\n")
    except (OSError, ValueError) as exc:
        return _fail(f"не вдалося записати результати, результат неповний ({exc})")

    print(f"Готово. Результати збережено в {output_dir}")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return run(args.input_dir, args.output_dir)


if __name__ == "__main__":
    raise SystemExit(main())
