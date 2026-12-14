import json
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from labs.lab05.analysis import (
    VariantSettings,
    build_summary,
    clean_data,
    correlate,
    group_summary,
)
from labs.lab05.main import main
from labs.lab05.parsing import RAW_COLUMNS, PageStructureError, parse_page

DATA_DIR = Path(__file__).resolve().parents[1] / "data" / "variant_12"


def card(record_id="A-1", date="2026-10-19", group="group-1", x="1", y="10"):
    return (
        f'<article class="measurement" data-id="{record_id}">'
        f"<h2>Obs <span>1</span></h2>"
        f'<time datetime="{date}">Date: {date}</time>'
        f'<span class="group"> {group} </span>'
        f'<span class="x"> {x} </span><span class="y"> {y} </span></article>'
    )


def page(*cards):
    return (
        '<aside><span class="y">999999</span>не запис</aside>'
        '<main id="measurements">' + "".join(cards) + "</main>"
    )


def raw_from(rows):
    base = {"source_file": "page_1.html", "card_index": 0}
    records = [{**base, "card_index": i, **row} for i, row in enumerate(rows, start=1)]
    return pd.DataFrame(records, columns=RAW_COLUMNS)


def row(record_id="A-1", observed_at="2026-10-19", group="group-1", x="1", y="10"):
    return {
        "record_id": record_id,
        "observed_at": observed_at,
        "group": group,
        "x": x,
        "y": y,
    }


def test_parse_page_skips_outside_container():
    records = parse_page(page(card()), "page_1.html")
    assert len(records) == 1
    assert records[0]["record_id"] == "A-1"
    assert records[0]["observed_at"] == "2026-10-19"
    assert records[0]["x"] == "1"
    assert records[0]["y"] == "10"
    assert all(r["y"] != "999999" for r in records)


def test_parse_page_missing_container():
    with pytest.raises(PageStructureError):
        parse_page("<html><body></body></html>", "page_1.html")


def test_parse_page_missing_field_gives_empty_string():
    html = page(
        '<article class="measurement" data-id="B"><span class="group">group-1</span></article>'
    )
    record = parse_page(html, "page_2.html")[0]
    assert record["x"] == ""
    assert record["observed_at"] == ""
    assert record["card_index"] == 1


def test_cleaning_decimal_comma_missing_and_bad_y():
    raw = raw_from(
        [
            row("A", y="12,5"),
            row("B", y="—"),
            row("C", y=""),
            row("D", y="abc"),
        ]
    )
    clean, rejected, quality = clean_data(raw)
    assert list(clean["record_id"]) == ["A", "B", "C"]
    assert clean.loc[0, "y"] == pytest.approx(12.5)
    assert clean["y"].isna().tolist() == [False, True, True]
    assert list(rejected["record_id"]) == ["D"]
    assert rejected["reason"].str.len().min() > 0
    assert quality["missing_y_count"] == 2


def test_cleaning_rejects_invalid_fields():
    raw = raw_from(
        [
            row("", x="1"),
            row("E", observed_at="2026-02-30"),
            row("F", group="group-9"),
            row("G", x="-1"),
            row("H", x="nan"),
            row("I", y="-5"),
            row("J", y="inf"),
            row("K", x="0", y="0"),
        ]
    )
    clean, rejected, quality = clean_data(raw)
    assert list(clean["record_id"]) == ["K"]
    assert len(rejected) == 7
    assert quality["raw_count"] == 8


def test_duplicates_keep_first_valid_and_count_separately():
    raw = raw_from([row("A", y="bad"), row("A", y="5"), row("A", y="6"), row("B")])
    clean, _rejected, quality = clean_data(raw)
    assert list(clean["record_id"]) == ["A", "B"]
    assert clean.loc[0, "y"] == pytest.approx(5)
    assert quality == {
        "raw_count": 4,
        "rejected_count": 1,
        "duplicate_count": 1,
        "clean_count": 2,
        "missing_y_count": 0,
    }


def test_control_example_section_6_2():
    raw = raw_from(
        [row("A", x="1", y="10"), row("B", x="2", y="—"), row("C", x="3", y="30")]
    )
    clean, _, quality = clean_data(raw)
    table = group_summary(clean, threshold=30)
    record = table.iloc[0]
    assert (record["rows"], record["known_y"], record["missing_y"]) == (3, 2, 1)
    assert record["mean_y"] == pytest.approx(20)
    assert record["median_y"] == pytest.approx(20)
    assert record["above_count"] == 1

    summary = build_summary(clean, quality, VariantSettings(number=1, threshold=30))
    assert summary["numpy_summary"]["mean_y"] == pytest.approx(20)
    assert summary["numpy_summary"]["std_y"] == pytest.approx(10)
    expected = {"pairs": 2, "r": None, "status": "insufficient_data"}
    assert summary["correlation"]["overall"] == expected
    assert summary["correlation"]["by_group"]["group-1"] == expected
    json.dumps(summary, allow_nan=False)


def test_perfect_negative_correlation():
    result = correlate(pd.Series([1.0, 2.0, 3.0]), pd.Series([3.0, 2.0, 1.0]))
    assert result["status"] == "ok"
    assert result["r"] == pytest.approx(-1)
    assert np.isclose(result["r"], -1)


def test_constant_input_status():
    result = correlate(pd.Series([5.0, 5.0, 5.0]), pd.Series([1.0, 2.0, 3.0]))
    assert result == {"pairs": 3, "r": None, "status": "constant_input"}


def test_pairs_use_one_mask():
    x = pd.Series([1.0, 2.0, 3.0, 4.0])
    y = pd.Series([4.0, np.nan, 2.0, 1.0])
    assert correlate(x, y)["pairs"] == 3


@pytest.mark.skipif(not DATA_DIR.exists(), reason="немає даних варіанта")
def test_full_run_on_variant_data(tmp_path):
    out = tmp_path / "run"
    assert main(["--input-dir", str(DATA_DIR), "--output-dir", str(out)]) == 0
    assert sorted(p.name for p in out.iterdir()) == [
        "clean.csv",
        "group_summary.csv",
        "rejected.csv",
        "summary.json",
    ]
    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    assert summary["variant"] == 12
    assert summary["threshold"] == 35
    assert summary["quality"] == {
        "raw_count": 40,
        "rejected_count": 4,
        "duplicate_count": 2,
        "clean_count": 34,
        "missing_y_count": 2,
    }
    assert summary["correlation"]["overall"]["pairs"] == 32
    assert summary["correlation"]["by_group"]["group-4"]["status"] == "constant_input"
    groups = pd.read_csv(out / "group_summary.csv")
    assert groups["rows"].tolist() == [9, 9, 8, 8]
    assert groups["known_y"].tolist() == [8, 8, 8, 8]


@pytest.mark.skipif(not DATA_DIR.exists(), reason="немає даних варіанта")
def test_nonempty_output_dir_is_not_overwritten(tmp_path):
    (tmp_path / "keep.txt").write_text("x", encoding="utf-8")
    assert main(["--input-dir", str(DATA_DIR), "--output-dir", str(tmp_path)]) == 1
    assert [p.name for p in tmp_path.iterdir()] == ["keep.txt"]


def test_missing_input_file_returns_error(tmp_path):
    assert (
        main(["--input-dir", str(tmp_path), "--output-dir", str(tmp_path / "o")]) == 1
    )
    assert not (tmp_path / "o").exists()
