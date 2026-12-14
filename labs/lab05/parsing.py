"""HTML -> первинні записи (без читання файлів і без аналізу чисел)."""

from __future__ import annotations

from bs4 import BeautifulSoup, Tag

CONTAINER_SELECTOR = "main#measurements"
CARD_SELECTOR = "main#measurements article.measurement"

RAW_COLUMNS = [
    "source_file",
    "card_index",
    "record_id",
    "observed_at",
    "group",
    "x",
    "y",
]


class PageStructureError(ValueError):
    """Неправильна структура HTML-сторінки."""


def _text(card: Tag, selector: str) -> str:
    """Текст першого елемента за селектором; порожній рядок, якщо поля немає."""
    element = card.select_one(selector)
    if element is None:
        return ""
    return element.get_text(" ", strip=True)


def _attr(element: Tag | None, name: str) -> str:
    """Атрибут елемента як рядок; порожній рядок, якщо немає елемента чи атрибута."""
    if element is None:
        return ""
    value = element.get(name)
    if value is None:
        return ""
    if isinstance(value, list):
        return " ".join(value)
    return str(value)


def parse_page(html: str, source_file: str) -> list[dict[str, object]]:
    """Повертає первинні записи карток зі сторінки.

    Береться лише контейнер main#measurements; решта сторінки ігнорується.
    """
    soup = BeautifulSoup(html, "html.parser")
    if soup.select_one(CONTAINER_SELECTOR) is None:
        raise PageStructureError(
            f"{source_file}: не знайдено контейнер {CONTAINER_SELECTOR}"
        )

    cards = soup.select(CARD_SELECTOR)
    if not cards:
        raise PageStructureError(
            f"{source_file}: у контейнері немає карток article.measurement"
        )

    records: list[dict[str, object]] = []
    for index, card in enumerate(cards, start=1):
        records.append(
            {
                "source_file": source_file,
                "card_index": index,
                "record_id": _attr(card, "data-id"),
                "observed_at": _attr(card.select_one("time"), "datetime"),
                "group": _text(card, ".group"),
                "x": _text(card, ".x"),
                "y": _text(card, ".y"),
            }
        )
    return records
