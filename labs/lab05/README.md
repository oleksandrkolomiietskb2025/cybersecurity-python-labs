# Лабораторна робота №5 — варіант 12

Якість повітря: одиниця спостереження — погодинне спостереження поста.
x — автомобілів за годину; y — концентрація PM2.5, мкг/м³; відбір: `y >= 35`.

## Встановлення
```
python -m venv .venv && source .venv/bin/activate   # Python 3.12+
pip install -r requirements.txt
```

## Запуск (з кореня репозиторію)
```
python -m labs.lab05.main --input-dir labs/lab05/data/variant_12 --output-dir labs/lab05/results/run_01
```
Каталог результатів має бути новим або порожнім, інакше запуск завершується з кодом 1.

## Перевірки
```
python -m pytest labs/lab05/tests -q
ruff check labs/lab05
ruff format --check labs/lab05
```

## Вихідні файли
- `clean.csv` — очищені дані (дати `YYYY-MM-DD`, пропущений y — порожня комірка);
- `rejected.csv` — відхилені рядки з колонкою `reason`;
- `group_summary.csv` — зведення за групами;
- `summary.json` — варіант, поріг, якість даних, NumPy-показники, кореляції.
