# Wykrywacz phishingu

Ocenia podejrzane linki i wiadomości e-mail **bez otwierania ich**.

![Analiza przykładowej wiadomości](docs/screenshot.png)

## Funkcje

- pojedyncze linki, lista linków z pliku albo cała wiadomość `.eml`
- **linki:** nazwa marki w obcej domenie, także z literówką (`alegro`), cyfrą (`a11egro`) lub literą z cyrylicy (`аllegro`), znak `@`, adres IP, skrócony link
- **wiadomości:** nadawca udający markę, inny adres odpowiedzi, wynik SPF, DKIM i DMARC, tekst linku niezgodny z celem, niebezpieczny załącznik

## Uruchomienie

```bash
python phishing_checker.py "http://inpost-doplata.example/platnosc"
python phishing_checker.py --file linki.txt
python phishing_checker.py --mail examples/phishing.eml --json
```

## Jak to działa

- Każda oznaka dodaje punkty, a program podaje powód. Od 25 punktów link jest podejrzany, od 60 to wysokie ryzyko.
- Podobne znaki są sprowadzane do jednej postaci, a literówki wykrywa odległość Levenshteina.
- Wynik SPF, DKIM i DMARC pochodzi z nagłówka dodanego przez serwer pocztowy odbiorcy.
- Kod wyjścia 1 oznacza podejrzany link lub wiadomość.

## Ograniczenia

To zestaw reguł, a nie baza zgłoszonych oszustw. Brak oznak nie znaczy, że link jest bezpieczny. Zagraniczne strony marek, których nie ma na liście, dostaną ocenę „podejrzany”.

## Testy

```bash
pip install pytest
python -m pytest
```

## Technologie

Python 3.11+ bez dodatkowych bibliotek, pytest, Ruff, GitHub Actions.

---

[Więcej moich projektów](https://github.com/Kacpero1406)
