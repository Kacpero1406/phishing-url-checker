# Phishing URL Checker

Ocenia, czy link wygląda na oszustwo, **bez otwierania go**. Zna popularne w Polsce marki i typowe sztuczki. Czysty Python, bez dodatkowych bibliotek.

```bash
python phishing_checker.py "http://inpost-doplata.top/platnosc"
```

```
http://inpost-doplata.top/platnosc
  wysokie ryzyko (90/100)
  - Nazwa marki w obcej domenie: inpost
  - Końcówka domeny często używana w oszustwach
  - Brak szyfrowania HTTPS
  - Słowa typowe dla wyłudzeń: doplata, platnosc
```

## Co wykrywa

- nazwę marki w obcej domenie, także z literówką (`alegro`), cyfrą (`a11egro`) lub literą z cyrylicy (`аllegro`)
- znak `@`, który ukrywa prawdziwy adres
- adres IP zamiast domeny, nietypowy port i nadmiar subdomen
- skrócone linki i słowa typowe dla wyłudzeń

## Ograniczenia

To zestaw reguł, a nie baza zgłoszonych oszustw. Brak oznak nie znaczy, że link jest bezpieczny. Prawdziwe zagraniczne strony marek, których nie ma na liście, dostaną ocenę „podejrzany”.

## Testy

```bash
pip install pytest
python -m pytest
```
