# Wskazówki do pracy w tym repo

Test całości: `python3 -m unittest discover tests` (Linux 5.6+, openssl, kilka sekund).

Zasady, które już zapadły:

- Strażnik tylko obserwuje. Nie zatrzymuje, nie zabija, nie blokuje.
- O tym, co jest pilnowane, decyduje konfiguracja nadzorcy. Strażnik niczego sam nie wybiera.
- Strażnik ma działać na dowolnym Linuksie. To, co zależy od dystrybucji, należy do `deploy.sh`.
- Mechanizm zostaje tylko wtedy, gdy wykrywa coś, czego reszta nie widzi.
- Nie ma osobnego agenta. Katalog `agent/` to kod strony instancji, czyli linii strażników.

Kod i dokumenty są po polsku, prostym językiem. Praca do zrobienia jest w `TODO.md`.
