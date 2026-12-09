# dead-computer

Nadzór nad żywym Linuksem z zewnątrz.
Na instancji, której nie ufamy, działa linia strażników.
Strażnicy obserwują system i raportują do nadzorcy, czyli komputera, któremu ufamy.
Nadzorca porównuje raporty ze wzorcem i zgłasza każde odstępstwo.
Strażnik niczego nie zatrzymuje ani nie blokuje.

Skąd ten pomysł: [docs/systemy-zywe-i-martwe.md](docs/systemy-zywe-i-martwe.md).
Co z niego wyszło i dlaczego tak: [docs/pomysly.md](docs/pomysly.md).
Znane luki: [ctf/README.md](ctf/README.md).

## Jak to działa

- **Wzorzec u nadzorcy.** Za pierwszym razem nadzorca zbiera z instancji stan dysku i działającego systemu. Potem każda różnica jest zdarzeniem.
- **Dzwoni instancja.** Jedno szyfrowane połączenie, bez TLS i certyfikatów. Po początku linii klucz połączenia wynika z klucza, który istnieje tylko w pamięci strażnika.
- **Wąski słownik.** Strażnik wysyła hashe i metadane, nigdy treść plików. Polityka na instancji (`agent/policy.json`) ogranicza, gdzie wolno mu zajrzeć.
- **Zapadka kluczy.** Klucz strażnika istnieje tylko w jego pamięci i zmienia się co rundę. Restart, podmiana albo cofnięcie systemu zrywają łańcuch.
- **Linia strażników.** Z dysku powstaje tylko pierwszy strażnik, kolejni są kopiami żywych. Nowy początek linii jest alarmem. Restart nadzorcy nim nie jest: nadzorca pamięta linię na dysku.
- **Czyny procesów.** Jądro zapisuje to, czym proces zmienia system, w chwili, gdy to robi: uruchomienie programu, zapis do pliku, gniazdo sieciowe, montowanie, moduł jądra. Nadzorca wymaga, żeby każdy czyn był wyjaśniony. Tego, co zdarzyło się między dwiema obserwacjami, nie da się już cofnąć bez śladu.
- **Zegar strażnika.** Strażnik mierzy, czy nikt go nie wstrzymał, a nadzorca, czy runda nie stała w drodze. Kto wybiera chwilę obserwacji, ten zdąży przed nią posprzątać.
- **Losowe rundy.** Nadzorca losuje, co, jak i kiedy strażnik sprawdzi.

## Układ repo

| Miejsce | Co tam jest |
|---|---|
| `supervisor/` | nadzorca |
| `agent/` | strona instancji: strażnik (Rust), usługa systemd, polityka |
| `deploy.sh` | przygotowanie instancji i wgranie strażników po SSH |
| `ctf/` | gra „zmodyfikuj system” i porównanie dysku z zewnątrz |
| `tests/` | test całości na jednej maszynie |
| `docs/` | notatki i pomysły |

Praca do zrobienia jest w [TODO.md](TODO.md).

## Uruchomienie

Nadzorca potrzebuje Pythona 3 z biblioteką `cryptography`.
`deploy.sh` buduje strażnika, więc potrzebuje Rusta z celem musl dla architektury instancji (`rustup target add x86_64-unknown-linux-musl`), i zakłada instancję z Debianem i GRUB-em.
Kroki, ustawienia i wymagania wobec instancji wypisuje:

```bash
python3 supervisor/main.py
```

Zdarzenia (`INFO`, `WARN`, `ALARM`) idą na wyjście i do `state/events.jsonl`.
