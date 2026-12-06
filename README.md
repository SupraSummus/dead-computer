# dead-computer

Nadzór nad żywym Linuksem z zewnątrz.
Na instancji, której nie ufamy, działa linia strażników.
Strażnicy obserwują system i raportują do nadzorcy, czyli komputera, któremu ufamy.
Nadzorca porównuje raporty ze wzorcem i zgłasza każde odstępstwo.
Strażnik niczego nie zatrzymuje ani nie blokuje.

Skąd ten pomysł: [docs/systemy-zywe-i-martwe.md](docs/systemy-zywe-i-martwe.md).
Co z niego wyszło i dlaczego tak: [docs/pomysly.md](docs/pomysly.md).

## Jak to działa

- **Wzorzec u nadzorcy.** Za pierwszym razem nadzorca zbiera z instancji stan dysku i działającego systemu. Potem każda różnica jest zdarzeniem.
- **Dzwoni instancja.** Jedno połączenie TLS z certyfikatami przypiętymi po obu stronach.
- **Wąski słownik.** Strażnik wysyła hashe i metadane, nigdy treść plików. Polityka na instancji (`agent/policy.json`) ogranicza, gdzie wolno mu zajrzeć.
- **Zapadka kluczy.** Klucz strażnika istnieje tylko w jego pamięci i zmienia się co rundę. Restart, podmiana albo cofnięcie systemu zrywają łańcuch.
- **Linia strażników.** Z dysku powstaje tylko pierwszy strażnik, kolejni są kopiami żywych. Nowy początek linii jest alarmem.
- **Losowe rundy.** Nadzorca losuje, co, jak i kiedy strażnik sprawdzi.

## Układ repo

| Miejsce | Co tam jest |
|---|---|
| `supervisor/` | nadzorca |
| `agent/` | strona instancji: strażnicy, usługa systemd, polityka |
| `deploy.sh` | przygotowanie instancji i wgranie strażników po SSH |
| `ctf/` | gra „zmodyfikuj system” i porównanie dysku z zewnątrz |
| `tests/` | test całości na jednej maszynie |
| `docs/` | notatki i pomysły |

Praca do zrobienia jest w [TODO.md](TODO.md).

## Uruchomienie

Nadzorca potrzebuje Pythona 3 i `openssl`.
Instancja potrzebuje Linuksa 5.6+ i Pythona 3, a `deploy.sh` zakłada Debiana z GRUB-em.

Ustawienia są w `config.json`.
Wzór jest w `config.example.json`, a pozostałe klucze z wartościami domyślnymi w `supervisor/main.py`.

```bash
cp config.example.json config.json
```

```bash
python3 supervisor/main.py pki
```

```bash
./deploy.sh
```

```bash
python3 supervisor/main.py serve
```

`pki` tworzy certyfikaty obu stron w `state/pki/`.
`serve` bez wzorca najpierw go zbiera.
Zdarzenia (`INFO`, `WARN`, `ALARM`) idą na wyjście i do `state/events.jsonl`.
Po zamierzonej zmianie na instancji usuń `state/baseline.json` i uruchom `serve` ponownie.

Test całości (Linux 5.6+, `openssl`, kilka sekund):

```bash
python3 -m unittest discover tests
```

## Granice

Atakujący z rootem co do zasady wygra, a celem jest, żeby niezauważona zmiana była droga.
Znane luki i sposób ich mierzenia są w [ctf/README.md](ctf/README.md).
