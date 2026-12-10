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
- **Zapadka kluczy.** Klucz strażnika istnieje tylko w jego pamięci i zmienia się co rundę. Podmiana strażnika albo cofnięcie systemu zrywają łańcuch.
- **Linia strażników.** Z dysku powstaje tylko pierwszy strażnik, kolejni są kopiami żywych. Nowy początek linii jest alarmem. Restart nadzorcy nim nie jest: nadzorca pamięta linię na dysku.
- **Testament.** Przez restart instancji linia przechodzi sama: strażnik umiera ostatni i zostawia klucz na dysku, a dziedzic rodzi się w obrazie startowym, zanim ruszy cokolwiek innego. Raport z ostatniej chwili mówi nadzorcy, czy strażnik był wtedy sam i co ruszy przy starcie. Restart i tak jest zdarzeniem do oceny (`WARN`): w przerwie nikt nie patrzy.
- **Czyny procesów.** Jądro zapisuje to, czym proces zmienia system, w chwili, gdy to robi: uruchomienie programu, zapis do pliku, gniazdo sieciowe, montowanie, moduł jądra. Nadzorca wymaga, żeby każdy czyn był wyjaśniony. Tego, co zdarzyło się między dwiema obserwacjami, nie da się już cofnąć bez śladu.
- **Zegar strażnika.** Strażnik mierzy, czy nikt go nie wstrzymał, a nadzorca, czy runda nie stała w drodze. Kto wybiera chwilę obserwacji, ten zdąży przed nią posprzątać.
- **Losowe rundy.** Nadzorca losuje, co, jak i kiedy strażnik sprawdzi.

## Granica projektu

Pytanie projektu brzmi: ile da się upilnować od środka instancji, mając na zewnątrz tylko nadzorcę, który słucha.
API dostawcy chmury (snapshot, tryb ratunkowy, reinstalacja) odpowiada na inne pytanie: pozwala poznać stan instancji bez jej udziału.
Jest przydatne w testach i w grze, żeby sprawdzić z zewnątrz to, co mówi nadzorca, ale rdzeń z niego nie korzysta i nie może od niego zależeć.

## Układ repo

| Miejsce | Co tam jest |
|---|---|
| `supervisor/` | nadzorca |
| `agent/` | strona instancji: strażnik (Rust), skrypt obrazu startowego, polityka |
| `deploy.sh` | przygotowanie instancji i wgranie strażników po SSH |
| `ctf/` | gra „zmodyfikuj system” i porównanie dysku z zewnątrz |
| `tests/` | test całości na jednej maszynie i restart w maszynie wirtualnej |
| `docs/` | notatki i pomysły |

Praca do zrobienia jest w [TODO.md](TODO.md).

## Uruchomienie

Nadzorca potrzebuje Pythona 3 z biblioteką `cryptography`.
`deploy.sh` buduje strażnika, więc potrzebuje Rusta z celem musl dla architektury instancji (`rustup target add x86_64-unknown-linux-musl`), i zakłada instancję z Debianem albo Ubuntu: GRUB, initramfs-tools i systemd.
Kroki, ustawienia i wymagania wobec instancji wypisuje:

```bash
python3 supervisor/main.py
```

Zdarzenia (`INFO`, `WARN`, `ALARM`) idą na wyjście i do `state/events.jsonl`.
