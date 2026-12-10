# Wskazówki do pracy w tym repo

Test całości: `python3 -m unittest discover tests` (Linux 5.6+, biblioteka `cryptography`, Rust z celem musl; kilka sekund po pierwszej kompilacji).
Test sam buduje strażnika i uruchamia jego testy (`cargo test` w `agent/`).
Jako root test sprawdza też zapisy jądra (audyt); bez roota te testy są pomijane.
Restart instancji sprawdza osobno `python3 tests/vm.py KATALOG` (root, debootstrap, QEMU; kilka minut).
Praca do zrobienia jest w `TODO.md`.

Zasady, które już zapadły:

- Atakujący ma roota od początku, a jego celem jest trwały root, którego nadzorca nie widzi.
  Pytamy, jak się ukryć, a nie jak wejść.
- Szukamy ochrony od środka instancji.
  Dostęp z zewnątrz, np. przez API dostawcy, omija ten problem, zamiast go rozwiązać.
  Wolno go używać w testach i w grze, a rdzeń (strażnik, nadzorca, `deploy.sh`) od niego nie zależy.
- Strażnik tylko obserwuje. Nie zatrzymuje, nie zabija, nie blokuje.
- O tym, co jest pilnowane, decyduje konfiguracja nadzorcy. Strażnik niczego sam nie wybiera.
- Strażnik ma działać na dowolnym Linuksie. To, co zależy od dystrybucji, należy do `deploy.sh`.
- Mechanizm zostaje tylko wtedy, gdy wykrywa coś, czego reszta nie widzi.
- Zdarzenie zapisane przez jądro jest ważniejsze niż próbka: chwilę próbki może wybrać atakujący.
  Czyn to każde wywołanie, którym proces zmienia system, a narodziny procesu to czyn `exec`.
- Restart instancji przerywa cykl: testament przenosi klucz, a nie świadka.
  Restart jest więc zawsze zdarzeniem do oceny, a przerwę bez świadka tylko zawężamy.
- Nadzorcy ufamy i nie pilnujemy go: jego restart jest zwykłą sprawą i nie zrywa linii.
  Dwie instancje, które pilnują się nawzajem, to układ wyższego rzędu, poza tym projektem.
- Nadzorca to jeden proces i jeden port dla wszystkich swoich instancji.
  Instancja to katalog `instancje/NAZWA`, a żadna nie jest domyślna.
- Instancję może pilnować kilku nadzorców.
  Każdy ma na niej własną linię strażników, a strażnik raportuje tylko do jednego nadzorcy.
- Nie ma osobnego agenta. Katalog `agent/` to kod strony instancji, czyli linii strażników.

Kod i dokumenty są po polsku, prostym językiem.
W dokumentach jedno zdanie na wiersz, bez zawijania na sztywno.
Starsze dokumenty przełamujemy przy okazji ich edycji.
Każda rzecz jest opisana w jednym miejscu, a inne miejsca do niego odsyłają.
Dotyczy to kodu, dokumentów i kodu z dokumentami.
Dokument mówi to, czego nie widać od razu z kodu i komentarzy.
