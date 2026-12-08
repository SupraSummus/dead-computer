# Wskazówki do pracy w tym repo

Test całości: `python3 -m unittest discover tests` (Linux 5.6+, openssl, kilka sekund).
Praca do zrobienia jest w `TODO.md`.

Zasady, które już zapadły:

- Atakujący ma roota od początku, a jego celem jest trwały root, którego nadzorca nie widzi.
  Pytamy, jak się ukryć, a nie jak wejść.
- Szukamy ochrony od środka instancji.
  Dostęp z zewnątrz, np. przez API dostawcy, omija ten problem, zamiast go rozwiązać.
- Strażnik tylko obserwuje. Nie zatrzymuje, nie zabija, nie blokuje.
- O tym, co jest pilnowane, decyduje konfiguracja nadzorcy. Strażnik niczego sam nie wybiera.
- Strażnik ma działać na dowolnym Linuksie. To, co zależy od dystrybucji, należy do `deploy.sh`.
- Mechanizm zostaje tylko wtedy, gdy wykrywa coś, czego reszta nie widzi.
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
