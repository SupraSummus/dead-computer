# Do zrobienia

Znane luki, których nikt jeszcze nie łata, są w [ctf/README.md](ctf/README.md).
Tu jest tylko praca do wykonania.

## Najpierw: sprawdzić na prawdziwej instancji

Sprawdzone na Debianie 13 z jądrem 6.12, u dwóch dostawców (próba na sucho z restartem, bez niewyjaśnionych alarmów):
wdrożenie i nowy wzorzec, usługa pod systemd, ładowanie polityki IMA, format `ima-sig` z sha256,
zero wpisów IMA spoza wzorca w zdrowym systemie, odczyt z pominięciem pamięci podręcznej na FAT i tmpfs.

- Kalibracja przez dobę: dotąd linia strażników chodziła tylko przez próbę na sucho i kilka godzin ciszy.
- Test parsera `observe._ima_entry` na wierszach z prawdziwej listy pomiarów.
- Czyny procesów (`deeds`): doba kalibracji i lista `deed_known` dla zdrowego Debiana.
  Sprawdzić, ile zapisów do plików robi zdrowy system poza `exclude` i czy strażnik nadąża z odczytem.
  `/run` ma w środku korzenie wzorca, więc jądro zapisuje tam wszystko, a odsiewa dopiero nadzorca.
  Sprawdzić przy tym, czy zapisy audytu w dzienniku jądra nie zalewają `/var/log`.
- Wyjaśnienia czynów w `ctf/judge.py` nie były próbowane na prawdziwej grze.
- `audit_lock`: nie było jak sprawdzić w teście, bo zamknięcia nie cofa nic poza restartem.
  Sprawdzić, czy po restarcie usługi strażnik niczego nie próbuje zmienić i czy demon audytu dystrybucji nie dokłada własnych reguł przed nim.
- `hold_max`: doba kalibracji. Hiperwizor i gubione pakiety też wstrzymują, więc próg wynika z pomiaru.
- Przypięcie pamięci strażnika na jądrze z blokadą: sprawdzić `mlock=True` we wzorcu.
- Numery wywołań dla programów 32-bitowych na ARM w `CALLS` są spisane z pamięci, bez nagłówków jądra pod ręką.
- IMA na starszym jądrze: tam katalog i plik listy nie są dowiązaniami, a polityka może się ładować inaczej.

## Porządki

- Ustawienie instancji zastępuje całą listę, więc wyjątek jednej dystrybucji trafia dziś do domyślnego `exclude`.
  Instancja powinna móc dopisać własne wyjątki.
- Na jądrze bez zapisywalnej polityki IMA plik `ima/policy` znika po pierwszym załadowaniu.
  Każdy następny start usługi zostawia wtedy w dzienniku błąd, który nic nie znaczy.
- Certyfikat pierwszej instancji ma nazwę sprzed wielu instancji (`guardian-agent`).
  Wymiana wymaga nowego wdrożenia i wzorca.
- Lista luk „zostaje otwarte” w `ctf/README.md` powtarza punkty stąd.
  Opis luki zostawić w jednym miejscu, a w drugim odesłać.
- Politykę IMA ładuje usługa, zawsze, a zapis czynów włącza strażnik, gdy nadzorca o to poprosi.
  Wybrać jedną drogę dla obu.
- Gdy `deeds` przejdzie kalibrację: sprawdzić, czy próbki wykrywają jeszcze coś, czego czyny nie widzą.
  Dotyczy oceny wiersza poleceń po `proc_age` oraz próbek połączeń, nasłuchów, montowań i modułów.
- Zdarzenia na ekranie nadzorcy są zwijane po ścieżce, a przy czynie to plik wykonywalny: kolejne czyny tego samego programu widać tylko w `events.jsonl`.
- `check_conns` uznaje za przychodzące każde połączenie z portu nasłuchu, bez patrzenia na adres lokalny.
- Test linii działa bez roota, więc strażnicy nie widzą w nim wierszy poleceń innych strażników.
  To, że cudza linia nie jest fałszywym strażnikiem, sprawdza dziś tylko prawdziwa instancja.

## Kilku nadzorców

Sprawdzone na dwóch serwerach, które pilnują się nawzajem, z trzecim nadzorcą z zewnątrz.

- Alarm nadzorcy postawionego na instancji zostaje w jego dzienniku, dopóki ktoś go stamtąd nie pobierze.
  Potrzebny jest kanał, którym alarm sam dociera do właściciela.
- Zmiana ustawień wymaga restartu nadzorcy, a restart zrywa jego linie.
  Pozostali nadzorcy zgłaszają wtedy `proces-zrestartowany`: słusznie, ale to szum przy każdej zmianie.
- Nadzorca na instancji nie ma własnej ochrony.
  Root tej instancji może czytać i zmieniać jego pamięć i pliki, a sąsiad widzi z tego tylko zmianę plików.
- Próba na sucho z sędzią przy kilku liniach na instancji.
- Reguły audytu są jedne na całe jądro, a każda linia prosi o swoje.
  Nadzorcy z różnymi `deeds`, `roots` albo `exclude` zmieniają sobie nawzajem stan jądra ze wzorca, a `audit_lock` pierwszego nie wpuści reguł drugiego.
- Połączenie strażnika cudzej linii z jego nadzorcą jest dla pozostałych czynem `socket`, którego nie da się wąsko wyjaśnić.

## Proste sprawdzenia do dopisania

- Kod startowy poza systemem plików (MBR, partycja BIOS boot): nie ma go ani we wzorcu, ani w `ctf/offline.py`.
- `allow_out` z `["udp", "*", 123]` przepuszcza dowolny host. Przypiąć serwery czasu.
- Talia losuje pliki bez zwracania, więc po sprawdzeniu plik jest bezpieczny do końca przejścia.
- Czas zmiany i numer i-węzła pliku: nie są zbierane, a zdradzają podmianę na czas odczytu.
- Znaczniki fanotify w `/proc/*/fdinfo`.
- Audyt od startu jądra (`audit=1` w wierszu poleceń, w `deploy.sh`).
  Proces powstały, zanim audyt był włączony, nie jest zapisywany, gdy sam zmieni program.
- Wywołania x32 na x86_64 mają numery, których reguła audytu nie obejmuje.
  Debian ma je wyłączone: sprawdzić i pilnować tego ustawienia.

## Większe

Skąd ta lista: [trzy warunki ochrony od środka](docs/pomysly.md#od-środka-trzy-warunki).

- Strażnik jako jeden statyczny program zamiast Pythona, po narodzinach niezależny od dysku.
  Dziś jego biblioteki leżą na dysku i zapis do nich w miejscu zmienia działający kod.
- Otwarcie urządzenia blokowego jako czyn: zapis prosto na dysk omija dziś i wzorzec, i zapisy jądra.
- Klucz zapadki w pamięci, której nie widzi nawet jądro (`memfd_secret`), i kod strażnika z zapieczętowanego `memfd`.
  Ma sens dopiero ze statycznym programem: Python kopiuje klucz po stercie.
- Obserwacja stanu PID 1: jednostki i timery, które systemd trzyma w pamięci, oraz to, co uruchomi przy zamykaniu.
- Ciągłość przez restart: następne jądro i obraz startowy wczytane i zmierzone przez żywe jądro (kexec), ze strażnikiem, który rusza przed zamontowaniem dysku.
  Nie sprawdzone: czy jądro pod blokadą przyjmie kexec i jak przekazać klucz zapadki.
- Pomiar z zewnątrz przy każdym restarcie.
  Między zamknięciem systemu a startem strażników nikt nie pilnuje, a nowa linia powstaje z dysku.
- IMA z podpisami nadzorcy: wymuszanie zamiast obserwacji.
  Do decyzji właściciela, bo blokuje, a strażnik ma tylko obserwować.
