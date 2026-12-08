# Do zrobienia

Znane luki, których nikt jeszcze nie łata, są w [ctf/README.md](ctf/README.md).
Tu jest tylko praca do wykonania.

## Najpierw: sprawdzić na prawdziwej instancji

Sprawdzone na Debianie 13 z jądrem 6.12, u dwóch dostawców (próba na sucho z restartem, bez niewyjaśnionych alarmów):
wdrożenie i nowy wzorzec, usługa pod systemd, ładowanie polityki IMA, format `ima-sig` z sha256,
zero wpisów IMA spoza wzorca w zdrowym systemie, odczyt z pominięciem pamięci podręcznej na FAT i tmpfs,
przypięcie pamięci strażnika przy blokadzie jądra (`mlock=True` we wzorcu).

- Kalibracja przez dobę: dotąd linia strażników chodziła tylko przez próbę na sucho i kilka godzin ciszy.
- Test parsera `ima_entry` (`agent/src/observe.rs`) na wierszach z prawdziwej listy pomiarów.
- Czyny procesów (`deeds`): doba kalibracji i lista `deed_known` dla zdrowego Debiana.
  Pierwsze 40 minut na Debianie 13 bez ruchu: 11 różnych czynów, wszystkie od połączeń i logowań SSH,
  żadnego zapisu do pliku we wzorcu, żadnego zgubionego zapisu, około 6 wierszy audytu na minutę w dzienniku jądra.
  Każde połączenie SSH, także nieudane, to `exec` i `socket inet6 dgram` programów `sshd-session` i `sshd-auth`.
  Zadania dobowe (logrotate, apt, tmpfiles) jeszcze się w tym czasie nie odezwały.
  Sprawdzić, ile zapisów do plików robi zdrowy system poza `exclude` i czy strażnik nadąża z odczytem.
  `/run` ma w środku korzenie wzorca, więc jądro zapisuje tam wszystko, a odsiewa dopiero nadzorca.
  Sprawdzić przy tym, czy zapisy audytu w dzienniku jądra nie zalewają `/var/log`.
- Protokół bez TLS i strażnik w Ruście: działały dotąd tylko w teście na jednej maszynie (x86_64).
  Dla aarch64 strażnik się buduje, ale nikt go nie uruchomił.
  `deploy.sh` po tej zmianie nie przeszedł ani razu, a pliki strażnika w Pythonie zostają po nim na instancji.
- Wyjaśnienia czynów w `ctf/judge.py` nie były próbowane na prawdziwej grze.
- `audit_lock`: nie było jak sprawdzić w teście, bo zamknięcia nie cofa nic poza restartem.
  Sprawdzić, czy po restarcie usługi strażnik niczego nie próbuje zmienić i czy demon audytu dystrybucji nie dokłada własnych reguł przed nim.
- `hold_max`: doba kalibracji. Hiperwizor i gubione pakiety też wstrzymują, więc próg wynika z pomiaru.
- Numery wywołań dla programów 32-bitowych na ARM w `CALLS` są spisane z pamięci, bez nagłówków jądra pod ręką.
- IMA na starszym jądrze: tam katalog i plik listy nie są dowiązaniami, a polityka może się ładować inaczej.

## Porządki

- Ustawienie instancji zastępuje całą listę, więc wyjątek jednej dystrybucji trafia dziś do domyślnego `exclude`.
  Instancja powinna móc dopisać własne wyjątki.
- Na jądrze bez zapisywalnej polityki IMA plik `ima/policy` znika po pierwszym załadowaniu.
  Każdy następny start usługi zostawia wtedy w dzienniku błąd, który nic nie znaczy.
- Lista luk „zostaje otwarte” w `ctf/README.md` powtarza punkty stąd.
  Opis luki zostawić w jednym miejscu, a w drugim odesłać.
- Politykę IMA ładuje usługa, zawsze, a zapis czynów włącza strażnik, gdy nadzorca o to poprosi.
  Wybrać jedną drogę dla obu.
- Gdy `deeds` przejdzie kalibrację: sprawdzić, czy próbki wykrywają jeszcze coś, czego czyny nie widzą.
  Dotyczy oceny wiersza poleceń po `proc_age` oraz próbek połączeń, nasłuchów, montowań i modułów.
- Zdarzenia na ekranie nadzorcy są zwijane po ścieżce, a przy czynie to plik wykonywalny: kolejne czyny tego samego programu widać tylko w `events.jsonl`.
- `check_conns` uznaje za przychodzące każde połączenie z portu nasłuchu, bez patrzenia na adres lokalny.
- Nazwa pliku spoza UTF-8 w wierszu poleceń, w mapowaniach i w zapisach audytu wychodzi ze znakiem zastępczym.
  Dwie różne nazwy mogą więc wyglądać tak samo.
  Nazwy z katalogów i dowiązań wychodzą dokładnie.
- Cztery biblioteki szyfrów strażnika ciągną za sobą około dwudziestu pięciu pakietów, w tym makra używane tylko przy budowie.
  Sprawdzić, czy da się to zawęzić.
- Błąd w kodzie strażnika (panika) kończy proces, a nadzorca widzi martwego strażnika.
  W Pythonie taki błąd był wynikiem zadania.
  Sprawdzić, czy dane pisane przez atakującego potrafią tak zabijać strażników raz za razem.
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

## Plan: ciągłość przez restart

Po co: [przekazanie klucza przez restart](docs/pomysly.md#przekazanie-klucza-przez-restart).

Strażnik jest już jednym statycznym programem w Ruście (`agent/`), więc da się go włożyć do obrazu startowego.
Zostało z tamtego kroku: klucz zapadki w pamięci, której nie widzi nawet jądro (`memfd_secret`), i kod strażnika z zapieczętowanego `memfd`.

Następny krok: strażnik w obrazie startowym i przy końcu zamykania, z przekazaniem klucza przez dysk.
Budowa obrazu zależy od dystrybucji, więc należy do `deploy.sh`.
Sieć w obrazie nie jest potrzebna: strażnik przejmuje tam klucz, a łączy się, gdy system postawi sieć.

Próba w maszynie wirtualnej (Ubuntu 24.04, systemd 255, initramfs-tools) pokazała, że to działa bez zmiany PID 1:
- Proces uruchomiony w obrazie po zamontowaniu korzenia, a przed pierwszym programem z dysku, żyje dalej pod systemd.
  Do nowego korzenia wchodzi przez deskryptor katalogu otwarty przed przełączeniem.
  Jego `/proc/PID/exe` wskazuje wtedy na skasowany plik z obrazu.
- `systemd-shutdown` nie zabija procesu, którego `argv[0]` zaczyna się od `@`.
  Program w `/usr/lib/systemd/system-shutdown/` budzi strażnika, gdy poza nim żyje już tylko `systemd-shutdown`.
- Korzeń jest wtedy tylko do odczytu; strażnik przełącza go na chwilę do zapisu i zapisuje klucz.
- Obcy proces z nazwą od `@` też przeżywa, o ile wyszedł z grupy swojej usługi.
  Strażnik go widzi, nie zapisuje klucza, a następny start jest początkiem linii.

Zostaje do zrobienia:
- Co dokładnie strażnik sprawdza przed zapisem klucza.
  Kandydaci: jądro, obraz startowy, program rozruchowy, kod startowy poza systemem plików i kolejność startu w UEFI.
- `systemd-shutdown` uruchamia programy z tego katalogu naraz.
  Strażnik musi więc sprawdzić, że jest tam sam, i policzyć procesy jeszcze raz po sprawdzeniu plików.
- Wykrywanie fałszywych strażników patrzy na plik programu, a ten jest teraz skasowanym plikiem z obrazu.
- Dystrybucje z dracutem wracają przy zamykaniu do obrazu startowego: nie sprawdzone.
- Test restartu w maszynie wirtualnej jako część repo.

Do decyzji: stały klucz nadzorcy w powitaniu.
Chroni tylko przed kimś, kto zna klucz instancji i siedzi na drodze pakietów, a nie może zmienić plików strażnika.
Taki ktoś istnieje dopiero przy kilku nadzorcach: podmianę klucza na dysku zobaczy cudza linia, a przekierowania sieci nie.
Bez niego zostaje jeden sekret na instancję.

## Większe

Skąd ta lista: [trzy warunki ochrony od środka](docs/pomysly.md#od-środka-trzy-warunki).

- Otwarcie urządzenia blokowego jako czyn: zapis prosto na dysk omija dziś i wzorzec, i zapisy jądra.
- Obserwacja stanu PID 1: jednostki i timery, które systemd trzyma w pamięci, oraz to, co uruchomi przy zamykaniu.
- Pomiar z zewnątrz przy każdym restarcie.
  Między zamknięciem systemu a startem strażników nikt nie pilnuje, a nowa linia powstaje z dysku.
- IMA z podpisami nadzorcy: wymuszanie zamiast obserwacji.
  Do decyzji właściciela, bo blokuje, a strażnik ma tylko obserwować.
