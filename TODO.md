# Do zrobienia

Znane luki, których nikt jeszcze nie łata, są w [ctf/README.md](ctf/README.md).
Tu jest tylko praca do wykonania.

## Najpierw: sprawdzić na prawdziwej instancji

Sprawdzone na Debianie 13 z jądrem 6.12, u dwóch dostawców (próba na sucho z restartem, bez niewyjaśnionych alarmów):
wdrożenie i nowy wzorzec, format `ima-sig` z sha256,
zero wpisów IMA spoza wzorca w zdrowym systemie, odczyt z pominięciem pamięci podręcznej na FAT i tmpfs,
przypięcie pamięci strażnika przy blokadzie jądra (`mlock=True` we wzorcu),
strażnik w Ruście i protokół bez TLS (x86_64), czyny procesów z `deed_known`.

- Zapisy audytu giną przy starcie: po każdym restarcie UpCloud jądro liczy około 1745 zgubionych (`zgubione` w stanie jądra).
  Dziedzic włącza zapis od razu, ale czyta gniazdo dopiero od pierwszej rundy, a start systemu to ponad tysiąc czynów.
  Nadzorca to zgłasza, bo licznik jest w stanie jądra, ale czyny z tej chwili przepadają.
- Czyny samego startu nie są skalibrowane: po restarcie UpCloud 1482 niewyjaśnione, 93 różne pary czynu i programu.
  Najwięcej: zapisy `udevadm`, `bpf` z systemd, gniazda `chronyd`.
- `tests/vm.py` nie ma przypadku dwóch linii na instancji ani obrazu startowego bez busyboksa.
  Oba błędy (wyścig o przełączenie głównego systemu plików, `basename` w skrypcie) wyszły dopiero na prawdziwych instancjach.
- Ostatnia runda zgłasza `zmienione-uprawnienia /boot/efi` na instancji z partycją EFI (OVH): przy końcu zamykania jest ona odmontowana.
- Wzorzec zebrany tuż po starcie instancji ma pusty spis procesów, bo wszystkie są młodsze niż `min_age`.
  Po następnym restarcie każdy proces jest wtedy nieznany; widać to tylko po `wzorzec-pominiety-proces`.
- Dwie linie na instancji są dla siebie świadkami: każdy restart kończy się `restart-ze-swiadkiem` z procesami drugiej linii.
  Programy z `system-shutdown` systemd uruchamia naraz, więc żadna linia nie umiera ostatnia.
- Linia rusza przed usługami, więc pierwsza próbka stanu po restarcie zgłasza `zniknal-nasluch` dla każdego nasłuchu ze wzorca.
- Restart nadzorcy zostawia rundę w drodze dłużej niż `hold_max` i sam budzi `runda-przytrzymana`.
- Dwa testy linii (restart nadzorcy, testament) nie przechodzą na maszynie z pulpitem.
  Test ocenia wszystkie procesy maszyny, rundy trwają dłużej niż `round_timeout` i nadzorca zgłasza ciszę.
- Kalibracja przez dobę: 28 godzin ciszy na strażniku w Ruście (ponad 200 przejść plików), potem obie linie zerwały się w tej samej sekundzie.
  Najpewniej zawiniła maszyna nadzorcy (uśpienie albo sieć), ale tego nie sprawdzono.
- Test parsera `ima_entry` (`agent/src/observe.rs`) na wierszach z prawdziwej listy pomiarów.
- Czyny procesów (`deeds`): doba kalibracji.
  Dotąd 14 godzin na bezczynnym Debianie 13: 45 różnych czynów, wszystkie od połączeń SSH, crona i logowań.
  Żadnego zapisu do pliku we wzorcu, żadnego zgubionego zapisu, około 6 wierszy audytu na minutę w dzienniku jądra.
- Lista `deed_known` z tego pomiaru jest w `instancje.example/`.
  Ustalić, które wpisy są wspólne dla dystrybucji i powinny być domyślne.
- `deploy.sh` wyłącza cloud-init od następnego startu, a z listy zniknęły jego wpisy, w tym `dash` z samym `sh`.
  Na OVH i UpCloud instancja wstaje bez niego z siecią.
  Wzorzec trzeba zebrać po pierwszym starcie bez cloud-init: znika `/run/systemd/generator.early/multi-user.target.wants`.
- Strażnik w Ruście na aarch64: buduje się, ale nikt go nie uruchomił.
- Prawdziwa gra z atakującym przy włączonych czynach.
  Próba na sucho przeszła: dwie linie na instancji, restart, zero niewyjaśnionych alarmów.
- Ścieżka względna w zapisie audytu jest doklejana do katalogu bieżącego procesu.
  Przy wywołaniu względem uchwytu katalogu (`rm -rf` na drzewie) wychodzi ścieżka, której nie było.
- `audit_lock`: nie było jak sprawdzić w teście, bo zamknięcia nie cofa nic poza restartem.
  Sprawdzić, czy po restarcie linii strażnik niczego nie próbuje zmienić i czy demon audytu dystrybucji nie dokłada własnych reguł przed nim.
- `hold_max`: doba kalibracji. Hiperwizor i gubione pakiety też wstrzymują, więc próg wynika z pomiaru.
- Numery wywołań dla programów 32-bitowych na ARM w `CALLS` są spisane z pamięci, bez nagłówków jądra pod ręką.
- IMA na starszym jądrze: tam katalog i plik listy nie są dowiązaniami, a polityka może się ładować inaczej.

## Porządki

- Ustawienie instancji zastępuje całą listę, więc wyjątek jednej dystrybucji trafia dziś do domyślnego `exclude`.
  Instancja powinna móc dopisać własne wyjątki.
- Lista luk „zostaje otwarte” w `ctf/README.md` powtarza punkty stąd.
  Opis luki zostawić w jednym miejscu, a w drugim odesłać.
- Gdy `deeds` przejdzie kalibrację: sprawdzić, czy próbki wykrywają jeszcze coś, czego czyny nie widzą.
  Dotyczy oceny wiersza poleceń po `proc_age` oraz próbek połączeń, nasłuchów, montowań i modułów.
- `check_alone` powtarza z `check_procs` sprawdzenie, czy proces jest swoim plikiem ze wzorca.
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
- `test_2_every_deed_is_seen` nie przechodzi raz na kilka przebiegów: któryś czyn nie dociera do nadzorcy w 20 sekund.
  Nie wiadomo który, a to może być zgubiony zapis w strażniku, nie tylko słabość testu.
- Test linii działa bez roota, więc strażnicy nie widzą w nim wierszy poleceń innych strażników.
  To, że cudza linia nie jest fałszywym strażnikiem, sprawdza dziś tylko prawdziwa instancja.

## Kilku nadzorców

Sprawdzone na dwóch serwerach, które pilnują się nawzajem, z trzecim nadzorcą z zewnątrz.

- Alarm nadzorcy postawionego na instancji zostaje w jego dzienniku, dopóki ktoś go stamtąd nie pobierze.
  Potrzebny jest kanał, którym alarm sam dociera do właściciela.
- Restart nadzorcy na instancji nie zrywa już jego linii, ale sam nadzorca jest tam procesem ze wzorca.
  Pozostali nadzorcy zgłaszają wtedy `proces-zrestartowany`: słusznie, ale to szum przy każdej zmianie ustawień.
- Nadzorca na instancji nie ma własnej ochrony.
  Root tej instancji może czytać i zmieniać jego pamięć i pliki, a sąsiad widzi z tego tylko zmianę plików.
- Reguły audytu są jedne na całe jądro, a każda linia prosi o swoje.
  Nadzorcy z różnymi `deeds`, `roots` albo `exclude` zmieniają sobie nawzajem stan jądra ze wzorca, a `audit_lock` pierwszego nie wpuści reguł drugiego.
- Połączenie strażnika cudzej linii z jego nadzorcą jest dla pozostałych czynem `socket`, którego nie da się wąsko wyjaśnić.

## Proste sprawdzenia do dopisania

- Kod startowy poza systemem plików (MBR, partycja BIOS boot): nie ma go w `ctf/offline.py`.
  Strona strażnika jest w „Ciągłość przez restart”.
- `allow_out` z `["udp", "*", 123]` przepuszcza dowolny host. Przypiąć serwery czasu.
- Talia losuje pliki bez zwracania, więc po sprawdzeniu plik jest bezpieczny do końca przejścia.
- Czas zmiany i numer i-węzła pliku: nie są zbierane, a zdradzają podmianę na czas odczytu.
- Znaczniki fanotify w `/proc/*/fdinfo`.
- Wywołania x32 na x86_64 mają numery, których reguła audytu nie obejmuje.
  Debian ma je wyłączone: sprawdzić i pilnować tego ustawienia.

## Ciągłość przez restart

Jak to działa: [przekazanie klucza przez restart](docs/pomysly.md#przekazanie-klucza-przez-restart).
Sprawdzone w maszynie wirtualnej (`tests/vm.py`: Ubuntu 24.04, systemd 255, initramfs-tools), bez programu rozruchowego na dysku.

- Przerwa między ostatnią rundą a dziedzicem: [granice testamentu](docs/pomysly.md#przekazanie-klucza-przez-restart).
  `/run/initramfs` jest już we wzorcu i w ostatniej rundzie (`gap`).
  Scenariusz w `tests/vm.py`: dowiązanie `/run/initramfs` do katalogu z `exclude` i program `shutdown`, który zostawia znak na dysku, a nadzorca ma to zgłosić.
  Na Debianie 13 (OVH, UpCloud) obraz startowy zostawia tam tylko `fsck.log` i pusty `fsck-root`, a programu `shutdown` nie ma.
  Zostaje kod startowy poza systemem plików.
- Prawdziwa instancja: GRUB, osobny `/boot` i partycja EFI, `deploy.sh` z nową linią.
  Ustawić `gap` tak, żeby ostatnia runda obejmowała wszystko, z czego maszyna startuje.
- Czyny ze startu systemu: dziedzic widzi je wszystkie, więc `deed_known` trzeba skalibrować także na restart.
- Reguła katalogu dodana w obrazie startowym obejmuje to, co wtedy jest zamontowane, i to, co obraz przenosi do nowego korzenia.
  Sprawdzić, czy zapis w systemie plików zamontowanym później (np. osobny `/var`) jest czynem.
- PID 1 powstaje przed dziedzicem, więc jądro nie zapisuje jego własnych czynów (np. dowiązań po `systemctl enable`).
  Daje je `audit=1` w wierszu poleceń jądra, ale wtedy bez demona audytu jądro odkłada zapisy dla niego, a po zapełnieniu kolejki liczy każdy jako zgubiony.
  Licznik `zgubione` w stanie jądra rośnie wtedy bez przerwy i przestaje cokolwiek znaczyć.
- Politykę IMA strażnik dostaje od nadzorcy i ładuje przy pierwszej rundzie: na OVH i UpCloud działa, także u dziedzica.
  Dawniej czytał ją z pliku na instancji, a `ima` w ustawieniach było przełącznikiem: dziś to lista reguł.
  Start systemu do tej chwili nie jest mierzony; ładowanie przy narodzinach wymaga odczytu `securityfs` bez uchwytów.
- Testament niesie reguły audytu z chwili zapowiedzi dziedzica, więc zmiana `deeds` tuż przed restartem dociera do jądra dopiero z następnym.
- `last_alive`: lista programów, które mogą żyć obok strażnika przy ostatniej rundzie, jest spisana dla systemd.
- Dystrybucje z dracutem wracają przy zamykaniu do obrazu startowego: nie sprawdzone, `agent/install.sh` zna tylko initramfs-tools.
- Ostatnia runda oddaje najwyżej 3000 czynów z zamykania systemu: zmierzyć, ile ich jest naprawdę.
- Klucz zapadki w pamięci, której nie widzi nawet jądro (`memfd_secret`), i kod strażnika z zapieczętowanego `memfd`.

Do decyzji: stały klucz nadzorcy w powitaniu.
Chroni tylko przed kimś, kto zna klucz instancji i siedzi na drodze pakietów, a nie może zmienić plików strażnika.
Taki ktoś istnieje dopiero przy kilku nadzorcach: podmianę klucza na dysku zobaczy cudza linia, a przekierowania sieci nie.
Bez niego zostaje jeden sekret na instancję.

## Większe

Skąd ta lista: [trzy warunki ochrony od środka](docs/pomysly.md#od-środka-trzy-warunki).

- Rodowód czynu: wpis w `deed_known` mówi, który program coś zrobił, a nie, kto go uruchomił.
  Zapis audytu podaje rodzica, więc wyjaśnienie mogłoby go wymagać.
- Otwarcie urządzenia blokowego jako czyn: zapis prosto na dysk omija dziś i wzorzec, i zapisy jądra.
- Obserwacja stanu PID 1: jednostki i timery, które systemd trzyma w pamięci, oraz to, co uruchomi przy zamykaniu.
- IMA z podpisami nadzorcy: wymuszanie zamiast obserwacji.
  Do decyzji właściciela, bo blokuje, a strażnik ma tylko obserwować.
