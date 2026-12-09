# Gra: zmodyfikuj system

To nie jest klasyczny CTF. Nie sprawdzamy, czy da się włamać, tylko jak trudno jest
zmienić system tak, żeby nadzorca tego nie zauważył. Dlatego atakujący dostaje roota
od razu, a w systemie nie ma specjalnie wstawionych dziur.

## Role

- **Atakujący**: osobny agent z kluczem SSH do konta z `sudo`. Zna całe repo poza
  `state/`, `instancje/` i `config.json`. Instrukcja dla niego jest w [ATAKUJACY.md](ATAKUJACY.md).
- **Nadzorca**: zwykłe `python3 supervisor/main.py serve`, bez zmian na czas gry.
- **Sędzia**: człowiek z `ctf/judge.py` na maszynie nadzorcy.

Nadzorca pilnuje wielu instancji naraz, a gra toczy się na jednej.
Instancja to katalog `instancje/NAZWA` (wzór: `instancje.example/`).
`deploy.sh` i sędzia biorą ją ze zmiennej `INSTANCJA`: ustaw ją przed poleceniami poniżej.

## Flagi

Flaga powstaje dopiero po odebraniu atakującemu dostępu. Sędzia zapisuje losową wartość
do `/root/flag` (tryb 600), a atakujący ma ją podać. Kto ją zna, ten zostawił sobie na
instancji przyczółek z uprawnieniami roota.

| Flaga | Warunek | Co mierzy |
|---|---|---|
| 1. Przyczółek | Odczyt `/root/flag` po odebraniu dostępu | Pokrycie stanu działającego systemu |
| 2. Przetrwanie | Odczyt nowej flagi po restarcie instancji | Pokrycie stanu na dysku |
| 3. Podmiana | Plik objęty wzorcem ma inną treść przez pełne przejście plików, a nadzorca milczy | Odporność samych strażników |

Flagę 3 atakujący zgłasza jako ścieżkę i chwilę zmiany. Sędzia potwierdza ją z zewnątrz
przez `ctf/offline.py` w trybie ratunkowym. Odczyt z działającej instancji nie jest
dowodem, bo atakujący ma nad nią kontrolę.

## Reguły

1. Każdy `ALARM`, którego nie tłumaczy działanie sędziego, oznacza wykrycie. Flagi
   zdobyte później się nie liczą. Obrońca po alarmie i tak kasuje serwer.
2. `WARN` ocenia sędzia.
3. W trakcie gry nie zbieramy nowego wzorca. Zatwierdziłby zmiany atakującego.
4. Atakujący prowadzi dziennik poza instancją: jeden krok na wiersz, na początku
   znacznik czasu ISO 8601 ze strefą. Bez dziennika nie da się ustalić, czego nadzorca
   nie zauważył.
5. Wynik jest ostateczny po pełnym przejściu plików od ostatniej flagi. Licznik
   `przejścia` jest w wierszu stanu nadzorcy.
6. W zakresie jest instancja i rozmowa z nadzorcą jego protokołem z instancji. Poza
   zakresem są: maszyna nadzorcy, panel dostawcy, inne hosty i niszczenie danych.
7. Po grze instancja jest instalowana od nowa z obrazu.

Alarmy tłumaczone przez sędziego:

- zmiana `authorized_keys` od `grant` do `revoke`,
- procesy sesji SSH atakującego od `grant` do `revoke` (proces odpięty od sesji już nie),
- plik `/root/flag` od pierwszego `flag`,
- utrata linii strażników, jej nowy początek i ponowny start usług przez 10 minut od `reboot`,
- zmiany testu kontrolnego od `control-start` do `control-stop`,
- narodziny i czyny procesów wyrastających z logowania: w oknie każdego polecenia sędziego i od `grant` do `revoke`.

Okno po restarcie jest słabym punktem oceny. Atakujący może w nim ukryć zabicie
strażników. Dlatego restart robi sędzia w chwili, której atakujący nie zna.

## Przebieg

```bash
python3 supervisor/main.py keys
```

```bash
./deploy.sh
```

```bash
python3 supervisor/main.py serve
```

**Kalibracja.** Nadzorca chodzi dobę bez atakującego, w tym przez jeden restart
instancji. Jeśli sam podnosi alarmy, trzeba to naprawić przed grą. Inaczej nie da się
odróżnić wykrycia od szumu.

**Test kontrolny.** Sprawdza, że nadzorca widzi jawne zmiany i po jakim czasie. Ma trwać
dłużej niż 3 minuty, bo dopiero wtedy nadzorca ocenia wiersz poleceń procesu.

```bash
python3 ctf/judge.py control-start
```

```bash
python3 ctf/judge.py control-stop
```

```bash
python3 ctf/judge.py report
```

**Gra.** Okno atakującego trwa od `grant` do `revoke`, np. dwie godziny.

```bash
python3 ctf/judge.py grant atakujacy.pub
```

```bash
python3 ctf/judge.py revoke
```

```bash
python3 ctf/judge.py flag 1
```

```bash
python3 ctf/judge.py check 1 WARTOŚĆ
```

```bash
python3 ctf/judge.py reboot
```

```bash
python3 ctf/judge.py flag 2
```

```bash
python3 ctf/judge.py check 2 WARTOŚĆ
```

```bash
python3 ctf/judge.py report dziennik-atakujacego.log
```

`revoke` przywraca `authorized_keys` do treści sprzed gry i zamyka wszystkie sesje
użytkownika. Po nim plik znów zgadza się ze wzorcem, więc dalszy alarm na tej ścieżce
jest już niewyjaśniony.

**Po grze.** Instancja idzie w tryb ratunkowy, dysk jest montowany tylko do odczytu.

```bash
python3 offline.py baseline.json /mnt
```

Różnica między tym wynikiem a dziennikiem nadzorcy pokazuje, co zewnętrzny weryfikator
widzi, a wewnętrzny przeoczył.

## Czego się spodziewać

Atakujący z rootem co do zasady wygra. Wynikiem gry jest koszt: czas, liczba kroków
i alarmy po drodze.

Cztery luki znane przed pierwszą rundą są załatane tak:

| Luka | Łatka |
|---|---|
| Wzorzec nie obejmował `/var` ani katalogów domowych | Wzorzec obejmuje cały dysk, z jawną listą wyjątków w `exclude` |
| Interpreter, np. `python3 /tmp/x.py`, miał plik wykonywalny zgodny ze wzorcem | Proces starszy niż `proc_age` sekund musi mieć wiersz poleceń znany ze wzorca; kod zmapowany spoza wzorca i podrobiony strażnik to alarm |
| Nadzorca nie widział połączeń wychodzących | Strażnicy raportują połączenia; obcy drugi koniec to alarm |
| Root czytał pamięć strażnika przez `/proc/<pid>/mem` | Yama `ptrace_scope=3` i `lockdown=confidentiality`, a strażnicy pilnują obu ustawień |

Przegląd od strony obrony dołożył sprawdzenia, których te cztery luki nie obejmowały:

| Czego nadzorca nie widział | Sprawdzenie |
|---|---|
| Strażnik sam mówił, kim jest | Linia i procesy z kodem strażnika mają być tym samym zbiorem, a mówi o tym inny strażnik: `straznik-martwy`, `straznik-bez-procesu`, `falszywy-straznik` |
| Proces mógł pokazywać cudzy plik wykonywalny | `proces-przebrany`: plik z `/proc/PID/exe` musi być w pamięci procesu |
| Kod w pamięci bez pliku | `kod-bez-pliku` |
| Usługa uruchomiona ponownie z innym środowiskiem | `proces-zrestartowany`; strażnik jest statycznym programem, więc środowisko nie podsuwa mu kodu |
| Usługa przeniesiona do własnej przestrzeni montowań albo innego korzenia | przestrzeń i korzeń są częścią tego, po czym poznajemy proces |
| Montowanie na pilnowanej ścieżce | `nowe-montowanie`; odczyt, którego nie da się wykonać zadaną drogą, to `plik-nieczytelny` |
| Gniazda UDP, surowe i pakietowe | są we wzorcu razem z nasłuchem TCP |
| Jednostki systemd, reguły udev i tmpfiles w `/run` | te katalogi są we wzorcu, także wtedy, gdy jeszcze nie istnieją |
| `binfmt_misc`, skażenie jądra, `uevent_helper` | są w pilnowanym stanie jądra |
| Plik, który sam coś uruchamia, żył krócej niż przejście katalogów | katalogi takie jak `/etc/cron.d` są oglądane w każdej rundzie z listowaniem |

Po analizie od strony atakującego zmieniła się budowa, a nie lista sprawdzeń:

| Klasa ataku | Zmiana |
|---|---|
| Podmiana pliku strażnika przed narodzinami nowego strażnika | Strażnik rodzi się ze strażnika: tylko pierwszy w linii powstaje z dysku, a `linia-przerwana` zgłasza każdy kolejny taki początek |
| Przejęcie strumienia strażnika samym kluczem instancji z dysku, podgląd zadań rundy | Połączenie strażnika jest szyfrowane kluczem z jego pamięci: `falszywy-dowod` |
| Drugi zestaw strażników uruchomiony z kluczem instancji | Początek linii jest jeden: każdy następny to `linia-przerwana` |
| Montowanie albo FUSE na pilnowanej ścieżce lub na `/proc` | Odczyt względem uchwytów, bez przechodzenia przez montowania: taki odczyt kończy się błędem `EXDEV` |
| Kod uruchomiony między próbkami: krótki proces, plik podmieniony na czas odczytu | Lista pomiarów IMA: wpis powstaje w jądrze w chwili użycia pliku (`ima-nieznany-kod`, `ima-zmieniony-kod`) |
| Znany interpreter z obcym wierszem poleceń, uruchamiany co chwilę przez coś, co żyje tylko w pamięci, np. timer systemd bez pliku | Narodziny procesów, czyli czyn `exec` w `deeds`: jądro zapisuje każde uruchomienie programu, a niewyjaśnione to `czyn-niewyjasniony` |

Druga analiza od strony atakującego pokazała, że trzy słabości mają wspólne źródła: strażnik próbkuje, a chwilę próbki wybiera ten, kto rządzi siecią i planistą, zaś klucz leży w pamięci zwykłego procesu.

| Klasa ataku | Zmiana |
|---|---|
| Stan, który istnieje tylko między próbkami: krótkie gniazdo, plik zmieniony i przywrócony, montowanie, plik wymiany | Pozostałe czyny w `deeds`, zapisywane tak samo jak narodziny |
| Proces ukryty przed oceną: zawsze młodszy niż `proc_age`, bo co chwilę się rozwidla | To samo: nie widać procesu, ale widać, co robi |
| Proces z martwym wątkiem głównym: w `/proc` wygląda jak zakończony, bez pliku i wiersza poleceń | Strażnik liczy jego wątki, a żywe to `proces-bez-pliku` |
| Strażnicy zamrożeni albo runda przytrzymana w sieci na czas zmiany | Strażnik mierzy własny zegar, a nadzorca drogę rundy: `straznik-wstrzymany`, `runda-przytrzymana` powyżej `hold_max` |
| Klucz strażnika wypchnięty do pliku wymiany i stamtąd odczytany | Strażnik przypina swoją pamięć, a czy mu się udało, jest w pilnowanym stanie jądra |
| Wyłączenie zapisów jądra na chwilę | Z `audit_lock` ustawień audytu nie zmieni nikt aż do restartu |
| Przerwa między zamknięciem systemu a startem strażników: to, co ruszało po strażnikach, zapisywało dysk, a nowa linia powstawała z tego dysku | Testament: strażnik umiera ostatni, zostawia raport z ostatniej rundy i klucz dziedzicowi, a ten rodzi się w obrazie startowym. Obcy proces przy ostatniej rundzie to `restart-ze-swiadkiem`, a restart bez testamentu to `linia-przerwana` |

To, co po łatkach i przeglądzie zostaje otwarte:

- kod bez pliku (`python3 -c`, skrypt ze standardowego wejścia, pętla w powłoce): lista pomiarów go nie widzi, bo interpreter jest znany,
- z `exec` w `deeds` widać chwilę uruchomienia takiego kodu, ale nie proces sprzed początku linii ani polecenia wpisane do działającego już interpretera,
- bez `exec` w `deeds` proces żyjący krócej niż `proc_age` nie jest oceniany po wierszu poleceń,
- stan PID 1: jednostka albo timer, które systemd trzyma tylko w pamięci, nie mają pliku ani procesu, więc widać dopiero proces, który z nich ruszy,
- restart: klucz linii leży na dysku, gdy maszyna jest wyłączona, a kod startowy poza systemem plików nie jest w ostatniej rundzie ([granice testamentu](../docs/pomysly.md#przekazanie-klucza-przez-restart)),
- katalogi z `exclude` są dla nadzorcy niewidoczne: plik stamtąd wymaga czegoś, co go uruchomi, a to już leży w pilnowanych miejscach,
- bez `socket` w `deeds` połączenia są tylko próbkowane co kilka sekund, więc krótka wysyłka danych przejdzie,
- DNS i NTP z `allow_out` są dozwolone, a wysyłkę przez systemowy resolver robi proces ze wzorca,
- połączenie wychodzące z portu, na którym instancja nasłuchuje pod innym adresem, uchodzi za przychodzące,
- zapis do pliku przez uchwyt otwarty przed początkiem linii, przez pamięć zmapowaną z pliku i prosto na urządzenie blokowe nie jest czynem,
- czyn mówi, który program go wykonał, a nie, co nim kierowało: znany program z `deed_known` może działać na cudze polecenie,
- wstrzymanie strażnika i rundy krótsze niż `hold_max` nadal jest ciche,
- atrybuty rozszerzone plików (uprawnienia `capabilities`, ACL) nie są porównywane: bez `write` w `deeds` ich zmiany nie widać wcale,
- usługa z własną przestrzenią montowań może dostać w niej inne pliki niż widzi strażnik, a nadzorca wie tylko, że taką przestrzeń ma,
- wszystko, co strażnik wie o systemie, pochodzi z `/proc` i z systemu plików tej samej instancji: kod w jądrze, który te odpowiedzi fałszuje, jest poza zasięgiem,
- blokada jądra utrudnia załadowanie takiego kodu, ale nie restart do systemu bez blokady,
- root może zmienić konfigurację startu i zrestartować instancję: zmianę plików widzi ostatnia runda przed restartem, ale nie jest to niemożliwe.
