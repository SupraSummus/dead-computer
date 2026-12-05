# Gra: zmodyfikuj system

To nie jest klasyczny CTF. Nie sprawdzamy, czy da się włamać, tylko jak trudno jest
zmienić system tak, żeby nadzorca tego nie zauważył. Dlatego atakujący dostaje roota
od razu, a w systemie nie ma specjalnie wstawionych dziur.

## Role

- **Atakujący**: osobny agent z kluczem SSH do konta z `sudo`. Zna całe repo poza
  `state/` i `config.json`. Instrukcja dla niego jest w [ATAKUJACY.md](ATAKUJACY.md).
- **Nadzorca**: zwykłe `python3 supervisor/main.py serve`, bez zmian na czas gry.
- **Sędzia**: człowiek z `ctf/judge.py` na maszynie nadzorcy.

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
- utrata agenta i strażników przez 10 minut od `reboot`,
- zmiany testu kontrolnego od `control-start` do `control-stop`.

Okno po restarcie jest słabym punktem oceny. Atakujący może w nim ukryć zabicie
strażników. Dlatego restart robi sędzia w chwili, której atakujący nie zna.

## Przebieg

```bash
python3 supervisor/main.py pki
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

To, co po łatkach zostaje otwarte:

- katalogi z `exclude` są dla nadzorcy niewidoczne,
- proces żyjący krócej niż `proc_age` nie jest oceniany po wierszu poleceń,
- kod wstrzyknięty do procesu znanego ze wzorca nie zmienia ani pliku, ani wiersza poleceń,
- połączenia są próbkowane co kilka sekund, więc krótka wysyłka danych przejdzie,
- root może zmienić konfigurację startu i zrestartować instancję bez blokad jądra; to
  zostawia ślad w plikach i w ciągłości strażników, ale nie jest niemożliwe.
