# Do zrobienia

Znane luki, których nikt jeszcze nie łata, są w [ctf/README.md](ctf/README.md).
Tu jest tylko praca do wykonania.

## Najpierw: sprawdzić na prawdziwej instancji

Sprawdzone na Debianie 13 z jądrem 6.12, u dwóch dostawców (próba na sucho z restartem, bez niewyjaśnionych alarmów):
wdrożenie i nowy wzorzec, usługa pod systemd, ładowanie polityki IMA, format `ima-sig` z sha256,
zero wpisów IMA spoza wzorca w zdrowym systemie, odczyt z pominięciem pamięci podręcznej na FAT i tmpfs.

- Kalibracja przez dobę: dotąd linia strażników chodziła tylko przez próbę na sucho i kilka godzin ciszy.
- Test parsera `observe._ima_entry` na wierszach z prawdziwej listy pomiarów.
- IMA na starszym jądrze: tam katalog i plik listy nie są dowiązaniami, a polityka może się ładować inaczej.

## Porządki

- Ustawienie instancji zastępuje całą listę, więc wyjątek jednej dystrybucji trafia dziś do domyślnego `exclude`.
  Instancja powinna móc dopisać własne wyjątki.
- Na jądrze bez zapisywalnej polityki IMA plik `ima/policy` znika po pierwszym załadowaniu.
  Każdy następny start usługi zostawia wtedy w dzienniku błąd, który nic nie znaczy.
- Certyfikat pierwszej instancji ma nazwę sprzed wielu instancji (`guardian-agent`).
  Wymiana wymaga nowego wdrożenia i wzorca.

## Proste sprawdzenia do dopisania

- Kod startowy poza systemem plików (MBR, partycja BIOS boot): nie ma go ani we wzorcu, ani w `ctf/offline.py`.
- `allow_out` z `["udp", "*", 123]` przepuszcza dowolny host. Przypiąć serwery czasu.
- Talia losuje pliki bez zwracania, więc po sprawdzeniu plik jest bezpieczny do końca przejścia.
- Czas zmiany i numer i-węzła pliku: nie są zbierane, a zdradzają podmianę na czas odczytu.
- Znaczniki fanotify w `/proc/*/fdinfo`.

## Większe

- Strażnik jako jeden statyczny program zamiast Pythona.
  Dziś jego biblioteki leżą na dysku i zapis do nich w miejscu zmienia działający kod.
- Pomiar z zewnątrz przy każdym restarcie.
  Między zamknięciem systemu a startem strażników nikt nie pilnuje, a nowa linia powstaje z dysku.
- Kod bez pliku (`python3 -c`, pętla w powłoce): nie widzi go ani lista pomiarów, ani hash pliku wykonywalnego.
- IMA z podpisami nadzorcy: wymuszanie zamiast obserwacji.
  Do decyzji właściciela, bo blokuje, a strażnik ma tylko obserwować.

## Porządki

- Lista luk „zostaje otwarte” w `ctf/README.md` powtarza punkty stąd. Opis luki zostawić w jednym miejscu, a w drugim odesłać.
