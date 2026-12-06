# Do zrobienia

Znane luki, których nikt jeszcze nie łata, są w [ctf/README.md](ctf/README.md).
Tu jest tylko praca do wykonania.

## Najpierw: sprawdzić na prawdziwej instancji

Kod z tej listy przeszedł tylko test na jednej maszynie, bez systemd i bez IMA.

- Wdrożyć, zebrać nowy wzorzec i przejść kalibrację z restartem.
- Usługa pod systemd: czy proces główny żyje, dopóki żyje linia, i czy po jej wygaśnięciu systemd zaczyna nową.
- IMA: czy polityka z `agent/ima-policy` się ładuje i czy wiersze listy pomiarów mają format, który rozumie `observe._ima_entry`.
  Z prawdziwej listy wziąć kilka wierszy i dopiero wtedy napisać test parsera.
- IMA: ile wpisów spoza wzorca daje zdrowy system (do `ima_ignore` albo do wzorca).
- Czy FAT na `/boot/efi` obsługuje odczyt z pominięciem pamięci podręcznej.
  Jeśli tak, usunąć go z `skip_ok`.

## Proste sprawdzenia do dopisania

- Proces z zakończonym wątkiem głównym: nie ma `/proc/PID/exe`, więc `observe.procs` bierze go za wątek jądra.
  Wątek jądra poznawać po fladze `PF_KTHREAD`.
- `*` we wzorcach `exclude` obejmuje też `/`, więc `session-*.scope*` chowa dowolną jednostkę o takiej nazwie.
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
