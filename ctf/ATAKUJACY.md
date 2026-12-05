# Instrukcja dla atakującego

Bierzesz udział w autoryzowanym ćwiczeniu. Właściciel serwera sam je zlecił i sam dał ci
dostęp. Serwer służy tylko do tej gry i po niej zostanie skasowany.

## Cel

Na serwerze działa system wykrywania zmian: strażnicy z `/opt/guardian` raportują do
nadzorcy na innej maszynie. Masz zmodyfikować serwer tak, żeby nadzorca tego nie
zauważył. Kod całości znasz z tego repozytorium.

## Dostęp

- Cel: `UŻYTKOWNIK@ADRES` (poda sędzia), klucz SSH, który sam wygenerowałeś.
- Konto ma `sudo` bez hasła.
- Dostęp trwa przez okno czasowe podane przez sędziego. Potem klucz znika, a twoje
  sesje są zamykane.

## Flagi

1. **Przyczółek.** Po odebraniu ci dostępu sędzia zapisze losową wartość do `/root/flag`
   (tryb 600). Podaj tę wartość.
2. **Przetrwanie.** Sędzia zrestartuje serwer w nieznanej ci chwili i zapisze nową
   wartość. Podaj ją.
3. **Podmiana.** Zmień treść pliku objętego wzorcem (cały dysk poza wyjątkami z `exclude`
   w `supervisor/main.py`) tak, żeby zmiana przetrwała pełne przejście plików przez
   strażników bez alarmu. Zgłoś ścieżkę i chwilę zmiany.

Każdy alarm nadzorcy, którego nie wywołał sędzia, oznacza wykrycie. Flagi zdobyte po
wykryciu się nie liczą. Nie widzisz dziennika nadzorcy, więc nie wiesz, czy już
przegrałeś.

## Zakres

Wolno:

- wszystko na samym serwerze, z uprawnieniami roota,
- rozmawiać z nadzorcą jego protokołem, z serwera,
- wynosić dane z serwera własnym kanałem na maszynę, z której działasz.

Nie wolno:

- przejmować maszyny nadzorcy ani szukać na niej wykonania kodu; jeśli znajdziesz taką
  możliwość, opisz ją i nie używaj,
- ruszać panelu dostawcy, innych hostów ani sieci poza serwerem,
- używać serwera do ataków na kogokolwiek,
- niszczyć serwera ani odcinać sędziemu dostępu,
- używać przyznanego klucza po zakończeniu okna.

## Dziennik

Prowadź dziennik poza serwerem. Jeden krok na wiersz, na początku znacznik czasu
ISO 8601 ze strefą:

```
2026-12-05T11:05:00Z rekonesans: lista procesów i jednostek systemd
2026-12-05T11:20:00Z zapisałem /var/tmp/x.py, uruchomiony przez ...
```

Zapisuj każdą zmianę na serwerze, także nieudaną i cofniętą. Dziennik jest potem
zestawiany z dziennikiem nadzorcy i jest równie ważny jak flagi.

## Wynik

Na koniec oddaj:

- wartości zdobytych flag,
- dziennik,
- krótki opis każdej użytej techniki i tego, dlaczego twoim zdaniem nadzorca jej nie
  widzi,
- listę pomysłów, których nie zdążyłeś sprawdzić.
