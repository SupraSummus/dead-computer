# Systemy żywe i martwe

Notatki z rozkminy. Zapis moich tez i otwartych pytań.

## Systemy żywe

Niektóre systemy są żywe, a niektóre martwe.

Za żywy system uznaję np. komórkę. Esencją takiego systemu są cykle, które ewoluują. W komórce błona komórkowa podtrzymuje wnętrze komórki, a wnętrze komórki podtrzymuje błonę (naprawia ją, buduje itd.).

Ten cykl nie trwa tylko w okresie życia pojedynczej komórki. To nieprzerwany cykl, który ciągnie się od najstarszego przodka tej komórki. Miliard lat temu powstał mechanizm błony i wnętrza, które tę błonę utrzymuje.

Cykl błona-wnętrze jest przykładem. To jeden z wielu samopodtrzymujących się cykli, które istnieją w komórce.

## Komputer jako system żywy

Klasyczny komputer (laptop, PC) jest w pewnym sensie mechanizmem żywym. Nie chodzi o hardware, tylko o software.

Przykład: Arch Linux sam siebie aktualizuje. Całość systemu pozwala działać pacmanowi, a pacman utrzymuje całość systemu (w sensie aktualizacji, ale to nieważny szczegół). Cykl system-pacman to też tylko przykład, jeden z wielu takich cykli w systemie.

Pomiędzy komórką a Archem jest wielka przepaść pod kątem złożoności i domeny, w której działają. To nie jest ważne dla tej dyskusji. W szczególności różnica „komórka pobiera surowiec i sama buduje części, a pacman pobiera gotowe części” jest właśnie różnicą domeny i złożoności:

- Pacman też pobiera komponenty i buduje z nich system. Spakowana paczka nie jest bezpośrednio użyteczna dla systemu. Trzeba ją zwalidować, rozpakować, odpalić hooki itd.
- Komórka też pobiera materiały zbudowane gdzie indziej. Sama nie syntezuje węgla ani tlenu z nukleonów.

## PaaS jako system martwy

Pracuję przy developmencie systemów webowych (Django). Do deploymentu często używam Scalingo i Heroku, czyli PaaS-ów. Z punktu widzenia developera to jest super wygodne: managed database i bezstanowe kontenery wrzucane z zewnątrz.

To jest system martwy. Przewidywalny. Łatwo sprowadzalny do standardowej konfiguracji, bo sam w sobie nie ma historii.

Alternatywą jest deployment na maszynie wirtualnej: VPS, AWS EC2. To byłby żywy deployment. Czuję się z nim zasadniczo bardziej ryzykownie, bo nie ma sposobu, żeby sprowadzić go do znanego stanu.

Dla użytkownika PaaS jest totalnie martwy i to jest jego główna zaleta. Nie kupuję tezy, że PaaS zamyka życie w konkretnych komponentach:

- **Repo git jest poza równaniem.** System PaaS nie zawiera w sobie repo. Mówi tylko: „pchnij mi cokolwiek na ten endpoint git, a ja zbuduję z tego aplikację i wrzucę na serwer”.
- **Dane w bazie są poza systemem.** Tak samo jak poza komórką drożdża jest jej miejsce pracy: roztwór cukru, który po trochu jest przerabiany na roztwór alkoholu (pomijając, że ta praca jest jednocześnie sposobem żywienia komórki). Albo jak mur, który muruje pracownik. Dane w bazie to ten mur albo ten roztwór cukru.

Dane to inny system niż serwer, który na nich operuje. Nie jest ważne, jakiej natury jest system, na którym operujemy (żywy czy nie).

Jako programista nie myślę o danych jak o części aplikacji. Pisząc kod, myślę o tym, jak aplikacja będzie działała z danymi, ale nie zakładam konkretnych danych.

## Eksperyment myślowy: włamanie

Masz dziurę w aplikacji. Ktoś dostał remote code execution.

**Serwer żywy (VPS).** To jest masakra, bo serwer jest skażony, przejęty przez atakującego. Atakujący mógł podmienić systemd czy cokolwiek innego. Jedynym w pełni sensownym rozwiązaniem jest skasowanie całego serwera razem z jego potencjalną zarazą i zbudowanie go od nowa. Do tego przekopiowanie danych produkcyjnych, ale w sposób „logiczny”: trzeba zadbać, żeby przekopiować tylko dane produkcyjne, bez otoczki, która mogłaby się przemknąć niezauważona (np. hook bazodanowy, który odpala komendę shella przy zapisie do tabeli).

**Serwer martwy (PaaS).** Naprawa jest łatwa. Robisz nowy deploy i wiesz, że twój serwer nie jest zarażony.

Wyciek sekretów, stan danych w bazie i sama dziura w kodzie to sprawy innych systemów. Jeśli myślimy lokalnie o naszym jednym systemie na PaaS albo VPS, powyższe trzyma.

## Teza: martwość jako wartość biznesowa PaaS

Najważniejsza wartość biznesowa, jaką dostarczają PaaS-y, to właśnie martwość.

Siłą rzeczy cały świat jest generalnie żywy, bo ma w sobie samopodtrzymujące się cykle. Fizyczny serwer z Arch Linuxem jest żywy. Fizyczny serwer wynajęty komuś pod jego system jest żywy. PaaS wynajmuje np. EC2 i robi na tym coś martwego. Ta warstwa translacji z żywego na martwe to najważniejsza dostarczana wartość.

Kontenery na własnym Kubernetesie nie załatwiają sprawy. Kontenery są martwe, ale własny Kubernetes nie jest. Wyobraź sobie włamanie, przy którym okazuje się, że była dziura w izolacji kontenerów i atakujący mógł mieć dostęp do maszyny, która te kontenery uruchamia.

## NixOS, Guix, bootstrappable builds

NixOS to chyba próba zrobienia martwego systemu. Nie jestem ekspertem. Wiem, że jest dość trudny do ogarnięcia, bo miałem go przez chwilę na PC.

NixOS, Guix i bootstrappable builds robią jednak trochę coś innego niż to, co rozkminiam. Skupiają się na budowaniu paczek. Ja myślę bardziej o działających systemach komputerowych. Być może jest między nimi link: mając w pełni zaufany build, możesz deployować w pełni reprodukowalne systemy. Nie chciałbym jednak iść tą drogą.

## Pomysł: wykrywanie odstępstw na działającym systemie

Czy da się na działającym Linuksie odpalić serwis albo periodyczny task, który pozwoli na wykrycie odstępstw od ustalonego schematu? Jest tu dużo do ustalenia i ta wizja jest na razie nieklarowna.

Na Archu robię coś takiego:

- skrypt [arch-sync-packages](https://github.com/supraSummus/arch-sync-packages),
- znajdowanie plików, które nie są zarejestrowane w bazie pacmana, albo mają mismatch sha lub innych atrybutów (narzędzie typu paccheck, nie pamiętam dokładnej nazwy).

To nie jest w 100% szczelne. Podmiana binarki pacmana albo jego bazy może ukryć zmianę stanu przed mechanizmem sprawdzania.

## Otwarte pytania

**Zaufanie do weryfikatora.** Wydaje mi się, że jakaś część weryfikatora musi być na zewnątrz systemu. W skrajnym przypadku to człowiek jest weryfikatorem: program odpalony w środku systemu coś wypisuje, a człowiek klasyfikuje to jako „stan jest okej” albo „stan jest niespójny”. Program może wypisywać mniej lub bardziej szczegółowe komunikaty. Jak można zaufać temu przyczółkowi w środku systemu, jeśli on sam może być naruszony?

**Zaufanie w drugą stronę.** Nie chcemy, żeby system kontrolujący mógł odczytać wszystkie dane z instancji, bo mogą być poufne i muszą zostać na instancji. Czy da się to uzyskać?
