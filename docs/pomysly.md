# Nadzór nad żywym systemem: pomysły

Ciąg dalszy [notatek o systemach żywych i martwych](systemy-zywe-i-martwe.md). Tam kończy się na
dwóch otwartych pytaniach: jak zaufać przyczółkowi w środku systemu i jak nie dać
nadzorcy wglądu w dane. Tu są pomysły, które z tych pytań wyrosły, i to, co z nich
wyszło w praktyce na jednym tanim VPS-ie.

Kod jest w [agent/](../agent/) i [supervisor/](../supervisor/), a gra sprawdzająca
całość w [ctf/README.md](../ctf/README.md). Ten dokument opisuje idee, nie obsługę.

## Układ

Dwie maszyny. **Nadzorca** to komputer, któremu ufamy. **Instancja** to żywy system,
któremu nie ufamy: zakładamy, że ktoś mógł go przejąć. Na instancji działa **agent**,
czyli przyczółek nadzorcy. W kodzie agentem jest linia strażników: osobnego programu nie ma.

Instancja sama dzwoni do nadzorcy, jednym szyfrowanym połączeniem TCP.
Było to TLS z certyfikatami przypiętymi po obu stronach.
Dziś jest własna wymiana kluczy, opisana w `supervisor/common.py`: strażnik jest małym programem bez biblioteki TLS.
Rozważany był tunel WireGuard, ale daje on całą sieć IP
między maszynami, a niezaufana strona powinna dostać jeden port i jeden protokół.

Kierunek połączenia rozstrzyga coś innego niż liczba otwartych portów:

| | Dzwoni instancja (agent) | Dzwoni nadzorca (SSH z rootem) |
|---|---|---|
| Co widzi nadzorca | tylko to, co agent umie pokazać | wszystko |
| Zaufanie w drugą stronę | da się spełnić | z definicji złamane |
| Port u nadzorcy | jeden, wystawiony | żaden |
| Instancja za NAT-em | działa | nie działa |

## Wzorzec: wszystko musi być wyjaśnione

Zamiast szukać rzeczy podejrzanych, nadzorca wymaga, żeby każdy plik był wyjaśniony.
Są trzy sposoby wyjaśnienia:

- **Paczka.** Hash zgadza się z paczką dystrybucji. Nadzorca powinien liczyć go sam
  z paczek pobranych z repozytorium, a nie pytać o to bazy paczek na instancji. To
  zamyka dziurę z podmianą bazy pacmana z notatek.
- **Deklaracja.** Konfiguracja, którą właściciel sam ustawił i trzyma u nadzorcy.
- **Dane.** Wskazane miejsca, których treści nie sprawdzamy, ale z których nic nie może
  być uruchamiane.

Wszystko poza tym jest odstępstwem. Do plików dochodzi stan działającego systemu:
procesy, moduły jądra, nasłuchy, połączenia, montowania.

Wzorzec leży u nadzorcy. To jest ta część weryfikatora, która musi być na zewnątrz.

## Zaufanie w drugą stronę

Agent ma sztywny słownik zadań.
Umie liczyć hashe i zbierać metadane, nie umie wykonać dowolnej komendy ani odesłać treści pliku.
O tym, które ścieżki w ogóle wolno mu oglądać, decyduje plik polityki na instancji, czyli jej właściciel.

## Trzy poziomy zaufania do przyczółka

| Poziom | Jak działa | Czego nie wykryje |
|---|---|---|
| Agent w działającym systemie | mierzy od środka | przejętego jądra i ataku na samego agenta |
| Pomiar spoza systemu | dysk sprawdzany pod zaufanym jądrem: tryb ratunkowy albo snapshot | zmian tylko w pamięci |
| Sprzętowy korzeń zaufania | TPM podpisuje pomiary startu i uruchamianych plików | ataku na hypervisor |

Dopiero drugi poziom odpowiada na pytanie o weryfikator na zewnątrz, bo system nie
bierze udziału w swoim badaniu. Trzeci jest podręcznikową odpowiedzią na pytanie
o przyczółek: przyczółkiem jest sprzęt. Na tym VPS-ie go nie ma (brak TPM, Secure Boot
wyłączony), więc zostają dwa pierwsze.

## Cykl, który potwierdza swoją ciągłość

Pytanie: czy agent może być cyklem, który sam się podtrzymuje i kryptograficznie
dowodzi, że trwa nieprzerwanie od startu?

Tak, i nazywa się to zapadką kluczy. Przy starcie agent i nadzorca ustalają sekret.
W każdym obrocie nadzorca przysyła losową liczbę, agent podpisuje raport bieżącym
kluczem, wylicza z niego następny i kasuje stary.

Taki łańcuch dowodzi, że:

- proces nie został zrestartowany ani podmieniony, bo nowy nie zna klucza,
- system nie został cofnięty do snapshotu, bo wtedy ma stary klucz,
- stan nie został rozwidlony, bo dwie kopie się rozjeżdżają,
- przeszłości nie da się podrobić, bo tamtych kluczy już nie ma.

Nie dowodzi, że proces nie został przejęty. Kto czyta pamięć agenta, kopiuje klucz
i prowadzi cykl dalej bez skazy. Program nie ma niczego, czego właściciel maszyny nie
mógłby skopiować ani policzyć.

**Teza: żywy cykl umie udowodnić, że nie został przerwany, ale nie umie udowodnić, że
nie został przejęty.** Komórka zarażona wirusem dalej jest nieprzerwaną kontynuacją
swojej linii.

Trzy rzeczy z tego jednak zostają:

- cisza albo pęknięty łańcuch same są alarmem,
- włamanie ma etapy, a to, co agent zdążył wysłać przed przejęciem, już nie wróci,
- żeby zostać niewidocznym, trzeba przejąć cykl bez zgubienia obrotu i potem kłamać
  spójnie bez końca.

Znane wyjścia poza samo oprogramowanie to pomiar czasu odpowiedzi (działa na prostych
urządzeniach, nie na VPS-ie przez internet) i sekret w sprzęcie.

## Strażnik bliżej jądra

Przeniesienie strażnika do jądra przesuwa granicę o jeden poziom: atakującemu przestaje
wystarczać root, potrzebuje błędu w jądrze. Warunek jest taki, że najpierw trzeba roota
od jądra odciąć, bo domyślnie root ładuje moduły i czyta pamięć jądra.

Służy do tego tryb lockdown. Składa się on z zapadką w całość:

- klucza w chronionej pamięci root nie odczyta,
- jedyna droga do zmiany jądra to restart,
- restart gubi klucz, więc nadzorca go widzi.

Zapadka pilnuje ciągłości, a lockdown pilnuje, żeby ciągłości nie dało się przejąć bez
jej zerwania.

Jądro ma też gotowe mechanizmy, które wymuszają wzorzec zamiast go sprawdzać: IMA
(odmowa uruchomienia nieznanego pliku), dm-verity i fs-verity (jeden hash główny dla
całego nośnika), IPE (kod tylko z nośników chronionych przez verity). Zapobieganie jest
mocniejsze niż wykrywanie, bo nie wymaga wiary w raporty.

**Koszt dotyka głównej tezy notatek: im więcej wymusza jądro, tym bardziej system staje
się martwy.** Z dm-verity i IPE zostaje niezmienny obraz, a strażnik pilnuje już tylko
ciągłości.

## Co daje API dostawcy

Ta część leży poza rdzeniem projektu.
API odpowiada na pytanie o stan instancji bez jej udziału, a projekt pyta, ile da się upilnować od środka.
Zostaje jako narzędzie do testów i do gry: pozwala sprawdzić z zewnątrz to, co twierdzi nadzorca.

API chmury to dostęp do instancji z poziomu hypervisora, czyli drugi poziom zaufania
bez fizycznej maszyny.

- **Snapshot porównany z obrazem bazowym.** Instancja powstała z publicznego obrazu,
  który też da się pobrać. Różnica między nim a snapshotem to pełna lista zmian od
  instalacji, niezależna od jądra instancji i od jej bazy paczek.
- **Tryb ratunkowy.** To samo z przestojem: czysty system, dysk instancji jako drugi.
- **Zaufany początek.** Przy tworzeniu instancji można wstrzyknąć agenta i sekret
  startowy z zewnątrz, zanim system wystawi cokolwiek na świat. To jest moment, od
  którego zapadka ma sens.
- **Powrót do znanego stanu.** Reinstalacja z obrazu to „nowy deploy” jak na PaaS.
- **Wyłącznik.** Zatrzymania ani usunięcia instancji przejęty system nie zablokuje.

API nie daje wglądu w pamięć ani żadnej atestacji, a zaufanie przenosi się na
dostawcę. Token do API staje się najcenniejszym sekretem nadzorcy.

Agent z zapadką i pomiar z zewnątrz pokrywają nawzajem swoje luki: pierwszy widzi pamięć
i czas między pomiarami, drugi widzi dysk bez pośrednictwa instancji.

## Obrona złożonością

Pomysł: zamiast walczyć z żywością instancji, użyć jej. Organizmy mają w sobie drugi
system, który pilnuje integralności. Jego skuteczność nie bierze się z niepodważalnej
kryptografii, tylko ze złożoności: trudno przejąć go w całości naraz, a przejmowanie po
kawałku wywołuje reakcję.

Daje to kompromis, którym da się kręcić: mało zasobów i łatwe przejęcie albo więcej
zasobów i trudniejsze.

### Fabryka zamiast ręcznych strażników

Złożoności nie chcemy pisać ręcznie. Chcemy fabryki, która składa strażników z kilku
klocków i losowości, tak jak rekombinacja genów daje różnorodność przeciwciał z małego
zestawu segmentów. Strażnik to losowa kombinacja: co sprawdza, którą drogą, kiedy,
których sąsiadów pilnuje.

### Gdzie analogia pęka

Patogen nie czyta kodu układu odpornościowego. Atakujący z rootem widzi każdego
strażnika. Tajność odpada, zostaje czas: strażnik musi żyć krócej, niż trwa jego
analiza. Fabryka stoi więc u nadzorcy i daje różnorodność w dwóch wymiarach:

- **w przestrzeni:** wielu różnych strażników naraz, pilnujących systemu i siebie
  nawzajem,
- **w czasie:** ciągła wymiana pokoleń, z losowością, której instancja wcześniej nie
  widziała.

### Ten sam trik na wszystkich

To jest najsłabsze miejsce pomysłu. Wszyscy strażnicy pytają to samo jądro. Kto je
kontroluje, okłamie tysiąc różnych strażników jednym ruchem, u źródła. Biologia zna ten
problem: HIV nie walczy z przeciwciałami, tylko atakuje wspólne podłoże.

Dwa wnioski:

- **Liczy się różnorodność obserwacji, a nie kodu.** Ten sam fakt trzeba sprawdzać
  różnymi drogami: przez system plików, z pominięciem pamięci podręcznej, prosto
  z urządzenia blokowego, przez pamięć działającego procesu, przez snapshot. Kłamstwo
  musi być spójne na wszystkich drogach, a rozbieżność między nimi jest sygnałem.
- **Złożoność broni dopiero wtedy, gdy pod strażnikami nie ma wspólnej warstwy
  w rękach atakującego.** Dlatego lockdown i różnorodność się uzupełniają: bez dostępu
  do jądra trzeba walczyć ze strażnikami pojedynczo i koszt rośnie z ich liczbą.

### Choroba autoimmunologiczna

Żywy system zmienia się sam. Strażnicy muszą wiedzieć, co jest „swoje”, i ta wiedza
musi nadążać za zmianami. To jest prawdziwa cena zaakceptowania żywości.

## Od środka: trzy warunki

Pytanie: czy system może sam, bez pomocy z zewnątrz, nie dopuścić do zmiany, która po cichu się podtrzymuje?
Root ma w nim wszystko poza jednym: pod blokadą nie zmieni jądra bez restartu.
Zaufany rdzeń to więc jądro i strażnik, którego jądro odcina od roota.
Żeby zmieniony stan nie mógł trwać niezauważony, muszą zajść trzy rzeczy naraz.

- **Świadka nie da się przerobić.** Po narodzinach strażnik nie może zależeć od niczego, co root zapisuje, czyli od dysku.
- **Świadek widzi zdarzenia, a nie próbki.** Stanu, z którego może ruszyć kod, nie da się wyliczyć, ale jego zmiana przechodzi przez kilka bram w jądrze: plik staje się kodem, rodzi się proces, ktoś zapisuje plik. Zapis w bramie nie ma okien między sprawdzeniami.
- **Świadek nie ma przerw w czasie.** Restart zabija świadka, a nowy rodzi się z dysku, który ktoś zdążył posprzątać.

Dane, które znany interpreter wykonuje jak kod, nie mają własnej bramy.
Zostaje brama narodzin: każde uruchomienie programu musi być wyjaśnione, tak jak każdy plik.

Wszystkie trzy warunki stoją na blokadzie jądra.
Kto ją obejdzie, ten okłamie świadka u źródła, i od środka tego nie widać.

### Przekazanie klucza przez restart

Bez tego trzeci warunek nie jest spełniony.
Przy zamykaniu strażnicy giną pierwsi, a to, co rusza po nich, zapisuje dysk bez świadka.
Nowa linia rodzi się z tego dysku, a nadzorca widzi tylko `linia-przerwana`, tak samo jak po zwykłym restarcie.

Pomysł: strażnik umiera ostatni i rodzi się pierwszy, a klucz przechodzi przez dysk w chwili, gdy nikt inny nie żyje.
Zbudowane jest to jako testament: opis jest w `agent/src/will.rs`, a strona nadzorcy w `announce_heir` w `supervisor/core.py`.

Trzy rzeczy okazały się prostsze, niż wyglądały.

- **Dziedzic jest potomkiem.** Nadzorca zapowiada go tak samo jak strażnika z rozwidlenia, a klucz też wynika z klucza rodzica.
  Różnica jest jedna: potomek rodzi się od razu, a dziedzic po restarcie.
- **Strażnik niczego nie sprawdza.** Nie zna wzorca, więc nie ocenia, czy jest sam i czy pliki startowe są dobre.
  Wykonuje zwykłą rundę, którą nadzorca przysłał mu z góry, i zostawia raport.
  Raport jest podpisany kluczem dziedzica, a na dysk idzie klucz już po obrocie zapadki, więc kto przeczyta testament, nie podmieni raportu na czysty.
- **Restart jest zerwaniem połączenia.** Dziedzic oddaje raport tą samą drogą, którą strażnik powtarza raport po zerwanym połączeniu, a nadzorca ocenia go jak każdy inny.

W ostatniej rundzie są procesy, czyny z zamykania i pliki, które wykonają się w przerwie bez świadka: program z końca zamykania, jądro, obraz startowy, program rozruchowy i sam strażnik.
Skrypt w obrazie startowym uruchamia strażnika z dysku, zanim ruszy z niego cokolwiek innego.
Wszystko, co wykonało się wcześniej, jest więc w plikach z tej rundy.
Od narodzin dziedzic czyta zapisy jądra, więc to, co system uruchamia przy starcie, trafia do nadzorcy jako czyny, zanim jeszcze jest sieć.

Dziedzic czeka u nadzorcy tak długo, jak trwa linia, więc długość restartu nie ma znaczenia.
Cisza w czasie restartu jest dla nadzorcy zwykłą ciszą: `cisza` po `round_timeout`, a po `give_up` także `straznik-utracony`.
Wyjaśnia ją dopiero `linia-po-restarcie`.
Restart bez testamentu nadal zrywa linię.
Taki alarm nie ma już niewinnego wyjaśnienia poza awarią.

Restart pozostaje jednak przerwaniem cyklu.
Przez restart przechodzi klucz, a nie świadek: między ostatnią rundą a narodzinami dziedzica nikt nie patrzy.
Kto wykona w tej przerwie kod, ma klucz i dysk, a potem samą linię, i od środka tego nie widać.
Stąd dwa kierunki, które się nie wykluczają.

- **Restart jest zdarzeniem podejrzanym.** `linia-po-restarcie` to zawsze `WARN`, także po restarcie, który właściciel sam zlecił: atakujący może na taki poczekać albo wywołać własny.
  Pewność wraca dopiero z zewnątrz (dysk sprawdzony w trybie ratunkowym) albo przez świadome uznanie, tak jak przy nowym wzorcu.
- **Przerwę zawężamy, ile się da.** Ostatnia runda ma obejmować wszystko, co wykona się między nią a narodzinami dziedzica.
  Pełna nigdy nie będzie: testament wyłapuje niestarannego atakującego, a starannego nie.

Granice.
To, czy strażnik był sam, mówi jądro, więc całość stoi na blokadzie jak reszta.
Klucz leży na dysku, gdy maszyna jest wyłączona: kto ma wtedy dostęp do dysku, ten ma linię.
Root może kazać strażnikowi skończyć w każdej chwili i przeczytać testament przy żywym systemie.
Ma wtedy klucz dziedzica, ale raport jest już podpisany i pokazuje wszystko, co wtedy żyło: `restart-ze-swiadkiem`.
Kod startowy poza systemem plików (MBR, partycja BIOS boot) nie jest w ostatniej rundzie, bo nie ma go we wzorcu.
Zapis prosto na urządzenie blokowe nie jest czynem, więc podmieniony program rozruchowy może dołożyć własny obraz startowy, który przeczyta testament przed strażnikiem.
Już po testamencie `systemd-shutdown` uruchamia plik `/run/initramfs/shutdown`, jeśli taki jest: ten program miałby klucz dziedzica i cały dysk.
Dlatego `/run/initramfs` jest we wzorcu i w ostatniej rundzie (`gap` w `supervisor/main.py`), choć samej drogi nikt jeszcze nie uruchomił.
Własnych czynów PID 1 jądro nie zapisuje, bo powstał on przed dziedzicem.

## Co z tego jest zbudowane

| Pomysł | Stan |
|---|---|
| Wzorzec u nadzorcy | Jest. Obejmuje cały dysk z jawną listą wyjątków. Zbiera go pierwszy strażnik z samej instancji, więc to zaufanie przy pierwszym użyciu. |
| Porównanie z paczkami dystrybucji | Brak. |
| Wąski protokół i polityka ścieżek | Jest. |
| Zapadka | Jest, osobna dla każdego strażnika. Przetrwa zerwanie połączenia i restart nadzorcy, który swoją połowę linii trzyma na dysku. Każde połączenie strażnika jest szyfrowane kluczem z jego pamięci, sam klucz instancji z dysku nie wystarcza. |
| Fabryka | Zostało z niej losowanie rund: które pliki, którą z dwóch dróg odczytu, jakie sprawdzenia. Strażnicy są jednakowi. Wymiana pokoleń i droga przez debugfs zostały usunięte: po przejściu na dziedziczenie kodu nie wykrywały niczego, czego nie widzi reszta. |
| Strażnik rodzi strażnika | Jest. Z plików instancji powstaje tylko pierwszy strażnik linii. Następni są kopiami żywych, z kluczem wyliczonym z klucza rodzica, i niczego nie czytają przy tym z dysku. Rodzą się, gdy brakuje do zadanej liczby. Nowy początek linii jest alarmem. Osobnego agenta nie ma. |
| Uchwyty zamiast ścieżek | Jest. Strażnik czyta względem uchwytów zebranych przy narodzinach linii, bez przechodzenia przez montowania i dowiązania. |
| Lista pomiarów jądra (IMA) | Jest, jako sama obserwacja: jądro zapisuje hash każdego pliku, który staje się kodem, a nadzorca porównuje wpisy ze wzorcem. Politykę pomiaru podaje nadzorca, tak samo jak listę czynów. Nie sprawdzone na prawdziwej instancji. |
| Czyny procesów | Jest, jako sama obserwacja: audyt jądra zapisuje wywołania, którymi proces zmienia system, każdy strażnik czyta zapisy z własnego gniazda, a nadzorca wymaga wyjaśnienia każdego w `deed_known`. Narodziny procesu (`execve` z wierszem poleceń) to jeden z czynów, obok zapisu do pliku, gniazda, montowania, modułu i sięgania do cudzego procesu. Zdarzenie zamiast próbki, tak jak przy liście pomiarów, a próbki zostają jako drugie spojrzenie. Sprawdzone tylko w teście na jednej maszynie. |
| Ciągłość przez restart instancji | Częściowo: testament przenosi klucz, a restart i tak jest zdarzeniem do oceny (`WARN`). Strażnik umiera ostatni i zostawia dziedzicowi klucz razem z raportem z ostatniej rundy, a dziedzic rodzi się w obrazie startowym i od razu czyta zapisy jądra. Sprawdzone w maszynie wirtualnej (Ubuntu 24.04), nie na prawdziwej instancji. |
| Świadek bez przerw w obserwacji | Częściowo. Strażnik mierzy własny zegar i podaje najdłuższą przerwę pod podpisem zapadki, a nadzorca odejmuje czas pracy strażnika od czasu rundy. Wstrzymanie krótsze niż `hold_max` jest nadal ciche. |
| Mniejszy root | Odrzucone bez próby. Okrojenie uprawnień PID 1 (`CapabilityBoundingSet`) zabiera je też samemu systemd, a ten potrzebuje ich przy starcie, choćby do montowania. Zapadki jądra (`modules_disabled`, `kexec_load_disabled`) blokują to, co czyny już pokazują, więc niczego nie wykrywają. |
| Wzajemne pilnowanie strażników | Jest, bez osobnego mechanizmu: strażnik jest procesem jak każdy inny, a nadzorca porównuje listę procesów od jednego strażnika z tym, co wie o linii. |
| Odcięcie roota od pamięci strażników | Częściowo: lockdown i Yama włączane przy wdrożeniu, a strażnik przypina swoją pamięć, więc klucz nie trafi do pliku wymiany. Klucz nadal leży w pamięci zwykłego procesu, nie w jądrze. |
| Wymuszanie w jądrze (IMA z podpisami, verity) | Brak. |
| Pomiar z zewnątrz | Poza rdzeniem, do testów i gry. Częściowo: porównanie dysku ze wzorcem w trybie ratunkowym. Snapshotów i obrazu bazowego przez API jeszcze nie używamy. |
| Zaufany początek przez API | Poza rdzeniem. Linia jest wgrywana po SSH na działający system. |
| Odporność na samoistne zmiany | Obejście: automatyczne aktualizacje są wyłączone, a po zmianie zbiera się nowy wzorzec. |

Ostatni wiersz jest wart zapamiętania. W praktyce problem autoimmunologiczny został
rozwiązany przez uczynienie instancji mniej żywą, a nie przez nauczenie strażników, co
jest „swoje”.

Pomiary z pierwszej wersji, na 1 vCPU i 2 GB RAM, gdy wzorzec obejmował 19 tysięcy
plików:

- zebranie wzorca: 36 sekund,
- czterech strażników: około 20% procesora i po 23 MB pamięci,
- pełne przejście wszystkich plików: około 9 minut,
- jawna zmiana pliku wykryta po 2 do 4 minutach, nowy nasłuch po 4 sekundach, zabity
  albo wstrzymany strażnik po 2 do 33 sekundach.

## Pokrewne prace

Tytuły i nazwiska są z pamięci, bez sprawdzania w źródłach.

- **Zapadka w logach:** Bellare i Yee (1997), Schneier i Kelsey (1998). Gotowa
  implementacja to Forward Secure Sealing w journald.
- **Zapadka interaktywna:** Double Ratchet z Signala, który „leczy się” po jednorazowym
  wycieku klucza.
- **Strażnicy pilnujący się nawzajem:** sieci strażników (Chang i Atallah, 2001),
  używane w zabezpieczeniach gier. Znany atak: Wurster i in. (2005).
- **Ciągła wymiana kodu przez serwer:** Collberg i in. (2012). Najbliższy odpowiednik
  fabryki.
- **Sztuczne układy odpornościowe:** Stephanie Forrest, lata 90.
- **Porównanie widoków:** GhostBuster (Microsoft Research).
- **Atestacja oparta na czasie:** SWATT, Pioneer.
- **Atestacja sprzętowa:** Keylime (TPM i IMA).
- **Integralność hosta:** AIDE, Tripwire, Samhain, Wazuh.

Elementy istnieją i są sprawdzone. Złożenia „wzorzec na zewnątrz, strażnicy z fabryki
z interaktywną zapadką, pomiar z hypervisora” jako jednego systemu nie znamy.

## Otwarte pytania

**Czy koszt atakującego rośnie szybciej niż koszt obrońcy?** To jest pytanie
empiryczne i po to jest [gra](../ctf/README.md). Jej wynikiem nie jest „wygrał albo
przegrał”, tylko koszt niezauważonej zmiany: czas, liczba kroków, alarmy po drodze.

**Co jest „swoje”?** Czy da się pogodzić samoistne zmiany systemu ze wzorcem inaczej
niż przez ich wyłączenie? Kandydat: zmiany przechodzą przez nadzorcę, który najpierw
aktualizuje wzorzec z paczek, a dopiero potem pozwala je zainstalować.

**Skąd wziąć zaufany wzorzec?** Wzorzec zebrany z instancji dziedziczy jej stan
z chwili zbierania. Paczki i obraz bazowy dałyby wzorzec, który z instancji nie
pochodzi wcale.

**Ile różnorodności obserwacji da się naprawdę uzyskać?** Dróg do tego samego faktu
jest kilka, nie tysiące. Jeśli koszt spójnego kłamstwa rośnie z liczbą dróg, a nie
strażników, to fabryka powinna produkować nowe drogi, a nie nowych strażników.

**Gdzie kończy się nadzór, a zaczyna martwość?** Każda łatka po grze (wyłączone
aktualizacje, lockdown, szerszy wzorzec) czyni instancję bardziej przewidywalną. Być
może dobrze nadzorowany żywy system to po prostu system martwy z innej strony.
