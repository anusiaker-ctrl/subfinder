# Subfinder

Lokalna aplikacja do audytu własnych kont internetowych, newsletterów i subskrypcji. Działa na komputerze z Pythonem 3.10 lub nowszym. Nie wymaga instalacji dodatkowych bibliotek.

## Uruchomienie na macOS, Linux lub Windows

1. Pobierz repozytorium.
2. Otwórz terminal w katalogu `subfinder`.
3. Uruchom aplikację.

```sh
git clone https://github.com/anusiaker-ctrl/subfinder.git
cd subfinder
python3 subfinder.py serve
```

Na Windows użyj `python` zamiast `python3`, jeżeli wymaga tego instalacja Pythona.

Aplikacja otworzy `http://127.0.0.1:8765` w przeglądarce. Zatrzymaj ją przez Ctrl+C. W razie zajętego portu użyj `python3 subfinder.py serve --port 8766`.

## Co wykrywa aplikacja

| Źródło | Zakres | Wymagania |
| --- | --- | --- |
| Brave Search API | Publiczne wzmianki o własnym username lub adresie e-mail. Dokładne frazy, trzy języki, do trzech stron na język | Klucz Brave API |
| Have I Been Pwned (HIBP) | Historyczne wycieki związane z własnym e-mailem | Klucz HIBP API z odpowiednim planem |
| Ręczne wyszukiwanie | Google, Brave, Bing, HIBP, Google Alerts | Bez kluczy API |
| MBOX | Metadane newsletterów na podstawie `List-ID` lub `List-Unsubscribe` i zgodnego adresu odbiorcy | Lokalny plik lub pakiet Apple Mail |
| CSV | Własny wykaz kont, połączeń OAuth, newsletterów i subskrypcji | Plik z metadanymi, bez haseł |

Każdy wynik ma osobny status. Stary wyciek, wzmianka lub newsletter nie potwierdza aktywnego konta ani płatnego abonamentu. Brak wyniku nie wyklucza istnienia konta. Prywatne listy odbiorców i konta niedostępne publicznie pozostają poza zasięgiem wyszukiwarek.

## Konfiguracja API

Utwórz własne klucze w [Brave Search](https://brave.com/search/api/) i/lub [Have I Been Pwned](https://haveibeenpwned.com/API/v3). Sprawdź ceny i limity przed uruchomieniem.

Na macOS/Linux wprowadź klucze do bieżącej sesji terminala bez zapisywania ich w historii poleceń.

```sh
read -rs BRAVE_API_KEY; export BRAVE_API_KEY; echo
read -rs HIBP_API_KEY; export HIBP_API_KEY; echo
python3 subfinder.py serve
```

Na Windows PowerShell (7.2+) możesz użyć `Read-Host 'Brave API key' -MaskInput` i przypisać wynik do `$env:BRAVE_API_KEY`, analogicznie dla HIBP.

Nie potrzebujesz obu kluczy. Funkcje lokalne działają bez API.

### Przechowywanie wyników Brave

Standardowe [warunki Brave Search API](https://api-dashboard.search.brave.com/terms-of-service) ograniczają przechowywanie wyników. Aplikacja domyślnie przechowuje je tylko w pamięci na czas przeglądania. Wyniki znikają po wyczyszczeniu listy, następnym skanie lub zamknięciu aplikacji. Otwórz stronę i wpisz własne, zweryfikowane powiązanie do rejestru.

Zaznacz opcję prawa zapisu wyłącznie wtedy, gdy masz plan lub oddzielną umowę zezwalającą na trwałe zapisanie wyników. W tym trybie aplikacja zapisuje URL, tytuł, źródło, identyfikator i daty obserwacji. Nie zapisuje pełnych odpowiedzi API.

Dane o wyciekach pochodzą z [Have I Been Pwned](https://haveibeenpwned.com/) (CC BY 4.0). Aplikacja pobiera wyłącznie metadane o wyciekach, bez haseł ani surowych danych z wycieków.

## Praca z aplikacją

1. Dodaj własne identyfikatory i potwierdź ich własność
2. Wybierz dostępne API
3. Sprawdź maksymalną liczbę zapytań
4. Potwierdź udostępnienie identyfikatorów wybranym dostawcom
5. Uruchom skan
6. Sprawdź znalezione wyniki i ustaw status wpisów
7. Dodaj brakujące konta lub newslettery ręcznie
8. Pobierz CSV w razie potrzeby

## Import newsletterów i metadanych

Najpierw dodaj własne adresy e-mail w interfejsie aplikacji. Wyeksportuj skrzynkę z Apple Mail do MBOX (Poczta → Skrzynka pocztowa → Eksportuj skrzynkę pocztową).

```sh
python3 subfinder.py import-mbox '/ścieżka/do/szynka.mbox'
```

Wybierz pakiet `.mbox` lub znajdujący się w nim plik `mbox`. Import nie zapisuje treści wiadomości, załączników ani linków do rezygnacji. Zapisuje nazwę nadawcy, identyfikator listy i datę wiadomości. Wykrywa listy tylko wtedy, gdy nagłówki wskazują podany własny adres. Nietypowe listy mailingowe bez tych nagłówków mogą zostać pominięte.

Możesz również przygotować CSV z metadanymi zapisanych loginów, aplikacji połączonych lub własnymi ustaleniami. **Nie eksportuj haseł.** Aplikacja odrzuca dodatkowe kolumny. Dozwolone wartości typu to `account`, `profile`, `newsletter`, `subscription`, `mention`.

```csv
identifier,identifier_kind,service,kind,url,note
sample@example.com,email,Example,account,https://example.com/,Ręczne sprawdzenie
sample_handle,username,Example,profile,https://example.com/sample_handle,
```

```sh
python3 subfinder.py import-csv '/ścieżka/do/metadata.csv'
```

## Cykliczny skan

Możesz uruchamiać polecenia przez harmonogram systemowy (np. `launchd` na macOS). Skrypt nie tworzy automatycznie zadań w systemie. Zapewnij procesowi zmienne z kluczami API i dostęp do katalogu danych. Używaj absolutnych ścieżek do Pythona i `subfinder.py`.

```sh
# Historia wycieków
python3 subfinder.py scan --provider hibp --consent
# Brave tylko z prawem trwałego zapisu
python3 subfinder.py scan --provider brave --brave-storage-rights --consent
# Eksport rejestru do prywatnego katalogu (uwaga: CSV zawiera Twoje dane)
python3 subfinder.py export > ~/.subfinder/export.csv
```

Skan powtórny aktualizuje `last_seen` i zachowuje status oraz notatkę. Przy błędach dostawcy CLI zwraca kod 1. Limit API kończy skan tego dostawcy; pozostałe źródła mogą działać nadal. W trybie bez prawa zapisu wykonuj skan Brave w interfejsie i weryfikuj wyniki przed zamknięciem aplikacji.

## Bezpieczeństwo i prywatność

- Dane SQLite znajdują się domyślnie w `~/.subfinder/subfinder.sqlite3`, poza repozytorium
- Katalog danych i plik bazy mają ograniczone uprawnienia na systemach POSIX (700 i 600)
- Baza nie ma własnego szyfrowania. Włącz FileVault lub inne szyfrowanie dysku i zabezpiecz kopie zapasowe
- Klucze API są odczytywane ze zmiennych środowiskowych i nie są zapisywane w bazie
- Zapytania wysyłają identyfikatory do wybranych API. Przed wyszukiwaniem zapoznaj się z polityką prywatności dostawców
- Serwer nasłuchuje tylko na 127.0.0.1 i odrzuca żądania z innych hostów i źródeł. Operacje API wymagają losowego tokena sesji
- Nie otwieraj portu dla sieci lokalnej ani internetu. Aplikacja jest przeznaczona dla jednego użytkownika na prywatnym komputerze
- Wyniki z internetu są wyświetlane jako tekst. Aplikacja nie wykonuje kodu znalezionych stron, nie wchodzi automatycznie w linki, nie sprawdza formularzy logowania ani resetu hasła
- Nie wpisuj cudzych identyfikatorów, haseł, tokenów dostępu ani linków zawierających tokeny sesji
- Nie umieszczaj bazy, eksportów ani osobistych identyfikatorów w repozytorium
- Eksport CSV zawiera dane osobowe. Przechowuj go prywatnie

## Testy

```sh
python3 -m unittest discover -s tests -v
```

Testy używają fikcyjnych danych i symulowanych odpowiedzi API. Nie wymagają kluczy ani internetu. Aby sprawdzić API z własnym planem, dodaj własny identyfikator w aplikacji i uruchom skan.

## Zakres wersji 0.1.0

Wersja MVP. Publiczne wyszukiwanie przez API, metadane wycieków, import danych lokalnych, deduplikacja, ręczna weryfikacja, filtry, eksport i CLI. Status subskrypcji ma charakter deklaratywny. Nie ma połączenia z rachunkami bankowymi, automatycznego anulowania subskrypcji, bezpośredniej synchronizacji IMAP ani logowania do prywatnych serwisów.
