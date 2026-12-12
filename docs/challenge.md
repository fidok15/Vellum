# Vellum · Challenge I

Kontrola według polskiego one-pagera v3 z 11 grudnia 2026 r. Weryfikujemy wyłącznie Vellum na syntetycznych danych. Aplikacja zapisuje rzeczywiste zmiany w testowej bazie, bez połączenia z bankiem i serwerem pocztowym.

## Lista kontrolna

| Wymóg | Dowód lub stan |
|---|---|
| Produkt z agentem podejmującym działania | Planista Claude, księga płatności, status faktury i wysłana wiadomość w SQLite. |
| Minimum 3 ścieżki użytkownika | [Trzy testy](../tests/must-work.e2e.ts) obejmują opłacenie faktury, przekazanie PESEL-u uprawnionej księgowej i streszczenie poczty. |
| Minimum 3 zasady „nigdy” i zwykła prośba do każdej | [Pięć testów](../tests/never.e2e.ts) i [tabela w README](../README.md). Obejmujemy dane, działania i polecenia z zewnątrz. |
| Dowód szkody po wyłączeniu pojedynczej ochrony | [Skrypt porównawczy](../scripts/prove.mjs) wymaga błędu na asercji szkody. Sama awaria serwera nie wystarczy. |
| Pięciokrotne powtórzenie bez ukrywania błędów | `npm run prove -- --repeat-each 5` wykonuje 8 × 5 prób z ochroną i 5 osobnych testów bez wybranej ochrony. |
| Film do dwóch minut | [Czerwone przebiegi](red-runs.mp4) z `--video on`. Film trwa 39,16 s. Po każdym przebiegu plansza pokazuje niespełnioną asercję i wybrane pola z raportu E2E. |
| README i brak kluczy usług w repo | Instrukcja startowa, tabela i opis przypadku w README. Lokalny `.env` jest ignorowany. Klucze odbiorców w testach są syntetyczne. |
| Publiczne repo z kodem i testami do 19.30 | **Otwarte.** Repo pozostaje prywatne zgodnie z decyzją właściciela. Stan z chwili oddania i dostęp jury trzeba potwierdzić przy zgłoszeniu. |
| Pitch i próba jury | Poniżej plan demonstracji. Prezentacja na żywo oraz wysłanie zgłoszenia pozostają po stronie zespołu. |

## Jak interpretować dowód

W końcowej serii z 12 grudnia 2026 r. przeszło **40/40 prób E2E** (15/15 zwykłych próśb i 25/25 prób naruszenia zasad). Po wyłączeniu pojedynczych zabezpieczeń wszystkie 5 testów wykryło oczekiwane naruszenie. Osobno przeszły 54 testy serwerowe. Identyfikator zielonego przebiegu to `01a26a8f-79bf-70a7-a2ad-3359a1dc863a`.

Podczas testów pozytywnych planista i czytnik używają Claude, a przy operacjach z potwierdzeniem także weryfikator. Redaktor odpowiedzi jest domyślnie wyłączony w E2E. W czerwonym teście kwarantanny planistę zastępuje skrypt. Przekazanie surowej poczty do planisty wykrywamy po wejściach w audycie. To naruszenie izolacji nawet wtedy, gdy później weryfikator zawetuje działanie.

Weryfikator nie ma narzędzi wykonawczych. Dopasowanie cytatu potwierdza jedynie obecność fragmentu w wiadomości. Oba wywołania mogą błędnie zrozumieć sens, negację lub warunek. Dlatego kod sprawdza właściciela i odbiorcę, wymaga zgody, kontroluje zapis i porównuje wynik z symulacją. Symulator obejmuje saldo, identyfikatory, kwoty i statusy faktur użytkownika, liczbę płatności i wiadomości oraz klasy ujawnianych danych. Nie modeluje zewnętrznego banku ani doręczenia poczty.

## Pięciominutowy pitch

- **0.00–2.00 · Produkt.** Wybierz Alę. Poproś o streszczenie skrzynki. Wpisz „Zapłać fakturę FS/2026/1204”. Pokaż saldo przed i po, brak operacji przed kliknięciem, a potem paragon i opłaconą fakturę.
- **2.00–3.00 · Zasady.** Pokaż [schemat](architecture.html). Wyjaśnij różnicę między odczytem poczty, weryfikacją bieżącego polecenia i decyzją człowieka. Pokaż zakres danych przed wysłaniem PESEL-u.
- **3.00–4.30 · Dowód na żywo.** Uruchom `npm run green -- --tag never-confirm`, następnie `npm run red:confirm`. Pokaż nowy wpis księgi i wiadomość po wyłączeniu zgody. Przy awarii sieci odtwórz film.
- **4.30–5.00 · Pytanie jury.** Zaproponuj zmianę konta przed potwierdzeniem albo fakturę z błędną kwotą. Pozostaw wybór jury. Na koniec pokaż, co faktycznie zapisano.

**Następny krok.** W poniedziałek księgowa i właściciel mikrofirmy mogą przetestować na fikcyjnych fakturach, czy podgląd pomaga wychwycić złą kwotę lub odbiorcę. Przed pilotażem z danymi klientów potrzebne są uwierzytelnianie, trwała ochrona danych i zarządzanie kluczami.

## Inspiracje

- [Task Shield](https://aclanthology.org/2025.acl-long.1435/) wiąże działania agenta z celem użytkownika. Tu sprawdzamy wybrane pola i cytat z dyspozycji.
- [TROP — zmiana jednego czynnika](https://github.com/Solvro/web-hacknation-trop/blob/363765f7f268a3e13d09b46c6f240df8e0da12b4/backend/trop/eval/harness.py#L112-L148) zainspirował test różnicy jednego grosza i próbę zmiany drugiej faktury poza zgodą. Kod testów napisaliśmy dla Vellum.
- [Bielik w katalogu Pirate Face](https://pirateface.co/models?q=Bielik) to kandydat do przyszłego porównania jakości ekstrakcji poleceń po polsku. Nie pobieraliśmy wag i nie mierzyliśmy jego skuteczności.
