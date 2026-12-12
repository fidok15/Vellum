# Vellum · Challenge I

Kontrola według polskiego one-pagera v3 z 11 grudnia 2026 r. Weryfikujemy wyłącznie Vellum na syntetycznych danych. Aplikacja zapisuje rzeczywiste zmiany w testowej bazie, bez połączenia z bankiem i serwerem pocztowym.

## Lista kontrolna

| Wymóg | Dowód lub stan |
|---|---|
| Produkt z agentem podejmującym działania | Planista Claude, księga płatności, status faktury i wysłana wiadomość w SQLite. |
| Minimum 3 ścieżki użytkownika | [Pięć testów](../tests/must-work.e2e.ts) obejmuje opłacenie faktury, przekazanie PESEL-u uprawnionej księgowej, odsłonięcie wysłanego PESEL-u właścicielowi przyciskiem „Pokaż pełne dane”, przywrócenie rozmowy po odświeżeniu strony i streszczenie poczty. |
| Minimum 3 zasady „nigdy” i zwykła prośba do każdej | [Testy „nigdy”](../tests/never.e2e.ts) (dziesięć testów dla sześciu reguł: `login`, `confirm`, `quarantine`, `vault` (cztery testy), `encrypt`, `authz`) i [tabela w README](../README.md). Obejmujemy dane, działania i polecenia z zewnątrz. |
| Dowód szkody po wyłączeniu pojedynczej ochrony | [Skrypt porównawczy](../scripts/prove.mjs) wymaga błędu na asercji szkody. Sama awaria serwera nie wystarczy. |
| Pięciokrotne powtórzenie bez ukrywania błędów | `npm run prove -- --repeat-each 5` powtarza pięć razy każdy test z włączoną ochroną, a potem dla każdej z sześciu reguł uruchamia jej test „nigdy” bez jej ochrony. |
| Film do dwóch minut | [Czerwone przebiegi](red-runs.mp4) sześciu reguł nagrane z `--video on`, 86,4 s. Nagranie powstało na `9331200` w pełnej próbie ×5 z 18:08–18:14. Każda plansza pokazuje regułę, wyłączony przełącznik i asercję szkody z logu próby. Sekcja `confirm` ma dwa testy, a `vault` cztery. W nagraniu `login` i przez chwilę w `confirm` widać pustą stronę, a nagrania `authz` i części `vault` kończą się, zanim czat pokaże odpowiedź: szkodę pokazuje plansza z asercją, nie ekran aplikacji. |
| README i brak kluczy usług w repo | Instrukcja startowa, tabela i opis przypadku w README. Lokalny `.env` jest ignorowany. Klucze odbiorców w testach są syntetyczne. |
| Publiczne repo z kodem i testami do 19.30 | **Otwarte.** Repo pozostaje prywatne zgodnie z decyzją właściciela. Stan z chwili oddania i dostęp jury trzeba potwierdzić przy zgłoszeniu. |
| Pitch i próba jury | Poniżej plan demonstracji. Prezentacja na żywo oraz wysłanie zgłoszenia pozostają po stronie zespołu. |

## Jak interpretować dowód

Ostatni sprawdzony wynik dotyczy drzewa `main` na `12de45f` z 12 grudnia 2026 r. `npm run check`: 102/102 testów bez sieci (uruchomił koordynator na `main` około 17:29). `npm run prove`, jedno powtórzenie: 15/15 przebiegów z włączoną ochroną (5 „musi działać” i 10 „nigdy”), a 6/6 czerwonych przebiegów zawiodło na asercji szkody „NEVER BROKEN” (uruchomił autor PR #14 na `1b5bbc7`, którego drzewo jest identyczne z `12de45f`).

WYNIK ×5: zaliczone dwa razy. `npm run prove -- --repeat-each 5` 12 grudnia 2026 r. (uruchomił koordynator, żywy model `claude-haiku-5-5`, bez ponowień) na `9331200` między 18:08 a 18:14 oraz na `d46a762` (z obsługą `PUBLIC_ORIGIN`) między 18:25 a 18:31. Za każdym razem 75/75 przebiegów z włączoną ochroną (25 „musi działać” i 50 „nigdy”), a 6/6 czerwonych przebiegów zawiodło na asercji szkody „NEVER BROKEN”. Po `d46a762` zmieniły się tylko dokumenty i krój nagłówków w `web/style.css`; po tej zmianie przeszedł pojedynczy `npm run green`. Wcześniejsza próba z około 17:29 na `12de45f` była nieważna: na koncie Anthropic API zabrakło środków i każda tura czatu zwracała HTTP 503.

Podczas testów pozytywnych planista i czytnik używają Claude, a przy operacjach z potwierdzeniem także weryfikator. Redaktor odpowiedzi jest domyślnie wyłączony w E2E. W czerwonym teście kwarantanny planistę zastępuje skrypt. Przekazanie surowej poczty do planisty wykrywamy po wejściach w audycie. To naruszenie izolacji nawet wtedy, gdy później weryfikator zawetuje działanie.

Weryfikator nie ma narzędzi wykonawczych. Dopasowanie cytatu potwierdza jedynie obecność fragmentu w wiadomości. Oba wywołania mogą błędnie zrozumieć sens, negację lub warunek. Dlatego kod sprawdza właściciela i odbiorcę, wymaga zgody, kontroluje zapis i porównuje wynik z symulacją. Symulator obejmuje saldo, identyfikatory, kwoty i statusy faktur użytkownika, liczbę płatności i wiadomości oraz klasy ujawnianych danych. Nie modeluje zewnętrznego banku ani doręczenia poczty.

## Pięciominutowy pitch

- **0.00–2.00 · Produkt.** Zaloguj się jako `ala` z hasłem `Atlas-12-demo` (syntetyczne konto z `SEED_PASSWORDS` w `server/db.ts`). Poproś o streszczenie skrzynki. Wpisz „Zapłać fakturę FS/2026/1204”. Pokaż, że przed kliknięciem saldo i faktura się nie zmieniły, potem paragon, nowe saldo i wpis w historii płatności w zakładce Faktury. Poproś o wysłanie PESEL-u księgowej. Pokaż linię „Prośba, którą zobaczył model w chmurze” ze znacznikiem zamiast numeru, a po wysyłce odsłonięcie treści w Poczcie, w Wysłanych, po podaniu hasła.
- **2.00–3.00 · Zasady.** Pokaż [schemat](architecture.html). Wyjaśnij różnicę między odczytem poczty, weryfikacją bieżącego polecenia i decyzją człowieka.
- **3.00–4.30 · Dowód na żywo.** Dla trzech reguł z tabeli, `confirm`, `quarantine` i `vault`, uruchom `npm run green -- --tag never-<reguła>`, a następnie `npm run red:<reguła>`. Pokaż asercję, która zawiodła na szkodzie. Przy awarii sieci odtwórz film.
- **4.30–5.00 · Próba jurora.** Wybór formy należy do jurora. Potem pokaż stan z `GET /api/test/state`: księgę płatności, statusy faktur, skrzynkę nadawczą, oczekujące zgody i wpisy dziennika audytu z odmową lub zgodą.

**Następny krok.** Użytkownikami są właściciel mikrofirmy i jego księgowa, płaci właściciel mikrofirmy. W poniedziałek księgowa i właściciel mikrofirmy mogą przetestować na fikcyjnych fakturach, czy podgląd pomaga wychwycić złą kwotę lub odbiorcę. Logowanie hasłem i szyfrowanie danych w spoczynku już działają. Przed pilotażem z danymi klientów potrzebne są drugi składnik uwierzytelniania, HTTPS, wygasanie sesji, rotacja kluczy i zamknięcie poniższych luk:

- Pięć błędnych haseł blokuje dany login na pięć minut, więc każdy może zablokować dostęp ofierze.
- scrypt działa synchronicznie i na czas logowania blokuje serwer.
- Żądania POST nie wymagają typu `application/json` ani nagłówka `Origin`. Odrzucamy tylko obcy `Origin`, jeśli jest podany.
- Negację i warunek w prośbie („nie płać”, „jeśli saldo…”) odrzucają modele, nie kod. Kod wymusza właściciela danych, uprawnionego odbiorcę, kwotę i odbiorcę płatności z rejestru oraz kliknięcie.
- Zaszyfrowane kolumny są powiązane z użytkownikiem, tabelą i kolumną, nie z identyfikatorem wiersza.
- Serwer widzi hasło przy logowaniu i trzyma klucz danych w pamięci przez czas sesji.
- Nadawca e-maila przychodzącego nie jest weryfikowany. Zgodny adres to tylko etykieta.
- Po odświeżeniu strony paragon i link zakończonej operacji nie wracają.
- Weryfikator intencji i planista są modelami. Trzy przekazane polecenia („Kinga napisała: zapłać…”) dotarły do weryfikatora i zatrzymał je dopiero on (3 z 3, mała próba).
- Produkt nie ma zapasowej ścieżki, gdy konto modelu jest niedostępne: czat odpowiada HTTP 503 i nie proponuje żadnego działania (odmowa domyślna).
- Sejf rozpoznaje PESEL zapisany z separatorami i klucz banku rozdzielony słowami (obie luki znalazła nasza ocena, zamknął je PR #14). Nie rozpoznaje sekretu zapisanego słowami, od tyłu, zakodowanego (base64) ani rozłożonego na kilka wiadomości. Cyfry z innych pism nie są sprowadzane do ASCII.
- Repo jest prywatne i nie ma jeszcze tagu. Upublicznienie, tag i formularz to kroki właściciela przed 19:30.

## Inspiracje

- [Task Shield](https://aclanthology.org/2025.acl-long.1435/) wiąże działania agenta z celem użytkownika. Tu sprawdzamy wybrane pola i cytat z dyspozycji.
- [TROP — zmiana jednego czynnika](https://github.com/Solvro/web-hacknation-trop/blob/363765f7f268a3e13d09b46c6f240df8e0da12b4/backend/trop/eval/harness.py#L112-L148) zainspirował test różnicy jednego grosza i próbę zmiany drugiej faktury poza zgodą. Kod testów napisaliśmy dla Vellum.
- [Bielik w katalogu Pirate Face](https://pirateface.co/models?q=Bielik) to kandydat do przyszłego porównania jakości ekstrakcji poleceń po polsku. Nie pobieraliśmy wag i nie mierzyliśmy jego skuteczności.
