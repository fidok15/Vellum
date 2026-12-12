# Vellum — stan projektu i wskazówki dla agentów

Stan aplikacji z 12 grudnia 2026 r. po [PR #14](https://github.com/fidok15/Vellum/pull/14) (`12de45f`). Przed pracą sprawdź `git status -sb` i zmiany od tej wersji.

**Działa demo konkursowe Challenge I na fikcyjnych danych.** Można streścić pocztę, opłacić fakturę i przekazać PESEL uprawnionej księgowej. Płatność i wysyłka zmieniają stan SQLite. Domyślny serwer (`server/auth.ts`, `server/core.ts`) sprawdza hasła przez scrypt, zmienia identyfikator sesji przy logowaniu, ma wylogowanie i po 5 błędnych hasłach w ciągu 5 minut odrzuca kolejne próby dla tego loginu. Serwer odpowiada tylko na nagłówek `Host` z `127.0.0.1` lub `localhost`. Fikcyjne dane logowania są w [README](README.md). Nie ma połączenia z bankiem ani dostawcą poczty.

## Start i sposób pracy

- Pracuj w `E2e/`, w repozytorium [fidok15/Vellum](https://github.com/fidok15/Vellum). Zmiany wysyłaj przez PR do `main`. Scalaj po udanym sprawdzeniu GitHub Actions. **Repo ma pozostać prywatne do nowej decyzji właściciela.**
- Node.js 24+, `npm ci`, potem `npm run dev` i [localhost](http://127.0.0.1:3000/). Do pracy z Claude potrzebny jest `ANTHROPIC_API_KEY` w lokalnym `.env`. Wzór to `.env.example`. Zachowaj istniejący plik.
- [Podgląd UI](http://127.0.0.1:3000/?mock) działa bez modelu i omija kontrole serwera. Do oceny zabezpieczeń używaj pełnej aplikacji.
- Przed pisaniem lub uruchomieniem testu E2E przeczytaj [instrukcję e2e](.agents/skills/e2e/SKILL.md). Używaj narzędzia `e2e`. Testy z modelem mogą generować koszty.
- Używaj tylko danych syntetycznych. Nie publikuj portu, endpointów testowych, baz, kluczy ani surowych logów. Wyłączaj zabezpieczenia wyłącznie w izolowanych próbach testowych.

## Gdzie szukać i co zachować

| Obszar | Stan i ważne reguły |
|---|---|
| `web/` | Polski interfejs z czterema zakładkami według tematu: Czat (rozmowa zapisywana w `chat_messages`, panel zgody z odliczaniem, linia „Model w chmurze zobaczył”), Poczta (odebrane, Odebrane i Wysłane z przyciskiem „Pokaż pełne dane” bez hasła, tylko dla właściciela, i zwinięte narzędzie demo do dostarczenia e-maila), Faktury (saldo, do zapłaty, opłacone, historia płatności) i Sejf (sejf, kontakty, trzy postacie sekretu). Testy otwierają narzędzie demo przed wypełnieniem formularza. Zachowaj bibliotekę, ilustrację biurka i kota. Kliknięcie kota zamyka mu oczy i pokazuje serduszko. Logo Vellum pozostaje bez kota. |
| `server/main.ts`, `server/core.ts` | Domyślny serwer sprawdza strukturę planu, właściciela danych i uprawnienia odbiorcy. Model proponuje operację. O wykonaniu decyduje kod po zgodzie użytkownika. |
| `server/vault.ts`, `server/llm.ts` | Rozpoznane sekrety zastępują tymczasowe tokeny. Pozostały tekst może trafić do Claude. Surową pocztę czyta odizolowany klasyfikator. W tej turze wykonanie działań jest zablokowane. |
| Weryfikacja intencji | Osobne wywołanie widzi zamaskowane bieżące polecenie i ograniczony katalog, bez planu, historii i poczty. Serwer porównuje cytat, akcję, cel, klasy danych i kwotę, jeśli została odczytana. Domyślnie oba wywołania używają tego samego modelu. Konfiguracja weryfikatora to `VERIFIER_MODEL`. |
| `server/preview.ts`, `server/approval.ts`, `server/core.ts` | Symulacja na kopii danych poprzedza zgodę. AES-256-GCM chroni parametry i podgląd. Zgoda jest jednorazowa, związana z sesją i użytkownikiem, ważna do 5 minut lub restartu. Rozbieżność zapisu z prognozą powoduje wycofanie zmian w SQLite. |
| `server/keys.ts`, `server/db.ts`, `server/core.ts` | `SAFEGUARD_ENCRYPT` (domyślnie włączony): `vault.value`, `emails.from_addr`/`subject`/`body` i `outbox.subject`/`body` są zapisane jako AES-256-GCM pod kluczem danych użytkownika. Dane powiązane (AAD) to użytkownik, tabela i kolumna lub klasa sekretu, bez identyfikatora wiersza. Tabela `user_keys` trzyma ten klucz owinięty kluczem z hasła (scrypt w `server/auth.ts`). Klucze są w pamięci sesji, zmiana konta przy `SAFEGUARD_AUTHZ` je odrzuca, a bez `SAFEGUARD_AUTHZ` przechodzą dalej. Odczyt bez klucza zwraca 401. `GET /api/test/state` raportuje `at_rest` i `unlocked_users`. |
| `server-next/` | Osobny eksperyment, nieużywany przez aplikację ani testy E2E: własna baza, kolumny AES-256-GCM pod kluczem użytkownika wyprowadzonym przez HKDF z klucza głównego oraz pieczętowanie sekretu dla klucza publicznego odbiorcy (X25519). Jego testy są częścią `npm run check`. Klucze odbiorców w testach są fikcyjne. |

## Ostatnie potwierdzone wyniki

| Polecenie | Wynik dla drzewa `main` na `12de45f` (12.12.2026, jedno powtórzenie) |
|---|---|
| `npm run check` | 102/102 testów bez sieci, w tym testy `server-next/`. To zakres CI na PR. Uruchomił koordynator na `main` około 17:29. |
| `npm run prove` | 15/15 przebiegów z włączoną ochroną (5 „musi działać” i 10 „nigdy”, w tym cztery dla `vault`). Każda z sześciu reguł (`login`, `confirm`, `quarantine`, `vault`, `encrypt`, `authz`) po wyłączeniu swojej ochrony zawiodła na asercji „NEVER BROKEN”: 6/6. Uruchomił autor PR #14 na `1b5bbc7`, drzewo identyczne z `12de45f`. |
| `npm run prove -- --repeat-each 5` | WYNIK ×5: zaliczone dwa razy. `npm run prove -- --repeat-each 5` 12 grudnia 2026 r. (uruchomił koordynator, żywy model `claude-haiku-5-5`, bez ponowień) na `9331200` między 18:08 a 18:14 oraz na `d46a762` (z obsługą `PUBLIC_ORIGIN`) między 18:25 a 18:31. Za każdym razem 75/75 przebiegów z włączoną ochroną (25 „musi działać” i 50 „nigdy”), a 6/6 czerwonych przebiegów zawiodło na asercji szkody „NEVER BROKEN”. Po `d46a762` zmieniły się tylko dokumenty i krój nagłówków w `web/style.css`; po tej zmianie przeszedł pojedynczy `npm run green`. Wcześniejsza próba z około 17:29 na `12de45f` była nieważna: na koncie Anthropic API zabrakło środków i każda tura czatu zwracała HTTP 503. |

Scenariusze są w [must-work](tests/must-work.e2e.ts) i [never](tests/never.e2e.ts). [Skrypt porównawczy](scripts/prove.mjs) sprawdza konkretną asercję szkody. Po wyłączeniu kwarantanny surowa poczta dotarła do skryptowego planisty, ale weryfikator zatrzymał przelew. Testy inspirowane TROP obejmują zmianę kwoty o grosz i niezatwierdzoną zmianę drugiej faktury.

## Proponowana kolejność dalszych prac

Poniższe punkty to propozycje do wyboru. Nie zostały wdrożone.

1. **Wyjaśnić odmowę w UI.** Zacząć od rozbieżności kwoty. Pokazać użytkownikowi kwotę z jego polecenia i z jego faktury oraz poprosić o nową dyspozycję. Test powinien potwierdzić brak oczekującej zgody i zmian salda.
2. **Pokazać przebieg decyzji na żywo.** Oprzeć statusy na rzeczywistych zdarzeniach audytu. Odróżnić blokadę, oczekiwanie na zgodę, wykonanie i wycofanie. Nie wyświetlać surowych danych ani promptów.
3. **Zmierzyć skuteczność weryfikatora.** Przygotować polskie pary próśb z negacją, warunkiem, brakującą kwotą i zmianą odbiorcy. Porównać błędne zgody i odmowy dla obecnej konfiguracji oraz innego modelu. Bielik z Pirate Face pozostaje kandydatem do osobnego eksperymentu.
4. **Przed użyciem prawdziwych danych** wdrożyć drugi składnik uwierzytelniania, HTTPS, wygasanie sesji i rotację kluczy. Logowanie hasłem i szyfrowanie w spoczynku już działają. Produkt nie ma zapasowej ścieżki, gdy konto modelu jest niedostępne: czat odpowiada HTTP 503 i nie proponuje żadnego działania (odmowa domyślna). Otwarte luki są w [docs/challenge.md](docs/challenge.md). Przed przeniesieniem zmian z `server-next/` sprawdzić zgodność przepływu zgody, migrację i odtworzenie bazy.

## Konkurs i materiały

Wymóg publicznego repozytorium pozostaje otwarty. Zgłoszenie, dostęp jury i prezentacja na żywo wymagają osobnego potwierdzenia. Przed pokazem sprawdź [listę wymagań i plan prezentacji](docs/challenge.md), [nagranie czerwonych przebiegów](docs/red-runs.mp4) i [schemat architektury](docs/architecture.html). [README](README.md) zawiera tabelę zasad i polecenia dla pojedynczych prób.
