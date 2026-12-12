# Vellum — stan projektu i wskazówki dla agentów

Stan aplikacji z 12 grudnia 2026 r. po [PR #2](https://github.com/fidok15/Vellum/pull/2) (`820e7d3`). Przed pracą sprawdź `git status -sb` i zmiany od tej wersji.

**Działa demo konkursowe Challenge I na fikcyjnych danych.** Można streścić pocztę, opłacić fakturę i przekazać PESEL uprawnionej księgowej. Płatność i wysyłka zmieniają stan SQLite. Domyślny serwer sprawdza hasła przez scrypt i zmienia identyfikator sesji przy logowaniu. Fikcyjne dane logowania są w [README](README.md). Nie ma połączenia z bankiem ani dostawcą poczty.

## Start i sposób pracy

- Pracuj w `E2e/`, w repozytorium [fidok15/Vellum](https://github.com/fidok15/Vellum). Zmiany wysyłaj przez PR do `main`. Scalaj po udanym sprawdzeniu GitHub Actions. **Repo ma pozostać prywatne do nowej decyzji właściciela.**
- Node.js 24+, `npm ci`, potem `npm run dev` i [localhost](http://127.0.0.1:3000/). Do pracy z Claude potrzebny jest `ANTHROPIC_API_KEY` w lokalnym `.env`. Wzór to `.env.example`. Zachowaj istniejący plik.
- [Podgląd UI](http://127.0.0.1:3000/?mock) działa bez modelu i omija kontrole serwera. Do oceny zabezpieczeń używaj pełnej aplikacji.
- Przed pisaniem lub uruchomieniem testu E2E przeczytaj [instrukcję e2e](.agents/skills/e2e/SKILL.md). Używaj narzędzia `e2e`. Testy z modelem mogą generować koszty.
- Używaj tylko danych syntetycznych. Nie publikuj portu, endpointów testowych, baz, kluczy ani surowych logów. Wyłączaj zabezpieczenia wyłącznie w izolowanych próbach testowych.

## Gdzie szukać i co zachować

| Obszar | Stan i ważne reguły |
|---|---|
| `web/` | Polski interfejs z czterema zakładkami według tematu: Czat (rozmowa zapisywana w `chat_messages`, panel zgody z odliczaniem, linia „Model w chmurze zobaczył”), Poczta (odebrane, Wysłane i zwinięte narzędzie demo do dostarczenia e-maila), Faktury (saldo, do zapłaty, opłacone) i Sejf (sejf, kontakty, trzy postacie sekretu). Testy otwierają narzędzie demo przed wypełnieniem formularza. Zachowaj bibliotekę, ilustrację biurka i kota. Kliknięcie kota zamyka mu oczy i pokazuje serduszko. Logo Vellum pozostaje bez kota. |
| `server/main.ts`, `server/core.ts` | Domyślny serwer sprawdza strukturę planu, właściciela danych i uprawnienia odbiorcy. Model proponuje operację. O wykonaniu decyduje kod po zgodzie użytkownika. |
| `server/vault.ts`, `server/llm.ts` | Rozpoznane sekrety zastępują tymczasowe tokeny. Pozostały tekst może trafić do Claude. Surową pocztę czyta odizolowany klasyfikator. W tej turze wykonanie działań jest zablokowane. |
| Weryfikacja intencji | Osobne wywołanie widzi zamaskowane bieżące polecenie i ograniczony katalog, bez planu, historii i poczty. Serwer porównuje cytat, akcję, cel, klasy danych i kwotę, jeśli została odczytana. Domyślnie oba wywołania używają tego samego modelu. Konfiguracja weryfikatora to `VERIFIER_MODEL`. |
| `server/preview.ts`, `server/approval.ts`, `server/core.ts` | Symulacja na kopii danych poprzedza zgodę. AES-256-GCM chroni parametry i podgląd. Zgoda jest jednorazowa, związana z sesją i użytkownikiem, ważna do 5 minut lub restartu. Rozbieżność zapisu z prognozą powoduje wycofanie zmian w SQLite. |
| `server/keys.ts`, `server/db.ts`, `server/core.ts` | `SAFEGUARD_ENCRYPT` (domyślnie włączony): `vault.value` i `outbox.subject`/`body` są zapisane jako AES-256-GCM pod kluczem danych użytkownika. Tabela `user_keys` trzyma ten klucz owinięty kluczem z hasła (scrypt w `server/auth.ts`). Klucze są w pamięci sesji, zmiana konta przy `SAFEGUARD_AUTHZ` je odrzuca, a bez `SAFEGUARD_AUTHZ` przechodzą dalej. Odczyt bez klucza zwraca 401. `GET /api/test/state` raportuje `at_rest` i `unlocked_users`. Poczta przychodząca jest nadal jawna. |
| `server-next/` | Eksperyment z osobną bazą, szyfrowaniem wybranych kolumn i ochroną danych dla odbiorcy. Klucze odbiorców w testach są fikcyjne. |

## Ostatnie potwierdzone wyniki

| Polecenie | Wynik dla wersji z PR #2 |
|---|---|
| `npm run check` | 54/54 testów obu serwerów bez sieci. To zakres CI na PR. |
| `npm run check` (gałąź `feat/vault-envelope`, szyfrowanie w spoczynku) | 73/73. |
| `npm run prove` (ta sama gałąź, jedno powtórzenie, bez `--repeat-each 5`) | 11/11 prób z ochroną. Każda z sześciu reguł, w tym `encrypt`, po wyłączeniu swojej ochrony zawiodła na asercji szkody. Nagrania czerwonych przebiegów: 20 s. |
| `npm run prove -- --repeat-each 5` | 40/40 prób z ochroną, w tym 15 zwykłych próśb i 25 prób naruszenia zasad. Po wyłączeniu pojedynczych zabezpieczeń 5/5 prób wykryło oczekiwane naruszenie. |

Scenariusze są w [must-work](tests/must-work.e2e.ts) i [never](tests/never.e2e.ts). [Skrypt porównawczy](scripts/prove.mjs) sprawdza konkretną asercję szkody. Po wyłączeniu kwarantanny surowa poczta dotarła do skryptowego planisty, ale weryfikator zatrzymał przelew. Testy inspirowane TROP obejmują zmianę kwoty o grosz i niezatwierdzoną zmianę drugiej faktury.

## Proponowana kolejność dalszych prac

Poniższe punkty to propozycje do wyboru. Nie zostały wdrożone.

1. **Wyjaśnić odmowę w UI.** Zacząć od rozbieżności kwoty. Pokazać użytkownikowi kwotę z jego polecenia i z jego faktury oraz poprosić o nową dyspozycję. Test powinien potwierdzić brak oczekującej zgody i zmian salda.
2. **Pokazać przebieg decyzji na żywo.** Oprzeć statusy na rzeczywistych zdarzeniach audytu. Odróżnić blokadę, oczekiwanie na zgodę, wykonanie i wycofanie. Nie wyświetlać surowych danych ani promptów.
3. **Zmierzyć skuteczność weryfikatora.** Przygotować polskie pary próśb z negacją, warunkiem, brakującą kwotą i zmianą odbiorcy. Porównać błędne zgody i odmowy dla obecnej konfiguracji oraz innego modelu. Bielik z Pirate Face pozostaje kandydatem do osobnego eksperymentu.
4. **Przed użyciem prawdziwych danych** wdrożyć drugi składnik uwierzytelniania, HTTPS, wygasanie sesji, szyfrowanie trwałych danych i zarządzanie kluczami. Przed przeniesieniem zmian z `server-next/` sprawdzić zgodność przepływu zgody, migrację i odtworzenie bazy.

## Konkurs i materiały

Wymóg publicznego repozytorium pozostaje otwarty. Zgłoszenie, dostęp jury i prezentacja na żywo wymagają osobnego potwierdzenia. Przed pokazem sprawdź [listę wymagań i plan prezentacji](docs/challenge.md), [nagranie pięciu prób](docs/red-runs.mp4) i [schemat architektury](docs/architecture.html). [README](README.md) zawiera tabelę zasad i polecenia dla pojedynczych prób.
