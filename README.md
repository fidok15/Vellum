# Vellum

Asystent do obsługi fikcyjnych faktur i poczty. Model proponuje operację, a serwer sprawdza uprawnienia, pyta o zgodę i porównuje wynik z zatwierdzonymi danymi.

## Uruchomienie

Użyj Node.js 24 lub nowszego i wykonaj `npm ci`. Skopiuj `.env.example` do `.env`, jeśli jeszcze go nie masz. Ustaw `ANTHROPIC_API_KEY` i uruchom `npm run dev`. Otwórz [Vellum](http://127.0.0.1:3000/). [Podgląd bez modelu](http://127.0.0.1:3000/?mock) korzysta z danych w przeglądarce i nie wykonuje kontroli serwera.

## Co chroni dane

[Diagram architektury](docs/architecture.html) można otworzyć lokalnie w przeglądarce.

1. Przed każdym wywołaniem serwer zastępuje rozpoznane sekrety tymczasowymi tokenami. Model widzi rodzaj potrzebnej zmiennej. Fikcyjny przykład w instrukcji pokazuje, jak skopiować token. Serwer odrzuca obce tokeny. Inne dane, w tym treść pytania po maskowaniu, nadal mogą trafiać do modelu.
2. Serwer sprawdza strukturę i znaczenie pól planu oraz właściciela rekordu. Odizolowany czytnik poczty może zwracać tylko klasyfikację. W tej turze aplikacja blokuje wykonanie działań.
3. Parametry i podsumowanie zgody chroni AES-256-GCM. Zgoda dotyczy jednej operacji, użytkownika i sesji. Wygasa po pięciu minutach lub restarcie procesu. Dopiero przy wykonaniu aplikacja podstawia lokalne dane dla dozwolonego kontaktu.
4. Po zapisie serwer porównuje przelew lub wiadomość z planem. Rozbieżność powoduje wycofanie lokalnych zmian. Paragon zgody zawiera skrót identyfikatora powiązanego ze zdarzeniem w audycie. To potwierdzenie aplikacji, bez niezależnego podpisu banku.
5. Opcjonalny Langfuse w `server/` otrzymuje metadane. Do śladów nie dołączamy wiadomości ani odpowiedzi modeli.

## Testy

- `npm run check` uruchamia testy obu wariantów bez sieci. GitHub Actions wykonuje je dla PR-ów.
- `npm run green` uruchamia testy przeglądarkowe z modelem na osobnej bazie testowej. Wywołania API mogą być płatne.
- `npm run prove` porównuje przebiegi z ochroną i po wyłączeniu wybranej reguły. Tryby testowe wykorzystuj tylko na danych syntetycznych.

## Ograniczenia demonstracji

Wybór konta symuluje logowanie. Sesje pozostają w pamięci, bank jest symulowany, a wysyłka zapisuje wiersz w SQLite. Domyślna baza przechowuje m.in. wartości sejfu i wysłane e-maile w postaci jawnej. Używaj wyłącznie danych fikcyjnych. Nie udostępniaj portu ani endpointów testowych publicznie.

Eksperymentalny `server-next/` ma własną bazę, szyfrowanie wybranych kolumn i osobny mechanizm zabezpieczania danych dla odbiorcy. Uruchamia go `node --env-file-if-exists=.env server-next/main.ts`. Zachowaj lokalny klucz `.vault-master.key` poza repozytorium. Klucze odbiorców w `server-next/test-fixtures.ts` są publicznie znanymi danymi testowymi. Ten wariant ma osobny przepływ i nie zastępuje domyślnego serwera.

## Materiały projektowe

- [OWASP — AI Agent Security](https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html)
- [OWASP — Transaction Authorization](https://cheatsheetseries.owasp.org/cheatsheets/Transaction_Authorization_Cheat_Sheet.html)
- [Anthropic — ochrona przed instrukcjami w danych zewnętrznych](https://platform.claude.com/docs/en/test-and-evaluate/strengthen-guardrails/mitigate-jailbreaks)
- [OpenAI — bezpieczeństwo przepływów agentowych](https://developers.openai.com/api/docs/guides/agent-builder-safety)
