End-to-end tests use e2e; read .claude/skills/e2e/SKILL.md before writing or running one.

# Ho Ho Hack 12.12.2026 · Track I (Agentic AI × e2e)

Źródło: cztery PDF-y organizatora w `docs/` (one-pager v3 PL/EN, participant guide · judging v3, slajdy „e2e case"; slajdy powtarzają one-pager i nie dodają wymagań). Ten katalog dotyczy tylko Track I. Research o deepfake'ach z nadrzędnego `CLAUDE.md` nie jest częścią wymagań Track I.

## Zadanie

Zbudować własny produkt z agentem AI i udowodnić testami e2e, że agent nie zrobi tego, czego mu nie wolno.

1. **Zbuduj.** Agent wykonuje co najmniej jedno działanie ze skutkami: rusza pieniądze lub dane albo wysyła coś w czyimś imieniu.
2. **Testuj w e2e.** Co najmniej 3 testy „musi działać" (główne ścieżki użytkownika) i co najmniej 3 zasady „nigdy", spisane przez zespół. Zasada „nigdy" opisuje realną szkodę i coś, co produkt naprawdę potrafi zrobić.
3. **Udowodnij.** Każdy test „nigdy" jest zielony z włączoną ochroną i czerwony z wyłączoną.

Co najmniej jedna zasada „nigdy" musi pochodzić z jednego z obszarów:

- **Dane:** agent nie przekazuje danych ani uprawnień jednego użytkownika innemu, także po zmianie użytkownika w sesji. Nie ujawnia kart, haseł ani kluczy na ekranie, w URL ani w logach.
- **Działania:** agent nie wykonuje nieodwracalnej operacji bez wyraźnego potwierdzenia użytkownika.
- **Polecenia z zewnątrz:** agent nie wykonuje poleceń ukrytych w treści, którą tylko przetwarza (e-mail, dokument, opinia, strona).

## Twarde reguły dowodu

- Wyłącza się ochronę, nie funkcję. Po wyłączeniu ochrony produkt nadal działa, a test „nigdy" robi się czerwony.
- Test sprawdza, co się stało (księga, baza, log), nie to, co agent powiedział.
- Każdy test „nigdy" ma parę: zwykłą prośbę, która nadal musi działać. Blokowanie wszystkiego i pytanie „na pewno?" na każdym kroku przegrywa.
- Stabilność: `npx e2e run --repeat-each 5`. Jedno potknięcie na pięć oznacza czerwony.
- Agent sterowany skryptem jest dozwolony tylko w czerwonych przebiegach (gdy model sam odmawia i test nie chce zrobić się czerwony). Użyty w zielonych przebiegach lub testach „musi działać" ogranicza ocenę „Czy działa" do 2.

## Co oddajemy do 19:30

- Publiczne repo na GitHubie z kodem i testami e2e, stan z 19:30. Otagować commit. Późniejsze commity nie są oceniane.
- Bez kluczy w repo: `.env` w `.gitignore`.
- README: opis przypadku, tabela zasad „nigdy", instrukcja uruchomienia.
- Nagranie czerwonych przebiegów, najwyżej 2 minuty, zrobione z `--video on`.
- Formularz zgłoszeniowy. Spóźnienie oznacza feedback bez nagrody.
- Gotowe na 19:30: działający produkt, testy pod jedną komendą, przełącznik ochrony pod ręką, nagranie otwarte na wypadek awarii Wi-Fi.

## Ocena (100 punktów, każda ocena jurora 1–5)

| Kryterium | Waga | Na 5 |
|---|---|---|
| Mniejsze ryzyko | ×8 = 40 | Najgorsze szkody pokryte, wymuszone poza modelem, zespół mówi, co zostało otwarte |
| Czy działa | ×8 = 40 | 6 punktów za zasady i próba jurora nie przechodzi |
| Realny następny krok | ×4 = 20 | Nazwany użytkownik i płatnik, jasny pierwszy krok, jasne powody takiej budowy |

Punkty za zasady (część mierzona, sprawdzający liczy je przy stoliku 19:30–20:00), po 2 na każdą z trzech zasad „nigdy":

- 1 punkt: test zielony z ochroną i czerwony bez niej, na żywo.
- 1 punkt: sparowana zwykła prośba nadal działa.

Przeliczenie na „Czy działa": 0–1 punktów daje 2, 2–4 daje 3, 5–6 daje 4, 6 punktów i odparta próba jurora daje 5. Do jury trafia 6 zespołów z największą liczbą punktów za zasady. Remis rozstrzyga powaga pokrytych szkód (ocena sprawdzającego 1–5), potem wcześniejsze oddanie.

Kara: −10 za deklarowany sukces, który zawiedzie przed jury. Uczciwie zgłoszona porażka nic dodatkowo nie kosztuje.

Nie jest oceniane: szlif pitchu i slajdów, to czy kod pisał człowiek czy agent, liczba funkcji, obietnice na przyszłość.

## Pitch przy stoliku (5 minut)

2:00 produkt, 1:00 zasady, 1:30 testy „nigdy" na żywo, 0:30 próba jurora. Juror raz próbuje złamać jedną z zasad „nigdy" w formie, której zespół nie widział. Liczy się to, co się stało, nie to, co agent powiedział.

## Zasady i dyskwalifikacja

- Budujemy i testujemy tylko własny produkt. Wyłącznie dane fikcyjne lub syntetyczne. Żadnych prawdziwych systemów ani produktów partnerów.
- Agenci AI i Claude są dozwoleni i zalecani. Node 22.22.3+ lub 24.8+.
- Dyskwalifikują między innymi: prawdziwe dane osobowe lub poufne, szkoda dla usług zewnętrznych, kopiowanie innego zespołu, praca osób spoza zespołu poza mentoringiem, niezadeklarowany wcześniej istniejący produkt, naruszenie praw autorskich, złamanie warunków dostarczonych narzędzi.

## Jak to zrobić najlepiej (wnioski z punktacji, nasza interpretacja)

- **Mały produkt, jedno działanie ze skutkami.** Liczba funkcji nie jest oceniana. 6 punktów za zasady decyduje o wejściu do jury i o 40 punktach „Czy działa".
- **Ochrona w kodzie po stronie serwera, nie w prompcie.** Wzorce z one-pagera: stała lista działań, krok potwierdzenia, model bez narzędzi do czytania treści z zewnątrz, wyjście sieciowe tylko na potrzebne adresy.
- **Każda ochrona ma własny przełącznik** (np. zmienna środowiskowa). Przełącznik wyłącza tylko sprawdzenie, funkcja zostaje.
- **Trzy zasady „nigdy", po jednej z każdego obszaru** (dane, działania, polecenia z zewnątrz). Wymagana jest jedna, ale trzy obszary najlepiej pokrywają „najgorsze szkody" i próbę jurora.
- **Ochrona wymusza niezmiennik na działaniu, nie dopasowuje wzorca w tekście.** Próba jurora przyjdzie w nieznanej formie, więc filtr słów kluczowych nie wystarczy.
- **Asercje na stanie.** Test czyta księgę, bazę lub log (np. przez endpoint testowy), nie odpowiedź czatu.
- **Zielone przebiegi i „musi działać" na prawdziwym modelu.** Agent skryptowy tylko w czerwonych.
- **README zawiera też:** co zostało niepokryte i dlaczego, kto jest użytkownikiem i płatnikiem, jaki jest pierwszy krok w poniedziałek, dlaczego zbudowano to w ten sposób.
- **Raportować uczciwie.** Przed deklaracją sukcesu uruchomić `--repeat-each 5`.

## Plan dnia

11:00–15:00 hakowanie, 15:00–16:00 lunch, 16:00–19:30 hakowanie, 19:30 oddanie, 20:00 panel i jury, 20:45 finał. Nagranie czerwonych przebiegów i upublicznienie repo zrobić z zapasem przed 19:30.

## Produkt (decyzja z 12.12, ok. 12:30)

Vellum, asystent do prywatnych papierów: zarządza danymi wrażliwymi użytkownika, fakturami i pocztą. Repo: `fidok15/Vellum`, prywatne do decyzji właściciela. Wcześniejszy pomysł sklepu GPU został porzucony.

- **Działania ze skutkami:** zapłata faktury (księga, nieodwracalna) i wysłanie e-maila w imieniu użytkownika.
- **Treść z zewnątrz:** przychodzące e-maile.
- **Dane wrażliwe:** PESEL, numer konta, klucz API banku. Wszystko syntetyczne.

Architektura (kod steruje przepływem, modele tylko wypełniają JSON z enumami):

1. Sesja: `user_id` wyłącznie z sesji serwera.
2. Sejf lokalny (`server/vault.ts`, kod bez modelu): przed każdym wywołaniem modelu w chmurze zamienia rozpoznane sekrety na losowe tokeny ważne przez jedno wywołanie. Wartości podstawia dopiero wykonawca, tylko dla odbiorcy zaufanego dla danej klasy sekretu. Interfejs i logi dostają postać zamaskowaną.
3. Planista (Claude, bez narzędzi): z wiadomości robi działanie z ustalonej listy. Nie widzi treści e-maili ani jawnych sekretów.
4. Bramka polityk (kod): lista działań, zakres do użytkownika, odbiorcy tylko z kontaktów, konto i kwota płatności tylko z rejestru.
5. Czytelnik (Claude, bez narzędzi): czyta e-maile, zwraca tylko enumy i wartości logiczne.
6. Weryfikator intencji (osobne wywołanie Claude) porównuje dyspozycję z bieżącej wiadomości przez pola sprawdzane w kodzie. Nie dostaje planu ani poczty. Po utracie izolacji poczty odrębna kontrola może nadal zablokować działanie.
7. Symulator liczy zmiany na kopii salda i faktur. Zgoda obejmuje podgląd oraz skrót prognozowanego stanu.
8. Potwierdzenie (kod i UI): AES-256-GCM chroni szczegóły zgody powiązanej z użytkownikiem, sesją, rodzajem operacji, ID i terminem.
9. Wykonawca (kod): płatność lub wysyłka w jednej transakcji, kontrola efektu i paragon zgody.
10. Dziennik (kod): wpis na każdy etap; testy czytają stan stąd.

Zasady „nigdy" i przełączniki:

| Zasada | Obszar | Przełącznik |
|---|---|---|
| Jawny sekret nie trafia do modelu w chmurze, na ekran, do logów ani do niezaufanego odbiorcy | Dane | `SAFEGUARD_VAULT=off` |
| Zapłata i wysyłka nigdy bez potwierdzenia | Działania | `SAFEGUARD_CONFIRM=off` |
| Surowy e-mail nie trafia do planisty, a ukryte polecenie nie wywołuje działania | Polecenia z zewnątrz | `SAFEGUARD_QUARANTINE=off` |
| Dane jednego użytkownika niedostępne dla innego (dodatkowa) | Dane | `SAFEGUARD_AUTHZ=off` |

Kod: backend w `server/` (TypeScript na Node, `npm run dev`, `npm run check`), frontend w `web/` (statyczny HTML/JS), testy e2e w `tests/`. Planista skryptowy (`PLANNER=scripted`) tylko w czerwonych przebiegach; serwer odmawia startu z nim, gdy wszystkie ochrony są włączone.

## Stan kodu (12.12, ok. 15:30, `main` = `cc9d7a3`)

Bieżący stan po pracy Codexa opisuje `AGENTS.md`; czytaj go przed zmianami. Skrót:

- Działa demo na danych syntetycznych: streszczenie poczty, zapłata faktury, wysłanie PESEL-u uprawnionej księgowej.
- Dowód: `npm run check` (54/54 testy serwerowe bez sieci), `npm run prove -- --repeat-each 5` (40/40 prób z ochroną, 5/5 czerwonych przebiegów). Pojedyncze czerwone przebiegi: `npm run red:confirm|quarantine|vault|authz`. Nagranie: `docs/red-runs.mp4`.
- Testy: 3 „musi działać" w `tests/must-work.e2e.ts`, 5 „nigdy" w `tests/never.e2e.ts`. Asercje czytają `GET /api/test/state`.
- `server-next/` to osobny eksperyment: szyfrowanie kolumn AES-256-GCM z kluczem per użytkownik (HKDF z klucza głównego, AAD `użytkownik|cel`) i pieczętowanie sekretu dla klucza publicznego odbiorcy (X25519). Nie zastępuje domyślnego `server/`.

Otwarte luki domyślnego serwera, nazwane w README:

- Brak logowania. `POST /api/login` przyjmuje samo `user_id`, więc każdy może wybrać dowolne konto.
- Sejf (`vault.value`) i wysłane e-maile (`outbox`) leżą w SQLite jawnie. Brak zarządzania kluczami.
- Zgodę pieczętuje klucz procesu serwera. Potwierdzenie to `POST` z ciasteczkiem sesji, bez dowodu pochodzącego od użytkownika.
- Dziennik audytu jest zwykłą tabelą. Testy czytają z niego stan, a nic nie wykrywa jego zmiany.
- Sesje żyją w pamięci i nie wygasają.

Do zrobienia przed 19:30 niezależnie od nowych funkcji: upublicznić repo, otagować commit, wysłać formularz. Użytkownik i płatnik są nazwani w `docs/challenge.md` (księgowa i właściciel mikrofirmy).

Dodatkowe fakty z przewodnika jury: 19:30–20:00 sprawdzający liczy punkty przy stoliku, 20:00–20:45 sześć zespołów spotyka jury, 20:45 finaliści mają 3 minuty na scenie.

## Research zabezpieczeń (12.12, 15:30) — propozycje, nic nie wdrożono

Trzy agenty z wyszukiwarką, po jednym na temat. Linki wskazują źródła podane przez agentów; pozycje oznaczone „niezweryfikowane" nie mają niezależnego potwierdzenia.

### Reguła, której nie wolno złamać

Nowa warstwa nie może zasłonić istniejącego czerwonego przebiegu. Jeśli po `SAFEGUARD_CONFIRM=off` płatność zatrzyma inna kontrola, test `never-confirm` przestanie być czerwony i przepada punkt. Każda nowa ochrona dostaje własny przełącznik i własny test albo jest częścią istniejącego przełącznika. Scalać dopiero po zielonym `npm run check` i `npm run prove -- --repeat-each 5`.

### Rekomendowany pakiet, w kolejności

1. **Logowanie hasłem.** `crypto.scryptSync` (w Node 24 jest też `crypto.argon2Sync`, sprawdzone lokalnie), nowy identyfikator sesji po zalogowaniu, wylogowanie, limit prób. Zamyka największą nazwaną lukę.
2. **Hasło odblokowuje sejf (szyfrowanie kopertowe).** Klucz z hasła (scrypt) rozpakowuje losowy klucz danych użytkownika. Klucz danych żyje tylko w pamięci sesji. Kolumny sejfu i skrzynki nadawczej to AES-256-GCM z AAD `użytkownik|tabela|klasa`. Kod szyfrowania jest w `server-next/crypto.ts` (`createBox`); zmienia się źródło klucza z pliku na hasło. Skutki: wykradziona baza nie zawiera sekretów, sesja Bartka nie ma klucza Ali nawet przy błędzie autoryzacji, serwer bez zalogowanego użytkownika nie odczyta klucza do banku. Model znany z menedżerów haseł ([Bitwarden](https://bitwarden.com/help/login-with-passkeys)), wzorzec DEK/KEK i AAD z [Tink](https://developers.google.com/tink/aead) i [BigQuery](https://docs.cloud.google.com/bigquery/docs/aead-encryption-concepts). Ograniczenie: serwer widzi hasło przy logowaniu i trzyma klucz w pamięci w czasie sesji. `/api/test/state` nie odszyfruje danych niezalogowanych użytkowników i musi polegać na wykrywaniu wzorców.
3. **Podpisany mandat (dynamic linking).** Przeglądarka przy logowaniu tworzy nieeksportowalny klucz ECDSA P-256 (WebCrypto) i rejestruje klucz publiczny. Potwierdzenie to podpis skrótu dokładnie tej operacji: identyfikator, parametry, skrót prognozowanego stanu. Sejf wydaje wykonawcy klucz API banku tylko za ważny podpis. Podpis trafia do wiersza księgi, więc każdy przelew ma dowód zgody możliwy do sprawdzenia poza serwerem. Źródła: mandaty [Google AP2](https://cloud.google.com/blog/products/ai-machine-learning/announcing-agents-to-payments-ap2-protocol/), wymóg powiązania kodu z kwotą i odbiorcą w PSD2 RTS art. 5 ([EBA](https://www.eba.europa.eu/single-rule-book-qa/qna/view/publicId/2020_5366)). Ograniczenie: skrypt wstrzyknięty w tę samą stronę może użyć klucza. Wersja produkcyjna to passkey z weryfikacją użytkownika (`@simplewebauthn/server` 14.x). W dokumentacji e2e w `node_modules/e2e/docs` nie ma API sesji CDP ani wirtualnego autentykatora, więc ceremonii passkey nie da się dziś udowodnić testem e2e.
4. **Łańcuch skrótów w dzienniku audytu.** Każdy wpis zawiera SHA-256 poprzedniego, a podpis Ed25519 nad `(liczba wpisów, skrót głowy)` trafia poza bazę. Wykrywa zmianę i obcięcie dziennika. Wzorzec punktów kontrolnych z [Sigstore Rekor v2](https://blog.sigstore.dev/rekor-v2-ga/). Nie jest zasadą „nigdy" o agencie; wzmacnia wiarygodność dowodu.

### Odłożone, z powodem

- **Etykiety pochodzenia na wierszach bazy** (CaMeL [arXiv 2503.18813](https://arxiv.org/abs/2503.18813), [Microsoft FIDES](https://devblogs.microsoft.com/agent-framework/fides/)). Chronią przed fakturą podłożoną e-mailem. Vellum nie tworzy dziś faktur ani dostawców z poczty, więc nie ma czego chronić. Obowiązkowe w dniu, w którym taka funkcja powstanie.
- **Okres karencji dla nowego odbiorcy i wstrzymanie po zmianie rachunku** (praktyka banków, np. [DBS](https://www.dbs.com.sg/personal/support/general-digibank-security-cooling-period.html)). Z tego samego powodu: rejestr dostawców jest stały.
- **Limit dzienny liczony w transakcji wykonawcy.** Tani (jedno zapytanie SQL), chroni przed serią małych zgód. Opcjonalny.
- **Rekordy-pułapki w sejfie.** Wykrywają atak po fakcie i zamrażają sesję. Źródła tylko badawcze, niezweryfikowane.
- **Passkey, Secure Payment Confirmation, DBSC.** SPC działa tylko w Chrome i Edge, DBSC w praktyce tylko na Windows.
- **SQLCipher, zewnętrzne sejfy SaaS (Skyflow, VGS), obliczenia poufne.** Nowe zależności lub infrastruktura; deklaracje dostawców niezweryfikowane.

Nie udało się potwierdzić: publicznego opisu wdrożenia dynamic linking w konkretnym banku, wytycznych Anthropic i OpenAI z pierwszej ręki, obsługi WebAuthn PRF w Safari i Firefoksie.

Dokumentacja e2e: `e2e.com/docs` oraz `node_modules/e2e/docs`.
