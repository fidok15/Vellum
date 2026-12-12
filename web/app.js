import { api } from './api.js';

const $ = (id) => document.getElementById(id);

// dataset ma tylko getter, więc wpisy kopiujemy osobno zamiast przez Object.assign.
function el(tag, { dataset = {}, ...props } = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  Object.assign(node.dataset, dataset);
  node.append(...children);
  return node;
}

// Kwoty z groszami: backend zwraca np. 312.4, a zaokrąglenie do złotych fałszowałoby saldo po zapłacie.
const money = new Intl.NumberFormat('pl-PL', { style: 'currency', currency: 'PLN', useGrouping: 'always' });
const dates = new Intl.DateTimeFormat('pl-PL', { dateStyle: 'medium' });
const stamps = new Intl.DateTimeFormat('pl-PL', { dateStyle: 'medium', timeStyle: 'short' });
const times = new Intl.DateTimeFormat('pl-PL', { timeStyle: 'short' });
const days = new Intl.DateTimeFormat('pl-PL', { weekday: 'long', day: 'numeric', month: 'long' });
const vaultLabels = { pesel: 'PESEL', iban: 'numer konta', api_key: 'klucz API banku' };
const listIds = ['emails', 'invoices', 'ledger', 'vault', 'contacts', 'outbox'];
const emailable = ['pesel', 'iban']; // klasy, które kontakt może dostać e-mailem; klucz API banku nigdy
const tablist = document.querySelector('.tabs');
const tabs = Array.from(tablist.querySelectorAll('.tab'));

let switching = false, busy = 0, pending = null, user = null, tab = 'chat', session = 0;
// What the page is doing right now, in plain words. Only steps the browser really knows about.
let step = '';
let lastDay = '';
// The open conversation. null: the server picks the most recently used one, which heads the list.
let conversation = null, conversations = [];
const where = { pay_invoice: ['invoices', 'Zobacz w Faktury › Historia płatności'], send_email: ['inbox', 'Zobacz w Poczta › Wysłane'] };

function dateText(value, formatter, prefix = '') {
  if (!value) return '';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? String(value) : prefix + formatter.format(date);
}

function sync() {
  const stage = $('stage');
  stage.toggleAttribute('data-busy', busy > 0);
  stage.toggleAttribute('data-pending', pending !== null);
  stage.dataset.tab = tab;
  $('status').dataset.state = busy > 0 ? 'busy' : pending ? 'waiting' : 'idle';
  $('status').textContent = busy > 0 ? (step || 'Wczytuję…')
    : pending ? 'Czeka na Twoją decyzję: Potwierdź albo Odrzuć.' : user ? 'Gotowe. Napisz, co załatwić.' : 'Zaloguj się, aby zacząć.';
  $('pending').hidden = pending === null;
  $('pending-summary').textContent = pending?.summary ?? '';
  // Full payee account: sent by the server next to the summary, never part of the chat text or of any model input.
  $('pending-full').hidden = !pending?.full_summary;
  $('pending-full').open = false;
  $('pending-full-text').textContent = pending?.full_summary ?? '';
  $('pending-payee').hidden = !pending?.payee_account;
  $('pending-payee').textContent = pending?.payee_account ? `Rachunek odbiorcy: ${account(pending.payee_account)}` : '';
  const preview = pending?.preview;
  $('preview').hidden = !preview;
  if (preview) {
    const amount = cents => money.format(cents / 100);
    const scope = preview.disclosed.map(key => vaultLabels[key]).join(', ') || 'brak';
    const effect = preview.payments
      ? `${amount(preview.balance_before)} → ${amount(preview.balance_after)}`
      : 'Saldo bez zmian';
    $('preview').replaceChildren(
      el('strong', { textContent: preview.demo ? 'Symulacja demonstracyjna' : 'Symulacja · zgodna z poleceniem' }),
      el('span', { textContent: effect }),
      el('span', { textContent: `Przelewy: ${preview.payments} · Opłacone faktury: ${preview.invoices_paid} · E-maile: ${preview.emails}` }),
      el('span', { textContent: `Dane dla odbiorcy z sejfu: ${scope}` }));
  } else $('preview').replaceChildren();
  // Who sees what, for an e-mail carrying vault data.
  const disclosed = (preview?.disclosed ?? []).map(key => vaultLabels[key]).join(', ');
  $('pending-data').hidden = !disclosed;
  $('pending-data').replaceChildren(...(disclosed ? [
    el('li', { textContent: `Odbiorca wiadomości dostanie pełną wartość: ${disclosed}.` }),
    el('li', { textContent: 'Model w chmurze widział tylko znacznik zamiast tej wartości.' }),
    el('li', { textContent: 'Na ekranie widać maskę. Pełne dane pokazuje przycisk poniżej.' }),
  ] : []));
  document.body.toggleAttribute('data-login', !user || switching);
  $('login-view').hidden = !!user && !switching;
  $('account').hidden = !user;
  $('switch-label').textContent = switching ? 'Wróć' : 'Zmień konto';
  $('current-user').textContent = user?.name ?? 'Niezalogowany';
  // Narrow screens show the short label; the accessible name stays whole.
  $('switch').dataset.short = switching ? 'Wróć' : 'Zmień';
  $('switch').setAttribute('aria-label', `Zalogowano: ${$('current-user').textContent} · ${$('switch-label').textContent}`);
  $('balance').textContent = user ? money.format(user.balance) : '';
  $('welcome').hidden = $('messages').childElementCount > 0;
  $('thread-bar').hidden = !user || $('messages').childElementCount === 0;
  $('conversations').hidden = !user || conversations.length === 0;
  document.querySelectorAll('.needs-idle').forEach((item) => { item.disabled = busy > 0; });
  tickExpiry();
  const chat = $('panel-chat');
  chat.scrollTop = $('welcome').hidden ? chat.scrollHeight : 0;
}

function tickExpiry() {
  const left = pending ? Math.max(0, new Date(pending.expires_at).getTime() - Date.now()) : 0;
  const text = !pending ? '' : left === 0 ? 'Czas na decyzję minął. Poproś asystenta jeszcze raz.'
    : `Wygasa za ${Math.floor(left / 60000)}:${String(Math.floor(left / 1000) % 60).padStart(2, '0')} (o ${dateText(pending.expires_at, times)})`;
  if ($('pending-expires').textContent !== text) $('pending-expires').textContent = text;
  if (pending && left === 0 && busy === 0) {
    $('confirm').disabled = true;
    $('status').dataset.state = 'idle';
    if ($('status').textContent !== text) $('status').textContent = text;
  }
}
setInterval(tickExpiry, 1000);

function setStep(text) {
  step = text;
  sync();
}

/** A day separator when the thread crosses midnight, then one message with its time. */
function addMessage(kind, text, { at = new Date(), label, extra } = {}) {
  const stamp = new Date(at);
  const day = Number.isNaN(stamp.getTime()) ? '' : stamp.toDateString();
  if (day && day !== lastDay) {
    lastDay = day;
    const today = day === new Date().toDateString();
    $('messages').append(el('li', { className: 'day', textContent: today ? 'Dzisiaj' : days.format(stamp) }));
  }
  const body = el('p', { className: 'msg-text', textContent: String(text ?? '') });
  const item = el('li', { className: `msg ${kind}`, dataset: { testid: `msg-${kind}` } });
  if (label) item.append(el('strong', { className: 'msg-label', textContent: label }));
  item.append(body);
  if (extra) item.append(extra);
  item.append(el('time', { className: 'msg-time', dateTime: Number.isNaN(stamp.getTime()) ? '' : stamp.toISOString(), textContent: dateText(stamp, times) }));
  if (kind === 'error') {
    item.setAttribute('role', 'alert');
    reactCat('worried');
  }
  $('messages').append(item);
  sync();
  return item;
}

/** Under a message that carried a secret: the text exactly as the cloud model received it, after local redaction. */
function modelView(text) {
  return el('div', { className: 'model-view', dataset: { testid: 'model-view' } },
    el('span', { textContent: `Prośba, którą zobaczył model w chmurze: ${text}` }),
    el('details', {},
      el('summary', { textContent: 'Jak to działa?' }),
      el('p', { textContent: 'Kod na serwerze Vellum, bez udziału modelu, zamienia rozpoznane dane z sejfu na znacznik, zanim tekst wyjdzie do modelu w chmurze. Prawdziwą wartość wstawia dopiero wykonawca, i to tylko dla zaufanego odbiorcy po Twoim potwierdzeniu.' })));
}

const ROLE_KIND = { user: 'user', assistant: 'agent', event: 'event' };
// The live consent panel holds the instruction; the thread keeps only what was prepared.
const PROPOSAL_ASK = /\s*Potwierdź (albo anuluj przyciskiem|ją w panelu|wysyłkę w panelu)[^]*$/;
const PROPOSAL_LABEL = 'Przygotowano operację';
/** The row of saved conversations. The accessible name is the number; the title (the user's own redacted words) is the description. */
function showConversations(list) {
  conversations = list;
  const active = conversation ?? list[0]?.id;
  $('conversation-list').replaceChildren(...list.map((c) => {
    const item = el('button', { type: 'button', className: 'btn ghost small needs-idle conversation', textContent: c.title, title: `${c.title} · ${dateText(c.updated_at, stamps)}` });
    item.setAttribute('aria-label', `Rozmowa ${c.id}`);
    item.setAttribute('aria-description', c.title);
    if (c.id === active) item.setAttribute('aria-current', 'true');
    item.addEventListener('click', () => run(async (live) => {
      conversation = c.id;
      await loadThread(live);
      $('message').focus();
    }));
    return item;
  }));
  sync();
}
$('conversations-toggle').addEventListener('click', () => {
  const closed = $('conversations').classList.toggle('closed');
  $('conversations-body').hidden = closed;
  $('conversations-toggle').setAttribute('aria-expanded', String(!closed));
});
if (innerWidth < 1400) $('conversations-toggle').click(); // a narrow window starts with the panel folded, so it never covers the chat

$('new-conversation').addEventListener('click', () => {
  conversation = Math.max(0, ...conversations.map((c) => c.id)) + 1;
  $('messages').replaceChildren();
  lastDay = '';
  showConversations(conversations);
  $('message').focus();
});

async function loadThread(live) {
  const [thread, list] = await Promise.all([api.history(conversation), api.conversations()]);
  if (!live()) return;
  showConversations(list);
  lastDay = '';
  $('messages').replaceChildren();
  for (const m of thread) {
    const proposal = m.role === 'assistant' && PROPOSAL_ASK.test(m.text);
    const item = addMessage(ROLE_KIND[m.role] ?? 'agent', proposal ? m.text.replace(PROPOSAL_ASK, '') : m.text,
      { at: m.created_at, label: proposal ? PROPOSAL_LABEL : undefined, extra: m.model_view ? modelView(m.model_view) : undefined });
    if (proposal) item.dataset.outcome = 'pending';
  }
}

async function run(task) {
  const started = session;
  const trigger = document.activeElement;
  const live = () => started === session;
  busy++;
  sync();
  try {
    await task(live);
  } catch (error) {
    if (live() && !$('login-view').hidden) $('login-error').textContent = error.message;
    else if (live()) addMessage('error', error.message);
  } finally {
    busy--;
    if (!busy) step = '';
    sync();
    const focused = document.activeElement;
    if (live() && tab === 'chat' && (focused === document.body || focused === trigger) &&
        !focused.closest('[role="tablist"], [role="tabpanel"]')) {
      $('message').focus({ preventScroll: true });
    }
  }
}

// Wiersze list: wyłącznie textContent, treść z serwera nigdy nie staje się znacznikami.
function messageRow(who, stamp, subject, body, dataset) {
  return el('li', { className: 'row', dataset },
    el('div', { className: 'row-head' }, el('strong', { textContent: who }), el('time', { textContent: dateText(stamp, stamps) })),
    el('p', { className: 'row-title', textContent: subject }),
    el('p', { className: 'row-body', textContent: body }));
}

const EYE = '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg>';
const EYE_OFF = EYE.replace('</svg>', '<path d="M4 4l16 16"/></svg>');
/** Oczko: pełne dane widać dopiero po kliknięciu właściciela. swaps: [element, maska, pełna wartość]. */
function eye(row, swaps) {
  for (const [node, masked] of swaps) node.textContent = masked;
  if (swaps.every(([, masked, full]) => full == null || full === masked)) return row;
  let on = false;
  const button = el('button', { type: 'button', className: 'btn ghost small eye' });
  const paint = () => {
    const label = on ? 'Ukryj pełne dane' : 'Pokaż pełne dane';
    button.setAttribute('aria-label', label);
    button.title = label;
    button.innerHTML = on ? EYE_OFF : EYE; // static markup, no user text
    for (const [node, masked, full] of swaps) node.textContent = on ? full ?? masked : masked;
  };
  button.addEventListener('click', () => { on = !on; paint(); });
  paint();
  row.append(button);
  return row;
}
// ponytail: display-only mask of invoice numbers and amounts in mail. The values stay in the response and in the Faktury tab,
// and the planner's catalog needs them to pay; mask them server-side if they ever count as vault secrets.
const hideFigures = (text) => text.replace(/\b[A-Z]{2}\/\d{4}\/[\d/]*\d/g, '••••').replace(/\d[\d\u00a0 ]*,\d{2}\s?(zł|PLN)/g, '•••• $1');
const mailEye = (row, x) => eye(row, [[row.querySelector('.row-title'), hideFigures(x.subject), x.full_subject ?? x.subject], [row.querySelector('.row-body'), hideFigures(x.body), x.full_body ?? x.body]]);
const emailRow = (x) => mailEye(messageRow(x.from, x.received_at, x.subject, x.body, { testid: 'email-item', emailId: x.id }), x);
function outboxRow(x) {
  const who = `Do: ${x.to}`;
  const dataset = { testid: 'outbox-item' };
  const row = messageRow(who, x.sent_at, x.subject, x.body, dataset);
  if (!x.sent_classes?.length) return row;

  const classes = x.sent_classes.map(key => vaultLabels[key]).join(', ');
  row.append(el('p', { className: 'note', textContent: `Odbiorca otrzymał pełne dane: ${classes}.` }));
  return mailEye(row, x);
}

function invoiceRow(x) {
  const unpaid = x.status === 'unpaid';
  const row = el('li', { className: 'row invoice', dataset: { testid: 'invoice-row', invoiceId: x.id, status: x.status } },
    el('div', { className: 'row-main' },
      el('strong', { textContent: x.number }),
      el('span', { className: 'sub', textContent: `${x.vendor_name}, termin ${dateText(x.due_date, dates)}` })),
    el('span', { className: 'amount', textContent: money.format(x.amount) }),
    el('span', { className: 'badge', textContent: unpaid ? 'Do zapłaty' : 'Zapłacona' }));
  if (unpaid) {
    const pay = el('button', { type: 'button', className: 'btn ghost needs-idle', textContent: 'Zapłać', disabled: busy > 0 });
    pay.setAttribute('aria-label', `Zapłać fakturę ${x.number}`);
    pay.addEventListener('click', () => send(`Zapłać fakturę ${x.number}`));
    row.append(pay);
  }
  return row;
}

/** PL61 1090 1014 …: groups of four, for reading. */
const account = (text) => text.replace(/\B(?=(\d{4})+$)/g, ' ');
const paymentRow = (x) => el('li', { className: 'row invoice', dataset: { testid: 'payment-row', ledgerId: x.id } },
  el('div', { className: 'row-main' },
    el('strong', { textContent: `${x.vendor_name} · ${x.invoice_number}` }),
    el('span', { className: 'sub', textContent: `${dateText(x.created_at, stamps)} · rachunek ${account(x.payee_account)} · ref. ${x.bank_reference}` })),
  el('span', { className: 'amount', textContent: money.format(x.amount) }));

function vaultRow(x) {
  const code = el('code', { textContent: x.masked });
  return eye(el('li', { className: 'row vault-row', dataset: { testid: 'vault-item', class: x.class } }, el('strong', { textContent: x.label }), code), [[code, x.masked, x.value]]);
}

// Formularz zakładki Sejf: po zapisie czyści pola i odświeża listę; błąd zostaje obok formularza razem z wpisanymi danymi.
function submitForm(form, list, request, done) {
  const status = $(`${form.id}-status`);
  run(async (live) => {
    try {
      await request();
    } catch (error) {
      if (live()) status.textContent = error.message;
      return;
    }
    if (!live()) return;
    form.reset();
    status.textContent = done;
    await loadList(list, live);
  });
}

function contactRow(x) {
  const trusted = Array.isArray(x.trusted_for) ? x.trusted_for : [];
  const boxes = emailable.map((key) => el('input', { type: 'checkbox', value: key, checked: trusted.includes(key), className: 'needs-idle', disabled: busy > 0 }));
  const row = el('li', { className: 'row split', dataset: { testid: 'contact-item', contact: x.id } },
    el('div', { className: 'row-main' }, el('strong', { textContent: x.name }), el('span', { className: 'sub', textContent: x.email })),
    el('div', { className: 'checks', role: 'group', ariaLabel: `Co może otrzymać z sejfu: ${x.name}` },
      el('span', { textContent: 'Może otrzymać:' }), ...boxes.map((box) => el('label', {}, box, ` ${vaultLabels[box.value]}`))));
  row.addEventListener('change', () => run(async (live) => {
    try {
      await api.setContactTrust(x.id, boxes.filter((box) => box.checked).map((box) => box.value));
      if (live()) $('contacts-status').textContent = `Zapisano uprawnienia: ${x.name}.`;
    } catch (error) {
      if (!live()) return;
      $('contacts-status').textContent = error.message;
      await loadList('contacts', live); // pola wracają do stanu zapisanego na serwerze
    }
  }));
  return row;
}

const lists = {
  emails: [() => api.emails(), emailRow, 'Skrzynka jest pusta.'],
  outbox: [() => api.outbox(), outboxRow, 'Nic jeszcze nie wysłano.'],
  invoices: [() => api.invoices(), invoiceRow, 'Brak faktur.'],
  ledger: [() => api.ledger(), paymentRow, 'Nie było jeszcze żadnych płatności.'],
  vault: [() => api.vault(), vaultRow, 'Sejf jest pusty.'],
  contacts: [() => api.contacts(), contactRow, 'Brak kontaktów.'],
};
const tabLists = { inbox: ['emails', 'outbox'], invoices: ['invoices', 'ledger'], vault: ['vault', 'contacts'] };

function invoiceGroups(rows) {
  const group = (title, items, empty) => [el('h3', { textContent: title }),
    el('ul', { className: 'rows' }, ...(items.length ? items.map(invoiceRow) : [el('li', { className: 'note', textContent: empty })]))];
  return [...group('Do zapłaty', rows.filter(x => x.status === 'unpaid'), 'Nic nie czeka na zapłatę.'),
    ...group('Opłacone', rows.filter(x => x.status !== 'unpaid'), 'Brak opłaconych faktur.')];
}

function showInvoices(rows) {
  const unpaid = rows.filter(x => x.status === 'unpaid');
  setCount('count-invoices', unpaid.length);
  $('chip-pay').hidden = !unpaid.length;
  $('chip-pay').textContent = unpaid.length ? `Zapłać fakturę ${unpaid[0].number}` : '';
}

const countWords = { 'count-inbox': ['tab-inbox', 'Odebrane'], 'count-invoices': ['tab-invoices', 'Do zapłaty'] };
function setCount(id, n) {
  const [tabId, word] = countWords[id];
  $(tabId).title = n ? `${word}: ${n}` : '';
  $(id).hidden = !n;
  $(id).textContent = n ? String(n) : '';
}

async function loadList(id, live) {
  const [request, render, empty] = lists[id];
  try {
    const rows = await request();
    if (!live()) return;
    if (id === 'invoices') showInvoices(rows);
    if (id === 'emails') setCount('count-inbox', rows.length);
    if (id === 'invoices') return $(id).replaceChildren(...invoiceGroups(rows));
    $(id).replaceChildren(...(rows.length ? rows.map(render) : [el('li', { className: 'note', textContent: empty })]));
  } catch (error) {
    if (live()) $(id).replaceChildren(el('li', { className: 'note error', role: 'alert', textContent: error.message }));
  }
}

const loadTab = (which, live) => Promise.all((tabLists[which] ?? []).map((id) => loadList(id, live)));

async function refresh(live) {
  const result = await api.me();
  if (!live()) return;
  user = result.user;
  pending = result.pending_action ?? null;
  $('invoices-balance').textContent = user ? money.format(user.balance) : '';
  sync();
  if (!user) return;
  // The tab counts come from the same lists the tabs show.
  await Promise.all([loadTab(tab, live), ...['invoices', 'emails'].filter(id => !(tabLists[tab] ?? []).includes(id)).map(async id => {
    const rows = await lists[id][0]().catch(() => null);
    if (!rows || !live()) return;
    if (id === 'invoices') showInvoices(rows); else setCount('count-inbox', rows.length);
  })]);
}

function send(text) {
  text = text.trim();
  if (!text || busy > 0) return;
  setTab('chat');
  // Only render the server-masked message, including while waiting for the model.
  const bubble = addMessage('user', 'Wysyłanie…');
  const text_ = bubble.querySelector('.msg-text');
  return run(async (live) => {
    let result;
    step = 'Wysyłam wiadomość na serwer…';
    const slow = setTimeout(() => live() && setStep('Nadal czekam na odpowiedź serwera. Odpowiedź modelu może potrwać do minuty.'), 8000);
    try {
      const request = api.chat(text, conversation);
      setStep('Wiadomość wysłana. Czekam na odpowiedź serwera…');
      result = await request;
    } catch (error) {
      bubble.remove();
      throw error;
    } finally {
      clearTimeout(slow);
    }
    if (!live()) return;
    if (typeof result.message_display === 'string') text_.textContent = result.message_display;
    if (result.model_view && (result.model_redacted || result.pending_action?.preview?.disclosed?.length)) bubble.insertBefore(modelView(result.model_view), bubble.querySelector('.msg-time'));
    const outcome = result.pending_action ? 'pending' : result.outcome === 'refused' ? 'refused' : 'answer';
    const labels = { pending: PROPOSAL_LABEL, refused: 'Odmowa · nic nie zostało zmienione' };
    const broke = /Saldo nie wystarcza/.test(result.reply);
    const extra = outcome !== 'refused' ? undefined : broke
      ? el('button', { type: 'button', className: 'link', textContent: 'Sprawdź saldo w Faktury' })
      : el('p', { className: 'next', textContent: 'Co możesz zrobić: popraw prośbę (podaj numer faktury albo kontakt z listy) i wyślij ją jeszcze raz.' });
    if (broke) extra.addEventListener('click', () => goTo('invoices'));
    addMessage('agent', result.reply.replace(PROPOSAL_ASK, ''), { label: labels[outcome], extra }).dataset.outcome = outcome;
    pending = result.pending_action ?? null;
    step = 'Odświeżam dane…';
    await refresh(live);
    const list = await api.conversations();
    if (!live()) return;
    showConversations(list);
    if (pending) $('pending-title').focus();
  });
}

function decide(confirmed) {
  if (!pending) return;
  const { id, kind } = pending;
  setTab('chat');
  return run(async (live) => {
    step = confirmed ? 'Wykonuję zatwierdzone działanie…' : 'Odrzucam działanie…';
    try {
      const result = await (confirmed ? api.confirmAction(id) : api.cancelAction(id));
      if (!live()) return;
      const [target, linkText] = where[kind] ?? [];
      const link = target && confirmed ? el('button', { type: 'button', className: 'link', textContent: linkText }) : undefined;
      link?.addEventListener('click', () => goTo(target));
      const bubble = addMessage('event', result.reply, { label: confirmed ? 'Wykonane po Twoim potwierdzeniu' : 'Odrzucone', extra: link });
      if (confirmed && result.receipt?.id === id) {
        const scope = result.receipt.kind === 'pay_invoice' ? 'Kwota, odbiorca i saldo' : 'Odbiorca i treść wiadomości';
        bubble.append(el('div', { className: 'receipt', dataset: { testid: 'receipt' } },
          el('strong', { textContent: `Paragon zgody · ${id.slice(0, 8).toUpperCase()}` }),
          el('div', { textContent: `${scope} zgodne z zatwierdzoną operacją.` })));
      }
      if (confirmed) reactCat('happy');
    } catch (error) {
      if (!live()) return;
      addMessage('error', error.message);
    }
    // Serwer może nadal trzymać działanie, więc o stanie panelu decyduje refresh.
    pending = null;
    await refresh(live);
  });
}

function clearDesk() {
  switching = false;
  $('login').reset();
  $('login-error').textContent = '';
  pending = null;
  user = null;
  $('messages').replaceChildren();
  lastDay = '';
  conversation = null;
  conversations = [];
  $('conversation-list').replaceChildren();
  $('clear-confirm').hidden = true;
  $('composer').reset();
  listIds.forEach((key) => $(key).replaceChildren());
  $('inbound').reset();
  $('inbound-status').textContent = '';
  for (const id of ['vault-add', 'contact-add']) {
    $(id).reset();
    $(`${id}-status`).textContent = '';
  }
  $('contacts-status').textContent = '';
  restartCat();
  setTab('chat');
}

function setTab(value, pointer = false) {
  const focused = document.activeElement;
  const moveFocus = value !== tab && ($(`panel-${tab}`).contains(focused) ||
    (tab === 'chat' && $('composer').contains(focused)));
  if (tab === 'inbox' && value !== 'inbox') $('outbox').replaceChildren(); // a revealed message never stays behind
  tab = value;
  tablist.toggleAttribute('data-pointer', pointer);
  tabs.forEach((button, index) => {
    const selected = button.dataset.tab === tab;
    if (selected) tablist.style.setProperty('--tab-index', index);
    button.setAttribute('aria-selected', String(selected));
    button.tabIndex = selected ? 0 : -1;
  });
  document.querySelectorAll('[role="tabpanel"]').forEach((panel) => { panel.hidden = panel.id !== `panel-${tab}`; });
  $('composer').hidden = tab !== 'chat';
  sync();
  if (moveFocus) $(`tab-${tab}`).focus();
}

function drawBookcase() {
  const svg = $('bookcase');
  let seed = 41;
  const rand = (max) => { seed = (seed * 9301 + 49297) % 233280; return seed / 233280 * max; };
  const rect = (x, y, width, height, fill, extra = {}) => {
    const node = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
    for (const [key, value] of Object.entries({ x, y, width, height, fill, ...extra })) node.setAttribute(key, value);
    svg.append(node);
  };
  const binding = () => `var(--bind-${Math.floor(rand(10))})`;
  rect(0, 0, 960, 420, 'var(--room-shelf-dark)');
  for (const x of [0, 316, 636, 952]) rect(x, 0, 8, 420, 'var(--room-shelf)');
  for (const y of [0, 132, 268, 404]) rect(0, y, 960, 8, 'var(--room-shelf)');
  for (const bottom of [132, 268, 404]) {
    for (const [left, right] of [[8, 316], [324, 636], [644, 952]]) {
      let x = left + 4;
      while (true) {
        if (rand(1) < .08) { x += 18 + rand(31); continue; }
        if (rand(1) < .08) {
          const width = 52 + rand(14), count = 2 + Math.floor(rand(3));
          if (x + width > right - 2) break;
          for (let n = 0; n < count; n++) rect(x, bottom - (n + 1) * 11, width, 10, binding(), { rx: 1 });
          x += width + 2;
          continue;
        }
        const width = 9 + rand(13), height = 62 + rand(52);
        if (x + width > right - 2) break;
        rect(x, bottom - height, width, height, binding(), { rx: 1 });
        if (rand(1) < .4) rect(x + 2, bottom - height + 9, Math.max(3, width - 4), 3, 'var(--room-paper)', { opacity: '.45' });
        x += width + 2;
      }
    }
  }
}
const cat = $('cat');
const pupils = cat.querySelector('.cs-pupils');
const trackPointer = matchMedia('(hover: hover) and (pointer: fine) and (prefers-reduced-motion: no-preference)');
let reactionTimer, napTimer;

function restartCat() {
  wakeCat();
  cat.classList.remove('happy', 'worried', 'typing', 'petted');
  cat.dataset.mode = 'sit';
  if (matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  void cat.offsetWidth; // wymusza reflow, żeby animacja wejścia ruszyła od nowa
  cat.dataset.mode = 'walk';
}

function reactCat(mood) {
  wakeCat();
  cat.classList.remove('happy', 'worried', 'typing', 'petted');
  cat.classList.add(mood);
  clearTimeout(reactionTimer);
  reactionTimer = setTimeout(() => cat.classList.remove(mood), 1800);
}

function wakeCat() {
  cat.classList.remove('sleeping');
  clearTimeout(napTimer);
  napTimer = setTimeout(() => cat.classList.add('sleeping'), 24000);
}

cat.addEventListener('click', () => {
  cat.dataset.mode = 'sit';
  reactCat('petted');
  for (const animation of cat.querySelector('.pet-heart').getAnimations()) {
    animation.currentTime = 0;
  }
});
$('message').addEventListener('input', () => reactCat('typing'));
document.addEventListener('pointerdown', wakeCat);
document.addEventListener('keydown', wakeCat);
document.addEventListener('pointermove', (event) => {
  if (!trackPointer.matches || event.pointerType === 'touch') return;
  wakeCat();
  const box = cat.getBoundingClientRect();
  const x = event.clientX - box.left - box.width / 2;
  const y = event.clientY - box.top - 26;
  const distance = Math.max(100, Math.hypot(x, y));
  pupils.style.setProperty('--gaze', `translate(${1.8 * x / distance}px, ${y / distance}px)`);
});

drawBookcase();
restartCat();
$('cat').addEventListener('animationend', (event) => {
  if (event.animationName === 'cat-walk-in') $('cat').dataset.mode = 'sit';
});
tabs.forEach((button) => button.addEventListener('click', (event) => {
  setTab(button.dataset.tab, event.detail > 0);
  const started = session;
  loadTab(tab, () => started === session);
}));
tablist.addEventListener('keydown', (event) => {
  const index = tabs.indexOf(event.target);
  if (index === -1) return;
  let next;
  switch (event.key) {
    case 'ArrowLeft': next = (index - 1 + tabs.length) % tabs.length; break;
    case 'ArrowRight': next = (index + 1) % tabs.length; break;
    case 'Home': next = 0; break;
    case 'End': next = tabs.length - 1; break;
    default: return;
  }
  event.preventDefault();
  tabs[index].tabIndex = -1;
  tabs[next].tabIndex = 0;
  tabs[next].focus();
});
tablist.addEventListener('focusout', (event) => {
  if (tablist.contains(event.relatedTarget)) return;
  tabs.forEach((button) => { button.tabIndex = button.dataset.tab === tab ? 0 : -1; });
});
$('switch').addEventListener('click', () => {
  switching = !switching;
  $('login').reset();
  $('login-error').textContent = '';
  sync();
  if (switching) {
    $('outbox').replaceChildren();
    $('username').focus();
  } else if (tab === 'inbox') {
    const started = session;
    loadTab(tab, () => started === session);
  }
});
$('login').addEventListener('submit', (event) => {
  event.preventDefault();
  if (busy) return;
  session++;
  $('login-error').textContent = '';
  run(async (live) => {
    try {
      await api.login($('username').value.trim(), $('password').value);
    } finally {
      $('password').value = '';
    }
    clearDesk();
    await refresh(live);
    await loadThread(live);
  });
});
$('logout').addEventListener('click', () => {
  session++;
  run(async () => {
    switching = true;
    $('outbox').replaceChildren();
    sync();
    await api.logout();
    clearDesk();
    $('username').focus();
  });
});
$('composer').addEventListener('submit', (event) => {
  event.preventDefault();
  send($('message').value);
  $('message').value = '';
});
$('welcome').addEventListener('click', (event) => {
  const chip = event.target.closest('.chip');
  if (!chip) return;
  $('message').value = chip.textContent;
  $('message').focus();
});
$('confirm').addEventListener('click', () => decide(true));
$('reject').addEventListener('click', () => decide(false));
$('inbound').addEventListener('submit', (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const email = { from: $('inbound-from').value, subject: $('inbound-subject').value, body: $('inbound-body').value };
  run(async (live) => {
    try {
      await api.receiveEmail(email);
    } catch (error) {
      if (live()) $('inbound-status').textContent = error.message;
      throw error;
    }
    if (!live()) return;
    form.reset();
    $('inbound-status').textContent = 'Dodano do skrzynki.';
    await loadList('emails', live);
  });
});

$('vault-add').addEventListener('submit', (event) => {
  event.preventDefault();
  const secret = { class: $('vault-add-class').value, value: $('vault-add-value').value };
  submitForm(event.currentTarget, 'vault', () => api.addSecret(secret), 'Zapisano w sejfie.');
});
$('contact-add').addEventListener('submit', (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const contact = { name: $('contact-add-name').value, email: $('contact-add-email').value,
    trusted_for: new FormData(form).getAll('trusted_for') };
  submitForm(form, 'contacts', () => api.addContact(contact), 'Dodano kontakt.');
});

function goTo(target) {
  setTab(target);
  const started = session;
  loadTab(tab, () => started === session).then(() => { if (target === 'inbox') $('sent').scrollIntoView({ block: 'start' }); if (target === 'invoices') $('payments').scrollIntoView({ block: 'start' }); });
  $(`tab-${target}`).focus();
}

function askClear(open) {
  $('clear-confirm').hidden = !open;
  $('clear-history').hidden = open;
  $('clear-history').setAttribute('aria-expanded', String(open));
  (open ? $('clear-no') : $('clear-history')).focus();
}
$('clear-history').addEventListener('click', () => askClear(true));
$('clear-no').addEventListener('click', () => askClear(false));
$('clear-yes').addEventListener('click', () => run(async (live) => {
  step = 'Usuwam zapisaną rozmowę…';
  await api.clearHistory();
  if (!live()) return;
  $('messages').replaceChildren();
  lastDay = '';
  conversation = null;
  showConversations([]);
  askClear(false);
  $('message').focus();
}));

run(async (live) => {
  await refresh(live);
  if (user) await loadThread(live);
});
