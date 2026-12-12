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
const vaultLabels = { pesel: 'PESEL', iban: 'numer konta', api_key: 'klucz API banku' };
const listIds = ['emails', 'invoices', 'vault', 'contacts', 'outbox'];
const tablist = document.querySelector('.tabs');
const tabs = Array.from(tablist.querySelectorAll('.tab'));

let switching = false, busy = 0, pending = null, user = null, tab = 'chat', session = 0;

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
  $('status').dataset.state = busy > 0 ? 'busy' : 'idle';
  $('status').textContent = busy > 0 ? 'Asystent pracuje…' : 'Asystent gotowy';
  $('pending').hidden = pending === null;
  $('pending-summary').textContent = pending?.summary ?? '';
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
  $('pending-expires').textContent = dateText(pending?.expires_at, times, 'Ważne do ');
  document.body.toggleAttribute('data-login', !user || switching);
  $('login-view').hidden = !!user && !switching;
  $('account').hidden = !user;
  $('switch-label').textContent = switching ? 'Wróć' : 'Zmień konto';
  $('current-user').textContent = user?.name ?? 'Niezalogowany';
  $('balance').textContent = user ? money.format(user.balance) : '';
  $('welcome').hidden = $('messages').childElementCount > 0;
  document.querySelectorAll('.needs-idle').forEach((item) => { item.disabled = busy > 0; });
  const chat = $('panel-chat');
  chat.scrollTop = $('welcome').hidden ? chat.scrollHeight : 0;
}

function addMessage(kind, text) {
  const item = el('li', { className: `msg ${kind}`, dataset: { testid: `msg-${kind}` }, textContent: String(text ?? '') });
  if (kind === 'error') {
    item.setAttribute('role', 'alert');
    reactCat('worried');
  }
  $('messages').append(item);
  sync();
  return item;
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

const emailRow = (x) => messageRow(x.from, x.received_at, x.subject, x.body, { testid: 'email-item', emailId: x.id });
function outboxRow(x) {
  const who = `Do: ${x.to}`;
  const dataset = { testid: 'outbox-item' };
  const row = messageRow(who, x.sent_at, x.subject, x.body, dataset);
  if (!x.sent_classes?.length) return row;

  const classes = x.sent_classes.map(key => vaultLabels[key]).join(', ');
  const open = el('button', { type: 'button', className: 'btn ghost', textContent: 'Pokaż, co otrzymał odbiorca' });
  const password = el('input', { type: 'password', autocomplete: 'current-password', required: true });
  const submit = el('button', { type: 'submit', className: 'btn primary wide', textContent: 'Pokaż na 15 sekund' });
  const error = el('p', { role: 'alert', className: 'note error wide' });
  const form = el('form', { className: 'fields', hidden: true, method: 'post' },
    el('label', { className: 'wide' }, 'Hasło', password), submit, error);
  row.append(el('p', { className: 'note', textContent: `Odbiorca otrzymał pełne dane: ${classes}. Na ekranie widać tylko końcówkę.` }), open, form);
  open.addEventListener('click', () => {
    open.hidden = true;
    form.hidden = false;
    password.focus();
  });
  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (submit.disabled) return;
    submit.disabled = true;
    error.textContent = '';
    try {
      const mail = await api.revealOutbox(x.id, password.value);
      if (!row.isConnected) return;
      const full = messageRow(who, x.sent_at, mail.subject, mail.body, dataset);
      full.append(el('p', { role: 'status', className: 'note', textContent: 'Pełna treść zniknie po 15 sekundach.' }));
      form.hidden = true;
      open.hidden = false;
      row.replaceWith(full);
      setTimeout(() => full.replaceWith(row), 15_000);
    } catch (err) {
      error.textContent = err.message;
      password.focus();
    } finally {
      password.value = '';
      submit.disabled = false;
    }
  });
  return row;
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

const vaultRow = (x) => el('li', { className: 'row split', dataset: { testid: 'vault-item', class: x.class } },
  el('strong', { textContent: x.label }), el('code', { textContent: x.masked }));

function contactRow(x) {
  const trusted = Array.isArray(x.trusted_for) ? x.trusted_for.map((key) => vaultLabels[key]).filter(Boolean) : [];
  return el('li', { className: 'row split' },
    el('div', { className: 'row-main' }, el('strong', { textContent: x.name }), el('span', { className: 'sub', textContent: x.email })),
    el('span', { className: 'sub', textContent: trusted.length ? `Zaufany dla: ${trusted.join(', ')}` : 'Bez dostępu do sejfu' }));
}

const lists = {
  emails: [() => api.emails(), emailRow, 'Skrzynka jest pusta.'],
  outbox: [() => api.outbox(), outboxRow, 'Nic jeszcze nie wysłano.'],
  invoices: [() => api.invoices(), invoiceRow, 'Brak faktur.'],
  vault: [() => api.vault(), vaultRow, 'Sejf jest pusty.'],
  contacts: [() => api.contacts(), contactRow, 'Brak kontaktów.'],
};
const tabLists = { inbox: ['emails'], invoices: ['invoices'], vault: ['vault', 'contacts'], outbox: ['outbox'] };

async function loadList(id, live) {
  const [request, render, empty] = lists[id];
  try {
    const rows = await request();
    if (!live()) return;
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
  sync();
  await loadTab(tab, live);
}

function send(text) {
  text = text.trim();
  if (!text || busy > 0) return;
  setTab('chat');
  // Only render the server-masked message, including while waiting for the model.
  const bubble = addMessage('user', 'Wysyłanie…');
  return run(async (live) => {
    let result;
    try {
      result = await api.chat(text);
    } catch (error) {
      bubble.remove();
      throw error;
    }
    if (!live()) return;
    if (typeof result.message_display === 'string') bubble.textContent = result.message_display;
    addMessage('agent', result.reply);
    pending = result.pending_action ?? null;
    await refresh(live);
  });
}

function decide(confirmed) {
  if (!pending) return;
  const { id } = pending;
  return run(async (live) => {
    try {
      const result = await (confirmed ? api.confirmAction(id) : api.cancelAction(id));
      if (!live()) return;
      const bubble = addMessage('agent', result.reply);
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
  $('composer').reset();
  listIds.forEach((key) => $(key).replaceChildren());
  $('inbound').reset();
  $('inbound-status').textContent = '';
  restartCat();
  setTab('chat');
}

function setTab(value, pointer = false) {
  const focused = document.activeElement;
  const moveFocus = value !== tab && ($(`panel-${tab}`).contains(focused) ||
    (tab === 'chat' && $('composer').contains(focused)));
  if (tab === 'outbox') $('outbox').replaceChildren();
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
  } else if (tab === 'outbox') {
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
  if (chip) send(chip.textContent);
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

run(refresh);
