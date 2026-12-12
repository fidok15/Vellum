// Jedyny moduł, który rozmawia z backendem. Ten sam origin, sesja w ciasteczku HttpOnly.
// Praca bez backendu: otwórz stronę z parametrem ?mock (ładuje mock.js o tych samych kształtach).

async function http(method, path, body) {
  let res;
  try {
    res = await fetch(path, {
      method,
      headers: body ? { 'Content-Type': 'application/json' } : undefined,
      body: body ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new Error('Brak połączenia z serwerem');
  }
  const data = await res.json().catch(() => null);
  if (!res.ok) throw new Error(data?.error ?? `Błąd serwera (${res.status})`);
  return data;
}

const real = {
  logout: () => http('POST', '/api/logout'),
  login: (userId, password) => http('POST', '/api/login', { user_id: userId, password }),
  me: () => http('GET', '/api/me'),
  chat: (message, conversation) => http('POST', '/api/chat', conversation ? { message, conversation_id: conversation } : { message }),
  history: (conversation) => http('GET', `/api/history${conversation ? `?conversation=${conversation}` : ''}`),
  conversations: () => http('GET', '/api/conversations'),
  clearHistory: () => http('POST', '/api/history/clear'),
  confirmAction: (id) => http('POST', `/api/actions/${encodeURIComponent(id)}/confirm`),
  cancelAction: (id) => http('POST', `/api/actions/${encodeURIComponent(id)}/cancel`),
  emails: () => http('GET', '/api/emails'),
  receiveEmail: (email) => http('POST', '/api/emails', email),
  invoices: () => http('GET', '/api/invoices'),
  ledger: () => http('GET', '/api/ledger'),
  outbox: () => http('GET', '/api/outbox'),
  revealOutbox: (id, password) => http('POST', `/api/outbox/${encodeURIComponent(id)}/reveal`, { password }),
  vault: () => http('GET', '/api/vault'),
  contacts: () => http('GET', '/api/contacts'),
  // Formularze zakładki Sejf: bezpośrednie żądania zalogowanego użytkownika, bez udziału asystenta.
  addContact: (contact) => http('POST', '/api/contacts', contact),
  setContactTrust: (id, trustedFor) => http('PATCH', `/api/contacts/${encodeURIComponent(id)}`, { trusted_for: trustedFor }),
  addSecret: (secret) => http('POST', '/api/vault', secret),
};

export const api = new URLSearchParams(location.search).has('mock')
  ? (await import('./mock.js')).mock
  : real;
