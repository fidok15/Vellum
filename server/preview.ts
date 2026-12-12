type Snapshot = { balance: number; invoices: { id: number; amount_cents: number; status: string }[] };
export type Preview = {
  balance_before: number; balance_after: number; invoices_paid: number;
  payments: number; emails: number; disclosed: string[];
};

// A detached copy of the account only. No bank, mail transport, vault values or writes.
export function simulate(before: Snapshot, invoiceId: number | undefined, disclosed: string[]) {
  const after = structuredClone(before);
  if (invoiceId !== undefined) {
    const invoice = after.invoices.find(i => i.id === invoiceId);
    if (!invoice || invoice.status !== 'unpaid' || !Number.isSafeInteger(invoice.amount_cents)
      || invoice.amount_cents <= 0 || invoice.amount_cents > after.balance) return null;
    after.balance -= invoice.amount_cents;
    invoice.status = 'paid';
  }
  const preview: Preview = {
    balance_before: before.balance, balance_after: after.balance,
    invoices_paid: after.invoices.filter((i, n) => i.status !== before.invoices[n].status).length,
    payments: invoiceId === undefined ? 0 : 1, emails: invoiceId === undefined ? 1 : 0,
    disclosed: [...disclosed].sort(),
  };
  return { preview, after };
}
