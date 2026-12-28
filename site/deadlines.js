// Each deadline tile says how far away its date is, counted in whole days from the reader's own
// clock (UTC dates, so the count doesn't shift with the time zone). Without script the line stays
// hidden and the dates alone remain.
const today = new Date();
const start = Date.UTC(today.getUTCFullYear(), today.getUTCMonth(), today.getUTCDate());
for (const el of document.querySelectorAll('.dl-left[data-until]')) {
  const [y, m, d] = el.dataset.until.split('-').map(Number);
  const days = Math.round((Date.UTC(y, m - 1, d) - start) / 86400000);
  if (!Number.isFinite(days)) continue;
  if (days > 1) el.textContent = `${days.toLocaleString('en-GB')}\u00a0days from today`;
  else if (days === 1) el.textContent = 'Tomorrow';
  else if (days === 0) el.textContent = 'Today';
  else el.textContent = 'In force';
  el.hidden = false;
}
