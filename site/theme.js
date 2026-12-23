// Light or dark. With no choice saved the page follows the system; the header's switch saves one.
// Loaded in the head, before the page paints, so a saved choice never flashes the other theme first.
'use strict';
(() => {
  const root = document.documentElement;
  const KEY = 'mohar-theme';
  try {
    const saved = localStorage.getItem(KEY);
    if (saved === 'light' || saved === 'dark') root.dataset.theme = saved;
  } catch { /* storage blocked: follow the system */ }
  const system = matchMedia('(prefers-color-scheme: light)');
  const current = () => root.dataset.theme || (system.matches ? 'light' : 'dark');
  const label = b => {
    const next = current() === 'dark' ? 'light' : 'dark';
    b.textContent = next === 'light' ? 'Light' : 'Dark';
    b.setAttribute('aria-label', `Use the ${next} theme`);
  };
  document.addEventListener('DOMContentLoaded', () => {
    const buttons = [...document.querySelectorAll('.theme-switch')];
    for (const b of buttons) {
      label(b);
      b.hidden = false;
      b.addEventListener('click', () => {
        root.dataset.theme = current() === 'dark' ? 'light' : 'dark';
        try { localStorage.setItem(KEY, root.dataset.theme); } catch { /* the choice lasts for this page only */ }
        buttons.forEach(label);
      });
    }
    system.addEventListener('change', () => buttons.forEach(label));
  });
})();
