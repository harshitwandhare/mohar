import { readdirSync, readFileSync } from 'node:fs';
import { test, expect } from '@playwright/test';

test('first screen says what Mohar is and offers one action', async ({ page }) => {
  await page.goto('/');
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Trust, earned.');
  await expect(page.getByRole('link', { name: 'Watch an agent earn it' })).toBeVisible();
});

test('no console errors or failed requests on load', async ({ page }) => {
  const errors = [];
  page.on('console', m => { if (m.type() === 'error') errors.push(m.text()); });
  page.on('response', r => { if (r.status() >= 400) errors.push(`${r.status()} ${r.url()}`); });
  await page.goto('/');
  await page.waitForLoadState('networkidle');
  expect(errors).toEqual([]);
});

test('verified passes promote a capability; a gated failure demotes it to the bottom', async ({ page }) => {
  await page.goto('/');
  const next = page.getByRole('button', { name: 'Next task' });
  // Three capabilities take turns, so 24 tasks give the migration eight passes: two promotions.
  for (let i = 0; i < 24; i++) await next.click();
  const migrate = page.locator('.cap').filter({ hasText: 'Run migrations' });
  await expect(migrate.locator('.level')).toHaveText('Trusted');
  // From the top, a gated failure must drop all the way down, not one level.

  await page.getByRole('button', { name: 'Break a migration' }).click();
  await expect(migrate.locator('.level')).toHaveText('Ask first');
  await expect(migrate).toHaveClass(/demoted/);
});

test('receipts form a hash chain: each one differs and the list is newest first', async ({ page }) => {
  await page.goto('/');
  const next = page.getByRole('button', { name: 'Next task' });
  await next.click();
  await next.click();
  const items = page.locator('#receipts li');
  await expect(items).toHaveCount(2);
  await expect(items.first().locator('.stamp')).toHaveText('#2');
  const [a, b] = await items.locator('code').allTextContents();
  expect(a).toMatch(/^sha256 [0-9a-f]{32}/);
  expect(a).not.toEqual(b);
});

test('without WebGL or with reduced motion the still seal shows', async ({ browser }) => {
  const page = await browser.newPage({ reducedMotion: 'reduce' });
  await page.goto('http://localhost:4173/');
  await expect(page.locator('#seal3d img')).toBeVisible();
  await expect(page.locator('#seal3d canvas')).toHaveCount(0);
  await page.close();
});

test('once the 3D seal is drawn the still under it is hidden, so the two never show together', async ({ page }) => {
  await page.goto('/');
  // Engines without WebGL 2 keep the still, which the test above covers.
  const webgl = await page.evaluate(() => !!document.createElement('canvas').getContext('webgl2'));
  test.skip(!webgl, 'no WebGL 2 in this browser');
  await expect(page.locator('#seal3d canvas')).toHaveCount(1, { timeout: 20000 });
  await expect(page.locator('#seal3d')).toHaveClass(/(^| )shown( |$)/, { timeout: 8000 });
  await expect(page.locator('#seal3d img')).toBeHidden();
});

test('the story of the name lives on its own page, with every picture credited', async ({ page }) => {
  await page.goto('/name.html');
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Why Mohar');
  for (const img of await page.locator('main img').all()) {
    expect((await img.getAttribute('alt'))?.length).toBeGreaterThan(10);
  }
  const credits = page.locator('.credits');
  for (const word of ['Raigad', 'Jnanesvari', 'Shaniwar Wada']) await expect(credits).toContainText(word);
});

test('the main page stays about the product', async ({ page }) => {
  await page.goto('/');
  await expect(page.locator('.seal-story, .band')).toHaveCount(0);
  await expect(page.getByRole('link', { name: 'About the name' })).toHaveAttribute('href', 'name.html');
});

test('design page is built from docs/design.md, with a working contents list', async ({ page, request }) => {
  await page.goto('/design.html');
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Mohar design');
  await page.getByRole('navigation', { name: 'On this page' }).getByRole('link', { name: '7. Receipts' }).click();
  await expect(page).toHaveURL(/#7-receipts$/);
  const md = await request.get('/docs/design.md');
  expect(md.ok()).toBeTruthy();
  expect(await md.text()).toContain('## 4. Trust levels and the rules that move them');
});

test('llms.txt points agents at the markdown docs', async ({ request }) => {
  const res = await request.get('/llms.txt');
  expect(res.ok()).toBeTruthy();
  const body = await res.text();
  expect(body).toMatch(/^# Mohar/);
  expect(body).toContain('/docs/design.md');
});

const pages = ['/', '/dashboard.html', '/name.html', '/design-system.html', '/specimen.html', '/design.html', '/roadmap.html', '/integrations.html', '/compliance.html', '/engineering-bar.html', '/business-model.html', '/404.html'];

test('no page is wider than a 320px phone, and each has the same header', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 720 });
  for (const path of pages) {
    await page.goto(path);
    // On failure, name what sticks out, so the fix doesn't have to be guessed.
    const wide = await page.evaluate(() => {
      const W = document.documentElement.clientWidth;
      if (document.documentElement.scrollWidth <= W) return [];
      return [...document.querySelectorAll('body *')].filter(e => e.getBoundingClientRect().right > W + 0.5 && !e.closest('pre'))
        .slice(0, 6).map(e => `${e.tagName.toLowerCase()}.${e.className} ends at ${Math.round(e.getBoundingClientRect().right)}px: ${e.textContent.trim().slice(0, 30)}`);
    });
    expect(wide, `${path} scrolls sideways`).toEqual([]);
    const menu = page.locator('.menu');
    await expect(menu, `${path} has no menu`).toBeVisible();
    await menu.locator('summary').click();
    for (const name of ['Dashboard', 'Docs', 'Design', 'Roadmap', 'Integrations', 'Compliance', 'GitHub']) {
      await expect(page.getByRole('navigation', { name: 'Menu' }).getByRole('link', { name, exact: true })).toBeVisible();
    }
  }
});

test('every header leads to the team dashboard first, on one line wherever the links show', async ({ page }) => {
  for (const width of [1440, 901]) {
    await page.setViewportSize({ width, height: 800 });
    for (const path of pages) {
      await page.goto(path);
      const nav = await page.evaluate(() => {
        const bar = document.querySelector('.bar').getBoundingClientRect();
        const links = [...document.querySelectorAll('.bar > nav a')];
        const r = links.map(a => a.getBoundingClientRect());
        return {
          first: links[0]?.textContent, href: links[0]?.getAttribute('href'),
          current: links[0]?.getAttribute('aria-current'),
          rows: new Set(r.map(b => Math.round(b.top))).size,
          inside: r.every(b => b.left >= bar.left && b.right <= bar.right),
          clear: r[0].left > document.querySelector('.wordmark').getBoundingClientRect().right,
        };
      });
      expect(nav.first, path).toBe('Dashboard');
      expect(nav.href, path).toBe('dashboard.html');
      expect(nav.current, path).toBe(path.includes('dashboard') ? 'page' : null);
      expect(nav.rows, `${path} at ${width}px wraps its links`).toBe(1);
      expect(nav.inside && nav.clear, `${path} at ${width}px pushes links out of the bar`).toBe(true);
    }
  }
});

test('body text stays readable but not oversized on a phone', async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 812 });
  await page.goto('/');
  const size = await page.evaluate(() => parseFloat(getComputedStyle(document.body).fontSize));
  expect(size).toBeGreaterThanOrEqual(16);
  expect(size).toBeLessThanOrEqual(17);
});

test('header and footer links use the small step of the type scale', async ({ page }) => {
  await page.goto('/');
  const sizes = await page.evaluate(() => {
    const small = getComputedStyle(document.documentElement).getPropertyValue('--s-small').trim();
    const els = [...document.querySelectorAll('.bar > nav a, .colophon-rows dd a')];
    return { small, got: [...new Set(els.map(e => getComputedStyle(e).fontSize))], n: els.length };
  });
  expect(sizes.n).toBeGreaterThan(4);
  expect(sizes.got).toEqual([sizes.small]);
  // The Menu button only shows on narrow screens; WebKit can report a stale size while it's hidden.
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(page.locator('.menu summary')).toHaveCSS('font-size', sizes.small);
});

test('no text spills out of its box at phone, tablet or desktop width', async ({ page }) => {
  for (const width of [320, 768, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    for (const path of pages) {
      await page.goto(path);
      const spills = await page.evaluate(() => {
        const out = [];
        for (const e of document.querySelectorAll('main *, footer *')) {
          // Code blocks, tables and the contents chip row scroll on purpose.
          if (e.children.length || !e.textContent.trim() || e.closest('pre, table, .toc, svg')) continue;
          if (e.clientWidth && e.scrollWidth > e.clientWidth + 1) out.push(`${e.tagName} "${e.textContent.trim().slice(0, 30)}"`);
        }
        return out;
      });
      expect(spills, `${path} at ${width}px`).toEqual([]);
    }
  }
});

test('the trust meter fills as passes are verified, under the production CSP', async ({ page }) => {
  await page.goto('/');
  await page.getByRole('button', { name: 'Next task' }).click();
  const fill = page.locator('.cap').filter({ hasText: 'Edit docs' }).locator('.meter span');
  const ratio = async () => (await fill.boundingBox()).width / (await fill.locator('..').boundingBox()).width;
  // One pass of the eight needed to reach the top: an eighth of the meter, not empty and not full.
  await expect.poll(ratio).toBeGreaterThan(0.1);
  await expect.poll(ratio).toBeLessThan(0.15);
});

test('no example on the site or in the docs is dated after today', () => {
  // A receipt stamped in the future reads as made up, and honesty is the whole product.
  const today = new Date().toISOString().slice(0, 10);
  const files = [
    ...readdirSync('site').filter(f => f.endsWith('.html')).map(f => `site/${f}`),
    ...readdirSync('docs').filter(f => f.endsWith('.md')).map(f => `docs/${f}`),
  ];
  const late = files.flatMap(f =>
    (readFileSync(f, 'utf8').match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/g) ?? [])
      .filter(stamp => stamp.slice(0, 10) > today)
      .map(stamp => `${f}: ${stamp}`));
  expect(late).toEqual([]);
});

test('example hashes on the home page are full length and only cut by the browser', async ({ page }) => {
  // A hash typed as "7be1…c09a" looks hand-made; the page holds the real length and CSS shortens it.
  const html = readFileSync('site/index.html', 'utf8');
  expect(html.match(/(sha256|ed25519):[0-9a-zA-Z]*…/g) ?? []).toEqual([]);
  await page.goto('/');
  const hashes = await page.locator('.hash').evaluateAll(els => els.map(e => ({
    text: e.textContent,
    cut: e.scrollWidth > e.clientWidth,
  })));
  expect(hashes.length).toBe(5);
  for (const { text, cut } of hashes) {
    expect(text).toMatch(/^(sha256:|ed25519:)?([0-9a-f]{64}|[0-9a-f]{128})$/);
    expect(cut, text).toBe(true);
  }
});

test('a shortened hash ends at its ellipsis, with no blank cell after it', async ({ page }) => {
  // When the box is a fraction too narrow for its last character, the browser drops that character and
  // leaves its width empty, which puts a gap before the closing quote. Only the pixels show it.
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto('/');
  const hashes = page.locator('.hash');
  expect(await hashes.count()).toBe(5);
  for (let i = 0; i < 5; i++) {
    const hash = hashes.nth(i);
    const shot = (await hash.screenshot({ scale: 'css' })).toString('base64');
    const { blank, cell } = await hash.evaluate(async (el, b64) => {
      const bytes = Uint8Array.from(atob(b64), c => c.charCodeAt(0));
      const image = await createImageBitmap(new Blob([bytes], { type: 'image/png' }));
      const draw = Object.assign(document.createElement('canvas'), { width: image.width, height: image.height }).getContext('2d');
      draw.drawImage(image, 0, 0);
      const { data } = draw.getImageData(0, 0, image.width, image.height);
      const light = (x, y) => { const at = (y * image.width + x) * 4; return data[at] + data[at + 1] + data[at + 2]; };
      const paper = light(0, 0);
      let last = -1;
      for (let x = 0; x < image.width; x++) for (let y = 0; y < image.height; y++) if (Math.abs(light(x, y) - paper) > 90) last = x;
      draw.font = getComputedStyle(el).font;
      return { blank: last < 0 ? Infinity : image.width - 1 - last, cell: draw.measureText('0').width };
    }, shot);
    expect(blank, `hash ${i}: blank pixels after the ellipsis`).toBeLessThan(cell * 0.75);
  }
});

test('running text avoids one-word last lines and headings wrap evenly', async ({ page }) => {
  await page.goto('/');
  const support = await page.evaluate(() => ({
    pretty: CSS.supports('text-wrap', 'pretty'),
    balance: CSS.supports('text-wrap', 'balance'),
  }));
  test.skip(!support.pretty, 'this browser has no text-wrap: pretty and wraps greedily');
  const styles = await page.evaluate(() => {
    const wrap = sel => [...document.querySelectorAll(sel)].map(e => getComputedStyle(e).textWrapStyle);
    return { p: wrap('main p, main li, main dd'), h: wrap('h1, h2, h3') };
  });
  expect(styles.p.length).toBeGreaterThan(10);
  expect(new Set(styles.p)).toEqual(new Set(['pretty']));
  if (support.balance) expect(new Set(styles.h)).toEqual(new Set(['balance']));
});

// Balancing evens out line widths without reading the words, so it can leave an article at a line's end.
test('no heading breaks right after an article at any width', async ({ page }) => {
  await page.goto('/');
  for (const width of [320, 390, 768, 1024, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    await page.evaluate(() => document.fonts.ready);
    const lines = await page.evaluate(() => [...document.querySelectorAll('main h1, main h2, main h3')].flatMap(h => {
      const words = [];
      const walk = document.createTreeWalker(h, NodeFilter.SHOW_TEXT);
      for (let n; (n = walk.nextNode());) {
        for (const m of n.data.matchAll(/[^\s]+/g)) {
          const r = document.createRange();
          r.setStart(n, m.index); r.setEnd(n, m.index + m[0].length);
          words.push({ text: m[0], top: Math.round(r.getBoundingClientRect().top) });
        }
      }
      const out = [];
      for (const w of words) {
        const last = out[out.length - 1];
        if (last && Math.abs(last.top - w.top) < 4) last.text += ' ' + w.text;
        else out.push({ ...w });
      }
      return out.slice(0, -1).map(l => l.text);
    }));
    expect(lines.length, `wrapped headings at ${width}px`).toBeGreaterThan(0);
    expect(lines.filter(l => /(^| )(a|an|the)$/i.test(l)), `at ${width}px`).toEqual([]);
    if (width >= 768) expect(lines.filter(l => l.startsWith('What a')), `the receipt heading fits one line at ${width}px`).toEqual([]);
  }
});

test('figures that change while the simulator runs use tabular numerals', async ({ page }) => {
  await page.goto('/');
  await page.locator('#step').click();
  const styles = await page.evaluate(() =>
    ['.fig-tile .fig', '.cap .why .n', '.receipts .stamp', '.receipts strong'].map(sel => {
      const els = [...document.querySelectorAll(sel)];
      return { sel, n: els.length, tab: els.every(e => getComputedStyle(e).fontVariantNumeric.includes('tabular-nums')) };
    }));
  for (const { sel, n, tab } of styles) {
    expect(n, sel).toBeGreaterThan(0);
    expect(tab, sel).toBe(true);
  }
});

test('sentences in the simulator keep proportional punctuation around their tabular counts', async ({ page }) => {
  await page.goto('/');
  await page.locator('#step').click();
  const whys = await page.evaluate(() => [...document.querySelectorAll('.cap .why')].map(e => ({
    text: e.textContent,
    tab: getComputedStyle(e).fontVariantNumeric.includes('tabular-nums'),
    counts: [...e.querySelectorAll('.n')].map(n => n.textContent),
  })));
  expect(whys.length).toBeGreaterThan(0);
  for (const w of whys) {
    // A tabular full stop is as wide as a digit and reads as "yet ." at the end of a sentence.
    expect(w.tab, w.text).toBe(false);
    expect(w.counts, w.text).toEqual(w.text.match(/\d+/g) ?? []);
  }
  expect(whys.some(w => w.counts.length > 0)).toBe(true);
});

test('a number and its unit never break across lines', async ({ page }) => {
  await page.goto('/');
  const split = await page.evaluate(() => {
    const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, {
      acceptNode: n => ['SCRIPT', 'STYLE'].includes(n.parentElement.tagName) ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_ACCEPT,
    });
    const found = [];
    for (let n = walk.nextNode(); n; n = walk.nextNode()) {
      found.push(...(n.data.match(/\d+(?:\.\d+)? (?:ms|s|min|days?|hours?)(?![A-Za-z])/g) || []));
    }
    return found;
  });
  expect(split).toEqual([]);
});

test('the hero picture stays inside its box and the hint under it is on the first screen', async ({ page }) => {
  await page.goto('/');
  const box = await page.locator('#seal3d').boundingBox();
  for (const sel of ['#seal3d img', '#seal3d canvas']) {
    if (await page.locator(sel).count() === 0) continue;
    const b = await page.locator(sel).boundingBox();
    if (!b) continue;
    expect(Math.round(b.height), `${sel} height`).toBeLessThanOrEqual(Math.round(box.height) + 1);
    expect(Math.round(b.width), `${sel} width`).toBeLessThanOrEqual(Math.round(box.width) + 1);
  }
  const hint = await page.locator('.hint').boundingBox();
  const vh = page.viewportSize().height;
  expect(hint.y + hint.height, 'hint bottom').toBeLessThanOrEqual(vh);
});

// The still is the largest thing on the first screen, so its bytes are the page's first paint.
test('the hero still is a small WebP, asked for first', async ({ page, request }) => {
  await page.goto('/');
  const still = page.locator('#seal3d img');
  await expect(still).toHaveAttribute('fetchpriority', 'high');
  const src = await still.getAttribute('src');
  expect(src, 'served as WebP').toMatch(/\.webp$/);
  const res = await request.get(src);
  expect(res.headers()['content-type']).toBe('image/webp');
  const body = await res.body();
  expect(body.subarray(8, 12).toString('latin1'), 'the bytes are WebP too').toBe('WEBP');
  expect(body.length, 'under 45 KB').toBeLessThan(45 * 1024);
  expect(await still.evaluate(img => [img.naturalWidth, img.naturalHeight]), 'the same render as before').toEqual([903, 932]);
});

// On a 390x844 phone the stamp is the first thing after the two buttons. If copy or spacing grows above
// it, the signature picture drops below the first screen and the page opens on text alone.
test('on a phone the whole stamp is on the first screen', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('/');
  const seal = await page.locator('#seal3d').boundingBox();
  expect(seal.height, 'stamp box height').toBeGreaterThan(200);
  expect(seal.y, 'stamp top').toBeGreaterThanOrEqual(0);
  expect(seal.y + seal.height, 'stamp bottom').toBeLessThanOrEqual(844);
});

test('every page uses the gold seal for its icons and header mark, and each one loads', async ({ page, request }) => {
  const pages = readdirSync('site').filter(f => f.endsWith('.html'));
  for (const p of pages) {
    await page.goto('/' + p);
    const refs = await page.evaluate(() => [
      ...[...document.querySelectorAll('link[rel~="icon"], link[rel="apple-touch-icon"]')].map(l => l.getAttribute('href')),
      ...[...document.querySelectorAll('.wordmark img')].map(i => i.getAttribute('src')),
    ]);
    expect(refs.length, p).toBeGreaterThanOrEqual(3);
    for (const ref of refs) {
      expect(ref, `${p}: ${ref}`).toMatch(/(^|\/)(favicon\.ico|assets\/brand\/[\w-]+\.png)$/);
      const res = await request.get(new URL(ref, page.url()).href);
      expect(res.status(), `${p}: ${ref}`).toBe(200);
    }
  }
  const manifest = await (await request.get('/site.webmanifest')).json();
  for (const icon of manifest.icons) {
    expect(icon.src).toMatch(/^\/assets\/brand\//);
    expect((await request.get(icon.src)).status()).toBe(200);
  }
});

test('the app icon has a maskable version whose mark stays inside the safe circle', async ({ page, request }) => {
  // Android crops a maskable icon to its own shape and keeps only the centre circle of 80% of the
  // width, so the icon must be opaque and everything outside that circle plain ground.
  const manifest = await (await request.get('/site.webmanifest')).json();
  const maskable = manifest.icons.filter(i => (i.purpose || '').split(' ').includes('maskable'));
  expect(maskable).toHaveLength(1);
  expect(maskable[0].sizes).toBe('512x512');
  await page.goto('/');
  const found = await page.evaluate(async src => {
    const img = new Image();
    img.src = src;
    await img.decode();
    const c = document.createElement('canvas');
    c.width = img.naturalWidth;
    c.height = img.naturalHeight;
    const ctx = c.getContext('2d');
    ctx.drawImage(img, 0, 0);
    const { data } = ctx.getImageData(0, 0, c.width, c.height);
    const ground = [data[0], data[1], data[2]];
    const r = c.width * 0.4;
    let transparent = 0, inked = 0, outside = 0;
    for (let y = 0; y < c.height; y++) {
      for (let x = 0; x < c.width; x++) {
        const i = (y * c.width + x) * 4;
        if (data[i + 3] < 255) transparent++;
        const off = Math.abs(data[i] - ground[0]) + Math.abs(data[i + 1] - ground[1]) + Math.abs(data[i + 2] - ground[2]);
        if (off <= 6) continue;
        inked++;
        if (Math.hypot(x + 0.5 - c.width / 2, y + 0.5 - c.height / 2) > r) outside++;
      }
    }
    return { size: `${c.width}x${c.height}`, ground, transparent, inked, outside };
  }, maskable[0].src);
  expect(found.size).toBe('512x512');
  expect(found.ground).toEqual([22, 19, 15]);
  expect(found.transparent).toBe(0);
  expect(found.inked).toBeGreaterThan(512 * 512 / 4);
  expect(found.outside).toBe(0);
});

test('every control on each page shows a focus ring at 3:1 or more against what is behind it', async ({ page, browserName }, info) => {
  // WebKit only tabs to links with a system setting turned on, and phones have no Tab key.
  test.skip(browserName === 'webkit' || info.project.name === 'mobile', 'no keyboard tab order to walk');
  const pages = readdirSync('site').filter(f => f.endsWith('.html'));
  for (const file of pages) {
    await page.goto('/' + (file === 'index.html' ? '' : file));
    const total = await page.locator('a[href], button, input, select, textarea, [tabindex]:not([tabindex="-1"])').count();
    const missing = [];
    let seen = 0;
    for (let i = 0; i < total + 2 && seen < total; i++) {
      await page.keyboard.press('Tab');
      const ring = await page.evaluate(() => {
        const el = document.activeElement;
        if (!el || el === document.body) return null;
        const s = getComputedStyle(el);
        const r = el.getBoundingClientRect();
        // The ring sits outside the control, so it is read against the first opaque surface behind it.
        const rgb = c => (c.match(/[\d.]+/g) || []).map(Number);
        const lum = c => {
          const [R, G, B] = c.slice(0, 3).map(v => (v /= 255) <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4);
          return 0.2126 * R + 0.7152 * G + 0.0722 * B;
        };
        let behind = rgb(getComputedStyle(document.body).backgroundColor);
        for (let e = el.parentElement; e; e = e.parentElement) {
          const c = rgb(getComputedStyle(e).backgroundColor);
          if (c.length >= 3 && (c[3] === undefined || c[3] > 0.5)) { behind = c; break; }
        }
        const [hi, lo] = [lum(rgb(s.outlineColor)), lum(behind)].sort((a, b) => b - a);
        return {
          name: el.tagName + ' ' + (el.textContent || el.getAttribute('aria-label') || '').trim().slice(0, 40),
          ring: s.outlineStyle !== 'none' && parseFloat(s.outlineWidth) >= 2 && (hi + 0.05) / (lo + 0.05) >= 3,
          shown: r.width > 0 && r.height > 0,
        };
      });
      if (!ring) continue;
      seen++;
      if (!ring.ring || !ring.shown) missing.push(ring.name);
    }
    expect(missing, file).toEqual([]);
  }
});

test('on a phone every control outside running text is at least 44px each way', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  const files = readdirSync('site').filter(f => f.endsWith('.html'));
  const small = [];
  for (const file of files) {
    await page.goto('/' + (file === 'index.html' ? '' : file));
    small.push(...(await page.evaluate(() => {
      // A link inside a sentence is exempt (WCAG 2.5.5): enlarging it would push the lines apart.
      const inline = el => el.tagName === 'A' && el.closest('p, li, td, dd, figcaption, blockquote');
      return [...document.querySelectorAll('a[href], button, summary, input, select, textarea')]
        .filter(el => !inline(el))
        .map(el => ({ el, r: el.getBoundingClientRect() }))
        .filter(({ el, r }) => r.width > 0 && r.height > 0 && getComputedStyle(el).visibility !== 'hidden')
        .filter(({ r }) => r.width < 44 - 0.5 || r.height < 44 - 0.5)
        .map(({ el, r }) => `${el.tagName.toLowerCase()} "${(el.textContent || el.getAttribute('aria-label') || '').trim().slice(0, 30)}" ${Math.round(r.width)}x${Math.round(r.height)}`);
    })).map(m => `${file}: ${m}`));
  }
  expect(small).toEqual([]);
});

// Sections fade up as they scroll in. Under reduced motion the old override lost to the more specific
// `.js .reveal > *`, so every section below the fold sat at 40% and shifted 12px. With reduced motion,
// or with JavaScript off, nothing may wait for a scroll.
for (const [name, options] of [['reduced motion', { reducedMotion: 'reduce' }], ['no JavaScript', { javaScriptEnabled: false }]]) {
  test(`with ${name} every section is fully visible before it is scrolled to`, async ({ browser }) => {
    const page = await browser.newPage(options);
    await page.goto('/');
    const faded = await page.$$eval('main > section > *', els => els
      .map(el => ({ el, s: getComputedStyle(el) }))
      .filter(({ s }) => s.opacity !== '1' || s.transform !== 'none')
      .map(({ el, s }) => `${el.tagName.toLowerCase()}.${el.className} opacity ${s.opacity} ${s.transform}`));
    expect(faded).toEqual([]);
    await page.close();
  });
}

// The closing section said "shipped in 0.1 ... the trust engine is next" for a week after 0.2 shipped
// the trust engine. The release the home page names must be the newest one in the changelog.
test('the home page names the newest release', () => {
  const newest = readFileSync('CHANGELOG.md', 'utf8').match(/^## \[(\d+\.\d+)\.\d+\]/m)[1];
  const named = [...readFileSync('site/index.html', 'utf8').matchAll(/\bship(?:ped)? in (\d+\.\d+)\b/g)].map(m => m[1]);
  expect(named.length).toBeGreaterThan(0);
  expect(named).toEqual(named.map(() => newest));
});

// The trust ladder note quotes the benchmark. Its numbers must be the ones in the committed results, so a
// change to the trust rules that moves them also has to change the page.
test('the trust ladder note quotes the committed benchmark results', async ({ page }) => {
  const r = JSON.parse(readFileSync('crates/mohar-bench/results.json', 'utf8'));
  const p = Object.fromEntries(r.policies.map(x => [x.policy, x]));
  const n = x => Math.round(x).toLocaleString('en-US');
  await page.goto('/');
  const note = (await page.locator('.note', { hasText: 'simulated benchmark' }).first().innerText()).replace(/\s+/g, ' ');
  expect(note).toContain(`about ${n(p.mohar.prompts_per_1000)} times per 1,000 actions`);
  expect(note).toContain(`let ${n(p.mohar.incidents_per_1000)} failures per 1,000 run`);
  expect(note).toContain(`(${n(p.always_ask.incidents_per_1000)} when every action is asked, ${n(p.static_allowlist.incidents_per_1000)} under a static allowlist)`);
  expect(note).toContain(`in ${(p.mohar.promotions.false_promotion_rate * 100).toFixed(1)}% of promotions`);
  // The link goes to the write-up, which explains the method and the limits, not to the harness's folder.
  const href = await page.locator('.note a', { hasText: 'simulated benchmark' }).getAttribute('href');
  expect(href).toBe('https://github.com/harshitwandhare/mohar/blob/main/docs/benchmark.md');
  expect(readFileSync('docs/benchmark.md', 'utf8')).toContain('<!-- results:start -->');
});

// Checklist item 16. The rendered text of every page, docs included, so copy pulled in from docs/*.md
// or written by a script is checked too.
const STOCK = ['seamless', 'supercharge', 'delve', 'leverage', 'robust', 'game-changer', 'game changer', 'cutting-edge', 'unlock', 'revolutioni', 'effortless'];
test('no page uses an em-dash or stock marketing words', async ({ page }) => {
  for (const name of readdirSync('site').filter(f => f.endsWith('.html'))) {
    await page.goto('/' + name);
    const text = (await page.locator('body').innerText()).toLowerCase();
    expect(text, `${name} has an em-dash`).not.toContain('\u2014');
    for (const word of STOCK) expect(text, `${name} says "${word}"`).not.toContain(word);
  }
});

// The markdown the docs site and GitHub show. Code blocks and tables are left out, since a semicolon or
// a bold cell there is syntax, not style.
const PROSE = ['README.md', 'AGENTS.md', 'CONTRIBUTING.md', 'SECURITY.md', 'SUPPORT.md', 'GOVERNANCE.md',
  'spec/receipts-v1.md', 'crates/mohar-bench/README.md',
  ...readdirSync('docs').filter(f => f.endsWith('.md')).map(f => 'docs/' + f)];
const DOC_STOCK = [...STOCK, 'comprehensive', 'empower', 'elevate', 'tapestry', 'transformative', 'utilize'];
function proseLines(file) {
  let fence = false;
  return readFileSync(file, 'utf8').split('\n').map((line, i) => [i + 1, line]).filter(([, line]) => {
    if (line.trimStart().startsWith('```')) { fence = !fence; return false; }
    return !fence && !line.trimStart().startsWith('|');
  });
}
test('the docs are written in plain sentences', () => {
  for (const file of PROSE) {
    for (const [n, line] of proseLines(file)) {
      const at = `${file}:${n}`;
      expect(line, `${at} has an em-dash`).not.toContain('\u2014');
      expect(line, `${at} joins sentences with a semicolon`).not.toMatch(/[a-z)`]; [a-z`]/);
      expect(line, `${at} is a bold-label bullet`).not.toMatch(/^\s*([-*]|\d+\.) \*\*[^*]+\*\*[:.]?\s/);
      for (const word of DOC_STOCK) expect(line.toLowerCase(), `${at} says "${word}"`).not.toContain(word);
    }
  }
});

test('the demo video is self-hosted, waits for a click and has a poster and caption', async ({ page, request }) => {
  await page.goto('/');
  const video = page.locator('#run video');
  await expect(video).toHaveAttribute('preload', 'none');
  await expect(video).not.toHaveAttribute('autoplay', /.*/);
  expect(await video.evaluate(v => v.muted)).toBe(true);
  await expect(page.locator('#run figcaption')).toContainText('asciinema');
  for (const src of ['assets/demo/mohar-cli.mp4', 'assets/demo/mohar-cli-poster.jpg']) {
    const res = await request.get('/' + src);
    expect(res.status(), src).toBe(200);
  }
  const box = await video.boundingBox();
  expect(box.width).toBeGreaterThan(200);
});

test('the closing section gives both installs and a way to try it with a team', async ({ page }) => {
  await page.goto('/');
  const cta = page.locator('.cta-main');
  const blocks = cta.locator('pre');
  await expect(blocks).toHaveCount(2);
  await expect(blocks.nth(0)).toContainText('mohar-cli-installer.sh');
  await expect(blocks.nth(1)).toContainText('/plugin marketplace add harshitwandhare/mohar');
  await expect(blocks.nth(1)).toContainText('/plugin install mohar@mohar');
  await expect(cta).toContainText('Windows');
  await expect(cta.locator('a[href$="issues/new?template=try.yml"]')).toHaveCount(1);
});

// The footer reads as the page's last receipt: field names quoted like the receipt's JSON keys,
// on a glass card, with every link a full tap target.
test('the footer is a receipt card of quoted fields with full-size links', async ({ page }) => {
  for (const width of [1440, 390]) {
    await page.setViewportSize({ width, height: 900 });
    await page.goto('/');
    const keys = await page.locator('.colophon-rows dt').allTextContents();
    expect(keys).toEqual(['"product"', '"project"', '"community"', '"about"', '"license"']);
    await expect(page.locator('footer .colophon')).toHaveClass(/glass/);
    await expect(page.locator('footer .blocks')).toHaveCount(0);
    const small = await page.locator('.colophon-rows dd a').evaluateAll(as => as.filter(a => {
      const r = a.getBoundingClientRect(); return r.height < 44 || r.width < 24;
    }).map(a => a.textContent));
    expect(small, `${width}px`).toEqual([]);
  }
});

test('the integrations board shows which ones ship and which are planned', async ({ page }) => {
  await page.goto('/');
  const tiles = page.locator('.fit-tile');
  await expect(tiles).toHaveCount(8);
  const shipped = page.locator('.fit-tile.ships');
  await expect(shipped.locator('span:first-child')).toHaveText(['Claude Code hooks', 'MCP servers']);
  await expect(shipped.locator('.fit-state')).toHaveText(['Ships today', 'Ships today, stdio and local HTTP']);
  const next = page.locator('.fit-tile.next');
  await expect(next.locator('span:first-child')).toHaveText(['Google ADK', 'OpenAI Codex']);
  await expect(next.locator('.fit-state')).toHaveText(Array(2).fill('On main, next release'));
  const planned = page.locator('.fit-tile:not(.ships):not(.next)');
  await expect(planned.locator('.fit-state')).toHaveText(Array(4).fill('Planned'));
  // A tile may say it ships only once the changelog names the work under a released version.
  const changelog = readFileSync('CHANGELOG.md', 'utf8');
  const released = changelog.slice(changelog.search(/^## \[\d/m));
  // "Next release" stays true only while the Unreleased section names the work. After a release it
  // moves under a version, this fails, and the tile has to say it ships.
  const unreleased = changelog.slice(changelog.indexOf('## [Unreleased]'), changelog.search(/^## \[\d/m));
  for (const term of await next.evaluateAll(els => els.map(el => el.dataset.changelog))) {
    expect(unreleased, `"${term}" is in the Unreleased section`).toContain(term);
  }
  const ok = await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue('--ok').trim());
  for (const colour of await next.locator('.fit-state').evaluateAll(els => els.map(el => getComputedStyle(el).color))) {
    expect(colour, 'the next-release state is marked in the ok colour').toBe(
      `rgb(${[1, 3, 5].map(i => parseInt(ok.slice(i, i + 2), 16)).join(', ')})`);
  }
  const terms = await page.locator('.fit-tile.ships[data-changelog]').evaluateAll(els => els.map(el => el.dataset.changelog));
  expect(terms).toEqual(['mohar mcp-proxy']);
  for (const term of terms) expect(released, `"${term}" is in a released section`).toContain(term);
  const ground = await planned.first().evaluate(el => getComputedStyle(el).backgroundColor);
  for (const g of await shipped.evaluateAll(els => els.map(el => getComputedStyle(el).backgroundColor))) {
    expect(g, 'the ones that ship stand out').not.toBe(ground);
  }
});

// The deadlines are the reason a team adopts this before 2028. A date on the home page that the
// compliance page doesn't give, or gives differently, is a claim nobody checked.
test('the deadlines section gives only dates the compliance page gives, and says it is not legal advice', async ({ page }) => {
  await page.goto('/');
  const section = page.locator('section.deadlines');
  await expect(section.getByRole('heading', { level: 2 })).toBeVisible();
  const dates = (await section.locator('.dl-date').allTextContents()).map(d => d.replace(/\s+/g, ' ').trim());
  expect(dates).toEqual(['2 December 2027', '11 December 2027', '2 August 2028']);
  const compliance = readFileSync('docs/compliance.md', 'utf8');
  for (const d of dates) expect(compliance, `docs/compliance.md gives ${d}`).toContain(`**${d}**`);
  for (const tile of await section.locator('.dl-tile').all()) {
    await expect(tile.locator('.dl-rule'), 'each date names its rule').not.toBeEmpty();
    await expect(tile.locator('.dl-gives'), 'and what Mohar gives for it').not.toBeEmpty();
  }
  await expect(section).toContainText('not legal advice');
  await expect(section.getByRole('link', { name: 'compliance page' })).toHaveAttribute('href', 'compliance.html');
});

test('the AI Act deadline links to the view that shows the evidence for Articles 12 and 14', async ({ page }) => {
  await page.goto('/');
  const tile = page.locator('section.deadlines .dl-tile').first();
  await expect(tile.locator('.dl-rule')).toContainText('AI Act');
  const link = tile.getByRole('link', { name: 'project lead’s view' });
  await expect(link).toHaveAttribute('href', 'dashboard.html#lead');
  // The tile says the view runs on a sample, and the view it opens says so too.
  await expect(tile).toContainText('sample log');
  // It names the export an auditor gets. While the command is unreleased it says so, and once a
  // release names it this fails, so the sentence is brought up to date.
  const next = tile.locator('.dl-next');
  await expect(next).toContainText('mohar export');
  await expect(next).toContainText('goes out with the next release');
  const changelog = readFileSync('CHANGELOG.md', 'utf8');
  const unreleased = changelog.slice(changelog.indexOf('## [Unreleased]'), changelog.search(/^## \[\d/m));
  expect(unreleased, 'mohar export is still unreleased').toContain(await next.getAttribute('data-changelog'));
  expect(readFileSync('docs/cli.md', 'utf8')).toContain('## `mohar export --from <YYYY-MM-DD> --to <YYYY-MM-DD> --out <folder>`');
  await link.click();
  await page.waitForSelector('body[data-ready=true]');
  await expect(page.getByRole('tab', { name: 'Project lead', exact: true })).toHaveAttribute('aria-selected', 'true');
  for (const n of ['12', '14']) {
    const art = page.locator('#view-lead .article', { hasText: `Article ${n}` });
    await expect(art).toBeVisible();
    await expect(art.locator('p').last()).not.toBeEmpty();
  }
  await expect(page.locator('body')).toContainText(/sample/i);
});

// The day count is the only figure on the home page that depends on the reader's clock. It must be
// worked out from the tile's own date, and a date that has passed must never show a count.
test('each deadline says how many days away it is, from the date it shows', async ({ page }) => {
  const now = '2026-12-28T23:30:00Z';
  await page.clock.setFixedTime(new Date(now));
  await page.goto('/');
  const tiles = page.locator('section.deadlines .dl-tile');
  await expect(tiles).toHaveCount(3);
  const months = { January: 0, February: 1, March: 2, April: 3, May: 4, June: 5, July: 6, August: 7, September: 8, October: 9, November: 10, December: 11 };
  const start = Date.UTC(2026, 11, 28);
  for (const tile of await tiles.all()) {
    const [d, m, y] = (await tile.locator('.dl-date').textContent()).replace(/\s+/g, ' ').trim().split(' ');
    const days = Math.round((Date.UTC(Number(y), months[m], Number(d)) - start) / 86400000);
    expect(days, 'the dates are all ahead of this clock').toBeGreaterThan(1);
    const left = tile.locator('.dl-left');
    await expect(left).toBeVisible();
    await expect(left).toHaveText(`${days.toLocaleString('en-GB')}\u00a0days from today`);
  }
  await expect(tiles.first().locator('.dl-left')).toHaveText('339\u00a0days from today');

  await page.clock.setFixedTime(new Date('2027-12-11T08:00:00Z'));
  await page.reload();
  await expect(tiles.locator('.dl-left')).toHaveText(['In force', 'Today', '235\u00a0days from today']);
});

test('without script the deadlines show their dates and no day count', async ({ browser }) => {
  const context = await browser.newContext({ javaScriptEnabled: false });
  const page = await context.newPage();
  await page.goto('/');
  await expect(page.locator('section.deadlines .dl-date').first()).toBeVisible();
  for (const left of await page.locator('section.deadlines .dl-left').all()) await expect(left).toBeHidden();
  await context.close();
});

test('the wordmark sits on the body size step', async ({ page }) => {
  await page.goto('/');
  const sizes = await page.evaluate(() => [
    getComputedStyle(document.querySelector('.wordmark')).fontSize,
    getComputedStyle(document.body).fontSize,
  ]);
  expect(sizes[0]).toBe(sizes[1]);
});

test('a capability level in the simulator sits on the same title step as an integration name', async ({ page }) => {
  await page.goto('/');
  const sizes = await page.evaluate(() => [
    getComputedStyle(document.querySelector('.cap .level')).fontSize,
    getComputedStyle(document.querySelector('.fit-tile')).fontSize,
  ]);
  expect(sizes[0]).toBe(sizes[1]);
});

test('a stage duration in the loop diagram sits on the title step', async ({ page }) => {
  await page.goto('/');
  const sizes = await page.evaluate(() => [
    getComputedStyle(document.querySelector('.stage .dur')).fontSize,
    getComputedStyle(document.querySelector('.cap .level')).fontSize,
  ]);
  expect(sizes[0]).toBe(sizes[1]);
});

test('each note under the loop diagram lines up with its step', async ({ page }) => {
  for (const width of [1440, 1024, 768]) {
    await page.setViewportSize({ width, height: 900 });
    await page.goto('/');
    const [steps, notes] = await page.evaluate(() => ['.stages > *', '.stage-notes > *'].map(sel =>
      [...document.querySelectorAll(sel)].map(el => {
        const r = el.getBoundingClientRect();
        return [r.left, r.right];
      })));
    expect(steps, `four steps at ${width}px`).toHaveLength(4);
    expect(notes, `a note for each step at ${width}px`).toHaveLength(4);
    steps.forEach(([left, right], i) => {
      expect(right - left, `step ${i + 1} shows at ${width}px`).toBeGreaterThan(0);
      expect(Math.abs(notes[i][0] - left), `left edge of note ${i + 1} at ${width}px`).toBeLessThan(1);
      expect(Math.abs(notes[i][1] - right), `right edge of note ${i + 1} at ${width}px`).toBeLessThan(1);
    });
  }
});

test('inline code in the tiles and the closing section sits on the 16px step at every width', async ({ page }) => {
  for (const width of [1440, 768, 390]) {
    await page.setViewportSize({ width, height: 900 });
    await page.goto('/');
    const sizes = await page.evaluate(() =>
      [...document.querySelectorAll('.field-tile code, .cta-main p code')].map((c) => getComputedStyle(c).fontSize));
    expect(sizes.length).toBeGreaterThan(0);
    for (const s of sizes) expect(s, `at ${width}px`).toBe('16px');
  }
});

test('each page shares its own title and description', async ({ request }) => {
  // A link preview should describe the page it links to; a copied head once gave the 404 page the
  // description of the page about the name.
  const seen = new Map();
  for (const path of pages) {
    const html = await (await request.get(path)).text();
    const meta = (attr, key) => html.match(new RegExp(`<meta ${attr}="${key}" content="([^"]*)"`))?.[1];
    const title = html.match(/<title>([^<]*)<\/title>/)?.[1];
    expect(meta('property', 'og:title'), `${path} og:title`).toBe(title);
    const description = meta('property', 'og:description');
    expect(description, `${path} og:description`).toBeTruthy();
    expect(seen.get(description), `${path} shares its og:description with`).toBeUndefined();
    seen.set(description, path);
  }
});

// Checklist item 17: the link preview card. Every page must point at our own production host, the
// image must be a PNG of exactly the size the page declares, and small enough that previews load it.
test('every page has a link preview image of the declared size, under 300 KB', async ({ request }) => {
  for (const path of pages) {
    const html = await (await request.get(path)).text();
    const meta = key => html.match(new RegExp(`<meta property="og:image${key}" content="([^"]*)"`))?.[1];
    const url = meta('');
    expect(url, `${path} og:image`).toMatch(/^https:\/\/mohar-liard\.vercel\.app\/assets\//);
    expect(meta(':alt'), `${path} og:image:alt`).toBeTruthy();
    expect([meta(':width'), meta(':height')], `${path} declared size`).toEqual(['1200', '630']);
    const png = await (await request.get(new URL(url).pathname)).body();
    expect(png.subarray(1, 4).toString(), `${path} og:image is a PNG`).toBe('PNG');
    expect([png.readUInt32BE(16), png.readUInt32BE(20)], `${path} og:image size`)
      .toEqual([Number(meta(':width')), Number(meta(':height'))]);
    expect(png.length, `${path} og:image bytes`).toBeLessThan(300 * 1024);
  }
});

// Checklist item 11: the 3D seal draws nothing while it is scrolled out of view, and draws again when
// it comes back. Counted at the WebGL calls, so a loop that keeps rendering off screen fails.
test('the 3D seal stops drawing while scrolled away and starts again when it is back', async ({ page }) => {
  await page.addInitScript(() => {
    window.__draws = 0;
    const proto = window.WebGL2RenderingContext && WebGL2RenderingContext.prototype;
    if (!proto) return;
    for (const name of ['drawElements', 'drawArrays', 'drawElementsInstanced', 'drawArraysInstanced']) {
      const original = proto[name];
      proto[name] = function (...args) { window.__draws++; return original.apply(this, args); };
    }
  });
  await page.goto('/');
  const webgl = await page.evaluate(() => !!document.createElement('canvas').getContext('webgl2'));
  test.skip(!webgl, 'no WebGL 2 in this browser');
  await expect(page.locator('#seal3d')).toHaveClass(/(^| )shown( |$)/, { timeout: 20000 });
  await expect.poll(() => page.evaluate(() => window.__draws)).toBeGreaterThan(0);
  await page.evaluate(() => window.scrollTo(0, document.body.scrollHeight));
  await expect(page.locator('#seal3d')).not.toBeInViewport();
  await page.waitForTimeout(300);
  const away = await page.evaluate(() => window.__draws);
  await page.waitForTimeout(1000);
  expect(await page.evaluate(() => window.__draws)).toBe(away);
  await page.evaluate(() => window.scrollTo(0, 0));
  await expect.poll(() => page.evaluate(() => window.__draws), { timeout: 5000 }).toBeGreaterThan(away);
});

// Checklist item 7: the scroll reveal is only for people who allow motion and run scripts. Without
// scripts, or with reduced motion, every revealed heading and paragraph is there at full strength and
// in place on load, including the ones far below the first screen.
for (const [name, options] of [
  ['scripts off', { javaScriptEnabled: false }],
  ['reduced motion', { reducedMotion: 'reduce' }],
]) {
  test(`with ${name} every revealed block is fully shown without scrolling`, async ({ browser }) => {
    const context = await browser.newContext(options);
    const page = await context.newPage();
    await page.goto('http://localhost:4173/');
    const blocks = await page.evaluate(() => [...document.querySelectorAll('.reveal > *')].map(e => {
      const s = getComputedStyle(e);
      return { tag: e.tagName, text: e.textContent.trim().slice(0, 40), opacity: s.opacity, transform: s.transform };
    }));
    expect(blocks.length).toBeGreaterThan(10);
    expect(blocks.filter(b => b.opacity !== '1' || b.transform !== 'none')).toEqual([]);
    await context.close();
  });
}

test('the receipt fills its tile and no tile on the board leaves a hole', async ({ page }) => {
  for (const width of [1440, 1024]) {
    await page.setViewportSize({ width, height: 900 });
    await page.goto('/');
    const { used, gaps } = await page.evaluate(() => {
      const board = document.querySelector('.receipt-board');
      const json = board.querySelector('.receipt-json');
      const height = el => el.getBoundingClientRect().height;
      const gap = parseFloat(getComputedStyle(board).rowGap);
      // Each tile with the gap to its right and below; the board with one more gap on both sides.
      const tiles = [...board.children].reduce((sum, el) => {
        const r = el.getBoundingClientRect();
        return sum + (r.width + gap) * (r.height + gap);
      }, 0);
      const b = board.getBoundingClientRect();
      return { used: height(json.querySelector('code')) / height(json), gaps: 1 - tiles / ((b.width + gap) * (b.height + gap)) };
    });
    expect(used, `at ${width}px the text fills most of the receipt tile's height`).toBeGreaterThan(0.7);
    expect(Math.abs(gaps), `at ${width}px the tiles cover the board`).toBeLessThan(0.01);
  }
});

test('the example receipt shows every line without scrolling sideways, and copies as the same JSON', async ({ page }) => {
  let first;
  for (const width of [320, 375, 390, 768, 1024, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    await page.goto('/');
    const got = await page.evaluate(() => {
      const pre = document.querySelector('.receipt-json');
      const shown = [...pre.querySelectorAll('.nb')].filter(e => getComputedStyle(e).display !== 'none');
      return { hidden: pre.scrollWidth - pre.clientWidth, text: pre.innerText, breaks: shown.length };
    });
    expect(got.hidden, `at ${width}px no part of the receipt is past the edge`).toBeLessThanOrEqual(1);
    const parsed = JSON.parse(got.text);
    first ??= parsed;
    expect(parsed, `at ${width}px the receipt copies as the same JSON`).toEqual(first);
    if (width === 768 || width === 1440) expect(got.breaks, `at ${width}px the receipt keeps its wide layout`).toBe(0);
    const indent = Math.max(...got.text.split('\n').map(l => l.match(/^ */)[0].length));
    if (got.breaks) expect(indent, `at ${width}px the broken lines drop the wide alignment`).toBe(4);
  }
});

test('the approval terminal keeps every line on one row, breaking only where it is narrow', async ({ page }) => {
  for (const width of [320, 375, 390, 768, 1024, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    await page.goto('/');
    const { rows, lines, breaks } = await page.evaluate(() => {
      const pre = document.querySelector('.mosaic-term pre');
      const half = parseFloat(getComputedStyle(pre).lineHeight) / 2;
      // Every row of text the browser drew, by its top edge; blank lines draw nothing.
      const tops = [];
      const walk = document.createTreeWalker(pre, NodeFilter.SHOW_TEXT);
      for (let n = walk.nextNode(); n; n = walk.nextNode()) {
        const range = document.createRange();
        range.selectNodeContents(n);
        for (const r of range.getClientRects()) {
          if (r.width > 0 && !tops.some(t => Math.abs(t - r.top) < half)) tops.push(r.top);
        }
      }
      const shown = [...pre.querySelectorAll('.nb')].filter(e => getComputedStyle(e).display !== 'none');
      return { rows: tops.length, lines: pre.innerText.split('\n').filter(l => l.trim()).length, breaks: shown.length };
    });
    expect(rows, `at ${width}px no terminal line wraps`).toBe(lines);
    if (width >= 768) expect(breaks, `at ${width}px the terminal needs no extra breaks`).toBe(0);
  }
});

test('the Claude Code install commands are never cut off, and a wrapped command hangs under its start', async ({ page }) => {
  for (const width of [320, 375, 390, 768, 1024, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    await page.goto('/');
    const got = await page.evaluate(() => {
      const pre = [...document.querySelectorAll('.cta-main pre')].find(p => p.textContent.includes('/plugin install'));
      const commands = [];
      // Each command's drawn rows, by left edge; the first row is where the command starts.
      for (const n of [...pre.querySelectorAll('code > span')]) {
        const range = document.createRange();
        range.selectNodeContents(n);
        const half = parseFloat(getComputedStyle(pre).lineHeight) / 2;
        const rows = [];
        for (const r of range.getClientRects()) {
          if (r.width > 0 && !rows.some(x => Math.abs(x.top - r.top) < half)) rows.push({ top: r.top, left: r.left });
        }
        commands.push(rows);
      }
      return { hidden: pre.scrollWidth - pre.clientWidth, text: pre.innerText.trim().split('\n'), commands };
    });
    expect(got.hidden, `at ${width}px nothing is hidden past the edge`).toBeLessThanOrEqual(1);
    expect(got.text, 'copying gives the two commands, one per line').toEqual(
      ['/plugin marketplace add harshitwandhare/mohar', '/plugin install mohar@mohar']);
    for (const rows of got.commands) {
      for (const r of rows.slice(1)) expect(r.left, `at ${width}px a wrapped command hangs`).toBeGreaterThan(rows[0].left + 4);
    }
    if (width >= 768) expect(got.commands.map(c => c.length), `at ${width}px each command is one row`).toEqual([1, 1]);
  }
});


// The team dashboard. Every figure on it is worked out again here from the committed sample log, by a
// separate and simpler reading, so a wrong count on the page fails a test.
const sample = () => {
  const lines = readFileSync('site/assets/dashboard/receipts.jsonl', 'utf8').trim().split('\n');
  const log = lines.map(l => JSON.parse(l));
  const dir = JSON.parse(readFileSync('site/assets/dashboard/directory.json', 'utf8'));
  const decisions = log.filter(r => !r.person && !r.verification);
  const answers = log.filter(r => r.person);
  const answered = r => answers.some(a => a.seq > r.seq && a.agent.id === r.agent.id && a.action.args_sha256 === r.action.args_sha256);
  const open = decisions.filter(r => r.decision.result === 'escalate' && !answered(r));
  const id = name => dir.people.find(p => p.name === name).id;
  const agent = name => dir.agents.find(a => a.runs_for === id(name)).id;
  const level = (a, cap) => decisions.filter(r => r.agent.id === a && r.action.capability === cap && r.decision.by === 'score').pop()?.decision.level ?? 0;
  return { lines, log, dir, decisions, answers, open, id, agent, level };
};
const ready = async page => { await page.goto('/dashboard.html'); await page.waitForSelector('body[data-ready=true]'); };
// The "By team" table as { team: [agents, decisions, asked, failed, earned] }, footer row included.
const teamTable = page => page.locator('#mgr-teams tbody tr, #mgr-teams tfoot tr').evaluateAll(trs =>
  Object.fromEntries(trs.map(tr => [tr.cells[0].textContent, [...tr.cells].slice(1).map(td => Number(td.textContent.replace(/,/g, '')))])));
// The same five figures worked out from the log for a list of agents; `level` says what an agent holds.
const rollUp = (log, agents, level) => {
  const decisions = log.filter(r => !r.person && !r.verification && agents.includes(r.agent.id));
  const caps = a => [...new Set(log.filter(r => !r.person && r.agent.id === a).map(r => r.action.capability))];
  return [agents.length, decisions.length, decisions.filter(r => r.decision.result === 'escalate').length,
    log.filter(r => r.verification && r.verification.result === 'fail' && agents.includes(r.agent.id)).length,
    agents.reduce((n, a) => n + caps(a).filter(c => level(a, c) > 0).length, 0)];
};
const addUp = rows => rows.reduce((t, r) => t.map((x, i) => x + r[i]), [0, 0, 0, 0, 0]);

const statValue = (page, view, label) => page.locator(`#${view} .stat`).filter({ hasText: label }).locator('.stat-v');

test('the dashboard says it shows sample data and reads every receipt in the log', async ({ page }) => {
  const s = sample();
  await ready(page);
  await expect(page.locator('.sample-flag')).toContainText('Sample data');
  await expect(page.locator('#dash-status')).toContainText(`Showing ${s.lines.length.toLocaleString('en-GB')} sample receipts`);
  await expect(page.getByRole('link', { name: 'Download the log' })).toHaveAttribute('href', 'assets/dashboard/receipts.jsonl');
});

test('the sample log comes from the script in the repo, byte for byte', async () => {
  const { execFileSync } = await import('node:child_process');
  const { mkdtempSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const out = mkdtempSync(join(tmpdir(), 'mohar-sample-'));
  execFileSync(process.execPath, ['tools/dashboard/sample.mjs', out]);
  for (const f of ['receipts.jsonl', 'directory.json']) {
    expect(readFileSync(join(out, f), 'utf8') === readFileSync(`site/assets/dashboard/${f}`, 'utf8'), `${f} is up to date`).toBe(true);
  }
  // No receipt in the sample is stamped after today, and none carries a signature it doesn't have.
  const s = sample();
  expect(s.log.every(r => r.ts.slice(0, 10) <= new Date().toISOString().slice(0, 10))).toBe(true);
  expect(s.log.some(r => 'sig' in r)).toBe(false);
});

test('the developer view shows the levels and counts the log gives for that person', async ({ page }) => {
  const s = sample();
  await ready(page);
  await page.locator('#dev-who').selectOption({ label: 'Sam Okafor, developer' });
  const a = s.agent('Sam Okafor');
  const caps = [...new Set(s.decisions.filter(r => r.agent.id === a).map(r => r.action.capability))];
  const rows = page.locator('#dev-caps tbody tr');
  await expect(rows).toHaveCount(caps.length);
  for (const cap of caps) {
    await expect(rows.filter({ hasText: cap }).locator('.lv'), cap).toHaveText(['Ask first', 'Supervised', 'Trusted'][s.level(a, cap)]);
  }
  const earned = caps.filter(c => s.level(a, c) > 0).length;
  expect(earned, 'the sample gives Sam at least one earned capability').toBeGreaterThan(0);
  await expect(statValue(page, 'view-dev', 'capabilities earned')).toHaveText(String(earned));
});

test('the reviewer view lists the questions still open for that person, and an answer stays in the page', async ({ page }) => {
  const s = sample();
  await ready(page);
  await page.getByRole('tab', { name: 'Reviewer' }).click();
  await page.locator('#rev-who').selectOption({ label: 'Kenji Mori, senior engineer' });
  const mine = s.open.filter(r => r.decision.to.includes(s.id('Kenji Mori')));
  expect(mine.length).toBeGreaterThan(0);
  await expect(page.locator('#rev-queue .q')).toHaveCount(mine.length);
  await expect(statValue(page, 'view-rev', 'waiting now')).toHaveText(String(mine.length));
  await page.locator('#rev-queue .q').first().getByRole('button', { name: 'Approve' }).click();
  await expect(page.locator('#rev-queue .q')).toHaveCount(mine.length - 1);
  await expect(page.locator('#dash-status')).toContainText('in this page only');
});

test('the manager view counts asks per 1,000 actions and shows each agent at its level', async ({ page }) => {
  const s = sample();
  await ready(page);
  await page.getByRole('tab', { name: 'Engineering manager' }).click();
  const asks = s.decisions.filter(r => r.decision.result === 'escalate').length;
  await expect(statValue(page, 'view-mgr', 'per 1,000 actions')).toHaveText(Math.round(asks / s.decisions.length * 1000).toLocaleString('en-GB'));
  const cols = await page.locator('#mgr-grid thead th code').allTextContents();
  for (const p of s.dir.people.filter(p => s.dir.agents.some(a => a.runs_for === p.id))) {
    const row = page.locator('#mgr-grid tbody tr').filter({ has: page.getByRole('rowheader', { name: p.name, exact: false }) });
    const want = cols.map(c => ['Ask first', 'Supervised', 'Trusted'][s.level(s.agent(p.name), c)]);
    await expect(row.locator('.lv'), p.name).toHaveText(want);
  }
  const rows = page.locator('#mgr-table tbody tr');
  const total = (await rows.evaluateAll(trs => trs.map(tr => [...tr.cells].slice(1).reduce((n, td) => n + Number(td.textContent.replace(/,/g, '')), 0)))).reduce((a, b) => a + b, 0);
  expect(total, 'the weekly table adds up to every decision').toBe(s.decisions.length);
});

test('the manager view rolls each team up from its own agents, and the teams add up to the whole log', async ({ page }) => {
  const s = sample();
  await ready(page);
  await page.getByRole('tab', { name: 'Engineering manager' }).click();
  const got = await teamTable(page);
  const teams = [...new Set(s.dir.people.map(p => p.team))];
  expect(Object.keys(got)).toEqual([...teams, 'All teams']);
  const teamOf = a => s.dir.people.find(p => p.id === s.dir.agents.find(x => x.id === a).runs_for).team;
  const agents = s.dir.agents.map(a => a.id);
  for (const t of teams) expect(got[t], t).toEqual(rollUp(s.log, agents.filter(a => teamOf(a) === t), s.level));
  expect(addUp(teams.map(t => got[t])), 'the teams add up to the total row').toEqual(got['All teams']);
  expect(got['All teams'][1], 'every decision belongs to one team').toBe(s.decisions.length);
  await expect(statValue(page, 'view-mgr', 'failures caught')).toHaveText(got['All teams'][3].toLocaleString('en-GB'));
});

test('the project lead view checks the chain in the browser and names the first broken receipt', async ({ page }) => {
  const s = sample();
  await ready(page);
  await page.getByRole('tab', { name: 'Project lead' }).click();
  await expect(statValue(page, 'view-lead', 'chain checked')).toHaveText('Intact');
  await expect(page.locator('#lead-a12')).toContainText(`${s.decisions.length.toLocaleString('en-GB')} decisions`);
  // Change one character of one receipt: the next receipt no longer holds its hash.
  const at = 1234;
  const bad = s.lines.map((l, i) => i === at ? l.replace('"fs.', '"fz.') : l).join('\n') + '\n';
  expect(bad).not.toBe(s.lines.join('\n') + '\n');
  await page.route('**/assets/dashboard/receipts.jsonl', route => route.fulfill({ body: bad, contentType: 'application/x-ndjson' }));
  await ready(page);
  await page.getByRole('tab', { name: 'Project lead' }).click();
  await expect(statValue(page, 'view-lead', 'does not match')).toHaveText(`Broken at ${at + 1}`);
});

test('the dashboard tabs follow the keyboard pattern for tabs', async ({ page }) => {
  await ready(page);
  const dev = page.getByRole('tab', { name: 'Developer' });
  await dev.focus();
  await page.keyboard.press('ArrowRight');
  await expect(page.getByRole('tab', { name: 'Reviewer' })).toBeFocused();
  await expect(page.getByRole('tab', { name: 'Reviewer' })).toHaveAttribute('aria-selected', 'true');
  await expect(page.locator('#view-rev')).toBeVisible();
  await expect(page.locator('#view-dev')).toBeHidden();
  await page.keyboard.press('End');
  await expect(page.locator('#view-lead')).toBeVisible();
  await page.keyboard.press('ArrowRight');
  await expect(dev).toHaveAttribute('aria-selected', 'true');
});

test('the home page links each role to its own view of the dashboard, and the address names the view', async ({ page }) => {
  await page.goto('/');
  const rows = page.locator('#views .view-rows a');
  await expect(rows).toHaveCount(4);
  const roles = [['Developer', 'developer', 'dev'], ['Reviewer', 'reviewer', 'rev'], ['Engineering manager', 'manager', 'mgr'], ['Project lead', 'lead', 'lead']];
  for (const [i, [name, hash]] of roles.entries()) {
    await expect(rows.nth(i).locator('.vr-name')).toHaveText(name);
    await expect(rows.nth(i)).toHaveAttribute('href', `dashboard.html#${hash}`);
  }
  // Each row says what the dashboard's own role card says, so the two can't drift apart.
  const lines = await rows.locator('.vr-line').allInnerTexts();
  for (const [name, hash, id] of roles) {
    await page.goto(`/dashboard.html#${hash}`);
    await page.waitForSelector('body[data-ready=true]');
    await expect(page.getByRole('tab', { name, exact: true })).toHaveAttribute('aria-selected', 'true');
    await expect(page.locator(`#view-${id}`)).toBeVisible();
    const card = (await page.locator(`.role-card[data-tab="tab-${id}"] .rc-line`).innerText()).replace('checked here', 'checked in your browser');
    expect(lines[roles.findIndex(r => r[1] === hash)]).toBe(card);
  }
  // What the manager's line promises is on the manager's view: the asks figure and a row for each team.
  expect(lines[2]).toContain('per 1,000 actions');
  expect(lines[2]).toContain('by team');
  await expect(page.locator('#view-mgr h3', { hasText: 'By team' })).toHaveCount(1);
  await expect(statValue(page, 'view-mgr', 'per 1,000 actions')).toHaveCount(1);
  expect(await page.locator('#mgr-teams tbody tr').count()).toBeGreaterThan(1);
  // Choosing a view puts its name in the address, and a name the page doesn't know opens the first view.
  await page.getByRole('tab', { name: 'Reviewer' }).click();
  await expect(page).toHaveURL(/dashboard\.html#reviewer$/);
  await page.goto('/dashboard.html#nope');
  await page.reload();
  await page.waitForSelector('body[data-ready=true]');
  await expect(page.getByRole('tab', { name: 'Developer' })).toHaveAttribute('aria-selected', 'true');
  await expect(page).toHaveURL(/dashboard\.html#nope$/);
});

test('the home page promises the project lead only what the lead view shows', async ({ page }) => {
  await page.goto('/');
  const row = page.locator('.view-rows a[href="dashboard.html#lead"]');
  await expect(row.locator('.vr-line')).toHaveText('The chain checked in your browser, AI Act Articles 12 and 14, and what an auditor export holds');
  await row.click();
  await page.waitForSelector('body[data-ready=true]');
  const lead = page.locator('#view-lead');
  await expect(lead).toBeVisible();
  await expect(lead.locator('.stat', { hasText: 'chain checked in this browser' })).toBeVisible();
  for (const n of ['12', '14']) await expect(lead.locator('.art-no', { hasText: `Article ${n}` })).toBeVisible();
  await expect(lead.getByRole('heading', { name: 'What an auditor export holds' })).toBeVisible();
  await expect(lead.locator('.export li')).toHaveCount(4);
});

// `mohar dashboard`: the same page on a team's own log. The fixture is the page and the /api/log answer
// that a real daemon and dashboard gave in crates/mohar-cli/tests/dashboard.rs, which also checks that
// the committed copies are still what they serve. Every figure is worked out again here from it.
const liveApi = () => JSON.parse(readFileSync('e2e/fixtures/dashboard-live.json', 'utf8'));
const liveData = () => {
  const api = liveApi();
  const log = api.receipts.map(l => JSON.parse(l));
  const decisions = log.filter(r => !r.person && !r.verification);
  const answers = log.filter(r => r.person);
  const answered = r => answers.some(a => a.seq > r.seq && a.agent.id === r.agent.id && a.action.args_sha256 === r.action.args_sha256);
  const open = decisions.filter(r => r.decision.result === 'escalate' && !answered(r));
  const standing = (agent, cap) => api.trust.find(t => t.agent === agent && t.capability === cap);
  const owner = agent => api.people.people.find(p => p.id === (api.people.agents.find(a => a.id === agent) || {}).runs_for);
  return { api, log, decisions, open, standing, owner };
};
const siteCsp = JSON.parse(readFileSync('vercel.json', 'utf8')).headers[0].headers.find(h => h.key === 'Content-Security-Policy').value;
const openLive = async (page, api) => {
  await page.route('**/live.html', route => route.fulfill({
    body: readFileSync('e2e/fixtures/dashboard-live.html', 'utf8'),
    contentType: 'text/html; charset=utf-8',
    headers: { 'Content-Security-Policy': siteCsp },
  }));
  await page.route('**/api/log', route => route.fulfill(api ?? { body: readFileSync('e2e/fixtures/dashboard-live.json', 'utf8'), contentType: 'application/json' }));
  await page.goto('/live.html');
};
const liveReady = async (page, api) => { await openLive(page, api); await page.waitForSelector('body[data-ready=true]'); };

test('the sample dashboard ends with the steps to a team\'s own log, and the live page leaves them out', async ({ page }) => {
  await page.goto('/dashboard.html');
  const own = page.locator('.own-log');
  await expect(own.getByRole('heading', { name: 'See your own team' })).toBeVisible();
  const steps = own.locator('.own-steps > li');
  await expect(steps).toHaveCount(4);
  const commands = (await own.locator('.own-steps code').allTextContents()).join('\n');
  for (const c of ['cargo install --path mohar/crates/mohar-cli --locked', 'mohar init', 'mohar daemon', '/plugin install mohar@mohar', 'mohar dashboard']) {
    expect(commands, c).toContain(c);
  }
  // The steps install from a clone while the command is unreleased. Once a release names it, this
  // fails, and the block should point at the installer.
  await expect(own.locator('.own-lede')).toContainText('goes out with the next release');
  const changelog = readFileSync('CHANGELOG.md', 'utf8');
  const unreleased = changelog.slice(changelog.indexOf('## [Unreleased]'), changelog.search(/^## \[\d/m));
  expect(unreleased, 'the dashboard command is still unreleased').toContain(await own.getAttribute('data-changelog'));
  // The address the last step names is the one mohar dashboard listens on by default.
  expect(readFileSync('docs/cli.md', 'utf8')).toContain('on `127.0.0.1:7879` unless');
  await expect(steps.nth(3)).toContainText('127.0.0.1:7879');
  // On a team's own log the page is already that log.
  await liveReady(page);
  await expect(page.locator('.own-log')).toBeHidden();
});

test('mohar dashboard names the log and the last receipt it shows, and loads nothing from elsewhere', async ({ page, baseURL, browserName }) => {
  const s = liveData();
  const origins = new Set();
  const errors = [];
  page.on('request', r => origins.add(new URL(r.url()).origin));
  page.on('console', m => { if (m.type() === 'error') errors.push(m.text()); });
  page.on('response', r => { if (r.status() >= 400) errors.push(`${r.status()} ${r.url()}`); });
  await liveReady(page);
  await page.waitForLoadState('networkidle');
  expect([...origins]).toEqual([new URL(baseURL).origin]);
  // WebKit logs this twice next to the page's two <select> pickers on the sample page as well; nothing
  // on the page is unstyled by it. Any other error still fails.
  const webkitSelect = e => browserName === 'webkit' && e.startsWith('Refused to apply a stylesheet because its hash');
  expect(errors.filter(e => !webkitSelect(e))).toEqual([]);
  const flag = page.locator('#live-flag');
  await expect(flag).toContainText(s.api.dir);
  await expect(flag).toContainText(s.api.log.head);
  await expect(flag).toContainText(`Receipts 0 to ${s.log.length - 1} of ${s.api.log.receipts}`);
  await expect(page.locator('.sample-flag')).toHaveCount(0);
  await expect(page.locator('#dash-status')).toHaveText(new RegExp(`^Showing ${s.log.length} receipts from your log`));
});

test('mohar dashboard shows each agent at the level the daemon reports, and reads as read-only what is', async ({ page }) => {
  const s = liveData();
  await liveReady(page);
  const agent = 'agent:claude-code/docs-writer';
  await page.locator('#dev-who').selectOption(agent);
  const caps = [...new Set(s.log.filter(r => !r.person && r.agent.id === agent).map(r => r.action.capability))];
  const rows = page.locator('#dev-caps tbody tr');
  await expect(rows).toHaveCount(caps.length);
  for (const cap of caps) {
    const st = s.standing(agent, cap);
    await expect(rows.filter({ hasText: cap }).locator('.lv'), cap).toHaveText(['Ask first', 'Supervised', 'Trusted'][st.level]);
  }
  const read = s.standing(agent, 'fs.read');
  expect(read.risk).toBe('none');
  await expect(rows.filter({ hasText: 'fs.read' }).locator('.meter')).toHaveCount(0);
  await expect(rows.filter({ hasText: 'fs.read' })).toContainText('Read-only: runs at every level.');
  const docs = s.standing(agent, 'fs.edit.docs');
  await expect(rows.filter({ hasText: 'fs.edit.docs' })).toContainText(`${docs.remediation.passes_left} more ${docs.remediation.verifier} passes`);
  await expect(rows.filter({ hasText: 'fs.edit.docs' })).toContainText(`lower bound ${docs.lower_bound.toFixed(2)} of ${docs.next.lower_bound.toFixed(2)}`);
  await expect(page.locator('#dev-note')).toContainText('come from the daemon');
});

test('mohar dashboard lists each person\'s open questions with the command that answers them', async ({ page }) => {
  const s = liveData();
  await liveReady(page);
  await page.getByRole('tab', { name: 'Reviewer' }).click();
  const me = 'user:owner-1';
  await page.locator('#rev-who').selectOption(me);
  const mine = s.open.filter(r => r.decision.to.includes(me));
  expect(mine.length).toBeGreaterThan(0);
  await expect(page.locator('#rev-queue .q')).toHaveCount(mine.length);
  await expect(page.locator('#rev-queue').getByRole('button')).toHaveCount(0);
  for (const r of mine) await expect(page.locator('#rev-queue')).toContainText(`mohar approve ${r.seq} --by ${me}`);
});

test('mohar dashboard counts the manager\'s figures from the log and the grid from the daemon', async ({ page }) => {
  const s = liveData();
  await liveReady(page);
  await page.getByRole('tab', { name: 'Engineering manager' }).click();
  const asks = s.decisions.filter(r => r.decision.result === 'escalate').length;
  await expect(statValue(page, 'view-mgr', 'per 1,000 actions')).toHaveText(Math.round(asks / s.decisions.length * 1000).toLocaleString('en-GB'));
  await expect(statValue(page, 'view-mgr', 'stopped by a gate')).toHaveText(String(s.decisions.filter(r => r.decision.by === 'gate' && r.decision.result !== 'allow').length));
  await expect(statValue(page, 'view-mgr', 'refused by a person')).toHaveText(String(s.log.filter(r => r.person && r.person.act === 'refuse').length));
  const cols = await page.locator('#mgr-grid thead th code').allTextContents();
  expect(cols).not.toContain('fs.read');
  for (const agent of new Set(s.log.map(r => r.agent.id))) {
    const owner = s.owner(agent);
    const row = page.locator('#mgr-grid tbody tr').filter({ has: page.getByRole('rowheader', { name: owner ? `${owner.name}'s agent` : agent, exact: true }) });
    const want = cols.map(c => { const st = s.standing(agent, c); return st ? ['Ask first', 'Supervised', 'Trusted'][st.level] : 'No record'; });
    await expect(row.locator('td'), agent).toHaveText(want);
  }
});

test('mohar dashboard groups agents by the teams the people directory gives, and never guesses one', async ({ page }) => {
  const s = liveData();
  // The fixture has one agent delegated by a person with a team, and one with no delegation at all.
  const teamOf = a => (s.owner(a) || {}).team || 'Unassigned';
  const agents = [...new Set(s.log.map(r => r.agent.id))].sort();
  expect(agents.map(teamOf).sort()).toEqual(['Docs', 'Unassigned']);
  await liveReady(page);
  await page.getByRole('tab', { name: 'Engineering manager' }).click();
  const got = await teamTable(page);
  expect(Object.keys(got)).toEqual(['Docs', 'Unassigned', 'All teams']);
  const level = (a, c) => s.standing(a, c)?.level ?? 0;
  for (const t of ['Docs', 'Unassigned']) expect(got[t], t).toEqual(rollUp(s.log, agents.filter(a => teamOf(a) === t), level));
  expect(addUp([got.Docs, got.Unassigned])).toEqual(got['All teams']);
  expect(got['All teams'][1]).toBe(s.decisions.length);
  await expect(page.locator('#mgr-teams-note')).toContainText('unassigned when no delegation');
  await expect(page.locator('#mgr-grid tr.team th')).toHaveText(['Docs', 'Unassigned']);
  // Names come from the directory: the developer picker and the reviewer picker say who is who.
  await page.getByRole('tab', { name: 'Developer' }).click();
  await expect(page.locator('#dev-who option', { hasText: 'Sam Okafor: agent:claude-code/docs-writer' })).toHaveCount(1);
  await page.getByRole('tab', { name: 'Reviewer' }).click();
  await expect(page.locator('#rev-who option[value="user:owner-1"]')).toHaveText('Asha Rao, Engineering manager');
  // A strict-privacy log still names people the daemon could map back, and the page says so.
  const named = liveApi(); named.people = { ...named.people, strict: true };
  await page.unrouteAll();
  await liveReady(page, { body: JSON.stringify(named), contentType: 'application/json' });
  await page.getByRole('tab', { name: 'Engineering manager' }).click();
  expect(Object.keys(await teamTable(page))).toEqual(['Docs', 'Unassigned', 'All teams']);
  await expect(page.locator('#mgr-teams-note')).toContainText('strict privacy mode');
  await expect(page.locator('#mgr-teams-note')).toContainText('the log hasn\'t written yet');
  // With everyone erased, nobody is named: everything is unassigned and the page says why.
  const strict = { ...liveApi(), people: { strict: true, people: [], agents: [] } };
  await page.unrouteAll();
  await liveReady(page, { body: JSON.stringify(strict), contentType: 'application/json' });
  await page.getByRole('tab', { name: 'Engineering manager' }).click();
  expect(Object.keys(await teamTable(page))).toEqual(['Unassigned', 'All teams']);
  await expect(page.locator('#mgr-teams-note')).toContainText('erased from those mappings');
  // An answer without the people list shows nothing rather than unnamed figures.
  const none = liveApi(); delete none.people;
  await page.unrouteAll();
  await openLive(page, { body: JSON.stringify(none), contentType: 'application/json' });
  await page.waitForSelector('body[data-ready=error]');
  await expect(page.locator('#dash-status')).toContainText('no list of people');
  await expect(page.locator('.stat')).toHaveCount(0);
});

test('mohar dashboard checks the chain it was given and names a broken receipt', async ({ page }) => {
  const s = liveData();
  await liveReady(page);
  await page.getByRole('tab', { name: 'Project lead' }).click();
  await expect(statValue(page, 'view-lead', 'chain checked')).toHaveText('Intact');
  await expect(page.locator('#lead-a12')).toContainText(`numbered 0 to ${s.log.length - 1}`);
  const api = liveApi();
  api.receipts[6] = api.receipts[6].replace('docs/', 'dogs/');
  await page.unrouteAll();
  await liveReady(page, { body: JSON.stringify(api), contentType: 'application/json' });
  await page.getByRole('tab', { name: 'Project lead' }).click();
  await expect(statValue(page, 'view-lead', 'does not match')).toHaveText('Broken at 7');
});

test('mohar dashboard shows the daemon\'s error, and no figures, when the daemon is down', async ({ page }) => {
  const error = 'The daemon at http://127.0.0.1:7878 did not answer (Connection refused). Start it with mohar daemon in the project; nothing is shown until it answers.';
  await openLive(page, { status: 502, body: JSON.stringify({ error }), contentType: 'application/json' });
  await page.waitForSelector('body[data-ready=error]');
  await expect(page.locator('#dash-status')).toHaveText(error);
  await expect(page.locator('.stat')).toHaveCount(0);
  await expect(page.getByRole('tablist')).toBeHidden();
  await expect(page.locator('#view-dev')).toBeHidden();
  // An empty log says so, too.
  const empty = { ...liveApi(), receipts: [], trust: [], log: { receipts: 0, head: null } };
  await page.unrouteAll();
  await openLive(page, { body: JSON.stringify(empty), contentType: 'application/json' });
  await page.waitForSelector('body[data-ready=error]');
  await expect(page.locator('#dash-status')).toContainText('has no receipts yet');
});

test('mohar dashboard downloads the evidence folder for the days shown, and only once it was built', async ({ page }) => {
  const s = liveData();
  const day = ts => new Date(ts).toISOString().slice(0, 10);
  const [from, to] = [day(s.log[0].ts), day(s.log[s.log.length - 1].ts)];
  const asked = [];
  await page.route('**/api/export?*', route => {
    asked.push({ url: new URL(route.request().url()), header: route.request().headers()['x-mohar-export'] });
    return route.fulfill({ body: Buffer.alloc(1024), contentType: 'application/x-tar' });
  });
  await liveReady(page);
  await page.getByRole('tab', { name: 'Project lead' }).click();
  const state = page.locator('#lead-export-state');
  await expect(state).toHaveText(`Receipts dated ${from} to ${to} (UTC), as one .tar file.`);
  const note = page.locator('#export-note');
  await expect(note).toContainText('same code as mohar export');
  await expect(note).toContainText('not legal advice');
  await expect(note).not.toContainText('issue 359');
  const [download] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Download the evidence folder' }).click()]);
  expect(download.suggestedFilename()).toBe(`mohar-evidence-${from}-to-${to}.tar`);
  expect(asked).toHaveLength(1);
  expect([asked[0].url.searchParams.get('from'), asked[0].url.searchParams.get('to'), asked[0].header]).toEqual([from, to, '1']);
  await expect(state).toContainText(`Downloaded mohar-evidence-${from}-to-${to}.tar.`);

  // When the folder can't be made, the reason shows and nothing is saved.
  await page.unroute('**/api/export?*');
  await page.route('**/api/export?*', route => route.fulfill({ status: 409, body: JSON.stringify({ error: 'the log does not verify, so nothing was exported: receipt 3' }), contentType: 'application/json' }));
  const saved = [];
  page.on('download', d => saved.push(d));
  await page.getByRole('button', { name: 'Download the evidence folder' }).click();
  await expect(state).toHaveText('Nothing was downloaded. The log does not verify, so nothing was exported: receipt 3.');
  await expect(page.getByRole('button', { name: 'Download the evidence folder' })).toBeEnabled();
  expect(saved).toHaveLength(0);
});

test('the sample dashboard says what the export holds and that it is not legal advice, with no live button', async ({ page }) => {
  await page.goto('/dashboard.html#lead');
  await page.waitForSelector('body[data-ready=true]');
  await expect(page.locator('#lead-export')).toBeHidden();
  await expect(page.locator('.export li')).toHaveCount(4);
  const note = page.locator('#export-note');
  await expect(note).toContainText('offers it here as one .tar download');
  await expect(note).toContainText('not legal advice');
  await expect(note.getByRole('link', { name: 'issue 359' })).toHaveAttribute('href', 'https://github.com/harshitwandhare/mohar/issues/359');
});

// ---- Light and dark (site/theme.js, the light block in tokens.css) ----
const rgb = s => s.match(/[\d.]+/g).slice(0, 3).map(Number);
const lum = c => { const [r, g, b] = c.map(v => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; }); return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
const ratio = (a, b) => { const [x, y] = [lum(rgb(a)), lum(rgb(b))].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };
const look = page => page.evaluate(() => {
  const body = getComputedStyle(document.body), hero = document.querySelector('.hero'), lede = document.querySelector('.lede');
  return { theme: document.documentElement.dataset.theme || null, ground: body.backgroundColor, ink: body.color,
    lede: lede ? getComputedStyle(lede).color : null, hero: hero ? getComputedStyle(hero).backgroundColor : null };
});

test('the site follows the system theme, and the switch overrides it and remembers', async ({ page }) => {
  await page.emulateMedia({ colorScheme: 'light' });
  await page.goto('/');
  const light = await look(page);
  expect(lum(rgb(light.ground)), 'a light ground when the system asks for light').toBeGreaterThan(0.8);
  await page.emulateMedia({ colorScheme: 'dark' });
  const dark = await look(page);
  expect(lum(rgb(dark.ground)), 'a dark ground when the system asks for dark').toBeLessThan(0.02);
  const toggle = page.locator('header.bar .theme-switch');
  await expect(toggle).toHaveText('Light');
  await toggle.click();
  await expect(toggle).toHaveText('Dark');
  expect((await look(page)).theme).toBe('light');
  await page.reload();
  expect((await look(page)).theme, 'the choice survives a reload').toBe('light');
  expect(lum(rgb((await look(page)).ground))).toBeGreaterThan(0.8);
});

test('text keeps its contrast in both themes, and the hero stays on its dark stage', async ({ page }) => {
  for (const scheme of ['dark', 'light']) {
    await page.emulateMedia({ colorScheme: scheme });
    for (const path of ['/', '/dashboard.html']) {
      await page.goto(path);
      const l = await look(page);
      expect(ratio(l.ink, l.ground), `${scheme} ${path} body text`).toBeGreaterThan(12);
      // The home page's lede sits on the hero's dark stage, the dashboard's on the page.
      if (l.lede) expect(ratio(l.lede, path === '/' ? l.hero : l.ground), `${scheme} ${path} lede`).toBeGreaterThan(7);
      if (path === '/') expect(lum(rgb(l.hero)), `${scheme}: the hero stage is near black`).toBeLessThan(0.01);
    }
  }
});

test('the terminal and receipt wells keep light text in the light theme', async ({ page }) => {
  await page.emulateMedia({ colorScheme: 'light' });
  await page.goto('/');
  for (const sel of ['.mosaic-term', '.receipt-json']) {
    const c = await page.locator(sel).first().evaluate(e => [getComputedStyle(e).color, getComputedStyle(e).backgroundColor]);
    expect(ratio(c[0], c[1]), sel).toBeGreaterThan(7);
  }
});

// ---- Design system (docs/design-system.md) ----
const sheets = ['site/styles.css', 'site/dashboard.css', 'site/specimen.css'];
const stripComments = css => css.replace(/\/\*[\s\S]*?\*\//g, '');

test('stylesheets use tokens for every colour', () => {
  for (const f of sheets) {
    const raw = stripComments(readFileSync(f, 'utf8')).split('\n')
      // A mask's black only sets opacity; it is never seen as a colour.
      .filter(l => !/mask-image/.test(l))
      .flatMap((l, i) => [...l.matchAll(/#[0-9a-fA-F]{3,8}\b|\b(?:rgba?|hsla?|oklch|lab)\(/g)].map(m => `${f}:${i + 1} ${m[0]}`));
    expect(raw, f).toEqual([]);
  }
});

test('every corner radius comes from a radius token', () => {
  for (const f of sheets) {
    const bad = [...stripComments(readFileSync(f, 'utf8')).matchAll(/border-radius\s*:\s*([^;}]+)/g)]
      .map(m => m[1].trim()).filter(v => !v.split(/\s+/).every(p => p === '0' || /^var\(--r-(xs|sm|md|lg|xl|pill)\)$/.test(p)));
    expect(bad, f).toEqual([]);
  }
});

test('every token a stylesheet uses is defined in tokens.css', () => {
  const tokens = readFileSync('site/tokens.css', 'utf8');
  const defined = new Set([...tokens.matchAll(/(--[a-z0-9-]+)\s*:/g)].map(m => m[1]));
  for (const f of [...sheets, 'site/tokens.css']) {
    const used = [...readFileSync(f, 'utf8').matchAll(/var\((--[a-z0-9-]+)/g)].map(m => m[1]);
    expect([...new Set(used.filter(u => !defined.has(u)))], f).toEqual([]);
  }
});

test('the design system page documents every token in tokens.css', () => {
  const tokens = readFileSync('site/tokens.css', 'utf8').split('@media')[0];
  const doc = readFileSync('docs/design-system.md', 'utf8');
  const names = [...tokens.matchAll(/(--[a-z0-9-]+)\s*:/g)].map(m => m[1]);
  expect(names.length).toBeGreaterThan(50);
  expect(names.filter(n => !doc.includes(n))).toEqual([]);
});

test('every page loads the tokens before its styles', () => {
  for (const f of readdirSync('site').filter(f => f.endsWith('.html'))) {
    const html = readFileSync(`site/${f}`, 'utf8');
    const t = html.search(/href="\/?tokens\.css"/), st = html.search(/href="\/?styles\.css"/);
    if (st < 0) continue;
    expect(t, f).toBeGreaterThan(-1);
    expect(t, f).toBeLessThan(st);
  }
});

test('the navigation layer is glass, and turns solid when the reader asks for more contrast', async ({ page }) => {
  await page.goto('/');
  const look = () => page.locator('header.bar').evaluate(e => {
    const c = getComputedStyle(e); return { bg: c.backgroundColor, blur: c.backdropFilter || c.webkitBackdropFilter };
  });
  const glass = await look();
  expect(glass.bg).toMatch(/rgba\(\d+, \d+, \d+, 0\.\d+\)|color\(srgb/);
  await page.emulateMedia({ contrast: 'more' });
  // Firefox under Playwright restyles for an emulated media feature only on the next load.
  await page.reload();
  const emulated = await page.evaluate(() => matchMedia('(prefers-contrast: more)').matches);
  test.skip(!emulated, 'this engine does not emulate prefers-contrast');
  // Solid: the same ground colour with no transparency, in whichever theme the page is in.
  await expect.poll(async () => (await look()).bg).toMatch(/^rgb\(\d+, \d+, \d+\)$/);
});
