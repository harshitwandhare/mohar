// The team dashboard: four views of one receipt log, computed here from the receipts alone, plus the
// directory that names who is behind each pseudonym (the same split `people.directory` makes).
'use strict';
(async () => {
  const $ = id => document.getElementById(id);
  const status = $('dash-status');
  const DAY = 864e5;
  const LEVELS = ['Ask first', 'Supervised', 'Trusted'];
  // What each level asks for before the next one: verified outcomes, Wilson lower bound, days at the level.
  const BAR = [{ n: 10, lb: 0.80, days: 7 }, { n: 30, lb: 0.95, days: 7 }];
  const GATED = { 'git.push.main': 'Gate: a person always pushes to main.' };
  const HIGH = { 'db.migrate.prod': 'High risk and irreversible: always asks the database owner.' };
  const NONE = { 'fs.read': 'Read-only: runs at every level.' };

  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
  const num = n => n.toLocaleString('en-GB');
  const pct = x => `${Math.round(x * 100)}%`;
  const when = ts => new Date(ts).toLocaleString('en-GB', { weekday: 'short', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', timeZone: 'UTC' });
  const wilson = (pass, n) => {
    if (!n) return 0;
    const z = 1.96, p = pass / n;
    return (p + z * z / (2 * n) - z * Math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / (1 + z * z / n);
  };
  const stat = (box, value, label) => { const s = el('div', 'stat'); s.append(el('p', 'stat-v', value), el('p', 'stat-l', label)); box.append(s); };
  const chip = level => el('span', `lv lv-${level}`, LEVELS[level]);

  let text, dir;
  try {
    [text, dir] = await Promise.all([
      fetch('assets/dashboard/receipts.jsonl').then(r => { if (!r.ok) throw new Error(r.status); return r.text(); }),
      fetch('assets/dashboard/directory.json').then(r => { if (!r.ok) throw new Error(r.status); return r.json(); }),
    ]);
  } catch (e) {
    status.textContent = `The sample log didn't load (${e.message}), so there is nothing to show.`;
    return;
  }
  const lines = text.trim().split('\n');
  const log = lines.map(l => JSON.parse(l));
  const person = id => dir.people.find(p => p.id === id);
  const ownerOf = new Map(dir.agents.map(a => [a.id, person(a.runs_for)]));
  const agentOf = new Map(dir.agents.map(a => [a.runs_for, a.id]));
  const end = Date.parse(log[log.length - 1].ts);

  // One pass over the log.
  const decisions = log.filter(r => !r.person && !r.verification);
  const outcomes = log.filter(r => r.verification);
  const answers = log.filter(r => r.person && (r.person.act === 'approve' || r.person.act === 'refuse'));
  const key = r => `${r.agent.id}|${r.action.args_sha256}`;
  const answeredAt = new Map();
  for (const a of answers) answeredAt.set(key(a), a);
  const cell = new Map(); // agent|capability -> { level, since, pass, n }
  for (const r of log) {
    if (r.person) continue;
    const k = `${r.agent.id}|${r.action.capability}`;
    if (!cell.has(k)) cell.set(k, { level: 0, since: Date.parse(r.ts), pass: 0, n: 0, cap: r.action.capability, agent: r.agent.id });
    const c = cell.get(k);
    if (r.verification) { c.n++; if (r.verification.result === 'pass') c.pass++; continue; }
    if (r.decision.by === 'score' && r.decision.level !== c.level) { c.level = r.decision.level; c.since = Date.parse(r.ts); }
  }
  const capsOf = agent => [...cell.values()].filter(c => c.agent === agent);
  const open = decisions.filter(r => r.decision.result === 'escalate' && !answers.some(a => key(a) === key(r) && a.seq > r.seq));

  const toNext = c => {
    if (GATED[c.cap]) return GATED[c.cap];
    if (HIGH[c.cap]) return HIGH[c.cap];
    if (NONE[c.cap]) return NONE[c.cap];
    const bar = BAR[c.level];
    if (!bar) return 'Top level.';
    const lb = wilson(c.pass, c.n), days = Math.floor((end - c.since) / DAY);
    return [`${Math.min(c.n, bar.n)} of ${bar.n} verified outcomes`, `lower bound ${lb.toFixed(2)} of ${bar.lb.toFixed(2)}`, `${Math.min(days, bar.days)} of ${bar.days} days`];
  };
  const progress = c => {
    const bar = BAR[c.level];
    if (!bar || GATED[c.cap] || HIGH[c.cap] || NONE[c.cap]) return null;
    const lb = wilson(c.pass, c.n), days = (end - c.since) / DAY;
    return Math.min(c.n / bar.n, lb / bar.lb, days / bar.days, 1);
  };

  // Developer.
  const devWho = $('dev-who');
  for (const p of dir.people.filter(p => agentOf.has(p.id))) devWho.append(new Option(`${p.name}, ${p.role.toLowerCase()}`, p.id));
  devWho.value = dir.people.find(p => p.role === 'Intern').id;
  const renderDev = () => {
    const agent = agentOf.get(devWho.value);
    const mine = decisions.filter(r => r.agent.id === agent);
    const week = mine.filter(r => Date.parse(r.ts) > end - 7 * DAY);
    const box = $('dev-stats'); box.replaceChildren();
    stat(box, num(week.length), 'decisions this week');
    stat(box, pct(week.filter(r => r.decision.result === 'allow' && r.decision.by === 'score').length / (week.length || 1)), 'ran without asking');
    stat(box, num(week.filter(r => r.decision.result === 'escalate').length), 'went to a person');
    stat(box, num(capsOf(agent).filter(c => c.level > 0).length), 'capabilities earned');
    const body = $('dev-caps').tBodies[0]; body.replaceChildren();
    const order = c => (GATED[c.cap] ? 3 : HIGH[c.cap] ? 2 : NONE[c.cap] ? 1 : 0) * 10 - c.level;
    for (const c of capsOf(agent).sort((a, b) => order(a) - order(b) || a.cap.localeCompare(b.cap))) {
      const tr = el('tr');
      const th = el('th'); th.scope = 'row'; th.append(el('code', null, c.cap));
      const lv = el('td'); lv.append(chip(c.level));
      const next = el('td', 'next');
      const t = toNext(c), p = progress(c);
      if (p != null) {
        const svgNs = 'http://www.w3.org/2000/svg';
        const m = document.createElementNS(svgNs, 'svg'); m.setAttribute('class', 'meter'); m.setAttribute('viewBox', '0 0 100 6'); m.setAttribute('preserveAspectRatio', 'none');
        m.setAttribute('role', 'img'); m.setAttribute('aria-label', `${Math.round(p * 100)}% of the way to ${LEVELS[c.level + 1]}`);
        const f = document.createElementNS(svgNs, 'rect'); f.setAttribute('class', 'fill'); f.setAttribute('height', '6'); f.setAttribute('width', (p * 100).toFixed(1)); m.append(f);
        next.append(m, el('span', 'next-text', `${LEVELS[c.level + 1]}: ${t.join(', ')}`));
      } else next.append(el('span', 'next-text', t));
      tr.append(th, lv, next); body.append(tr);
    }
    const list = $('dev-events'); list.replaceChildren();
    const ev = log.filter(r => r.agent && r.agent.id === agent && (
      (r.decision.result === 'deny' && !r.person) || (r.person && r.person.act === 'refuse') || (r.verification && r.verification.result === 'fail')))
      .slice(-6).reverse();
    for (const r of ev) {
      const why = r.verification ? `failed its ${r.verification.kind} check` : r.person ? `refused by ${person(r.person.by).name}${r.person.wrong ? ', marked a mistake' : ''}` : 'stopped by a gate';
      const li = el('li'); li.append(el('span', 'ev-when', when(Date.parse(r.ts))), el('code', null, r.action.capability), el('span', 'ev-what', `${r.action.target}: ${why}`));
      list.append(li);
    }
    if (!ev.length) list.append(el('li', 'empty', 'Nothing stopped or failed.'));
  };
  devWho.addEventListener('change', renderDev);

  // Reviewer.
  const revWho = $('rev-who');
  const reviewers = dir.people.filter(p => decisions.some(r => r.decision.to && r.decision.to.includes(p.id)));
  for (const p of reviewers) revWho.append(new Option(`${p.name}, ${p.role.toLowerCase()}`, p.id));
  const done = new Set();
  const renderRev = () => {
    const me = revWho.value;
    const asked = decisions.filter(r => r.decision.result === 'escalate' && r.decision.to.includes(me));
    const mine = answers.filter(a => a.person.by === me);
    const waits = mine.map(a => { const q = asked.filter(r => key(r) === key(a) && r.seq < a.seq).pop(); return q ? Date.parse(a.ts) - Date.parse(q.ts) : null; }).filter(x => x != null).sort((a, b) => a - b);
    const hours = new Map();
    for (const r of asked) { const h = Math.floor(Date.parse(r.ts) / 36e5); hours.set(h, (hours.get(h) || 0) + 1); }
    const queue = open.filter(r => r.decision.to.includes(me) && !done.has(key(r)));
    const box = $('rev-stats'); box.replaceChildren();
    stat(box, num(queue.length), 'waiting now');
    stat(box, num(mine.filter(a => Date.parse(a.ts) > end - 7 * DAY).length), 'answered this week');
    stat(box, waits.length ? `${Math.round(waits[Math.floor(waits.length / 2)] / 6e4)}\u00a0min` : 'none', 'median time to answer');
    stat(box, `${Math.max(0, ...hours.values())} of ${dir.budget_per_hour}`, 'busiest hour against the budget');
    const list = $('rev-queue'); list.replaceChildren();
    for (const r of queue) {
      const c = cell.get(`${r.agent.id}|${r.action.capability}`);
      const li = el('li', 'q');
      const head = el('p', 'q-head');
      head.append(el('code', null, r.action.capability), el('span', null, ` from ${ownerOf.get(r.agent.id).name}'s agent, ${when(Date.parse(r.ts))}`));
      const target = el('pre', 'q-target'); target.append(el('code', null, `${r.action.tool}(${r.action.target})`));
      const record = el('p', 'q-record', `Record on this capability: ${c.pass} passed, ${c.n - c.pass} failed. Level ${LEVELS[c.level]}.`);
      const act = el('p', 'q-act');
      for (const [label, cls] of [['Approve', 'button'], ['Refuse', 'button quiet']]) {
        const b = el('button', cls, label); b.type = 'button';
        b.addEventListener('click', () => { done.add(key(r)); status.textContent = `${label === 'Approve' ? 'Approved' : 'Refused'} in this page only: ${r.action.capability}, ${r.action.target}.`; renderRev(); revWho.focus(); });
        act.append(b);
      }
      li.append(head, target, record, act); list.append(li);
    }
    if (!queue.length) list.append(el('li', 'empty', 'Nothing waiting.'));
    const sampled = $('rev-sampled'); sampled.replaceChildren();
    const team = person(me).team;
    const picks = decisions.filter(r => r.decision.review && ownerOf.get(r.agent.id).team === team).slice(-5).reverse();
    for (const r of picks) {
      const li = el('li'); li.append(el('span', 'ev-when', when(Date.parse(r.ts))), el('code', null, r.action.capability), el('span', 'ev-what', `${r.action.target}, ${ownerOf.get(r.agent.id).name}'s agent at ${LEVELS[r.decision.level]}`));
      sampled.append(li);
    }
  };
  revWho.addEventListener('change', renderRev);

  // Engineering manager.
  const renderMgr = () => {
    const box = $('mgr-stats'); box.replaceChildren();
    const asks = decisions.filter(r => r.decision.result === 'escalate').length;
    stat(box, num(Math.round(asks / decisions.length * 1000)), 'people asked per 1,000 actions, against 1,000 if every action is asked');
    stat(box, num(outcomes.filter(r => r.verification.result === 'fail').length), 'failures caught by a verifier');
    stat(box, num(decisions.filter(r => r.decision.by === 'gate').length), 'stopped by a gate');
    stat(box, num(answers.filter(a => a.person.act === 'refuse').length), 'refused by a person');
    // Weekly stacked bars, Mondays in UTC.
    const monday = ts => { const d = new Date(ts); d.setUTCHours(0, 0, 0, 0); d.setUTCDate(d.getUTCDate() - (d.getUTCDay() + 6) % 7); return d.getTime(); };
    const weeks = new Map();
    for (const r of decisions) {
      const w = monday(Date.parse(r.ts));
      if (!weeks.has(w)) weeks.set(w, { ran: 0, ask: 0, ref: 0 });
      const b = weeks.get(w);
      if (r.decision.result === 'allow') b.ran++; else if (r.decision.result === 'escalate') b.ask++; else b.ref++;
    }
    const rows = [...weeks.entries()].sort((a, b) => a[0] - b[0]);
    const max = Math.max(...rows.map(([, b]) => b.ran + b.ask + b.ref));
    const ns = 'http://www.w3.org/2000/svg';
    const W = 600, H = 240, pad = 28, bw = (W - pad) / rows.length;
    const svg = document.createElementNS(ns, 'svg'); svg.setAttribute('viewBox', `0 0 ${W} ${H + 24}`); svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', 'Decisions per week: most ran, a share went to a person, a few were refused. The same figures are in the table below.');
    const tip = $('mgr-tip');
    for (const tick of [0, 0.5, 1]) {
      const y = H - tick * (H - 8);
      const line = document.createElementNS(ns, 'line'); line.setAttribute('x1', pad); line.setAttribute('x2', W); line.setAttribute('y1', y); line.setAttribute('y2', y); line.setAttribute('class', 'grid');
      const t = document.createElementNS(ns, 'text'); t.setAttribute('x', 0); t.setAttribute('y', y + 4); t.setAttribute('class', 'axis'); t.textContent = Math.round(tick * max);
      svg.append(line, t);
    }
    rows.forEach(([w, b], i) => {
      const g = document.createElementNS(ns, 'g'); g.setAttribute('class', 'bar');
      let y = H;
      for (const k of ['ran', 'ask', 'ref']) {
        const h = b[k] / max * (H - 8);
        if (h <= 0) continue;
        const rect = document.createElementNS(ns, 'rect');
        rect.setAttribute('x', pad + i * bw + 10); rect.setAttribute('width', bw - 20); rect.setAttribute('y', y - h); rect.setAttribute('height', Math.max(h - 2, 1)); rect.setAttribute('class', `s-${k}`);
        y -= h; g.append(rect);
      }
      const label = new Date(w).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', timeZone: 'UTC' });
      const t = document.createElementNS(ns, 'text'); t.setAttribute('x', pad + i * bw + bw / 2); t.setAttribute('y', H + 18); t.setAttribute('class', 'axis mid'); t.textContent = label;
      const hit = document.createElementNS(ns, 'rect'); hit.setAttribute('x', pad + i * bw); hit.setAttribute('width', bw); hit.setAttribute('y', 0); hit.setAttribute('height', H); hit.setAttribute('class', 'hit');
      const say = () => { tip.textContent = `Week of ${label}: ${b.ran} ran, ${b.ask} asked a person, ${b.ref} refused.`; };
      hit.addEventListener('pointerenter', say);
      g.append(hit, t); svg.append(g);
      const tr = el('tr'); const th = el('th', null, label); th.scope = 'row';
      tr.append(th, el('td', null, num(b.ran)), el('td', null, num(b.ask)), el('td', null, num(b.ref)));
      $('mgr-table').tBodies[0].append(tr);
    });
    $('mgr-plot').append(svg);
    tip.textContent = 'Point at a week for its figures.';
    // Levels grid: rows are agents grouped by team, columns the capabilities that can be earned.
    const earnable = [...new Set([...cell.values()].map(c => c.cap))].filter(c => !GATED[c] && !HIGH[c] && !NONE[c]).sort();
    const head = el('tr'); head.append(el('th', null, 'Agent run by'));
    for (const c of earnable) { const th = el('th'); th.scope = 'col'; th.append(el('code', null, c)); head.append(th); }
    $('mgr-grid').tHead.append(head);
    const body = $('mgr-grid').tBodies[0];
    for (const team of [...new Set(dir.people.map(p => p.team))]) {
      const tr = el('tr', 'team'); const th = el('th', null, team); th.colSpan = earnable.length + 1; th.scope = 'rowgroup'; tr.append(th); body.append(tr);
      for (const p of dir.people.filter(p => p.team === team && agentOf.has(p.id))) {
        const row = el('tr'); const name = el('th', null, `${p.name}, ${p.role.toLowerCase()}`); name.scope = 'row'; row.append(name);
        for (const c of earnable) { const td = el('td'); const x = cell.get(`${agentOf.get(p.id)}|${c}`); td.append(chip(x ? x.level : 0)); row.append(td); }
        body.append(row);
      }
    }
    const fails = $('mgr-fails');
    for (const r of outcomes.filter(r => r.verification.result === 'fail').slice(-6).reverse()) {
      const li = el('li'); li.append(el('span', 'ev-when', when(Date.parse(r.ts))), el('code', null, r.action.capability), el('span', 'ev-what', `${ownerOf.get(r.agent.id).name}'s agent, ${r.verification.kind} check on ${r.action.target}`));
      fails.append(li);
    }
  };

  // Project lead: the chain is checked here, receipt by receipt.
  const renderLead = async () => {
    const box = $('lead-stats'); box.replaceChildren();
    let broken = -1;
    let prev = `sha256:${'0'.repeat(64)}`;
    const enc = new TextEncoder();
    for (let i = 0; i < lines.length; i++) {
      if (log[i].prev !== prev || log[i].seq !== i) { broken = i; break; }
      const h = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(lines[i])));
      prev = `sha256:${[...h].map(b => b.toString(16).padStart(2, '0')).join('')}`; // taste-skill-ignore: hex digits of a SHA-256
    }
    stat(box, broken < 0 ? 'Intact' : `Broken at ${broken}`, broken < 0 ? `chain checked in this browser, ${num(lines.length)} receipts` : 'the first receipt that does not match the one before');
    stat(box, new Date(log[0].ts).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', timeZone: 'UTC' }), 'first receipt');
    stat(box, num(answers.length), 'answers by a named person');
    stat(box, num(open.length), 'questions still open');
    const asked = decisions.filter(r => r.decision.result === 'escalate').length;
    $('lead-a12').textContent = `${num(decisions.length)} decisions and ${num(outcomes.length)} outcomes were written as they happened, numbered 0 to ${num(log.length - 1)} with no gaps, each one holding the hash of the one before.`;
    $('lead-a14').textContent = `${num(asked)} actions went to a named person before they could run. ${num(answers.filter(a => a.person.act === 'refuse').length)} were refused. Every answer is bound to the hash of the exact action the person saw.`;
  };

  // Tabs: arrow keys move between them, as the ARIA pattern asks.
  const tabs = [...document.querySelectorAll('[role=tab]')];
  const show = tab => {
    for (const t of tabs) {
      const on = t === tab;
      t.setAttribute('aria-selected', String(on)); t.tabIndex = on ? 0 : -1;
      $(t.getAttribute('aria-controls')).hidden = !on;
    }
  };
  for (const t of tabs) {
    t.addEventListener('click', () => show(t));
    t.addEventListener('keydown', e => {
      const i = tabs.indexOf(t);
      const j = e.key === 'ArrowRight' ? (i + 1) % tabs.length : e.key === 'ArrowLeft' ? (i + tabs.length - 1) % tabs.length : e.key === 'Home' ? 0 : e.key === 'End' ? tabs.length - 1 : -1;
      if (j < 0) return;
      e.preventDefault(); tabs[j].focus(); show(tabs[j]);
    });
  }

  renderDev(); renderRev(); renderMgr();
  await renderLead();
  status.textContent = `Showing ${num(log.length)} sample receipts, up to ${when(end)} UTC.`;
  document.body.dataset.ready = 'true';
})();
