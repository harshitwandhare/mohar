// The team dashboard: four views of one receipt log, computed here from the receipts alone, plus the
// directory that names who is behind each pseudonym (the same split `people.directory` makes).
// On the site it reads a sample log. Served by `mohar dashboard` (body data-source="live") it reads
// the team's own log through `api/log`, with trust standings as the daemon reports them and names,
// titles and teams from the policy's people directory.
'use strict';
(async () => {
  const $ = id => document.getElementById(id);
  const status = $('dash-status');
  const live = document.body.dataset.source === 'live';
  const DAY = 864e5;
  const LEVELS = ['Ask first', 'Supervised', 'Trusted'];
  // What each level asks for before the next one: verified outcomes, Wilson lower bound, days at the level.
  const BAR = [{ n: 10, lb: 0.80, days: 7 }, { n: 30, lb: 0.95, days: 7 }];
  // The sample's policy. A live log takes all of this from the daemon's standings instead.
  const GATED = live ? {} : { 'git.push.main': 'Gate: a person always pushes to main.' };
  const HIGH = live ? {} : { 'db.migrate.prod': 'High risk and irreversible: always asks the database owner.' };
  const NONE = live ? {} : { 'fs.read': 'Read-only: runs at every level.' };

  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
  const num = n => n.toLocaleString('en-GB');
  const pct = x => `${Math.round(x * 100)}%`;
  const when = ts => new Date(ts).toLocaleString('en-GB', { weekday: 'short', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', timeZone: 'UTC' });
  const day = ts => new Date(ts).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', timeZone: 'UTC' });
  const wilson = (pass, n) => {
    if (!n) return 0;
    const z = 1.96, p = pass / n;
    return (p + z * z / (2 * n) - z * Math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / (1 + z * z / n);
  };
  const stat = (box, value, label) => { const s = el('div', 'stat'); s.append(el('p', 'stat-v', value), el('p', 'stat-l', label)); box.append(s); };
  const chip = level => el('span', `lv lv-${level}`, LEVELS[level]);
  // Nothing to show: say why, and leave no empty views or figures behind.
  const stop = msg => {
    status.textContent = msg;
    for (const v of document.querySelectorAll('.view, .roles, .role-cards')) v.hidden = true;
    document.body.dataset.ready = 'error';
  };

  let lines, dir, meta = null;
  try {
    if (live) {
      const r = await fetch('api/log', { cache: 'no-store' });
      meta = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(meta.error || `mohar dashboard answered ${r.status}.`);
      lines = meta.receipts;
    } else {
      let text;
      [text, dir] = await Promise.all([
        fetch('assets/dashboard/receipts.jsonl').then(r => { if (!r.ok) throw new Error(r.status); return r.text(); }),
        fetch('assets/dashboard/directory.json').then(r => { if (!r.ok) throw new Error(r.status); return r.json(); }),
      ]);
      lines = text.trim().split('\n');
    }
  } catch (e) {
    stop(live ? e.message : `The sample log didn't load (${e.message}), so there is nothing to show.`);
    return;
  }
  if (!lines.length) {
    stop(`The log in ${meta.dir} has no receipts yet. Run an agent through the hook, then reload this page.`);
    return;
  }
  const log = lines.map(l => JSON.parse(l));
  if (live) {
    // Receipts name ids only. The daemon says who is behind each one from the people directory; an id
    // it names nobody for stands for itself, and an agent with no delegation belongs to no team.
    const known = meta.people;
    if (!known || !Array.isArray(known.people) || !Array.isArray(known.agents)) {
      stop('mohar dashboard sent no list of people, so nobody can be named. Nothing is shown.');
      return;
    }
    const listed = new Map(known.people.map(p => [p.id, p]));
    const ids = new Set(listed.keys());
    for (const r of log) for (const id of [...(r.decision.to || []), r.person && r.person.by, r.verification && r.verification.reviewer]) if (id) ids.add(id);
    dir = {
      people: [...ids].sort().map(id => { const p = listed.get(id) || {}; return { id, name: p.name || id, role: p.title || null, team: p.team || null }; }),
      agents: known.agents.filter(a => a.runs_for), budget_per_hour: null, strict: known.strict === true,
    };
  }
  const person = id => dir.people.find(p => p.id === id) || { id, name: id, role: null, team: null };
  // A person as the pickers show them: name and role when the directory gives both.
  const label = p => (p.role ? `${p.name}, ${live ? p.role : p.role.toLowerCase()}` : p.name);
  const ownerOf = new Map(dir.agents.map(a => [a.id, person(a.runs_for)]));
  const agentOf = new Map(dir.agents.map(a => [a.runs_for, a.id]));
  const agentName = id => (ownerOf.has(id) ? `${ownerOf.get(id).name}'s agent` : id);
  const end = Date.parse(log[log.length - 1].ts);
  const first = log[0].seq, last = log[log.length - 1].seq;
  const standing = new Map((live ? meta.trust : []).map(t => [`${t.agent}|${t.capability}`, t]));

  // One pass over the log.
  const decisions = log.filter(r => !r.person && !r.verification);
  const outcomes = log.filter(r => r.verification);
  const answers = log.filter(r => r.person && (r.person.act === 'approve' || r.person.act === 'refuse'));
  const key = r => `${r.agent.id}|${r.action.args_sha256}`;
  const cell = new Map(); // agent|capability -> { level, since, pass, n }
  for (const r of log) {
    if (r.person) continue;
    const k = `${r.agent.id}|${r.action.capability}`;
    if (!cell.has(k)) cell.set(k, { level: 0, since: Date.parse(r.ts), pass: 0, n: 0, cap: r.action.capability, agent: r.agent.id });
    const c = cell.get(k);
    if (r.verification) { c.n++; if (r.verification.result === 'pass') c.pass++; continue; }
    if (r.decision.by === 'score' && r.decision.level !== c.level) { c.level = r.decision.level; c.since = Date.parse(r.ts); }
  }
  // On a live log the daemon's standing is the record: the level now, and every verified outcome it
  // holds, weighted by age, not only those in the receipts shown here.
  for (const c of cell.values()) {
    const s = standing.get(`${c.agent}|${c.cap}`);
    if (s) Object.assign(c, { level: s.level, pass: s.passed, n: s.passed + s.failed });
  }
  const capsOf = agent => [...cell.values()].filter(c => c.agent === agent);
  const open = decisions.filter(r => r.decision.result === 'escalate' && !answers.some(a => key(a) === key(r) && a.seq > r.seq));

  const liveNext = c => {
    const s = standing.get(`${c.agent}|${c.cap}`);
    if (!s) return 'The daemon holds no trust record for this yet.';
    if (s.suspended) return 'Suspended: every capability asks first until a person lifts it.';
    if (s.risk === 'none') return 'Read-only: runs at every level.';
    if (!s.next) return s.level >= 2 ? 'Top level.' : 'No level above this one for this capability under the policy.';
    const n = s.next;
    const parts = [`${(+Math.min(s.evidence, n.outcomes).toFixed(1)).toLocaleString('en-GB')} of ${n.outcomes} verified outcomes, weighted by age`, `lower bound ${s.lower_bound.toFixed(2)} of ${n.lower_bound.toFixed(2)}`];
    if (n.waiting_on.includes('days_at_level') || n.waiting_on.includes('quiet_after_serious')) parts.push(`not before ${day(n.not_before * 1000)}`);
    if (s.remediation) parts.unshift(`${s.remediation.passes_left} more ${s.remediation.verifier} passes to clear a failure`);
    return parts;
  };
  const toNext = c => {
    if (live) return liveNext(c);
    if (GATED[c.cap]) return GATED[c.cap];
    if (HIGH[c.cap]) return HIGH[c.cap];
    if (NONE[c.cap]) return NONE[c.cap];
    const bar = BAR[c.level];
    if (!bar) return 'Top level.';
    const lb = wilson(c.pass, c.n), days = Math.floor((end - c.since) / DAY);
    return [`${Math.min(c.n, bar.n)} of ${bar.n} verified outcomes`, `lower bound ${lb.toFixed(2)} of ${bar.lb.toFixed(2)}`, `${Math.min(days, bar.days)} of ${bar.days} days`];
  };
  const progress = c => {
    if (live) {
      const s = standing.get(`${c.agent}|${c.cap}`);
      if (!s || !s.next || s.suspended || s.risk === 'none') return null;
      const n = s.next, wait = Math.max(0, n.not_before - meta.at) / (7 * 86400);
      return Math.max(0, Math.min(s.evidence / n.outcomes, s.lower_bound / n.lower_bound, 1 - wait, 1));
    }
    const bar = BAR[c.level];
    if (!bar || GATED[c.cap] || HIGH[c.cap] || NONE[c.cap]) return null;
    const lb = wilson(c.pass, c.n), days = (end - c.since) / DAY;
    return Math.min(c.n / bar.n, lb / bar.lb, days / bar.days, 1);
  };

  // Developer. On a live log the choice is the agent itself, named by its person where a delegation says.
  const devWho = $('dev-who');
  if (live) {
    devWho.parentElement.firstChild.textContent = 'Agent ';
    for (const a of [...new Set(log.map(r => r.agent.id))].sort()) devWho.append(new Option(ownerOf.has(a) ? `${ownerOf.get(a).name}: ${a}` : a, a));
  } else {
    for (const p of dir.people.filter(p => agentOf.has(p.id))) devWho.append(new Option(`${p.name}, ${p.role.toLowerCase()}`, p.id));
    devWho.value = dir.people.find(p => p.role === 'Intern').id;
  }
  const renderDev = () => {
    const agent = live ? devWho.value : agentOf.get(devWho.value);
    const mine = decisions.filter(r => r.agent.id === agent);
    const week = mine.filter(r => Date.parse(r.ts) > end - 7 * DAY);
    const box = $('dev-stats'); box.replaceChildren();
    stat(box, num(week.length), 'decisions this week');
    // Allowed on the agent's own record, or by a rule that lets read-only work run at every level.
    stat(box, pct(week.filter(r => r.decision.result === 'allow' && (r.decision.by === 'score' || r.decision.by === 'gate')).length / (week.length || 1)), 'ran without asking');
    stat(box, num(week.filter(r => r.decision.result === 'escalate').length), 'went to a person');
    stat(box, num(capsOf(agent).filter(c => c.level > 0).length), 'capabilities earned');
    const body = $('dev-caps').tBodies[0]; body.replaceChildren();
    const risk = c => (standing.get(`${c.agent}|${c.cap}`) || {}).risk;
    const order = c => (GATED[c.cap] ? 3 : HIGH[c.cap] ? 2 : NONE[c.cap] || risk(c) === 'none' ? 1 : 0) * 10 - c.level;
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
  for (const p of reviewers) revWho.append(new Option(label(p), p.id));
  if (live) $('dev-note').textContent = 'Levels and outcome counts come from the daemon. It fades old evidence with a 30-day half-life, which is why outcomes read as weighted.';
  if (live) $('rev-note').textContent = 'Answer with the command under each question. The answer is written as a receipt, bound to the hash of the exact action, and shows here when you reload.';
  const done = new Set();
  const renderRev = () => {
    const me = revWho.value;
    const asked = decisions.filter(r => r.decision.result === 'escalate' && (r.decision.to || []).includes(me));
    const mine = answers.filter(a => a.person.by === me);
    const waits = mine.map(a => { const q = asked.filter(r => key(r) === key(a) && r.seq < a.seq).pop(); return q ? Date.parse(a.ts) - Date.parse(q.ts) : null; }).filter(x => x != null).sort((a, b) => a - b);
    const hours = new Map();
    for (const r of asked) { const h = Math.floor(Date.parse(r.ts) / 36e5); hours.set(h, (hours.get(h) || 0) + 1); }
    const queue = open.filter(r => (r.decision.to || []).includes(me) && !done.has(key(r)));
    const box = $('rev-stats'); box.replaceChildren();
    stat(box, num(queue.length), 'waiting now');
    stat(box, num(mine.filter(a => Date.parse(a.ts) > end - 7 * DAY).length), 'answered this week');
    stat(box, waits.length ? `${Math.round(waits[Math.floor(waits.length / 2)] / 6e4)}\u00a0min` : 'none', 'median time to answer');
    const busiest = Math.max(0, ...hours.values());
    if (dir.budget_per_hour) stat(box, `${busiest} of ${dir.budget_per_hour}`, 'busiest hour against the budget');
    else stat(box, num(busiest), 'most questions in one hour');
    const list = $('rev-queue'); list.replaceChildren();
    for (const r of queue) {
      const c = cell.get(`${r.agent.id}|${r.action.capability}`);
      const li = el('li', 'q');
      const head = el('p', 'q-head');
      head.append(el('code', null, r.action.capability), el('span', null, ` from ${agentName(r.agent.id)}, ${when(Date.parse(r.ts))}`));
      const target = el('pre', 'q-target'); target.append(el('code', null, `${r.action.tool}(${r.action.target})`));
      const record = el('p', 'q-record', `Record on this capability: ${c.pass} passed, ${c.n - c.pass} failed. Level ${LEVELS[c.level]}.`);
      if (live) {
        const cmd = el('pre', 'q-target q-cmd'); cmd.append(el('code', null, `mohar approve ${r.seq} --by ${me}\nmohar refuse ${r.seq} --by ${me}`));
        li.append(head, target, record, cmd); list.append(li);
        continue;
      }
      const act = el('p', 'q-act');
      for (const [label, cls] of [['Approve', 'button'], ['Refuse', 'button quiet']]) {
        const b = el('button', cls, label); b.type = 'button';
        b.addEventListener('click', () => { done.add(key(r)); status.textContent = `${label === 'Approve' ? 'Approved' : 'Refused'} in this page only: ${r.action.capability}, ${r.action.target}.`; renderRev(); revWho.focus(); });
        act.append(b);
      }
      li.append(head, target, record, act); list.append(li);
    }
    if (!queue.length) list.append(el('li', 'empty', me ? 'Nothing waiting.' : 'Nobody has been asked anything in these receipts.'));
    const sampled = $('rev-sampled'); sampled.replaceChildren();
    const team = person(me).team;
    const picks = decisions.filter(r => r.decision.review && (!team || (ownerOf.get(r.agent.id) || {}).team === team)).slice(-5).reverse();
    for (const r of picks) {
      const li = el('li'); li.append(el('span', 'ev-when', when(Date.parse(r.ts))), el('code', null, r.action.capability), el('span', 'ev-what', `${r.action.target}, ${agentName(r.agent.id)} at ${LEVELS[r.decision.level]}`));
      sampled.append(li);
    }
    if (live && !picks.length) sampled.append(el('li', 'empty', 'Nothing sampled in these receipts.'));
  };
  revWho.addEventListener('change', renderRev);

  // Engineering manager.
  const renderMgr = () => {
    const box = $('mgr-stats'); box.replaceChildren();
    const asks = decisions.filter(r => r.decision.result === 'escalate').length;
    stat(box, num(Math.round(asks / (decisions.length || 1) * 1000)), 'people asked per 1,000 actions, against 1,000 if every action is asked');
    stat(box, num(outcomes.filter(r => r.verification.result === 'fail').length), 'failures caught by a verifier');
    stat(box, num(decisions.filter(r => r.decision.by === 'gate' && r.decision.result !== 'allow').length), 'stopped by a gate');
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
    const max = Math.max(1, ...rows.map(([, b]) => b.ran + b.ask + b.ref));
    const ns = 'http://www.w3.org/2000/svg';
    const W = 600, H = 240, pad = 28, bw = (W - pad) / Math.max(rows.length, 1);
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
        const w = Math.min(bw - 20, 72);
        rect.setAttribute('x', pad + i * bw + (bw - w) / 2); rect.setAttribute('width', w); rect.setAttribute('y', y - h); rect.setAttribute('height', Math.max(h - 2, 1)); rect.setAttribute('class', `s-${k}`);
        y -= h; g.append(rect);
      }
      const label = day(w);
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
    // Teams: each agent counts toward the team of the person it runs for. An agent with no such person,
    // or whose person the directory gives no team, is unassigned; nothing is guessed.
    const UNASSIGNED = 'Unassigned';
    const teamOf = agent => (ownerOf.get(agent) || {}).team || UNASSIGNED;
    const agents = live ? [...new Set(log.map(r => r.agent.id))].sort() : dir.agents.map(a => a.id);
    const teams = [...new Set([...dir.people.map(p => p.team).filter(Boolean).filter(t => agents.some(a => teamOf(a) === t)), ...agents.map(teamOf)])];
    teams.sort((a, b) => (a === UNASSIGNED) - (b === UNASSIGNED));
    const sums = list => ({
      agents: list.length,
      decisions: decisions.filter(r => list.includes(r.agent.id)).length,
      asked: decisions.filter(r => r.decision.result === 'escalate' && list.includes(r.agent.id)).length,
      failed: outcomes.filter(r => r.verification.result === 'fail' && list.includes(r.agent.id)).length,
      earned: list.reduce((n, a) => n + capsOf(a).filter(c => c.level > 0).length, 0),
    });
    const teamRow = (name, x) => {
      const tr = el('tr'); const th = el('th', null, name); th.scope = 'row'; tr.append(th);
      for (const k of ['agents', 'decisions', 'asked', 'failed', 'earned']) tr.append(el('td', null, num(x[k])));
      return tr;
    };
    for (const t of teams) $('mgr-teams').tBodies[0].append(teamRow(t, sums(agents.filter(a => teamOf(a) === t))));
    $('mgr-teams').tFoot.append(teamRow('All teams', sums(agents)));
    const note = $('mgr-teams-note');
    if (dir.strict) note.textContent = 'This log is in strict privacy mode. It names agents and people by pseudonym. Names and teams come from mappings kept outside the log, and from the people directory for anyone the log hasn\'t written yet. Anyone erased from those mappings shows as a pseudonym, their agents are unassigned, and a team named after them has no name.';
    else if (teams.includes(UNASSIGNED)) note.textContent = 'Teams come from the people directory. An agent is unassigned when no delegation in the policy names the person it runs for, or the directory gives that person no team.';
    // Levels grid: rows are agents grouped by team, the same teams as above, columns the capabilities
    // that can be earned.
    const earnable = live
      ? [...new Set(meta.trust.filter(t => t.risk !== 'none' && (t.next || t.level > 0)).map(t => t.capability))].sort()
      : [...new Set([...cell.values()].map(c => c.cap))].filter(c => !GATED[c] && !HIGH[c] && !NONE[c]).sort();
    const head = el('tr'); head.append(el('th', null, live ? 'Agent' : 'Agent run by'));
    for (const c of earnable) { const th = el('th'); th.scope = 'col'; th.append(el('code', null, c)); head.append(th); }
    $('mgr-grid').tHead.append(head);
    const body = $('mgr-grid').tBodies[0];
    const rowName = a => (live ? (ownerOf.has(a) ? agentName(a) : a) : label(ownerOf.get(a)));
    const groups = teams.map(t => [t, agents.filter(a => teamOf(a) === t).map(a => [rowName(a), a])]);
    for (const [team, members] of groups) {
      const tr = el('tr', 'team'); const th = el('th', null, team); th.colSpan = earnable.length + 1; th.scope = 'rowgroup'; tr.append(th); body.append(tr);
      for (const [name, agent] of members) {
        const row = el('tr'); const who = el('th', null, name); who.scope = 'row'; row.append(who);
        for (const c of earnable) {
          const td = el('td'); const x = live ? standing.get(`${agent}|${c}`) : cell.get(`${agent}|${c}`);
          if (live && !x) td.append(el('span', 'none', 'No record')); else td.append(chip(x ? x.level : 0));
          row.append(td);
        }
        body.append(row);
      }
    }
    const fails = $('mgr-fails');
    for (const r of outcomes.filter(r => r.verification.result === 'fail').slice(-6).reverse()) {
      const li = el('li'); li.append(el('span', 'ev-when', when(Date.parse(r.ts))), el('code', null, r.action.capability), el('span', 'ev-what', `${agentName(r.agent.id)}, ${r.verification.kind} check on ${r.action.target}`));
      fails.append(li);
    }
    if (live && !fails.children.length) fails.append(el('li', 'empty', 'No failures in these receipts.'));
  };

  // Project lead: the chain is checked here, receipt by receipt. A live page starts at the first
  // receipt it was given; mohar dashboard has already checked every signature against the log's key.
  const renderLead = async () => {
    const box = $('lead-stats'); box.replaceChildren();
    let broken = -1;
    let prev = live ? log[0].prev : `sha256:${'0'.repeat(64)}`;
    const enc = new TextEncoder();
    for (let i = 0; i < lines.length; i++) {
      if (log[i].prev !== prev || log[i].seq !== first + i) { broken = first + i; break; }
      const h = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(lines[i])));
      prev = `sha256:${[...h].map(b => b.toString(16).padStart(2, '0')).join('')}`; // taste-skill-ignore: hex digits of a SHA-256
    }
    const checked = live ? `chain checked in this browser, receipts ${num(first)} to ${num(last)}, signatures by mohar dashboard` : `chain checked in this browser, ${num(lines.length)} receipts`;
    stat(box, broken < 0 ? 'Intact' : `Broken at ${broken}`, broken < 0 ? checked : 'the first receipt that does not match the one before');
    stat(box, day(log[0].ts), live ? 'first receipt shown' : 'first receipt');
    stat(box, num(answers.length), 'answers by a named person');
    stat(box, num(open.length), 'questions still open');
    const asked = decisions.filter(r => r.decision.result === 'escalate').length;
    $('lead-a12').textContent = `${num(decisions.length)} decisions and ${num(outcomes.length)} outcomes were written as they happened, numbered ${num(first)} to ${num(last)} with no gaps, each one holding the hash of the one before.`;
    const refused = answers.filter(a => a.person.act === 'refuse').length;
    $('lead-a14').textContent = `${num(asked)} ${asked === 1 ? 'action' : 'actions'} went to a named person before they could run. ${num(refused)} ${refused === 1 ? 'was' : 'were'} refused. Every answer is bound to the hash of the exact action the person saw.`;
  };

  // The lead's download: the folder `mohar export` writes, for the days these receipts cover. It
  // starts only once mohar dashboard has built and checked it; otherwise the reason shows here.
  if (live) {
    const box = $('lead-export'), btn = $('lead-export-btn'), state = $('lead-export-state');
    const from = new Date(log[0].ts).toISOString().slice(0, 10), to = new Date(end).toISOString().slice(0, 10);
    const file = `mohar-evidence-${from}-to-${to}.tar`;
    box.hidden = false;
    state.textContent = `Receipts dated ${from} to ${to} (UTC), as one .tar file.`;
    btn.addEventListener('click', async () => {
      btn.disabled = true;
      state.textContent = 'Signing a checkpoint and checking the folder.';
      try {
        const r = await fetch(`api/export?from=${from}&to=${to}`, { cache: 'no-store', headers: { 'X-Mohar-Export': '1' } });
        if (!r.ok) {
          const why = await r.json().catch(() => ({}));
          throw new Error(why.error || `mohar dashboard answered ${r.status}.`);
        }
        const url = URL.createObjectURL(await r.blob());
        const a = el('a'); a.href = url; a.download = file; a.hidden = true;
        document.body.append(a); a.click(); a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 60e3);
        state.textContent = `Downloaded ${file}. mohar dashboard checked it before the download started.`;
      } catch (e) {
        const why = e.message.charAt(0).toUpperCase() + e.message.slice(1);
        state.textContent = `Nothing was downloaded. ${why.endsWith('.') ? why : `${why}.`}`;
      } finally {
        btn.disabled = false;
      }
    });
  }

  // Which log and which receipt the figures stop at.
  if (live) {
    const flag = $('live-flag'); flag.replaceChildren();
    const total = meta.log.receipts;
    flag.append('Your log in ', el('code', null, meta.dir), `, read through the daemon at ${meta.daemon}. Receipts ${num(first)} to ${num(last)} of ${num(total)}. The newest hashes to `, el('code', null, meta.log.head), `. Trust as the daemon reported it at ${when(meta.at * 1000)} UTC.`);
    if (first > 0) flag.append(' The daemon keeps the newest 1,000 receipts in memory. mohar verify checks the whole log.');
  }

  // Tabs: arrow keys move between them, as the ARIA pattern asks.
  const tabs = [...document.querySelectorAll('[role=tab]')];
  const cards = [...document.querySelectorAll('.role-card')];
  // Each view has a name in the address, so a link can open it: dashboard.html#lead.
  const named = { 'tab-dev': 'developer', 'tab-rev': 'reviewer', 'tab-mgr': 'manager', 'tab-lead': 'lead' };
  const show = (tab, remember = true) => {
    if (remember) history.replaceState(null, '', `#${named[tab.id]}`);
    for (const c of cards) c.classList.toggle('on', c.dataset.tab === tab.id);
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

  // The role cards in the head open the same views as the tabs.
  for (const c of cards) c.addEventListener('click', () => { const t = $(c.dataset.tab); show(t); t.focus(); });
  const fromAddress = () => tabs.find(t => `#${named[t.id]}` === location.hash);
  show(fromAddress() || tabs[0], false);
  // A link to another view on this page changes only the address, so follow it.
  addEventListener('hashchange', () => { const t = fromAddress(); if (t) show(t, false); });

  renderDev(); renderRev(); renderMgr();
  await renderLead();
  status.textContent = live ? `Showing ${num(log.length)} receipts from your log, up to ${when(end)} UTC.` : `Showing ${num(log.length)} sample receipts, up to ${when(end)} UTC.`;
  document.body.dataset.ready = 'true';
})();
