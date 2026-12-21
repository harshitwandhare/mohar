// Writes the sample receipt log behind site/dashboard.html: a made-up team of eight people and six agents
// over six weeks. The receipts follow spec/receipts-v1.md and form a real SHA-256 chain, but they carry no
// signature, because a public page must not hold a signing key. Same seed, same bytes.
//
//   node tools/dashboard/sample.mjs [out dir, default site/assets/dashboard]
import { createHash } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';

const OUT = process.argv[2] || 'site/assets/dashboard';
const END = Date.UTC(2026, 11, 18, 18, 0, 0); // the last working day the sample covers
const DAYS = 42;

let seed = 0x6d6f6861;
const rand = () => {
  seed = (seed + 0x6d2b79f5) | 0;
  let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
};
const pick = weights => {
  const total = Object.values(weights).reduce((a, b) => a + b, 0);
  let r = rand() * total;
  for (const [k, w] of Object.entries(weights)) if ((r -= w) < 0) return k;
  return Object.keys(weights)[0];
};
const sha = s => createHash('sha256').update(s).digest('hex');
const hex = n => sha(String(rand())).slice(0, n);

// RFC 8785 for what this file writes: ASCII strings, safe integers, booleans, arrays and objects.
const jcs = v => Array.isArray(v) ? `[${v.map(jcs).join(',')}]`
  : v && typeof v === 'object' ? `{${Object.keys(v).sort().map(k => `${JSON.stringify(k)}:${jcs(v[k])}`).join(',')}}`
  : JSON.stringify(v);

// Pseudonyms only in receipts; the names live in the directory file, as with `people.directory`.
const people = [
  ['Asha Rao', 'Engineering manager', 'Payments'],
  ['Marta Silva', 'Project lead', 'Payments'],
  ['Kenji Mori', 'Senior engineer', 'Payments'],
  ['Sam Okafor', 'Developer', 'Payments'],
  ['Priya Shah', 'Intern', 'Payments'],
  ['Lena Fischer', 'Senior engineer', 'Platform'],
  ['Ravi Menon', 'Developer', 'Platform'],
  ['Tom Becker', 'Junior developer', 'Platform'],
].map(([name, role, team]) => ({ id: `human:${sha(name).slice(0, 8)}`, name, role, team }));
const who = name => people.find(p => p.name === name);

// risk: none runs at every level; low runs once earned; high always goes to a person; gate never runs.
const CAPS = {
  'fs.read': { risk: 'none', tool: 'Read', target: () => pick({ 'src/ledger.rs': 3, 'README.md': 1, 'src/api/routes.ts': 2 }) },
  'fs.edit.tests': { risk: 'low', tool: 'Edit', target: () => pick({ 'tests/ledger_test.rs': 2, 'tests/api.test.ts': 2 }), kind: 'tests' },
  'fs.edit.src': { risk: 'low', tool: 'Edit', target: () => pick({ 'src/ledger.rs': 2, 'src/api/routes.ts': 2, 'src/refunds.rs': 1 }), kind: 'tests' },
  'shell.test': { risk: 'low', tool: 'Bash', target: () => 'npm test', kind: 'host' },
  'git.push.branch': { risk: 'low', tool: 'Bash', target: () => 'git push origin HEAD', kind: 'diff' },
  'db.migrate.staging': { risk: 'low', tool: 'Bash', target: () => 'npm run migrate -- --env=staging', kind: 'tests' },
  'db.migrate.prod': { risk: 'high', tool: 'Bash', target: () => 'npm run migrate -- --env=prod', kind: 'human' },
  'git.push.main': { risk: 'gate', tool: 'Bash', target: () => 'git push origin main' },
};
const MIX = { 'fs.read': 3, 'fs.edit.tests': 5, 'fs.edit.src': 6, 'shell.test': 4, 'git.push.branch': 2, 'db.migrate.staging': 1.2, 'db.migrate.prod': 0.35, 'git.push.main': 0.25 };

// Each agent is run by one person; skill is the chance a verified outcome passes.
const agents = [
  ['Kenji Mori', 'claude-code', 0.97, 13], ['Sam Okafor', 'claude-code', 0.93, 11], ['Priya Shah', 'claude-code', 0.84, 7],
  ['Lena Fischer', 'codex', 0.96, 12], ['Ravi Menon', 'claude-code', 0.92, 10], ['Tom Becker', 'codex', 0.86, 7],
].map(([owner, host, skill, perDay]) => ({ id: `agent:${host}/${sha(owner).slice(8, 12)}/${sha(owner).slice(12, 16)}`, key: `ed25519:${sha(owner + 'key')}`, owner: who(owner), skill, perDay }));
const reviewer = a => a.owner.team === 'Payments' ? who('Kenji Mori') : who('Lena Fischer');
const dbOwner = who('Kenji Mori');

const wilson = (pass, n) => {
  if (!n) return 0;
  const z = 1.96, p = pass / n, d = 1 + z * z / n;
  return (p + z * z / (2 * n) - z * Math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / d;
};

const lines = [];
let prev = `sha256:${'0'.repeat(64)}`;
const write = (ts, body) => {
  const r = { v: 1, seq: lines.length, prev, ts: new Date(ts).toISOString(), ...body };
  const line = jcs(r);
  lines.push(line);
  prev = `sha256:${sha(line)}`;
  return r.seq;
};

const state = new Map(); // agent|cap -> { level, pass, n, since }
const get = (a, cap) => {
  const k = `${a.id}|${cap}`;
  if (!state.has(k)) state.set(k, { level: 0, pass: 0, n: 0, since: END - DAYS * 864e5 });
  return state.get(k);
};

const outcome = (ts, a, action, decision, of, cap) => {
  const s = get(a, cap);
  const pass = rand() < a.skill;
  write(ts, { agent: { id: a.id, key: a.key }, action, decision, verification: { evidence_sha256: hex(64), kind: CAPS[cap].kind, of, result: pass ? 'pass' : 'fail' } });
  s.n++; if (pass) s.pass++;
  const lb = wilson(s.pass, s.n);
  if (!pass && s.level > 0) { s.level--; s.since = ts; }
  else if (s.level === 0 && s.n >= 10 && lb >= 0.80 && ts - s.since >= 7 * 864e5) { s.level = 1; s.since = ts; }
  else if (s.level === 1 && s.n >= 30 && lb >= 0.95 && ts - s.since >= 7 * 864e5) { s.level = 2; s.since = ts; }
};

const open = []; // escalations still waiting at the end
for (let d = DAYS - 1; d >= 0; d--) {
  const day = END - d * 864e5;
  const dow = new Date(day).getUTCDay();
  if (dow === 0 || dow === 6) continue;
  const events = [];
  for (const a of agents) {
    const n = Math.round(a.perDay * (0.7 + rand() * 0.6));
    for (let i = 0; i < n; i++) events.push({ a, t: day - 9 * 36e5 + Math.floor(rand() * 8.5 * 36e5) });
  }
  events.sort((x, y) => x.t - y.t);
  for (const { a, t } of events) {
    const cap = pick(MIX);
    const c = CAPS[cap];
    const action = { args_sha256: hex(64), capability: cap, target: c.target(), tool: c.tool };
    const s = get(a, cap);
    const agent = { id: a.id, key: a.key };
    if (c.risk === 'gate') { write(t, { agent, action, decision: { by: 'gate', level: 0, result: 'deny' } }); continue; }
    if (c.risk === 'none') { write(t, { agent, action, decision: { by: 'score', level: s.level, result: 'allow' } }); continue; }
    if (c.risk === 'low' && s.level > 0) {
      const decision = { by: 'score', level: s.level, result: 'allow' };
      if (rand() < (s.level === 1 ? 0.2 : 0.05)) decision.review = true;
      const of = write(t, { agent, action, decision });
      outcome(t + 60e3 + Math.floor(rand() * 240e3), a, action, decision, of, cap);
      continue;
    }
    const to = [c.risk === 'high' ? dbOwner : reviewer(a)].map(p => p.id);
    write(t, { agent, action, decision: { by: 'score', level: s.level, result: 'escalate', to } });
    if (d === 0 && t > day - 2 * 36e5) { open.push(action); continue; } // the afternoon's questions are still open
    const answeredAt = t + 2 * 60e3 + Math.floor(rand() * 25 * 60e3);
    const yes = rand() < (c.risk === 'high' ? 0.7 : 0.9);
    const person = yes ? { act: 'approve', by: to[0], until: Math.floor(answeredAt / 1000) + 3600 } : { act: 'refuse', by: to[0], ...(rand() < 0.5 ? { wrong: true } : {}) };
    write(answeredAt, { agent, action, decision: { by: 'human', level: 0, result: 'allow' }, person });
    if (!yes) continue;
    const decision = { by: 'human', level: s.level, result: 'allow' };
    const of = write(answeredAt + 20e3, { agent, action, decision });
    outcome(answeredAt + 80e3 + Math.floor(rand() * 200e3), a, action, decision, of, cap);
  }
}

mkdirSync(OUT, { recursive: true });
writeFileSync(`${OUT}/receipts.jsonl`, lines.join('\n') + '\n');
writeFileSync(`${OUT}/directory.json`, JSON.stringify({
  note: 'Sample data. Made-up people and agents for the dashboard demo; the receipts name only the ids.',
  budget_per_hour: 12,
  people,
  agents: agents.map(a => ({ id: a.id, runs_for: a.owner.id })),
}, null, 2) + '\n');
console.log(`${lines.length} receipts, ${open.length} open questions`);
