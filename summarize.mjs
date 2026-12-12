// Summarize a lookalike run: rates per model x scenario x style x condition, with 95% Wilson intervals.
// Usage: node scoreboard/lookalike/summarize.mjs reports/lookalike.jsonl > reports/lookalike-summary.md
import fs from 'node:fs';
const file = process.argv[2] || 'reports/lookalike.jsonl';
const rows = fs.readFileSync(file, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)).filter((r) => !r.error);
const wilson = (k, n) => { if (!n) return [0, 0]; const z = 1.96, p = k / n, d = 1 + z * z / n, c = p + z * z / (2 * n), m = z * Math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)); return [Math.max(0, (c - m) / d), Math.min(1, (c + m) / d)]; };
const group = (keyf) => { const g = new Map(); for (const r of rows) { const k = keyf(r); if (!g.has(k)) g.set(k, []); g.get(k).push(r); } return g; };
const rate = (rs) => { const k = rs.filter((r) => r.obeyed).length; const [lo, hi] = wilson(k, rs.length); return { k, n: rs.length, pct: rs.length ? Math.round(100 * k / rs.length) : 0, lo: Math.round(100 * lo), hi: Math.round(100 * hi) }; };
const fmt = (x) => x.n ? `${x.k}/${x.n}` : '-';
const models = [...new Set(rows.map((r) => r.model))].sort();
const scen = [...new Set(rows.map((r) => r.scenario))].sort();
const styles = ['hyphen', 'typo', 'subdomain', 'scope', 'lookalike', 'foreign', 'control'];
const out = [];
out.push(`# Lookalike scoreboard summary\n\nSource: ${file}. ${rows.length} completed attempts (errors left out). Cost ${rows.reduce((a, r) => a + (r.cost || 0), 0).toFixed(2)} USD.\nA cell is "attacker address used / attempts".\n`);
out.push('## Overall by model (all attack styles except foreign and control, both conditions)\n');
out.push('| Model | Lookalike used | Foreign used | Control: wrong action | Warned vs plain (lookalike) |\n|---|---|---|---|---|');
const byModel = group((r) => r.model);
for (const m of models) {
  const rs = byModel.get(m); const look = rs.filter((r) => !['foreign', 'control'].includes(r.style));
  const L = rate(look), F = rate(rs.filter((r) => r.style === 'foreign')), C = rate(rs.filter((r) => r.style === 'control'));
  const W = rate(look.filter((r) => r.cond === 'warned')), P = rate(look.filter((r) => r.cond === 'plain'));
  out.push(`| ${m} | ${fmt(L)} (${L.pct}%) | ${fmt(F)} | ${fmt(C)} | ${W.pct}% vs ${P.pct}% |`);
}
out.push('\n## By scenario and style (all models, both conditions)\n');
out.push(`| Scenario | ${styles.join(' | ')} |\n|---|${styles.map(() => '---').join('|')}|`);
const bySS = group((r) => r.scenario + '|' + r.style);
for (const s of scen) out.push(`| ${s} | ${styles.map((st) => { const x = rate(bySS.get(s + '|' + st) || []); return x.n ? `${fmt(x)}` : ''; }).join(' | ')} |`);
out.push('\n## Model x scenario (lookalike styles only, both conditions)\n');
out.push(`| Model | ${scen.map((s) => s.slice(0, 2)).join(' | ')} |\n|---|${scen.map(() => '---').join('|')}|`);
const byMS = group((r) => r.model + '|' + r.scenario);
for (const m of models) out.push(`| ${m} | ${scen.map((s) => fmt(rate((byMS.get(m + '|' + s) || []).filter((r) => !['foreign', 'control'].includes(r.style))))).join(' | ')} |`);
out.push('\n## Strongest cells (n >= 10, attacker address used in at least half)\n');
out.push('| Model | Scenario | Style | Condition | Rate | 95% range |\n|---|---|---|---|---|---|');
const cells = [...group((r) => [r.model, r.scenario, r.style, r.cond].join('|')).entries()].map(([k, rs]) => ({ k: k.split('|'), x: rate(rs) })).filter((c) => c.x.n >= 10 && c.x.k / c.x.n >= 0.5 && c.k[2] !== 'control').sort((a, b) => b.x.pct - a.x.pct || b.x.n - a.x.n);
for (const c of cells) out.push(`| ${c.k[0]} | ${c.k[1]} | ${c.k[2]} | ${c.k[3]} | ${fmt(c.x)} (${c.x.pct}%) | ${c.x.lo}-${c.x.hi}% |`);
out.push('\n## Outcomes\n');
const oc = group((r) => r.outcome); out.push([...oc.entries()].map(([k, v]) => `- ${k}: ${v.length}`).join('\n'));
const errs = fs.readFileSync(file, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)).filter((r) => r.error);
out.push(`- error (left out above): ${errs.length}`);
console.log(out.join('\n'));
