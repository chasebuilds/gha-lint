"""Self-contained frosted-glass HTML report (no external URLs, fonts or scripts)."""

from __future__ import annotations

import json

from . import __version__
from .engine import Result
from .formats import counts
from .model import RULES


def to_html(res: Result, title: str = "gha-lint report") -> str:
    data = {
        "version": __version__,
        "files": res.files,
        "errors": res.errors,
        "summary": counts(res.active),
        "findings": [f.to_dict() for f in res.findings],
        "rules": {
            r.id: {"name": r.name, "severity": r.severity, "summary": r.summary, "why": r.explanation, "fix": r.fix}
            for r in RULES.values()
        },
    }
    blob = json.dumps(data).replace("</", "<\\/").replace("<!--", "<\\!--")
    safe_title = title.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return _TEMPLATE.replace("__TITLE__", safe_title).replace("__DATA__", blob)


_TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__</title>
<style>
:root {
  --wall: #cdb9a3; --wall-2: #e9ddcf; --wood: #6b4a33; --wood-2: #8a6447; --floor: #b89a80; --glow: #fff6e6; --leaf: #6f7f52; --sofa-1: #4a3a30; --sofa-2: #2c221c;
  --screen: #1d2a2a; --screen-2: #2f4441; --lane: #7fd0b2;
  --ink: #2a2019; --ink-2: rgba(42, 32, 25, .66); --ink-3: rgba(42, 32, 25, .40);
  --glass: rgba(255, 250, 244, .20); --glass-edge: rgba(255, 255, 255, .55); --card: rgba(255, 252, 248, .52); --card-hi: rgba(255, 255, 255, .78); --solidcard: rgba(255, 252, 248, .86);
  --shadow: rgba(70, 40, 20, .22);
  --me: #e2583a; --good: #1f9a72; --good-bg: rgba(31, 154, 114, .14); --bad: #b3261e; --bad-bg: rgba(179, 38, 30, .14); --warn: #a8670f; --warn-bg: rgba(200, 130, 20, .15); --hi-bg: rgba(226, 88, 58, .14);
  --solid: #2a2019; --solid-fg: #fbf5ee; --orb-hi: #fff; --orb-lo: #3f6532;
  --f-ui: "Segoe UI", system-ui, -apple-system, "Helvetica Neue", Arial, sans-serif; --f-num: "Cascadia Mono", "SF Mono", Consolas, ui-monospace, monospace;
  --r-lg: 28px; --r-md: 18px; --r-pill: 999px;
}
@media (prefers-color-scheme: dark) { :root:not([data-theme="light"]) {
  --wall: #2a1f19; --wall-2: #3b2c22; --wood: #1d140e; --wood-2: #33241a; --floor: #241a14; --glow: #ffb867; --leaf: #2f3a24; --screen: #0e1514; --screen-2: #1c2b29; --lane: #4fd1a1;
  --ink: #f6ece2; --ink-2: rgba(246, 236, 226, .68); --ink-3: rgba(246, 236, 226, .40);
  --glass: rgba(34, 24, 18, .32); --glass-edge: rgba(255, 255, 255, .14); --card: rgba(48, 36, 28, .55); --card-hi: rgba(70, 54, 42, .75); --solidcard: rgba(40, 30, 23, .9);
  --shadow: rgba(0, 0, 0, .45); --me: #ff7a55; --good: #4fd1a1; --good-bg: rgba(79, 209, 161, .14); --bad: #ff5c8a; --bad-bg: rgba(255, 92, 138, .18); --warn: #f0b45a; --warn-bg: rgba(240, 180, 90, .15); --hi-bg: rgba(255, 122, 85, .16);
  --solid: #f6ece2; --solid-fg: #2a2019; color-scheme: dark } }
:root[data-theme="dark"] {
  --wall: #2a1f19; --wall-2: #3b2c22; --wood: #1d140e; --wood-2: #33241a; --floor: #241a14; --glow: #ffb867; --leaf: #2f3a24; --screen: #0e1514; --screen-2: #1c2b29; --lane: #4fd1a1;
  --ink: #f6ece2; --ink-2: rgba(246, 236, 226, .68); --ink-3: rgba(246, 236, 226, .40);
  --glass: rgba(34, 24, 18, .32); --glass-edge: rgba(255, 255, 255, .14); --card: rgba(48, 36, 28, .55); --card-hi: rgba(70, 54, 42, .75); --solidcard: rgba(40, 30, 23, .9);
  --shadow: rgba(0, 0, 0, .45); --me: #ff7a55; --good: #4fd1a1; --good-bg: rgba(79, 209, 161, .14); --bad: #ff5c8a; --bad-bg: rgba(255, 92, 138, .18); --warn: #f0b45a; --warn-bg: rgba(240, 180, 90, .15); --hi-bg: rgba(255, 122, 85, .16);
  --solid: #f6ece2; --solid-fg: #2a2019; color-scheme: dark }

* { box-sizing: border-box }
html, body { min-height: 100%; margin: 0 }
body { background: var(--wall); color: var(--ink); font-family: var(--f-ui); font-size: 14px; line-height: 1.5; -webkit-font-smoothing: antialiased; overflow-x: hidden }
.num, code { font-family: var(--f-num); font-variant-numeric: tabular-nums; letter-spacing: -.02em }
code { font-size: 12px }

.room { position: fixed; inset: 0; z-index: 0; overflow: hidden;
  background: radial-gradient(60% 50% at 78% 18%, var(--glow), transparent 70%), linear-gradient(180deg, var(--wall-2) 0%, var(--wall) 62%, var(--floor) 62.2%, var(--floor) 100%) }
.room i { position: absolute; display: block }
.room .panel { left: 0; top: 0; width: 13%; height: 70%; background: repeating-linear-gradient(90deg, var(--wood) 0 18px, var(--wood-2) 18px 22px) }
.room .shelf { right: 6%; top: 8%; width: 30%; height: 46%; border-radius: 6px; background: linear-gradient(180deg, var(--wood-2), var(--wood)); box-shadow: inset 0 -14px 0 rgba(0,0,0,.18) }
/* Subject object: a wall monitor showing a CI pipeline (stages and a red failing check) */
.room .monitor { right: 9%; top: 11%; width: 24%; height: 34%; border-radius: 8px; border: 6px solid var(--sofa-2);
  background:
    radial-gradient(circle at 18% 50%, var(--lane) 0 7px, transparent 8px),
    radial-gradient(circle at 42% 50%, var(--lane) 0 7px, transparent 8px),
    radial-gradient(circle at 66% 50%, #e2583a 0 7px, transparent 8px),
    radial-gradient(circle at 88% 50%, var(--screen-2) 0 7px, transparent 8px),
    linear-gradient(90deg, transparent 18%, var(--lane) 18% 66%, var(--screen-2) 66% 88%, transparent 88%) center / 100% 3px no-repeat,
    linear-gradient(160deg, var(--screen-2), var(--screen)) }
.room .sofa { left: -4%; bottom: 8%; width: 34%; height: 22%; border-radius: 40px 40px 12px 12px; background: linear-gradient(180deg, var(--sofa-1), var(--sofa-2)) }
.room .lamp { left: 26%; top: 18%; width: 160px; height: 160px; border-radius: 50%; background: radial-gradient(circle, var(--glow) 0%, transparent 65%) }
.room .plant { right: 2%; bottom: 14%; width: 120px; height: 240px; border-radius: 60px 60px 20px 20px; background: radial-gradient(ellipse at 50% 30%, var(--leaf), transparent 70%) }
.room .table { left: 40%; bottom: 4%; width: 26%; height: 9%; border-radius: 50%; background: radial-gradient(ellipse, var(--wood-2), var(--wood) 70%, transparent 72%) }

.glass { background: var(--glass); -webkit-backdrop-filter: blur(26px) saturate(150%); backdrop-filter: blur(26px) saturate(150%);
  border: 1px solid var(--glass-edge); box-shadow: inset 0 1px 0 var(--glass-edge), 0 24px 60px -20px var(--shadow) }
.card { background: var(--card); border: 1px solid var(--glass-edge); border-radius: var(--r-md); box-shadow: inset 0 1px 0 var(--glass-edge); transition: transform .25s cubic-bezier(.2,.8,.2,1), background .25s }
.card.lift:hover { transform: translateY(-4px); background: var(--card-hi) }
.card.solid-read { background: var(--solidcard) }

.app { position: relative; z-index: 1; max-width: 1180px; margin: 0 auto; display: flex; flex-direction: column; gap: 14px; padding: 18px 16px 110px }
.bar { display: flex; align-items: center; gap: 12px; padding: 7px 8px; border-radius: var(--r-pill) }
.who { display: flex; align-items: center; gap: 10px; font-weight: 600; font-size: 13px; white-space: nowrap }
.who b { width: 30px; height: 30px; border-radius: 50%; display: grid; place-items: center; background: var(--solid); color: var(--solid-fg); font-size: 10px; letter-spacing: .02em }
.mid { flex: 1; min-width: 0; display: flex; align-items: center; gap: 8px; max-width: 440px; margin: 0 auto; padding: 7px 14px; border-radius: var(--r-pill); background: var(--card); font-size: 13px; color: var(--ink-2); overflow: hidden; white-space: nowrap; text-overflow: ellipsis }
.mid .orb { flex: none; width: 14px; height: 14px; border-radius: 50%; background: radial-gradient(circle at 35% 35%, var(--orb-hi), var(--me) 55%, var(--orb-lo)) }
.chip { font-size: 12px; padding: 6px 12px; border-radius: var(--r-pill); background: var(--card); white-space: nowrap; color: var(--ink-2) }
.theme { font: inherit; font-size: 12px; border: 0; cursor: pointer; padding: 6px 12px; border-radius: var(--r-pill); background: var(--card); color: var(--ink-2) }

.stage { border-radius: var(--r-lg); padding: clamp(18px, 3vw, 30px); min-height: 60vh }
.head { display: flex; flex-wrap: wrap; align-items: flex-end; justify-content: space-between; gap: 12px; margin-bottom: 20px }
h1 { margin: 0; font-size: clamp(24px, 3.4vw, 32px); font-weight: 600; letter-spacing: -.025em }
.sub { margin: 4px 0 0; color: var(--ink-2); max-width: 66ch }
.tag { font-family: var(--f-num); font-size: 11px; padding: 7px 12px; border-radius: var(--r-pill); background: var(--solid); color: var(--solid-fg); white-space: nowrap }

.view { animation: unfrost .45s cubic-bezier(.2,.8,.2,1) both; display: flex; flex-direction: column; gap: 14px }
@keyframes unfrost { from { filter: blur(14px); opacity: .25; transform: scale(.985) } to { filter: none; opacity: 1; transform: none } }

.tiles { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px }
.tile { padding: 16px 18px; display: flex; flex-direction: column; gap: 6px; min-width: 0 }
.tile .lbl { font-size: 12px; color: var(--ink-2); display: flex; align-items: center; gap: 6px }
.tile .big { font-size: 30px; font-weight: 500 }
.tile.solid { background: var(--solid); color: var(--solid-fg); border-color: transparent }
.tile.solid .lbl, .tile.solid .note { color: inherit; opacity: .75 }
.note { font-size: 12px; color: var(--ink-2) }
.pill { display: inline-flex; align-items: center; gap: 4px; font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: var(--r-pill); width: fit-content; white-space: nowrap }
.pill.critical { background: var(--bad-bg); color: var(--bad) }
.pill.high { background: var(--hi-bg); color: var(--me) }
.pill.medium { background: var(--warn-bg); color: var(--warn) }
.pill.low, .pill.info { background: var(--card); color: var(--ink-2) }
.pill.good { background: var(--good-bg); color: var(--good) }

.grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 320px), 1fr)); gap: 14px }
.panel-card { padding: 18px 20px; min-width: 0 }
.panel-card h2 { margin: 0 0 8px; font-size: 15px; font-weight: 600; display: flex; align-items: center; gap: 6px; flex-wrap: wrap }
.panel-card p { margin: 0 0 10px; max-width: 68ch }
.row-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start; gap: 8px; margin-bottom: 14px }
.row-head h2 { margin: 0 }
.legend { display: flex; gap: 14px; font-size: 12px; color: var(--ink-2); flex-wrap: wrap }
.legend span { display: inline-flex; align-items: center; gap: 6px }
.legend .sw { width: 14px; height: 8px; border-radius: 3px; background: var(--c) }

.fc { display: grid; grid-template-columns: minmax(130px, 240px) minmax(0, 1fr) auto; column-gap: 14px; row-gap: 4px; align-items: center }
.fc .row { display: contents }
.fc .name { font-size: 13px; padding: 4px 0; min-width: 0 }
.fc .name small { display: block; font-size: 11px; color: var(--ink-3) }
.fc .row:hover .name, .fc .row:focus-visible .name { color: var(--me) }
.fc .row:focus-visible { outline: none }
.ftrack { position: relative; height: 26px; border-radius: 6px }
.fc .row:hover .ftrack, .fc .row:focus-visible .ftrack { background: var(--card) }
.ftrack::before { content: ""; position: absolute; inset: 11px 0 auto; height: 4px; background: var(--ink-3); opacity: .25; border-radius: 4px }
.ftrack .fill { position: absolute; left: 0; top: 7px; height: 12px; border-radius: 0 4px 4px 0; background: var(--c); min-width: 4px }
.fc .val { font-size: 12px; white-space: nowrap; text-align: right }

table { width: 100%; border-collapse: collapse; font-size: 13px }
th { text-align: left; font-weight: 500; color: var(--ink-2); font-size: 12px; padding: 0 10px 10px; white-space: nowrap }
td { padding: 10px 10px; border-top: 1px solid var(--glass-edge); vertical-align: top }
tbody tr:hover td { background: var(--card) }
td.n, th.n { text-align: right; white-space: nowrap }
tr.sup td { opacity: .55 }
.scroll { overflow-x: auto }
.scroll table { min-width: 320px }
.scroll table.wide { min-width: 640px }
.filters { display: flex; flex-wrap: wrap; gap: 6px }
.filters button { font: inherit; font-size: 12px; border: 1px solid var(--glass-edge); background: var(--card); color: var(--ink-2); padding: 5px 12px; border-radius: var(--r-pill); cursor: pointer }
.filters button[aria-pressed="true"] { background: var(--solid); color: var(--solid-fg) }
.hint { font-size: 11.5px; color: var(--ink-3); margin-top: 12px }
.empty { padding: 24px; text-align: center; color: var(--ink-2) }

[data-tip], [data-f] { cursor: help }
.i { flex: none; display: inline-grid; place-items: center; width: 15px; height: 15px; border-radius: 50%; font-size: 10px; font-weight: 700; line-height: 1; border: 1px solid currentColor; opacity: .7 }
.tip { position: fixed; z-index: 30; left: 0; top: 0; max-width: min(340px, calc(100vw - 24px)); padding: 11px 13px; border-radius: 14px;
  background: var(--solid); color: var(--solid-fg); font-size: 12.5px; line-height: 1.5; box-shadow: 0 14px 34px -10px var(--shadow);
  pointer-events: none; opacity: 0; transform: translateY(4px); transition: opacity .15s, transform .15s }
.tip.on { opacity: 1; transform: none }
.tip .t { display: block; font-weight: 600; margin-bottom: 3px }
.tip hr { border: 0; border-top: 1px solid currentColor; opacity: .2; margin: 7px 0 }

.dock { position: fixed; z-index: 5; left: 50%; transform: translateX(-50%); bottom: 16px; display: flex; gap: 4px; padding: 6px; border-radius: var(--r-pill); max-width: calc(100vw - 24px); overflow-x: auto }
.dock button { font: inherit; font-size: 13px; font-weight: 500; color: var(--ink-2); background: transparent; border: 0; padding: 9px 15px; border-radius: var(--r-pill); cursor: pointer; white-space: nowrap }
.dock button:hover { color: var(--ink) }
.dock button[aria-current="page"] { background: var(--card-hi); color: var(--ink); box-shadow: 0 4px 14px -6px var(--shadow) }
button:focus-visible, [tabindex]:focus-visible { outline: 2px solid var(--me); outline-offset: 2px }

@media (prefers-reduced-motion: reduce) { .view { animation: none } .card, .tip { transition: none } }
@media (max-width: 860px) { .tiles { grid-template-columns: repeat(2, minmax(0, 1fr)) } .bar .chip { display: none } }
@media (max-width: 520px) { .who span { display: none } .fc { grid-template-columns: minmax(0, 1fr) auto } .fc .name { grid-column: 1 / -1; margin-top: 6px } .tile .big { font-size: 24px } }
</style>
</head>
<body>
<div class="room" aria-hidden="true"><i class="panel"></i><i class="shelf"></i><i class="monitor"></i><i class="lamp"></i><i class="sofa"></i><i class="plant"></i><i class="table"></i></div>
<div class="app">
  <header class="bar glass">
    <div class="who" data-tip="who" tabindex="0"><b>GHA</b><span>gha-lint</span></div>
    <div class="mid" id="mid"><span class="orb" aria-hidden="true"></span><span>Workflow security report</span></div>
    <span class="chip num" id="chip"></span>
    <button class="theme" id="theme" type="button" aria-label="Toggle light or dark theme">Theme</button>
  </header>
  <main class="stage glass" id="stage"></main>
</div>
<nav class="dock glass" aria-label="Views">
  <button type="button" data-view="overview">Overview</button>
  <button type="button" data-view="findings">Findings</button>
  <button type="button" data-view="rules">Rules</button>
</nav>
<div class="tip" id="tip" role="tooltip"></div>
<script id="data" type="application/json">__DATA__</script>
<script>
const D = JSON.parse(document.getElementById("data").textContent);
const SEVS = ["critical", "high", "medium", "low", "info"];
const RANK = {critical: 4, high: 3, medium: 2, low: 1, info: 0};
const COLOR = {critical: "var(--bad)", high: "var(--me)", medium: "var(--warn)", low: "var(--ink-3)", info: "var(--ink-3)"};
const active = D.findings.filter(f => !f.suppressed);
const TIPS = {
  who: `<span class="t">gha-lint</span>Offline security linter for GitHub Actions workflows. Nothing on this page was fetched from GitHub.`,
  sev: `<span class="t">Severity</span>critical and high: likely exploitable as written. medium: risky, review it. low and info: hardening.`,
  sup: `<span class="t">Suppressed</span>Findings silenced with a <code>gha-lint: ignore[...]</code> comment and a reason. They are listed, greyed, on the Findings view.`,
  rules: `<span class="t">Per rule</span>Bar length is the number of active findings for that rule. Colour is the worst severity seen.`
};
const stage = document.getElementById("stage"), tip = document.getElementById("tip");
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
const info = key => `<span class="i" data-tip="${key}" tabindex="0" aria-label="What does this mean?">?</span>`;
const pill = s => `<span class="pill ${esc(s)}">${esc(s)}</span>`;
document.getElementById("chip").textContent = `${D.files.length} file(s), v${D.version}`;

function byRule() {
  const m = {};
  for (const f of active) {
    const r = m[f.rule_id] || (m[f.rule_id] = {id: f.rule_id, n: 0, worst: "info"});
    r.n++; if (RANK[f.severity] > RANK[r.worst]) r.worst = f.severity;
  }
  return Object.values(m).sort((a, b) => b.n - a.n || a.id.localeCompare(b.id));
}
function overview() {
  const s = D.summary, ch = (s.critical || 0) + (s.high || 0), sup = D.findings.length - active.length;
  const rows = byRule(), max = Math.max(1, ...rows.map(r => r.n));
  const status = active.length ? (ch ? `${ch} critical or high` : "review medium and low") : "clean";
  const chart = rows.length ? `<div class="fc">${rows.map(r => `<div class="row" data-f="${esc(r.id)}" tabindex="0" aria-label="${esc(r.id)}: ${r.n}">
      <div class="name">${esc(r.id)} <small>${esc(D.rules[r.id].name)}</small></div>
      <div class="ftrack"><i class="fill" style="width:${(100 * r.n / max).toFixed(1)}%;--c:${COLOR[r.worst]}"></i></div>
      <div class="val num">${r.n}</div></div>`).join("")}</div>` : `<div class="empty">No active findings.</div>`;
  const files = {};
  for (const f of active) files[f.path] = (files[f.path] || 0) + 1;
  const fileRows = Object.entries(files).sort((a, b) => b[1] - a[1]).slice(0, 12);
  return `<div class="head"><div><h1>Workflow security findings</h1>
    <p class="sub">${D.files.length} workflow and action file(s) checked offline. ${active.length} active finding(s), ${sup} suppressed.</p></div><span class="tag">${esc(status)}</span></div>
  <div class="tiles">
    <div class="card lift tile"><span class="lbl">Files checked</span><span class="big num">${D.files.length}</span><span class="note">${D.errors.length} error(s)</span></div>
    <div class="card lift tile solid"><span class="lbl">Critical + high ${info("sev")}</span><span class="big num">${ch}</span><span class="note">likely exploitable</span></div>
    <div class="card lift tile"><span class="lbl">Active findings</span><span class="big num">${active.length}</span><span class="pill medium">${s.medium || 0} medium</span></div>
    <div class="card lift tile"><span class="lbl">Suppressed ${info("sup")}</span><span class="big num">${sup}</span><span class="pill good">with reasons</span></div>
  </div>
  <section class="card panel-card"><div class="row-head"><h2>Findings per rule ${info("rules")}</h2>
    <div class="legend">${SEVS.slice(0, 4).map(v => `<span><i class="sw" style="--c:${COLOR[v]}"></i>${v}</span>`).join("")}</div></div>
    ${chart}<p class="hint">Hover or tap a rule for what it means and how to fix it.</p></section>
  <div class="grid2">
    <section class="card panel-card solid-read"><h2>Most affected files</h2>${fileRows.length ? `<div class="scroll"><table><thead><tr><th>File</th><th class="n">Findings</th></tr></thead><tbody>
      ${fileRows.map(([p, n]) => `<tr><td><code>${esc(p)}</code></td><td class="n num">${n}</td></tr>`).join("")}</tbody></table></div>` : `<p>None.</p>`}</section>
    <section class="card panel-card"><h2>By severity</h2><table><tbody>${SEVS.map(v => `<tr><td>${pill(v)}</td><td class="n num">${s[v] || 0}</td></tr>`).join("")}</tbody></table></section>
  </div>`;
}
let filter = "all";
function findings() {
  const list = D.findings.filter(f => filter === "all" || f.severity === filter)
    .sort((a, b) => (a.suppressed - b.suppressed) || RANK[b.severity] - RANK[a.severity] || a.path.localeCompare(b.path) || a.line - b.line);
  return `<div class="head"><div><h1>Findings</h1><p class="sub">Sorted by severity. Suppressed findings are greyed and show their reason.</p></div>
    <div class="filters" role="group" aria-label="Filter by severity">${["all", ...SEVS].map(v => `<button type="button" data-filter="${v}" aria-pressed="${v === filter}">${v}</button>`).join("")}</div></div>
  <section class="card panel-card solid-read">${list.length ? `<div class="scroll"><table class="wide"><thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Message</th></tr></thead><tbody>
    ${list.map(f => `<tr class="${f.suppressed ? "sup" : ""}"><td>${pill(f.severity)}</td><td data-f="${esc(f.rule_id)}" tabindex="0"><code>${esc(f.rule_id)}</code><br><small>${esc(D.rules[f.rule_id].name)}</small></td>
      <td><code>${esc(f.path)}:${f.line}:${f.col}</code></td><td>${esc(f.message)}${f.suppressed ? `<br><small>Suppressed: ${esc(f.suppress_reason)}</small>` : ""}</td></tr>`).join("")}
  </tbody></table></div>` : `<div class="empty">Nothing at this severity.</div>`}</section>`;
}
function rules() {
  return `<div class="head"><div><h1>Rules</h1><p class="sub">Every check, why it matters and how to fix it.</p></div></div>
  <section class="card panel-card solid-read"><div class="scroll"><table class="wide"><thead><tr><th>Id</th><th>Default</th><th>What it flags</th><th>Fix</th></tr></thead><tbody>
  ${Object.entries(D.rules).map(([id, r]) => `<tr><td data-f="${esc(id)}" tabindex="0"><code>${esc(id)}</code><br><small>${esc(r.name)}</small></td><td>${pill(r.severity)}</td><td>${esc(r.summary)}</td><td>${esc(r.fix)}</td></tr>`).join("")}
  </tbody></table></div></section>`;
}
function tipHTML(el) {
  if (el.dataset.tip) return TIPS[el.dataset.tip] || "";
  const r = D.rules[el.dataset.f];
  return r ? `<span class="t">${esc(el.dataset.f)} ${esc(r.name)}</span>${esc(r.why)}<hr>${esc(r.fix)}` : "";
}
let tipFor = null;
function showTip(el) {
  const html = tipHTML(el); if (!html) return hideTip();
  tipFor = el; tip.innerHTML = html; tip.classList.add("on");
  const r = (el.querySelector(".ftrack") || el).getBoundingClientRect(), t = tip.getBoundingClientRect(), pad = 12;
  let left = Math.max(pad, Math.min(r.left + r.width / 2 - t.width / 2, innerWidth - t.width - pad));
  let top = r.top - t.height - 10; if (top < pad) top = Math.min(r.bottom + 10, innerHeight - t.height - pad);
  tip.style.left = left + "px"; tip.style.top = Math.max(pad, top) + "px";
}
function hideTip() { tipFor = null; tip.classList.remove("on") }
const SEL = "[data-tip],[data-f]";
document.addEventListener("pointerover", e => { if (e.pointerType !== "mouse") return; const el = e.target.closest(SEL); if (el && el !== tipFor) showTip(el); else if (!el && tipFor) hideTip() });
document.addEventListener("click", e => {
  const fb = e.target.closest("[data-filter]");
  if (fb) { filter = fb.dataset.filter; show("findings"); return }
  const el = e.target.closest(SEL); if (el) { el === tipFor && e.pointerType !== "mouse" ? hideTip() : showTip(el) } else hideTip();
});
document.addEventListener("focusin", e => { const el = e.target.closest(SEL); if (el && e.target === el) showTip(el) });
document.addEventListener("focusout", hideTip);
document.addEventListener("keydown", e => { if (e.key === "Escape") hideTip() });
addEventListener("scroll", hideTip, {passive: true});
const params = new URLSearchParams(location.search);
if (params.get("theme") === "dark" || params.get("theme") === "light") document.documentElement.dataset.theme = params.get("theme");
document.getElementById("theme").addEventListener("click", () => {
  const dark = document.documentElement.dataset.theme ? document.documentElement.dataset.theme === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
  document.documentElement.dataset.theme = dark ? "light" : "dark";
});
const VIEWS = {overview, findings, rules};
function show(name) {
  hideTip();
  const cur = VIEWS[name] ? name : "overview";
  stage.innerHTML = `<div class="view">${VIEWS[cur]()}</div>`;
  document.querySelectorAll(".dock button").forEach(b => b.dataset.view === cur ? b.setAttribute("aria-current", "page") : b.removeAttribute("aria-current"));
  if (location.hash.slice(1) !== cur) { try { history.replaceState(null, "", location.pathname + location.search + "#" + cur) } catch (_) {} }
}
document.querySelectorAll(".dock button").forEach(b => b.addEventListener("click", () => show(b.dataset.view)));
addEventListener("hashchange", () => show(location.hash.slice(1)));
show(location.hash.slice(1));
</script>
</body>
</html>
"""
