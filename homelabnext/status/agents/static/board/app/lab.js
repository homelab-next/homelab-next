// SPDX-License-Identifier: Apache-2.0
// What differs on the hub's board (docs/adr/0067), all in one place so that the files of wave-viewer stay as they are:
// the hub's states and tools, one slot for each agent, and "not used" or "not reported" wherever the hub has no data.
// Loaded after the page's parts and before app.js, which starts it.
'use strict';
{
  // ---- words ----
  Object.assign(WV.words.en, {
    'part.unused': 'not used', 'lab.unreported': 'not reported', 'lab.no_engine': 'engine not reported',
    'state.stuck': 'stuck', 'state.lost': 'errored',
    'status.working': 'working', 'status.waiting': 'waiting', 'status.stuck': 'stuck', 'status.errored': 'errored', 'status.done': 'done',
    'out.waiting': 'waiting', 'out.stuck': 'stuck', 'out.errored': 'errored', 'act.starts_helper': 'starts a helper',
    'panel.agent_counts': '{active} working · {done} done · {lost} stuck or errored', 'panel.unseen': 'Not used in this time.',
    'part.desk.sub': 'the session with the owner',
    'machine.tests.sub': 'test runs', 'machine.shell': 'Shell', 'machine.shell.sub': 'commands',
    'machine.gateway': 'Lab gateway', 'machine.gateway.sub': 'the lab’s tools', 'machine.broker': 'Broker', 'machine.broker.sub': 'requests to act',
    'kind.app': 'Shell', 'kind.precheck': 'Broker',
    'legend.about': 'Every ball is a real tool call. Traces light up when they are first used.',
    'context.none': 'This agent’s context is not reported.',
    'empty.idle': 'No agent was heard from', 'empty.idle.text': 'Agents appear here by themselves. None was heard from in the last 6 hours.',
    'note.truncated': 'Not everything fits: some agents or older events are not on the board.',
    'lab.report': 'Reports are not on this board.', 'lab.changes': 'What an agent changed is not on this board.',
    'lab.tests': 'Test results are not on this board.', 'lab.docs': 'Documents are not on this board.',
    'lab.settings': 'The board is read only: nothing can be changed here.',
  });
  Object.assign(WV.words.de, {
    'part.unused': 'nicht genutzt', 'lab.unreported': 'nicht gemeldet', 'lab.no_engine': 'Engine nicht gemeldet',
    'state.stuck': 'hängt', 'state.lost': 'Fehler',
    'status.working': 'arbeitet', 'status.waiting': 'wartet', 'status.stuck': 'hängt', 'status.errored': 'Fehler', 'status.done': 'fertig',
    'out.waiting': 'wartet', 'out.stuck': 'hängt', 'out.errored': 'Fehler', 'act.starts_helper': 'startet einen Helfer',
    'panel.agent_counts': '{active} aktiv · {done} fertig · {lost} hängen oder Fehler', 'panel.unseen': 'In dieser Zeit nicht genutzt.',
    'part.desk.sub': 'die Sitzung mit dem Besitzer',
    'machine.tests.sub': 'Testläufe', 'machine.shell': 'Shell', 'machine.shell.sub': 'Befehle',
    'machine.gateway': 'Lab-Gateway', 'machine.gateway.sub': 'die Werkzeuge des Labs', 'machine.broker': 'Broker', 'machine.broker.sub': 'Anträge zu handeln',
    'kind.app': 'Shell', 'kind.precheck': 'Broker',
    'legend.about': 'Jede Kugel ist ein echter Werkzeugaufruf. Leiterbahnen leuchten auf, wenn sie zum ersten Mal benutzt werden.',
    'context.none': 'Der Kontext dieses Agenten ist nicht gemeldet.',
    'empty.idle': 'Kein Agent zu hören', 'empty.idle.text': 'Agenten erscheinen hier von selbst. In den letzten 6 Stunden war keiner zu hören.',
    'note.truncated': 'Nicht alles passt: Einige Agenten oder ältere Ereignisse stehen nicht auf der Tafel.',
    'lab.report': 'Berichte stehen nicht auf dieser Tafel.', 'lab.changes': 'Was ein Agent geändert hat, steht nicht auf dieser Tafel.',
    'lab.tests': 'Testergebnisse stehen nicht auf dieser Tafel.', 'lab.docs': 'Dokumente stehen nicht auf dieser Tafel.',
    'lab.settings': 'Die Tafel ist nur zum Lesen: Hier lässt sich nichts ändern.',
  });

  // Roles and phases are the sender's own words: one without a phrase is shown as it is, as text.
  const OPEN = ['role.', 'phase.', 'size.'];
  const phrase = WV.t;
  WV.t = (key, args) => {
    const said = phrase(key, args);
    const family = said === key && OPEN.find((f) => key.startsWith(f));
    return family ? key.slice(family.length) : said;
  };
  const unused = () => WV.t('part.unused'), unreported = () => WV.t('lab.unreported');
  // Draws with other phrases in the place of some; '' says nothing.
  const saying = (words, draw) => {
    const t = WV.t;
    WV.t = (key, args) => (Object.hasOwn(words, key) ? (words[key] ? t(words[key]) : '') : t(key, args));
    try { draw(); } finally { WV.t = t; }
  };

  // ---- the hub's states, each with a colour and a word ----
  WV.STATES.stuck = '#ffd84a';
  const count = WV.Board.prototype.count;
  WV.Board.prototype.count = function (live) {
    const states = count.call(this, live);
    states.stuck = [...this.agents.values()].filter((a) => this.agentState(a, live) === 'stuck').length;
    states.lost += states.stuck;
    return states;
  };
  const agentLine = WV.agentLine;
  WV.agentLine = (ag, st) => (st === 'stuck' ? [WV.say(ag.outcome), WV.STATES.stuck] : agentLine(ag, st));

  // ---- one slot for each agent, so that two of one type are two ----
  WV.slotKey = (a) => 'a:' + a.id;
  // The steps of a rack: the session, then its roles as they appeared, then its helpers without a role.
  steps = (rack, agents) => {
    const groups = new Map();
    for (const a of agents) {
      const kind = a.role ? 'role:' + a.role : a.parent ? 'sub' : 'main';
      if (!groups.has(kind)) groups.set(kind, []);
      groups.get(kind).push(WV.slotKey(a));
    }
    const rank = (kind) => ({ main: 0, sub: 2 }[kind] ?? 1);
    return [...groups].sort(([a], [b]) => rank(a) - rank(b)).map(([, keys]) => keys);
  };
  const slotAt = slot;
  slot = (L, add, rack, key, box, agents, short) => {
    slotAt(L, add, rack, key, box, agents, short);
    const a = agents.find((x) => WV.slotKey(x) === key), p = L.parts.get('slot:' + rack.lane + ':' + key);
    if (a && p) Object.assign(p, { role: a.role, lens: a.lens, name: a.label });
  };
  const titled = (role, lens) => WV.t('role.' + role) + (lens ? ' ' + WV.word('lens', lens) : '');
  WV.slotTitle = (p) => (p.role ? titled(p.role, p.lens) : p.name);
  WV.agentName = (a) => (a.role ? titled(a.role, a.lens) : a.label);
  WV.shortWho = (board, who) => (board.agents.has(who) ? WV.agentName(board.agents.get(who)) : WV.hubId(who));
  // A line about somebody who is no longer on the board names them without adapter.js's prefix.
  const note = WV.Board.prototype.note;
  WV.Board.prototype.note = function (e, ag) { note.call(this, e, ag || { role: '', label: WV.hubId(e.who) }); };
  WV.rackName = (rack) => rack.lane;

  // ---- engine and model: what was reported, or that nothing was ----
  WV.engineModel = (a) => a.model;
  const engineTag = WV.engineTag, engineName = WV.engineName;
  const known = (a) => !!a && Object.hasOwn(WV.ENGINES, a.engine);
  WV.engineTag = (a) => (known(a) ? engineTag(a) : '');
  WV.engineName = (a) => (known(a) ? engineName(a) : WV.t('lab.no_engine'));

  // ---- the lab's tools in the machine hall ----
  WV.machines = () => [
    { key: 'files', h: 84 }, { key: 'tests', h: 120 }, { key: 'git', h: 92 }, { key: 'web', h: 70 },
    { key: 'shell', h: 84 }, { key: 'gateway', h: 72 }, { key: 'broker', h: 72 },
  ];
  Object.assign(WORK_OF, { shell: 'app', gateway: 'device', broker: 'precheck' });
  const tests = WV.MACH.tests;
  Object.assign(WV.MACH, {
    shell: WV.MACH.program, gateway: WV.MACH.device, broker: WV.MACH.precheck,
    // The lamps without the counts: no test result is reported.
    tests: (ctx, box, m, ...rest) => saying({ 'machine.green': '', 'machine.red': '', 'machine.runs': '' }, () => tests(ctx, box, m, ...rest)),
  });
  // Legend and balls: nothing here compiles or runs on a test device.
  delete WV.KINDS.build;
  delete WV.KINDS.device;

  // ---- parts without data keep their place and say "not used" ----
  const drawMachine = WV.drawMachine;
  WV.drawMachine = (ctx, p, board, now, dt) => {
    const draw = () => drawMachine(ctx, p, board, now, dt);
    if (board.counts(p).uses) draw(); else saying({ 'machine.idle': 'part.unused', 'machine.commits': '', 'program.counts': '' }, draw);
  };
  const drawBank = WV.drawBank;
  WV.drawBank = (ctx, p, bank, now) => {
    const draw = () => drawBank(ctx, p, bank, now);
    if (bank.read || bank.write) draw(); else saying({ 'bank.read': 'part.unused', 'bank.written': '' }, draw);
  };
  const drawDesk = WV.drawDesk;
  WV.drawDesk = (ctx, p, board, now) => {
    const draw = () => drawDesk(ctx, p, board, now);
    if (board.desk.last) draw(); else saying({ 'desk.waits': 'part.unused' }, draw);
  };
  const drawScript = WV.drawScript;
  WV.drawScript = (ctx, p, board, now) => {
    drawScript(ctx, p, board, now);
    if (!board.run || !board.run.phases.length) WV.text(ctx, unused(), p.x + 262, p.cy, 13, WV.SILK);
  };
  // Nobody reports a lock or the computer's memory.
  WV.Board.prototype.locks = () => [];
  const drawLocks = WV.drawLocks;
  WV.drawLocks = (ctx, p, board) => {
    drawLocks(ctx, p, board);
    WV.text(ctx, unused(), p.x + 12, p.y + 48, 11, WV.SILK, { max: p.w - 20 });
  };
  const layout = WV.layout;
  WV.layout = (agents, run, info) => layout(agents, run, info, true);
  WV.drawComputer = (ctx, p) => {
    WV.chip(ctx, p.x, p.y, p.w, p.h, { pins: false, r: 8 });
    WV.text(ctx, WV.caps(WV.label(p)), p.x + 14, p.y + 17, 11, WV.SILK, { bold: true, max: 170 });
    WV.text(ctx, unused(), p.x + 14, p.y + 48, 11, WV.SILK, { max: p.w - 28 });
  };
  const drawStation = WV.drawStation;
  WV.drawStation = (ctx, p, board, now) => {
    drawStation(ctx, p, board, now);
    if (!board.stations.has(p.id)) WV.text(ctx, unused(), p.cx, p.y + p.h - 11, 9.5, '#5d7a6e', { align: 'center', max: p.w - 20 });
  };
  const drawChip = WV.drawChip;
  WV.drawChip = (ctx, p, lit, color) => {
    drawChip(ctx, p, lit, color);
    if (p.type === 'chip' && A.board && !A.board.stations.has(p.id)) WV.text(ctx, unused(), p.cx, p.y + p.h - 8, 9.5, '#5d7a6e', { align: 'center', max: p.w - 20 });
  };
  // A question to the owner is one: it does not light the report.
  const light = WV.Board.prototype.light;
  WV.Board.prototype.light = function (id, e, P) { light.call(this, id === 'r:report' ? 'quest' : id, e, P); };

  // ---- the side panel ----
  const unusedPage = (p, ...more) => [...head(WV.label(p), WV.sub(p)), WV.dim(unused()), ...more];
  const { bank, desk, machine } = PANELS;
  PANELS.bank = (board, p) => (board.banks[p.key].read || board.banks[p.key].write ? bank(board, p)
    : unusedPage(p, WV.dim(WV.t('bank.' + p.key + '.about')), opener(p)));
  PANELS.desk = (board, p) => (board.desk.last ? desk(board, p) : unusedPage(p));
  PANELS.machine = (board, p) => (board.machines[p.key].uses ? machine(board, p) : unusedPage(p, opener(p)));
  PANELS.locks = (board, p) => unusedPage(p);
  WV.computerPage = (p) => unusedPage(p);
  // An empty value in a table says that nobody reported it.
  const filled = (make) => (...args) => {
    const parts = make(...args);
    for (const part of parts) {
      if (!part || !part.classList || !part.classList.contains('kv')) continue;
      [...part.children].forEach((value, i) => { if (i % 2 && ['', '–'].includes(value.textContent)) value.textContent = unreported(); });
    }
    return parts;
  };
  PANELS.board = filled(PANELS.board);
  PANELS.agent = filled(PANELS.agent);

  // ---- the head of the page ----
  const drawHead = header;
  header = () => {
    drawHead();
    const run = A.board && A.board.run;
    if (!run) return;
    if (run.tokens == null) $('st-tokens').textContent = unreported();
    if ($('st-phase').textContent === '–') $('st-phase').textContent = unreported();
  };

  // ---- detail views: what the hub does not hold is said in one sentence ----
  const sentence = (view, title, key) => {
    VIEWS[view] = {
      params: VIEWS[view].params,
      build: () => [WV.el('div', { class: 'page', style: 'grid-column:1 / -1' })],
      draw(o, [page]) {
        WV.fill(page, view, () => [WV.el('div', { class: 'card' }, WV.t(key))]);
        return WV.t(title);
      },
    };
  };
  sentence('report', 'panel.report', 'lab.report');
  sentence('changes', 'changes.title', 'lab.changes');
  sentence('tests', 'tests.title', 'lab.tests');
  sentence('doc', 'docs.title', 'lab.docs');
  sentence('settings', 'set.title', 'lab.settings');
  WV.askReport = (place, board, a, live) => ({ state: board.agentState(a, live) });
  WV.reportPage = () => [WV.el('div', { class: 'card' }, WV.t('lab.report'))];
  pollNotes = () => {};

  // ---- live without anybody ----
  showEmpty = () => {
    const empty = A.mode === 'live' && !A.live.run;
    $('empty').classList.toggle('hidden', !empty);
    if (empty) $('empty').replaceChildren(WV.el('h2', {}, WV.t('empty.idle')), WV.el('p', {}, WV.t('empty.idle.text')));
  };

  // A replay is the whole run: there is nothing to choose behind its end.
  $('rp-after').value = '0';
  $('rp-after').disabled = true;
}
