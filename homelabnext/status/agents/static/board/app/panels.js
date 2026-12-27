// The side panel (overview, rack, agent, machine, bank, station), the breadcrumbs and the legend.
'use strict';

WV.legend = function () {
  const row = (color, text) => WV.el('div', {}, WV.dot(color), text);
  document.getElementById('legend').replaceChildren(
    ...Object.entries(WV.KINDS).filter(([k]) => k !== 'other').map(([k, color]) => row(color, WV.t('kind.' + k))),
    row(WV.BAD, WV.t('legend.bad')),
    ...Object.entries(WV.STATES).map(([s, color]) => row(color, WV.t('legend.light', { state: WV.t('state.' + s) }))),
    WV.engineLegend(),
    WV.el('div', { class: 'wide' }, WV.t('legend.about')),
  );
};

// The way back to the board; the board itself needs none.
WV.crumbs = function (path, go) {
  const items = path.map((c) => WV.el('a', { onclick: () => go(c.id) }, c.label));
  const all = items.flatMap((a, i) => (i ? [WV.el('span', { class: 'sep' }, '›'), a] : [a]));
  document.getElementById('crumbs').replaceChildren(...(path.length > 1 ? all : []));
};

function eventRow(e, who) {
  const back = e.dir === 'back';
  const color = WV.failed(e) ? WV.BAD : WV.kindColor(e.kind);
  const d = WV.el('div', { class: 'd' }, (back ? '← ' : '') + (who ? who + ': ' : '') + WV.say(e.say));
  if (!back && e.detail) d.append(WV.el('span', { class: 's' }, e.detail));
  if (back) {
    const counts = e.pass != null ? WV.t('panel.counts', { pass: e.pass, fail: e.fail }) : '';
    const text = [counts, e.detail].filter(Boolean).join(' · ');
    if (text) d.append(WV.el('span', { class: 'r' + (e.ok === false ? ' bad' : '') }, text));
  }
  return WV.el('div', { class: 'row' }, WV.el('span', { class: 't' }, WV.clock(e.t)), WV.dot(color), d);
}

// The way back into the large view, for a part that opens one.
const opener = (p) => (viewOf(p) ? WV.button('large.open', () => openLarge(viewOf(p))) : null);

// What a visitor can do, and what the board shows. The demo's wave says first that nobody built it. On a low screen the end
// of it is out of sight, so the longest comes last.
const about = () => [...(A.info.demo ? ['panel.demo'] : []), 'panel.hint', 'panel.about', 'panel.from'].map((key) => WV.el('div', { class: 'sub about' }, WV.t(key)));

// What an agent did, step by step, and the numbers about it.
function agentHistory(board, a, all, live) {
  const events = all.filter((e, i) => !WV.sameCall(all[i - 1], e));
  const st = board.agentState(a, live);
  const context = WV.contextOf(a, board, live);
  const until = st === 'running' || st === 'idle' ? board.t : a.end;
  const out = events.filter((e) => e.dir === 'out');
  const task = events.find((e) => e.call === 'prompt' && e.detail);
  // A path is a detail without spaces of a call that reads or writes.
  const isFile = (e) => (e.kind === 'write' || e.kind === 'read') && e.detail && !e.detail.includes(' ');
  const files = [...new Set(out.filter(isFile).map((e) => e.detail))].slice(-14);
  const shown = events.filter((e) => e.kind !== 'other').slice(-160);
  return [
    task ? WV.dim(task.detail) : null,
    table([
      ['panel.engine', WV.engineTag(a)],
      ['panel.model', WV.engineModel(a)],
      ['panel.began', WV.clock(a.start)],
      ['panel.time', a.start && st !== 'none' ? WV.span(until - a.start) : '–'],
      ['panel.calls', String(live ? a.tools : out.length)],
      ['panel.phase', WV.t('phase.' + a.phase)],
      ['panel.context', context ? WV.contextText(context, board.run && board.run.context_full) : '–'],
    ]),
    ...(files.length ? [title('panel.files'), WV.el('div', { class: 'files' }, ...files.map((f) => WV.el('div', {}, placeLink(f, a.id)))),
      WV.link(WV.t('changes.of_agent'), () => openLarge({ view: 'changes', file: '', by: a.id }))] : []),
    ...stepRows(shown, a.earlier ? 'panel.steps_earlier' : 'panel.nothing_yet'),
  ];
}

// The steps of an agent or of the desk, the newest first; `none` is said where there are none.
const stepRows = (events, none) => [title('panel.steps'), ...(events.length ? events.slice().reverse().map((e) => eventRow(e)) : [WV.dim(WV.t(none))])];

// Each returns the panel's elements.
const PANELS = {
  board(board, live) {
    const run = board.run, n = board.count(live);
    if (!run) return [...head(WV.t('panel.no_wave')), ...about()];
    const state = live || board.isOver(board.t) ? WV.word('status', run.status)
      : WV.t(board.t < run.start ? 'state.none' : 'status.running');
    const lanes = board.L.lanes.map((id) => {
      const lane = board.L.about.get(id);
      return WV.el('div', { class: 'lane' }, WV.el('b', {}, id), ' ' + ((lane && lane.title) || ''));
    });
    return [
      ...head(run.wave || run.id, run.goal),
      table([
        ['panel.began', WV.day(run.start)],
        ['panel.state', state],
        ['panel.size', WV.word('size', run.size)],
        ['panel.agents', WV.t('panel.agent_counts', { active: n.running + n.idle, done: n.done, lost: n.lost })],
        ['panel.engine', WV.engineCounts(board)],
      ]),
      title('panel.lanes'), ...lanes,
      ...about(),
    ];
  },

  rack(board, rack, live, open) {
    const mine = [...board.agents.values()].filter((a) => a.lane === rack.lane).sort((a, b) => a.start - b.start);
    const boxes = mine.map((a) => {
      const st = board.agentState(a, live);
      const line = st === 'none' ? WV.t('state.none') : WV.agentLine(a, st)[0];
      const last = a.log.filter((e) => e.dir === 'out').slice(-3);
      return WV.el('div', { class: 'agent', onclick: () => open(a.id) },
        WV.el('div', { class: 'nm' }, WV.dot(WV.STATES[st], 'margin-right:6px'), WV.agentName(a), WV.engineTag(a)),
        WV.el('div', { class: 'now' }, line),
        ...last.map((e) => WV.el('div', { class: 'last' }, WV.clock(e.t) + '  ' + (e.detail || WV.say(e.say)))));
    });
    const after = rack.after ? WV.dim(WV.t('rack.after', { id: rack.after })) : null;
    return [...head(WV.rackName(rack), rack.title || (rack.integ ? WV.t('panel.integrator') : '')), after, ...boxes];
  },

  // The report first, once there is one; what the agent did stands on a page of its own.
  agent(board, a, events, live) {
    const st = board.agentState(a, live);
    const tab = A.tab || (st === 'done' ? 'report' : 'history');
    const page = {
      report: () => [...WV.reportPage(WV.askReport('panel', board, a, live), a, false),
        st === 'done' ? WV.button('report.large', () => openLarge({ view: 'report', agent: a.id })) : null],
      context: () => WV.contextPage(a, board, live),
      history: () => agentHistory(board, a, events(), live),
    }[tab];
    const tabs = ['report', 'context', 'history'].map((t) => WV.button('panel.' + t, () => { A.tab = t; showPanel(); },
      { class: t === tab ? 'on' : '', 'aria-pressed': String(t === tab) }));
    const ended = st === 'done' || st === 'lost';
    return [
      ...head(WV.agentName(a), WV.t('state.' + st) + (ended && a.outcome.key !== 'out.done' ? ' · ' + WV.say(a.outcome) : '')),
      WV.el('div', { class: 'tabs' }, ...tabs), ...page(),
    ].filter(Boolean);
  },

  computer: (p, board, m, killedAt) => WV.computerPage(p, board, m, killedAt),

  machine(board, p) {
    const m = board.machines[p.key], busy = board.busy(p.key);
    const rows = [
      ['panel.now', busy.length ? busy.map((b) => WV.shortWho(board, b.who)).join(', ') : WV.t('machine.idle')],
      ['panel.jobs', String(m.uses)],
      ['panel.errors', String(m.bad)],
    ];
    if (p.key === 'tests') rows.push(['panel.tests', WV.t('panel.counts', { pass: m.pass, fail: m.fail })]);
    const last = m.last.slice().reverse();
    return [...head(WV.label(p), WV.sub(p)), table(rows), opener(p), title('panel.last'), ...last.map((e) => eventRow(e, WV.shortWho(board, e.who)))];
  },

  desk(board, p) {
    const { steps, log, last, now } = board.desk;
    return [
      ...head(WV.label(p), WV.sub(p)),
      table([
        ['panel.now', board.deskWorks() ? WV.say(now.say) : WV.t('desk.waits')],
        ['panel.last_step', last ? WV.clock(last.t) : '–'],
        ['panel.calls', String(steps)],
      ]),
      ...stepRows(log, 'panel.nothing_yet'),
    ];
  },

  // One program, or the several that share a card.
  program(board, p) {
    const calls = (p.holds || [p]).flatMap((m) => board.machines[m.key].last).sort((a, b) => a.t - b.t).slice(-30);
    const names = (ids) => [...new Set(ids.map((who) => WV.shortWho(board, who)))].join(', ');
    const { uses, bad } = board.counts(p), busy = board.busyAt(p).map((b) => b.who);
    const users = (p.holds || [p]).flatMap((m) => [...board.machines[m.key].users]);
    const one = (m) => WV.el('div', { class: 'lane' }, WV.el('b', {}, m.name),
      ' ' + WV.t('program.counts', { n: board.machines[m.key].uses, bad: board.machines[m.key].bad }),
      m.fresh ? WV.dim(WV.t('program.fresh')) : m.note ? WV.dim(m.note) : null);
    return [
      ...head(WV.label(p), WV.sub(p)),
      p.fresh ? WV.el('div', { class: 'card' }, WV.t('program.fresh')) : null,
      table([
        ['panel.now', busy.length ? names(busy) : WV.t('machine.idle')], ['panel.users', names(users) || '–'],
        ['panel.runs', String(uses)], ['panel.errors', String(bad)],
      ]),
      ...(p.holds ? [title('panel.programs'), ...p.holds.map(one)] : []),
      title('panel.last'), ...(calls.length ? calls.reverse().map((e) => eventRow(e, WV.shortWho(board, e.who))) : [WV.dim(WV.t('panel.nothing_yet'))]),
    ];
  },

  // As they are now, or in a replay as far as the runs of the wave show them.
  locks(board, p) {
    const told = !!board.heldLocks, all = board.locks();
    const row = (l) => {
      // A lock file may name nobody: then only that it is held is known.
      const held = l.state === 'held', who = held && l.who ? WV.who(board, l.by, l.by ? null : l.who) : null;
      const state = who ? [WV.t('lock.by') + ' ', WV.person(who)] : [WV.t('lock.' + l.state)];
      const since = held && l.since ? WV.t('computer.since', { t: WV.clock(l.since) }) : '';
      const past = told ? [] : l.runs.filter((r) => !held || r.from !== l.since).reverse();
      return WV.el('div', { class: 'place' },
        WV.el('i', { style: 'background:' + WV.PADLOCK[l.state] }),
        WV.el('div', {}, WV.el('b', {}, WV.lockName(l)), ' · ', ...state,
          since ? WV.el('span', { class: 's' }, since) : null,
          ...past.slice(0, PAST_RUNS).map((r) => WV.el('span', { class: 's' }, pastRun(board, r))),
          past.length > PAST_RUNS ? WV.el('span', { class: 's' }, WV.t('lock.more', { n: past.length - PAST_RUNS })) : null));
    };
    return [
      ...head(WV.label(p), WV.sub(p)), ...(all.length ? all.map(row) : [WV.dim(WV.t('lock.none'))]),
      told ? null : WV.dim(WV.t('lock.replay')),
    ];
  },

  bank(board, p) {
    const b = board.banks[p.key];
    const last = b.last ? [WV.dim(WV.t('panel.last_change', { what: WV.eventLine(b.last.e, b.last.ag) }))] : [];
    return [
      ...head(WV.label(p), WV.sub(p)),
      WV.dim(WV.t('bank.' + p.key + '.about')),
      table([['panel.reads', String(b.read)], ['panel.writes', String(b.write)]]),
      ...last, opener(p),
    ];
  },

  // The script is at work as long as a wave runs, also when nobody has heard from it for a while.
  script(board, p) {
    const { run } = board, s = board.stations.get(p.id);
    if (!run) return PANELS.station(board, p);
    const now = run.phases.filter((phase) => board.activePhases.has(phase)).map((phase) => WV.t('phase.' + phase));
    return [
      ...head(WV.label(p), WV.sub(p)),
      table([['top.wave', run.wave || run.id], ['panel.phase', now.join(', ') || '–']]),
      s && s.say ? WV.el('div', {}, usedLine(s)) : null,
    ];
  },

  station(board, p) {
    const s = board.stations.get(p.id);
    const line = s && s.say ? usedLine(s)
      : WV.t(WV.UNSEEN.has(p.id) ? 'panel.unseen' : 'panel.unused');
    return [...head(WV.label(p), WV.sub(p)), WV.el('div', {}, line)];
  },
};

// The latest of each lock are listed, the others only counted.
const PAST_RUNS = 8;

// `from 10:02 to 10:14 · Builder PA`
const pastRun = (board, r) => {
  const when = WV.t(r.ends ? 'lock.was' : 'lock.was_open', { from: WV.clock(r.from), to: WV.clock(r.to) });
  return when + (r.who ? ' · ' + WV.shortWho(board, r.who) : '');
};

const usedLine = (s) => WV.t('panel.used', { n: Math.max(1, s.count), t: WV.clock(s.t), what: WV.say(s.say) });

// A panel is swapped in only when it changed: rebuilt several times a second, a long list would jump while it is
// scrolled. What cannot be made says so: thrown on, the error would end the drawing of the board for good.
WV.showPanel = function (name, ...args) {
  const panel = document.getElementById('panel');
  let kids, error = null;
  try {
    kids = PANELS[name](...args);
  } catch (e) {
    error = String(e);
    // It comes again with every look.
    if (panel.wbError !== error) console.error(e);
    kids = [WV.el('div', { class: 'card warn' }, WV.t('large.broken'))];
  }
  panel.wbError = error;
  const next = WV.el('div', {}, ...kids);
  const same = panel.wbShown && panel.wbName === name && panel.wbShown.isEqualNode(next);
  if (same) return;
  panel.wbName = name;
  panel.wbShown = next.cloneNode(true);
  panel.replaceChildren(...next.childNodes);
};

// A fixed message in the panel; the next panel replaces it whatever it holds.
WV.panelText = function (key) {
  const panel = document.getElementById('panel');
  panel.wbShown = null;
  panel.replaceChildren(WV.el('h2', {}, WV.t(key)));
};
