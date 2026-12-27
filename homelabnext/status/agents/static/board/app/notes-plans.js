// The other two pages with switches: the build rules, proposed or in force, and the waves: the one that has not started, and
// above it the one that runs.
'use strict';

// ---- the build rules ----

// A rule in its parts: { core, more, why }. The core stands in bold at its beginning, the reason as `*Why: …*` at its end; a
// rule of another shape stays as it is.
function ruleParts(r) {
  let more = String(r.text || '').trim(), why = '';
  const at = more.lastIndexOf('*Why:');
  if (at >= 0 && more.endsWith('*')) {
    why = more.slice(at + 5, -1).trim();
    more = more.slice(0, at).trim();
  }
  if (!r.core) return { core: '', more, why };
  const bold = [`**${r.core}**`, `**${r.core}.**`, r.core].find((b) => more.startsWith(b));
  if (bold) more = more.slice(bold.length).replace(/^[.:]? */, '');
  return { core: /[.!?:]$/.test(r.core) ? r.core : r.core + '.', more, why };
}

const ruleRow = (now) => (r) => {
  const { core, more, why } = ruleParts(r);
  const lead = [now && r.n != null ? r.n + '. ' : null, ...(core ? [WV.el('b', {}, WV.inline(core)), ' '] : [])].filter(Boolean);
  return entryRow(now ? 'good' : 'ask', [
    ...entryText(more, r.key, lead),
    why ? WV.el('div', { class: 'small' }, WV.inline(why)) : null,
    !now && r.was != null ? small(WV.t('notes.rule.was', { number: String(r.was) })) : null,
  ], noteSwitch(r, WV.t('notes.rule', { text: inShort(r.core || r.text) }), now,
    [{ value: false, text: WV.t('notes.rule.proposed'), look: 'later' }, { value: true, text: WV.t('notes.rule.holds') }], 'holds',
    ifOther(now, (holds) => switchNote({ do: 'rule', mark: r.mark, holds }, inShort(r.core || r.text)))), now ? '' : 'waits');
};

NOTES.rules = {
  // There can be proposals before there is a first rule.
  file: () => (N.data.rules ? N.data.rules.file : 'factory/BUILD-RULES.md'),
  has: () => allRules(N.data).length > 0,
  waits: () => pointsOf('rules').length,
  draw() {
    const proposed = pointsOf('rules'), hold = rulesIn(N.data), { building } = N.data;
    let group = null;
    const row = (r) => {
      const heading = !r.group || r.group === group ? null : WV.el('h4', { class: 'rule-group' }, r.group);
      group = r.group;
      return [heading, ruleRow(true)(r)];
    };
    return [
      // The agents of a wave read the rules of the commit it began at, not the file that a click changes.
      building && canSwitch() ? WV.el('div', { class: 'card' }, WV.t('notes.rules.running', { wave: building.wave })) : null,
      counted(WV.t('notes.rules.proposed'), proposed.length), ...entries(proposed, 'proposed', ruleRow(false)),
      counted(WV.t('notes.rules.hold'), hold.length), ...entries(hold, 'rules', row).flat(),
    ];
  },
};

// ---- the waves ----
const waitingWave = () => N.data.wave;
// The wave that runs, where it stands on one page with a waiting one. Alone it is the document of the wave on the board, and a
// server from before says no more of it than its name.
const runningWave = () => { const w = N.data.building; return waitingWave() && w && Array.isArray(w.lanes) ? w : null; };
const laneName = (l) => [l.id, l.title].filter(Boolean).join(' ');

// What a lane is about. Its task is long: it opens on a click.
function laneBody(wave, l, stuck) {
  const key = `task:${wave}:${l.id}`, open = A.more.has(key), act = WV.t(open ? 'notes.lane.hide' : 'notes.lane.show');
  return [
    WV.el('p', {}, WV.el('b', {}, l.id), ' ' + (l.title || '')),
    small(l.after ? WV.t(stuck ? 'notes.lane.stuck' : 'notes.lane.after', { id: l.after }) : '', items(l.spec).length ? WV.t('notes.lane.spec', { ids: l.spec.join(', ') }) : ''),
    l.text ? WV.link(act, () => unfold(key, open ? 0 : 1),
      { 'data-k': key, 'aria-expanded': String(open), 'aria-label': `${WV.t('rack.lane', { id: l.id })}: ${act}` }) : null,
    l.text && open ? WV.el('div', { class: 'long task' }, asText(l.text)) : null,
  ];
}

// A wave's name and goal; `mark` tells the two apart where both are shown.
const waveHead = (w, name, mark) => [WV.el('h3', {}, name, mark ? WV.tag(mark.look, WV.t(mark.word)) : null), w.goal ? WV.long(asText(w.goal), 'goal:' + name) : null];

const runningRow = (w) => (l) => entryRow(l.in ? 'good' : 'none', laneBody(w.wave, l, false), l.in ? null : WV.el('span', { class: 'small' }, WV.t('notes.lane.out')));

function runningPart(w) {
  return [
    ...waveHead(w, w.wave, { look: 't-ok', word: 'notes.wave.runs' }), ...entries(w.lanes, 'running', runningRow(w)),
    WV.el('div', { class: 'size' }, WV.el('b', {}, WV.t('panel.size')), WV.word('size', asText(w.size))),
  ];
}

function laneRow(w, l) {
  const base = l.after ? w.lanes.find((x) => x.id === l.after) : null, stuck = !l.in && !!base && !base.in;
  return entryRow(l.in ? 'good' : 'none', laneBody(w.name, l, stuck), noteSwitch({ mark: w.mark, key: 'lane:' + l.id }, WV.t('rack.lane', { id: l.id }), l.in,
    [{ value: true, text: WV.t('notes.lane.in'), off: stuck }, { value: false, text: WV.t('notes.lane.out'), look: 'later' }], 'in',
    ifOther(l.in, (on) => switchNote({ do: 'lane', wave: w.name, mark: w.mark, id: l.id, in: on }, laneName(l))), 'lane.' + l.id));
}

function sizeRow(w) {
  const sizes = ['small', 'lean', 'full'], none_ = sizes.filter((s) => !w.agents[s]), range = w.agents[w.size];
  return WV.el('div', { class: 'size' }, WV.el('b', {}, WV.t('panel.size')),
    noteSwitch({ mark: w.mark, key: 'size' }, WV.t('panel.size'), w.size, sizes.map((s) => ({ value: s, text: WV.word('size', s), off: none_.includes(s) })), 'size',
      ifOther(w.size, (size) => switchNote({ do: 'size', wave: w.name, mark: w.mark, size }, WV.t('panel.size'))), 'size'),
    WV.el('span', { class: 'small' }, [range ? WV.t('notes.agents', { least: range[0], most: range[1] }) : '',
      none_.length && none_.length < sizes.length ? WV.t('notes.size.never', { sizes: none_.map((s) => WV.word('size', s)).join(', ') }) : ''].filter(Boolean).join(' · ')));
}

// What still keeps the wave from starting, or that nothing does.
function waveState(w) {
  if (!w.lanes.some((l) => l.in)) return WV.el('div', { class: 'card warn' }, WV.t('notes.wave.no_lane'));
  const open = items(w.blocked_by), problems = items(w.problems);
  if (!open.length && !problems.length) {
    return WV.el('div', { class: 'card good' }, WV.t(w.lanes.some((l) => l.in && items(l.spec).length) ? 'notes.wave.ready' : 'notes.wave.no_points'));
  }
  const say = (id) => { const p = specPoints().find((x) => x.id === id); return [id + ' ', ...(p ? WV.inline(p.text) : [])]; };
  return WV.el('div', { class: 'card warn' }, WV.el('b', {}, WV.t('notes.wave.blocked')),
    ...(open.length ? [WV.el('div', {}, WV.t('notes.wave.open', { n: open.length })), WV.el('ul', {}, open.map((id) => WV.el('li', {}, say(id)))),
      WV.button('notes.wave.to_open', () => { N.filter = 'open'; openLarge({ view: 'doc', key: 'spec' }); }, { 'data-k': 'wave:open' })] : []),
    ...(problems.length ? [WV.el('ul', {}, problems.map((p) => WV.el('li', {}, String(p))))] : []));
}

NOTES.wave = {
  file: () => waitingWave().file,
  has: () => !!waitingWave(),
  waits: () => 0,
  // What is said about the switches holds for the waiting wave alone.
  aboutInside: () => !!runningWave(),
  draw() {
    const w = waitingWave(), runs = runningWave();
    return [
      ...(runs ? [...runningPart(runs), WV.el('hr', {})] : []),
      ...waveHead(w, w.name, runs ? { look: 't-mid', word: 'notes.wave.waits' } : null),
      this.aboutInside() ? aboutSwitches('wave') : null,
      ...entries(w.lanes, 'lanes', (l) => laneRow(w, l)), sizeRow(w), waveState(w),
    ];
  },
};
