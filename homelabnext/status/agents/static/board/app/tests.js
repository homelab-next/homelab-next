// Every test of the wave with its latest outcome. A wave has thousands: only the rows in view are elements.
'use strict';

// The height of a row in pixels, here and in the style sheet, which gets it as `--row`.
const ROW = 34, SPARE_ROWS = 6;
const OUTCOME = { failed: '#ff5c6c', ok: '#4dffb0', ignored: '#48615a' };
const RANK_OF = { failed: 0, ok: 1, ignored: 2 };

// What of the tests is shown. It holds for one wave: another one has other crates and agents, and a filter for one it
// does not have would hide its red tests. `file`: the chosen test's file is open; `asks`: the test whose file is asked for;
// `place`: which of several files.
const EVERYTHING = { only: 'all', crate: '', who: '', find: '', chosen: '', file: false, asks: '', place: 0 };

// The heads of the list in their order, each with the value that a click on it sorts by, and whether it then begins with
// the largest. Rows with the same value stand by crate and name. The first one holds until somebody chooses: red on top.
const TEST_SORTS = {
  outcome: { value: (t) => RANK_OF[t.outcome] },
  test: { value: (t) => nameOf(t) },
  crate: { value: (t) => t.crate },
  latest: { value: (t) => t.time || null, down: true },
  runs: { value: (t) => t.runs, down: true },
  reds: { value: (t) => t.reds, down: true },
};
const T = { run: '', ...EVERYTHING, sort: WV.sortOf('tests', Object.keys(TEST_SORTS)), whole: true, list: { key: '', rows: [] } };
const testsFall = () => WV.falls(TEST_SORTS, T.sort);

const testKey = (t) => [t.crate, t.target, t.name].join('|');

// Whether something ended the program before its tests were through: a crash, a kill, or a test that left it, which can also
// end with the exit code 0. The test that ran then has no result, so no test of the run need be red. A program that comes to
// its end has 0, or 101 when tests failed. A run without names can be of a program with exit codes of its own, unless the
// server knows that tests are missing.
const endedEarly = (r) => !(r.exit === 101 && r.failed) && (r.complete === false || (r.names && r.exit !== 0));

// Whether a run is red in a way that none of its tests says by name.
const redItself = (r) => endedEarly(r) || (!r.names && r.exit !== 0);

// How many tests a run told of.
const ranOf = (r) => (r.passed || 0) + (r.failed || 0) + (r.ignored || 0);

// The runs of one program that say more than their tests by name do, in their order, each with its outcome: those whose
// output held no names, so that the tests are only counted; those that ended early; and the one that makes up for these. It
// may have red tests, which stand under their own names. From then on runs with names tell nothing more, until another one
// ends early. Before, one that got no further makes up for nothing: a run of a single test starts every program of the
// crate, and most of them have no test to run.
function tellingRuns(all) {
  const out = [];
  // The red ones that nothing has made up for yet.
  let open = [];
  for (const r of all.slice().sort((a, b) => a.start - b.start)) {
    if (redItself(r)) {
      open = !endedEarly(r) && gotThrough(r, open) ? [r] : [...open, r];
      out.push([r, 'failed']);
    } else if (open.length ? gotThrough(r, open) || (!r.names && !open.some(endedEarly)) : !r.names) {
      open = [];
      out.push([r, 'ok']);
    }
  }
  return out;
}

// Whether a run that came to its end makes up for those before it that did not. `complete` says whether every test that the
// program announced has a result. A run of chosen tests announces those alone: it counts only when they are as many as the
// others had announced. Where nobody knows it, a run has to get further than they did, or as far when it is a whole one, for
// a program can also crash behind its last test.
function gotThrough(r, early) {
  if (r.complete === false) return false;
  if (r.complete === true) return r.whole || ranOf(r) >= Math.max(...early.map((e) => (e.total == null ? ranOf(e) + 1 : e.total)));
  const got = Math.max(...early.map(ranOf));
  return ranOf(r) > got || (r.whole && ranOf(r) >= Math.max(1, got));
}

// One row for each test program that has such runs.
function programRows(runs) {
  const programs = new Map();
  for (const r of runs) {
    const key = testKey({ ...r, name: '' });
    if (!programs.has(key)) programs.set(key, []);
    programs.get(key).push(r);
  }
  const telling = [...programs].map(([key, all]) => [key, tellingRuns(all).reverse()]);
  return telling.filter(([, all]) => all.length).map(([key, all]) => {
    const last = all.map(([r, outcome]) => [r.start, outcome, r.who, r.agent]);
    const [[latest]] = all, { crate, target, agent, who, start, passed, failed, names, exit, running, complete, total } = latest;
    return {
      key, crate, target, name: '', outcome: last[0][1], message: '', agent, who, time: start, passed, failed, names, exit, running: items(running), early: endedEarly(latest),
      // How many of the announced tests have a result, where the server can say it.
      missing: complete === false && passed != null && total != null ? { n: ranOf(latest), all: total } : null,
      runs: all.length, reds: last.filter((l) => l[1] === 'failed').length, last: last.slice(0, 10),
    };
  });
}

// Everything the list can show, by the key of each test.
function testRows(data) {
  const order = (a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0);
  return [...data.tests.map((t) => ({ ...t, key: testKey(t) })), ...programRows(data.runs)].sort(order);
}

// The rows that pass the filters. Sorted once per answer and per sort, and filtered once per change of a filter.
function shownRows(answer) {
  const sort = JSON.stringify([answer.rev, T.sort]), key = JSON.stringify([sort, T.only, T.crate, T.who, T.find]);
  if (T.list.key === key) return T.list.rows;
  if (T.list.rev !== answer.rev) T.list = { rev: answer.rev, named: testRows(answer.data) };
  if (T.list.sort !== sort) Object.assign(T.list, { sort, all: WV.sorted(T.list.named, TEST_SORTS[T.sort.by].value, testsFall()) });
  const find = T.find.trim().toLowerCase();
  const rows = T.list.all.filter((t) => (T.only === 'all' || (T.only === 'red' ? t.outcome === 'failed' : t.reds > 0))
    && (!T.crate || t.crate === T.crate) && (!T.who || t.who === T.who || t.last.some((l) => l[2] === T.who))
    && (!find || (t.target + '::' + t.name).toLowerCase().includes(find)));
  Object.assign(T.list, { key, rows });
  return rows;
}

const light = (outcome) => WV.el('i', { style: 'background:' + (OUTCOME[outcome] || OUTCOME.ignored) });
const outcomeWord = (outcome) => WV.word('outcome', outcome);
const nameOf = (t) => t.name || t.target;

// How many of the tests that ran when a program ended are named.
const NAMED_RUNNING = 3;

// How a program's latest run went.
function wentOf(t) {
  if (t.early) {
    const names = t.running.slice(0, NAMED_RUNNING).map(asText).join(', '), n = t.running.length - NAMED_RUNNING;
    return WV.t('tests.ended_early', { code: t.exit == null ? '–' : String(t.exit) })
      + (t.missing ? ' · ' + WV.t('tests.results_of', t.missing) : '')
      + (names ? ' · ' + WV.t('tests.ran_then', { names: n > 0 ? names + ' ' + WV.t('lock.more', { n }) : names }) : '');
  }
  if (t.passed == null) return WV.t('tests.exit_only');
  return WV.t(t.names ? 'tests.ran_through' : 'tests.only_counted', { counts: WV.t('panel.counts', { pass: t.passed, fail: t.failed || 0 }) });
}

function testRow(t, i) {
  return WV.el('button', { class: 'test' + (t.key === T.chosen ? ' on' : ''), style: `top:${i * ROW}px`, 'data-k': t.key, onclick: () => choose(t.key) },
    WV.el('span', { class: 'st' }, light(t.outcome), outcomeWord(t.outcome)),
    WV.el('span', { class: 'nm', title: nameOf(t) }, nameOf(t), t.name ? null : WV.el('em', {}, ' ' + wentOf(t))),
    WV.el('span', {}, t.crate),
    WV.el('span', {}, WV.who(A.board, t.agent, t.who).name + ', ' + WV.clock(t.time)),
    WV.el('span', {}, String(t.runs), t.reds ? WV.el('span', { class: 'm' }, ' · ' + WV.t('tests.reds', { n: t.reds })) : null));
}

// Sorts by a head of the list, or the other way round. The filters and the chosen test stay, and the list shows it.
function sortTests(by, list) {
  T.sort = { by, turned: T.sort.by === by && !T.sort.turned };
  WV.keepSort('tests', T.sort);
  drawLarge();
  const at = T.list.rows.findIndex((t) => t.key === T.chosen);
  if (at < 0) list.scrollTop = 0; else intoView(at, list);
  drawLarge();
}

function sortHead(name, list) {
  const on = T.sort.by === name, falls = testsFall();
  return WV.el('span', { role: 'columnheader', 'aria-sort': on ? (falls ? 'descending' : 'ascending') : 'none' },
    WV.el('button', { class: on ? 'on' : '', 'data-k': 'head:' + name, onclick: () => sortTests(name, list) }, WV.t('tests.head.' + name), on ? WV.el('i', { 'aria-hidden': 'true' }, falls ? '▼' : '▲') : null));
}

// The runs and how many of them were red stand in one column.
function testHeads(list) {
  const [outcome, test, crate, latest, runs, reds] = Object.keys(TEST_SORTS).map((name) => sortHead(name, list));
  return [WV.el('div', { role: 'row' }, outcome, test, crate, latest, WV.el('span', { class: 'two' }, runs, reds))];
}

// Shows a test and its file. `wait`: only once the keyboard stops at it.
function choose(key, wait) {
  Object.assign(T, { chosen: key, file: true, place: 0 });
  if (wait) setTimeout(() => { if (T.chosen === key) fetchTestFile(key); }, KEYS_REST);
  else T.asks = key;
  drawLarge();
  if (!wait) toTestFile(large.columns);
}

function intoView(at, list) {
  if (at * ROW < list.scrollTop) list.scrollTop = at * ROW;
  if ((at + 2) * ROW > list.scrollTop + list.clientHeight) list.scrollTop = (at + 2) * ROW - list.clientHeight;
}

// Up and down go through the list, and the list and the keyboard follow: the row that had it may not be drawn any more.
function stepTest(e, list) {
  const step = { ArrowDown: 1, ArrowUp: -1 }[e.key];
  if (!step || !T.list.rows.length) return;
  e.preventDefault();
  const at = WV.clamp(T.list.rows.findIndex((t) => t.key === T.chosen) + step, 0, T.list.rows.length - 1);
  intoView(at, list);
  choose(T.list.rows[at].key, true);
  toChosen(list);
}

// The keyboard goes to the chosen row, if it can be seen: in a narrow window the file lies over the list.
function toChosen(list) {
  const row = [...list.children[1].children].find((r) => r.dataset.k === T.chosen);
  if (row && row.offsetParent !== null) row.focus({ preventScroll: true });
}

function filterBar(data) {
  const set = (values) => { Object.assign(T, values); drawLarge(); };
  const pick = (name, all, options) => {
    const select = WV.el('select', { 'data-k': name, 'aria-label': WV.t(all), onchange: (e) => set({ [name]: e.target.value }) },
      WV.el('option', { value: '' }, WV.t(all)), ...options.map(([value, text]) => WV.el('option', { value }, text)));
    select.value = T[name];
    return select;
  };
  const only = (what) => WV.button('tests.' + what, () => set({ only: what }), { class: T.only === what ? 'on' : '', 'data-k': what });
  const find = WV.el('input', { type: 'search', placeholder: WV.t('tests.find'), 'aria-label': WV.t('tests.find'), 'data-k': 'find', oninput: (e) => set({ find: e.target.value }) });
  find.value = T.find;
  const crates = [...new Set([...data.tests, ...data.runs].map((t) => t.crate))].sort();
  const people = [...new Set([...data.tests, ...data.runs].map((t) => t.who))].map((w) => [w, WV.who(A.board, null, w).name]);
  return [
    only('all'), only('red'), only('was'), find,
    pick('crate', 'tests.every_crate', crates.map((c) => [c, c])),
    // Somebody without a name cannot be filtered for: the empty value stands for all.
    pick('who', 'tests.everyone', people.filter(([w]) => w)),
    WV.el('span', { class: 'count' }, ''),
  ];
}

// How many of the latest runs stand above a test's file.
const RUNS_ABOVE = 3;

// Why there is no test at all. Only a project that says it has no protection has that reason.
const noTests = (data) => WV.el('div', { class: 'card' }, ...(data.protected === false ? [
  WV.el('p', {}, WV.t('tests.unprotected')), WV.el('p', {}, WV.t('tests.protection')),
  WV.button('tests.protect', () => { S.tab = 'machine'; openLarge({ view: 'settings' }); }, { 'data-k': 'protect' }),
] : [WV.t('tests.none')]));

// What is known of a test; above its file in short.
function testDetail(t) {
  const agent = WV.who(A.board, t.agent, t.who), last = T.file ? t.last.slice(0, RUNS_ABOVE) : t.last;
  return [
    T.file ? WV.button('tests.back', closeTestFile, { 'data-k': 'back' }) : null,
    WV.el('div', { class: 'nm big' }, nameOf(t)), WV.dim([t.crate, t.target].filter(Boolean).join(' · ')),
    t.name ? null : WV.el('div', { class: 'card' }, wentOf(t)),
    ...(t.message ? [title('tests.why'), WV.el('pre', { class: 'bad' }, T.file ? WV.long(t.message, 'message.' + t.key) : t.message)] : []),
    title('tests.last'),
    ...last.map(([time, outcome, who, id]) => WV.el('div', { class: 'run' }, light(outcome), WV.el('span', {}, WV.clock(time)), WV.el('span', {}, outcomeWord(outcome)),
      WV.person(WV.who(A.board, id, who)))),
    WV.dim(WV.t('tests.runs', { n: t.runs }) + (t.reds ? ' · ' + WV.t('tests.reds', { n: t.reds }) : '')),
    agent.id ? WV.link(WV.t('tests.changes'), () => openLarge({ view: 'changes', file: '', by: agent.id })) : null,
  ];
}

VIEWS.tests = {
  params: [],
  build() {
    const rows = WV.el('div', { class: 'rows' });
    const list = WV.el('div', { class: 'main list', style: `--row:${ROW}px`, onscroll: () => drawLarge(), onkeydown: (e) => stepTest(e, list) },
      WV.el('div', { class: 'test heads', role: 'table' }), rows);
    return [WV.el('div', { class: 'bar' }), list, WV.el('div', { class: 'side' }, WV.el('div', { class: 'detail' }), ...testFileParts())];
  },
  draw(o, [bar, list, side], info) {
    const [heads, rows] = list.children;
    const a = answerFor([bar, heads, rows, ...side.children, info], rows, 'view:tests', '/api/tests');
    if (a) this.fill(a, bar, list, side, info);
    else rows.style.height = 'auto';
    return WV.t('tests.title');
  },
  fill(a, bar, list, side, info) {
    const [heads, rows] = list.children, run = A.board.run.id;
    if (T.run !== run) Object.assign(T, EVERYTHING, { run });
    const shown = shownRows(a);
    // Programs count as well: a wave whose only red is a crash is not green.
    fillInfo(info, a.rev, () => Object.keys(OUTCOME).map((k) => WV.el('span', { class: 'st' }, light(k), T.list.all.filter((t) => t.outcome === k).length + ' ' + outcomeWord(k))));
    WV.fill(bar, [a.rev, T.only, T.crate, T.who], () => filterBar(a.data));
    bar.children[bar.children.length - 1].textContent = WV.t('tests.count', { shown: shown.length, all: T.list.all.length });
    heads.setAttribute('aria-label', WV.t('tests.sort'));
    WV.fill(heads, ['heads', T.sort], () => testHeads(list));
    rows.style.height = shown.length * ROW + 'px';
    toTop(list, [T.run, T.only, T.crate, T.who, T.find]);
    const first = Math.max(0, Math.floor(list.scrollTop / ROW) - SPARE_ROWS);
    const count = Math.ceil(list.clientHeight / ROW) + 2 * SPARE_ROWS;
    WV.fill(rows, [T.list.key, first, count, T.chosen], () => (shown.length ? shown.slice(first, first + count).map((t, i) => testRow(t, first + i))
      : [T.list.all.length ? WV.el('div', { class: 'card' }, WV.t('tests.none_match')) : noTests(a.data)]));
    // The chosen one, also when a filter hides it; at first the first one.
    const t = T.list.all.find((x) => x.key === T.chosen) || shown[0];
    const [detail, ...file] = side.children;
    // Nothing is open of a test that a new answer no longer has.
    const open = T.file && !!t && t.key === T.chosen;
    $('large-body').classList.toggle('file', open);
    WV.fill(detail, [a.rev, t && t.key, open], () => (t ? testDetail(t) : []));
    drawTestFile(open ? t : null, file);
  },
};
