// The file a test stands in: beside the list, with the test's own lines marked and those a failure names.
'use strict';

// The height of a line in pixels, here and in the style sheet, which gets it as `--line`.
const LINE = 19;
// How long the keyboard must rest on a test before its file is asked for, in ms.
const KEYS_REST = 250;
// How many lines are drawn at first, and how many of them lie before the test. The rest comes on request.
const LINES_AT_ONCE = 600, LINES_BEFORE = 200;
// How many lines above the test stay in view.
const LINES_ABOVE = 3;

function fetchTestFile(key) {
  T.asks = key;
  drawLarge();
}

// In a narrow window the file lies over the list: then the keyboard goes to the way back.
function toTestFile([, list, side]) {
  if (list.offsetParent !== null) return;
  const back = [...side.querySelectorAll('[data-k]')].find((e) => e.dataset.k === 'back');
  if (back) back.focus();
}

// Back to the list alone, with the keyboard on the test it was on.
function closeTestFile() {
  T.file = false;
  drawLarge();
  if (large.view === 'tests') toChosen(large.columns[1]);
}

// The lines of this file that a failure names, `src/lib.rs:41:5`. A path can begin at the computer's root, at the project or
// at the crate.
function failedLines(message, path) {
  const out = new Set();
  for (const [, said, line] of String(message || '').matchAll(/([^\s:'"`()]+\.rs):(\d{1,7})/g)) {
    if (meantFile([{ path }], said) || path.endsWith('/' + said)) out.add(+line);
  }
  return out;
}

// The parts of the side column that hold the file: its head, and the text, which scrolls by itself.
const testFileParts = () => [WV.el('div', { class: 'file-head' }), WV.el('div', { class: 'code hidden', style: `--line:${LINE}px`, tabindex: 0, role: 'region' })];

function noTestFile([head_, code], key, say) {
  WV.fill(head_, key, say);
  WV.fill(code, 'none', () => []);
  code.classList.add('hidden');
  code.wbShows = undefined;
}

// The head: where the file lies and of what state it is.
function testFileHead(a, f, changed) {
  const { files, commit, exact } = a.data, set = (values) => () => { Object.assign(T, values); drawLarge(); };
  return [
    ...(files.length > 1 ? [WV.dim(WV.t('tests.file.several')), ...files.map((x, i) => WV.el('button', {
      class: 'path' + (x === f ? ' on' : ''), 'aria-pressed': String(x === f), 'data-k': 'place:' + i, onclick: set({ place: i }) }, x.path))]
      : [WV.el('div', { class: 'path' }, f.path)]),
    commit ? WV.dim(WV.t('tests.file.state', { commit })) : null,
    exact ? null : WV.el('div', { class: 'card warn' }, WV.t('tests.file.not_exact')),
    WV.el('div', { class: 'choice' },
      f.line ? WV.pick(WV.t('tests.file.how_much'), T.whole, [{ value: false, text: WV.t('tests.file.test') }, { value: true, text: WV.t('tests.file.whole') }],
        (value) => set({ whole: value })(), { key: 'much:' }) : null,
      changed ? WV.link(WV.t('tests.file.changes'), () => openLarge({ view: 'changes', file: f.path, by: '' }), { 'data-k': 'file.changes' }) : null),
  ];
}

// Which of a file's `count` lines are drawn: `from` to `to`, and the test's own, `start` to `end`. `alone`: only the test,
// where it is known and lies in the text. `about`: the one to show first, the test's, else the first one that the failure
// names, else the file's. `bad`: the lines that the failure names.
function linesShown(f, t, count, bad) {
  const key = `testfile.${t.key}.${f.path}`, start = f.line || 0, end = f.end || start;
  const more = (at) => A.more.get(key + at) || 0;
  if (!T.whole && start && start <= count) return { key, alone: true, from: start, to: Math.min(count, end), start, end, about: start };
  const about = [start, ...[...bad].sort((a, b) => a - b)].find((n) => n >= 1 && n <= count) || 1;
  const first = Math.max(1, about - LINES_BEFORE);
  return { key, alone: false, from: Math.max(1, first - more('.above')), to: Math.min(count, first + LINES_AT_ONCE - 1 + more('.below')), start, end, about };
}

// The lines as elements, those of `linesShown`, with a button for more at each end where there are more.
function testFileLines(f, lines, { key, alone, from, to, start, end }, bad) {
  const rest = (n, at) => { const more = A.more.get(key + at) || 0; return WV.rest(more + n, more, key + at); };
  const row = (text, i) => {
    const n = from + i, look = [n >= start && n <= end ? 'mine' : '', bad.has(n) ? 'bad' : ''].filter(Boolean).join(' ');
    return WV.el('div', { class: look }, WV.el('s', {}, n), text);
  };
  return [
    alone ? null : rest(from - 1, '.above'),
    ...lines.slice(from - 1, to).map(row),
    alone ? null : rest(lines.length - to, '.below'),
    f.cut && !alone ? WV.el('div', { class: 'card warn' }, WV.t('tests.file.cut')) : null,
  ];
}

// Fills the parts with the file of the test `t`; empties them without one.
function drawTestFile(t, parts) {
  const [head_, code] = parts;
  if (!t) return noTestFile(parts, 'none', () => []);
  // Going through the list with the arrow keys, only the test on which they stop is asked for.
  const a = T.asks !== t.key ? NOT_ASKED
    : want('view:testfile', ofRun('/api/testfile', A.board.run.id, { crate: t.crate, target: t.target, name: t.name }), String(t.time));
  const f = a.status === 200 ? a.data.files[Math.min(T.place, a.data.files.length - 1)] : null;
  if (!f) {
    return noTestFile(parts, [a.rev, t.key], () => [a.status === 200 ? WV.el('div', { class: 'card' }, WV.t('tests.file.none')) : noAnswer('view:testfile', a, 'tests.file.none')]);
  }
  const files = want('view:files', ofRun('/api/changes', A.board.run.id), stampOfAll());
  const changed = files.status === 200 && files.data.files.some((x) => x.path === f.path);
  WV.fill(head_, [a.rev, T.place, T.whole, changed], () => testFileHead(a, f, changed));
  code.classList.remove('hidden');
  code.setAttribute('aria-label', f.path);
  const shows = JSON.stringify([t.key, f.path, T.whole]), other = code.wbShows !== shows;
  code.wbShows = shows;
  let top = null;
  WV.fill(code, [a.rev, T.place, T.whole], () => {
    const lines = f.text.split('\n'), bad = failedLines(t.message, f.path);
    if (lines[lines.length - 1] === '') lines.pop();
    const place = linesShown(f, t, lines.length, bad);
    top = Math.max(0, (place.about - place.from - LINES_ABOVE) * LINE);
    return testFileLines(f, lines, place, bad);
  });
  if (other && top !== null) code.scrollTop = top;
}
