// An agent's report in words: what it answered, by kind. An answer of a shape nobody knows is shown as it came.
'use strict';

const items = (v) => (Array.isArray(v) ? v : []);

const SEVERE = { high: 't-bad', medium: 't-mid', low: 't-low' };
const VERDICT = { fixed: 't-ok', rejected: 't-no', later: 't-mid', none: 't-no' };

// `c`: { id: the agent's, whole: in the large view nothing is folded, key: for what is unfolded }.
const longText = (v, c, key) => WV.long(asText(v), c.key + key, c.whole);

// `v`: the verdict on the finding, if there is one; `by`: the fixer that gave it, where that is not clear from the page.
function findingCard(f, v, c, key, by = null) {
  const known = f && typeof f.problem === 'string';
  return WV.el('div', { class: 'card' },
    WV.el('div', { class: 'q' },
      f && f.severity ? WV.tag(SEVERE[f.severity] || 't-no', WV.word('severity', asText(f.severity))) : null,
      f && f.file ? placeLink(f.file) : null),
    longText(known ? f.problem : f, c, key),
    known && f.fix ? WV.el('div', { class: 'fix' }, WV.el('b', {}, WV.t('report.fix')), longText(f.fix, c, key + '.fix')) : null,
    v ? WV.el('div', { class: 'ans' }, WV.tag(VERDICT[v.verdict] || 't-no', WV.word('verdict', asText(v.verdict))), by ? WV.person(by) : null, longText(v.reason, c, key + '.why')) : null);
}

const section = (key, list) => (list.length ? [title(key), ...list] : []);
const none = (key) => [title(key), WV.dim(WV.t('report.none'))];

const NO_VERDICT = { verdict: 'none', reason: '' };
const numberOf = (f, i) => (f && Number.isInteger(f.n) ? f.n : i + 1);

// The findings a fixer was given, each with its verdict; a verdict on a finding nobody can show stands alone.
function verdicts(d, given, c) {
  const list = items(given), all = items(d.verdicts).filter((v) => v && typeof v === 'object');
  const numbers = new Set(list.map(numberOf));
  const cards = [
    ...list.map((f, i) => findingCard(f, all.find((v) => v.n === numberOf(f, i)) || NO_VERDICT, c, '.f' + i)),
    ...all.filter((v) => !numbers.has(v.n)).map((v, i) => findingCard({ problem: WV.t('report.finding', { n: asText(v.n) }) }, v, c, '.v' + i)),
  ];
  return section('report.verdicts', cards);
}

// How many files are listed at first.
const FILES_IN_PANEL = 12, FILES_LARGE = 400;

// The files of a report. `by`: whose changes a click shows, everybody's without it; `shared`: the files marked as such.
const filesSection = (files, c, by, shared = new Set()) => section('report.files', WV.some(files, c.key + '.files', c.whole ? FILES_LARGE : FILES_IN_PANEL,
  (f) => WV.el('div', { class: 'item' }, placeLink(f, by), shared.has(f) ? WV.el('span', { class: 'sub' }, ' ' + WV.t('report.shared')) : null)));

function work(d, c) {
  const texts = (list, key) => items(list).map((x, i) => WV.el('div', { class: 'item' }, longText(x, c, key + i)));
  const tests = items(d.tests).map((t) => WV.el('div', { class: 'item' }, WV.el('code', {}, asText(t && t.run)), WV.el('span', {}, asText(t && t.result))));
  const reds = items(d.reds).map((r, i) => WV.el('div', { class: 'card bad' },
    WV.el('code', {}, asText(r && r.test)), longText(r && r.message, c, '.red' + i),
    r && r.cause ? WV.el('div', { class: 'fix' }, WV.el('b', {}, WV.t('report.cause')), asText(r.cause)) : null));
  const asks = items(d.for_lanes).map((l, i) => WV.el('div', { class: 'item' },
    WV.el('b', {}, asText(l && l.lane) + ' '), WV.el('code', {}, asText(l && l.file)), longText(l && l.need, c, '.lane' + i)));
  return [
    d.done === false ? WV.el('div', { class: 'card warn' }, WV.t('report.not_done')) : null,
    title('report.summary'), longText(d.summary, c, '.summary'),
    title('report.tests'), ...tests,
    WV.dim([asText(d.test_count), d.warnings == null ? '' : WV.t('report.warnings', { n: d.warnings })].filter(Boolean).join(' · ')),
    WV.link(WV.t('tests.open'), () => openLarge({ view: 'tests' })),
    ...(reds.length ? section('report.reds', reds) : none('report.reds')),
    ...(items(d.for_owner).length ? section('report.for_owner', [WV.el('div', { class: 'card warn' }, ...texts(d.for_owner, '.ask'))]) : none('report.for_owner')),
    ...section('report.for_lanes', asks),
    ...section('report.later', texts(d.later, '.later')),
    ...filesSection(items(d.files), c, c.id, new Set(items(d.shared_files))),
    d.head ? WV.dim(WV.t('report.head', { commit: asText(d.head).slice(0, 12) })) : null,
  ];
}

// The kinds, by the server's word for them: it tells one only when every field that is drawn here is there (`form` in
// src/report.rs).
const REPORTS = {
  map: (d, c) => [title('report.map'), c.whole ? WV.el('div', { class: 'md' }, WV.markdown(d.map, c.key + '.map')) : longText(d.map, c, '.map')],
  build: work,
  fix: (d, c, given) => [...verdicts(d, given, c), ...work(d, c)],
  find: (d, c, given, verdictOn) => (d.findings.length
    ? section('report.findings', d.findings.map((f, i) => { const { v, by } = verdictOn(f); return findingCard(f, v, c, '.f' + i, by); }))
    : [WV.el('div', { class: 'card' }, WV.t('out.no_findings'))]),
  scope: (d, c) => section('report.lanes', d.lanes.map((l, i) => WV.el('div', { class: 'card' },
    WV.el('b', {}, asText(l && l.id)), longText(items(l && l.files).map(asText).join('\n'), c, '.l' + i),
    l && l.error ? WV.el('div', { class: 'card bad' }, asText(l.error)) : null))),
  branch: (d, c) => [
    d.error ? WV.el('div', { class: 'card bad' }, asText(d.error)) : null,
    d.commit ? WV.dim(WV.t('report.head', { commit: asText(d.commit).slice(0, 12) })) : null,
    ...filesSection(d.files, c),
  ],
};

const UNANSWERED = { v: null, by: null };

// The report's elements. `answer` is the server's; `verdictOn(finding)` what a fixer said to it, as { v: the verdict, by: the
// fixer }.
WV.report = function (answer, c, verdictOn = () => UNANSWERED) {
  const d = answer.data;
  const body = Object.hasOwn(REPORTS, answer.kind) ? REPORTS[answer.kind](d, c, answer.findings_for, verdictOn) : [title('report.other'), WV.el('pre', {}, longText(d, c, '.other'))];
  return [answer.earlier ? WV.dim(WV.t('report.earlier')) : null, ...body].filter(Boolean);
};

// The fixer that answered this checker's findings: the last one of the same lane and round that is done.
function fixerOf(board, a, live) {
  if (a.role !== 'check') return null;
  const all = [...board.agents.values()].filter((x) => x.role === 'fix' && x.lane === a.lane && x.post === a.post);
  return all.filter((x) => board.agentState(x, live) === 'done').sort((x, y) => x.start - y.start).pop() || null;
}

// What that fixer, `by`, said to a finding. Its list goes over all lenses, so the finding is found again by what it says. For
// one that it left without an answer nobody is named.
const verdictsOf = (answer, lens, by) => (f) => {
  const given = items(answer.findings_for);
  const at = given.findIndex((g) => g && (g.lens === undefined || g.lens === lens) && f && g.file === f.file && g.problem === f.problem);
  if (at < 0) return UNANSWERED;
  const v = items(answer.data && answer.data.verdicts).find((x) => x && x.n === numberOf(given[at], at));
  return v ? { v, by } : { v: NO_VERDICT, by: null };
};

// Asks for an agent's report for one place of the page, once it is there, and for the fixer's that answered it.
WV.askReport = function (place, board, a, live) {
  const r = { place, state: board.agentState(a, live), answer: null, fixed: null, fixer: null };
  if (r.state !== 'done') return r;
  const get = (part, agent) => want(place + part, ofRun('/api/report', board.run.id, { id: agent.id }), stampOf([agent]));
  r.answer = get(':report', a);
  const fixer = r.answer.status === 200 && r.answer.data.kind === 'find' ? fixerOf(board, a, live) : null;
  if (fixer) Object.assign(r, { fixed: get(':verdicts', fixer), fixer: WV.who(board, fixer.id) });
  return r;
};

// The report's elements, or why there is none.
WV.reportPage = function (r, a, whole) {
  if (r.state === 'lost') return [WV.el('div', { class: 'card' }, WV.t('report.nothing'))];
  if (r.state !== 'done') return [WV.el('div', { class: 'card' }, WV.t(r.state === 'none' ? 'state.none' : 'report.not_yet'))];
  const no = noAnswer(r.place + ':report', r.answer, 'report.nothing');
  if (no) return [no];
  const { fixed } = r;
  const verdictOn = fixed && fixed.status === 200 ? verdictsOf(fixed.data, a.lens, r.fixer) : undefined;
  return [
    ...WV.report(r.answer.data, { id: a.id, whole, key: 'report.' + a.id }, verdictOn),
    // That the verdicts cannot be read is said; that a fixer has none is not worth a line.
    fixed && fixed.status !== null && fixed.status !== 404 ? noAnswer(r.place + ':verdicts', fixed) : null,
  ];
};

// A report with all the room it needs.
VIEWS.report = {
  params: ['agent'],
  build: () => [WV.el('div', { class: 'page' })],
  draw(o, [page]) {
    const b = A.board, a = b && b.agents.get(o.agent);
    if (!a) {
      WV.fill(page, 'gone', () => [WV.el('div', { class: 'card' }, WV.t('report.no_agent'))]);
      return WV.t('panel.report');
    }
    const r = WV.askReport('view', b, a, A.mode === 'live');
    WV.fill(page, [a.id, r.state, r.answer && r.answer.rev, r.fixed && r.fixed.rev], () => WV.reportPage(r, a, true));
    return WV.agentName(a);
  },
};
