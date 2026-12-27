// The pages with switches: the specification, what is open, and what the owner tries by hand. Each page is `file`, what it
// is made of; `has`, whether the notes hold anything for it; `waits`, how much there waits for the owner; and `draw(text)`,
// its elements, `text` the document itself where it is known. A page with `aboutInside` that says yes tells in `draw` what holds for its
// switches; else that stands above the page. All but `has` are called only while it holds something, and
// `has` only once the notes are there: `switchesOf` sees to both.
'use strict';

const NOTES = {};

// How many entries of a list are drawn at first.
const ENTRIES_AT_ONCE = 300;

// Text of the page's own around an entry must stay short.
const SHORT = 90;
const inShort = (text) => { const all = [...String(text)]; return all.length > SHORT ? all.slice(0, SHORT - 2).join('').trimEnd() + ' …' : all.join(''); };

// An entry: its sign, what it says, and its switch. `look`: `waits` for one that waits for the owner.
const SIGNS = { good: '✓', bad: '✗', half: '◐', none: '○', ask: '?', bullet: '•' };
const entryRow = (sign, body, control, look = '') => WV.el('div', { class: ('point ' + look).trim() },
  WV.el('span', { class: 'sign ' + sign, 'aria-hidden': 'true' }, SIGNS[sign]), WV.el('div', {}, ...body), control || null);

// What an entry says, `lead` in front of it. It can hold a list or a block of code; its first words stand in a line with
// `lead`.
function entryText(text, key, lead = []) {
  const blocks = WV.blocks(text), first = blocks[0] && blocks[0].type === 'text' ? blocks.shift() : null;
  return [first || lead.length ? WV.el('p', {}, lead, first ? WV.inline(first.text) : null) : null, ...WV.someBlocks(blocks, 'entry.' + key)];
}
const small = (...parts) => WV.el('div', { class: 'small' }, parts.filter(Boolean).join(' · '));

// The switch of an entry, `now` its value today. `field`: the name in the change that holds the value; `part`: of a wave,
// which part of it.
function noteSwitch(entry, name, now, options, field, act, part) {
  const change = onItsWay(entry.mark, part);
  return WV.pick(name, now, options, act, { key: entry.key + '=', off: !canSwitch(), busy: !!change, wanted: change ? change[field] : null });
}
// Of most switches a click on what holds already does nothing.
const ifOther = (now, act) => (value) => { if (value !== now) act(value); };

// The owner's words to an entry, `given`, with a way to change them; or a field for them. `o`: { given, options: answers to
// click, words: the phrases, send(text), clear(): takes them back }.
const ANSWER = { given: 'notes.answer.given', field: 'notes.answer.field' };
const INSTEAD = { given: 'notes.instead.given', field: 'notes.instead.field' };
function ownWords(entry, { given, options = [], words, send, clear }) {
  const { key } = entry, on = canSwitch(), busy = !!onItsWay(entry.mark), wait = busy ? 'true' : null, field = fieldOf(key);
  // Only while something is written about a given answer is there a field for it.
  const open = on && (given === null || N.typed.has(key));
  const act = (what) => () => { if (!busy) what(); };
  const parts = [];
  if (given !== null) {
    parts.push(WV.el('div', { class: 'given' }, WV.t(words.given, { text: given }), ...(on && !open ? [
      ' ', WV.link(WV.t('notes.change'), act(() => { typeWords(key, whole(given)); updateNotes(); }), { 'data-k': key + ':change', 'data-then': field }),
      ...(clear ? [' ', WV.link(WV.t('notes.clear'), act(clear), { 'data-k': key + ':clear', 'data-then': field })] : [])] : [])));
  }
  if (!open) return parts;
  const text = WV.el('textarea', { rows: 2, 'aria-label': WV.t(words.field), placeholder: WV.t(words.field), 'data-k': field, 'data-then': key + ':change', readonly: busy, oninput: (e) => typeWords(key, e.target.value) });
  text.value = typedIn(key);
  const take = () => { const t = typedIn(key).trim(); if (t) send(t); else text.focus(); };
  const buttons = [
    WV.button(busy ? 'set.saving' : 'set.entry.take', act(take), { class: 'go', 'aria-disabled': wait, 'data-k': key + ':take', 'data-then': key + ':change' }),
    given === null ? null : WV.button('set.entry.cancel', act(() => { N.typed.delete(key); updateNotes(); }), { 'aria-disabled': wait, 'data-k': key + ':cancel', 'data-then': key + ':change' }),
  ];
  const quick = given === null ? options.map((o, i) => WV.el('button', { disabled: isHidden(o), 'aria-disabled': wait, 'data-k': `${key}:${i}`, 'data-then': key + ':change', onclick: act(() => send(o)) }, o)) : [];
  return [...parts, WV.el('div', { class: 'own' }, quick.length ? WV.el('div', {}, quick) : null, text, WV.el('div', {}, buttons))];
}

// Sends the text of an entry's field, or one that was clicked. Only what came from the field leaves it.
const sendWords = (entry, change, text) => switchNote(change, inShort(entry.text), text === null ? null : { key: entry.key, text });

// A heading with the number of what stands below it.
const counted = (name, n) => WV.el('h3', {}, name, WV.el('small', {}, String(n)));
const entries = (list, key, make) => (list.length ? WV.some(list, 'switches.' + key, ENTRIES_AT_ONCE, make) : [WV.dim(WV.t('docs.no_points'))]);

// ---- the specification ----
const SPEC_FILTERS = { all: () => true, fixed: (p) => p.fixed, open: (p) => !p.fixed, unbuilt: (p) => !p.built };
const specPoints = () => (N.data.spec ? N.data.spec.points : []);

function setFilter(filter) {
  N.kept.clear();
  updateNotes({ filter });
}

function specRow(p) {
  const { building } = N.data, given = wordsOf(p), unanswered = p.question && given === null;
  const sign = p.built ? 'good' : building && building.points.includes(p.id) ? 'half' : 'none';
  const send = (fixed, answer) => {
    N.kept.add(p.id);
    sendWords(p, { do: 'spec', mark: p.mark, fixed, answer }, answer);
  };
  // A question is fixed with its answer; one whose text is hidden stands in the file already.
  const flip = (fixed) => send(fixed, fixed && p.question ? whole(given) || null : null);
  return entryRow(sign, [
    ...entryText(p.text, p.key),
    small(p.id, { good: WV.t('notes.built'), half: WV.t('notes.in_work', { wave: building ? building.wave : '' }), none: WV.t('notes.not_built') }[sign],
      !p.fixed && !p.question ? WV.t('notes.unconfirmed') : '', !p.fixed && unanswered ? WV.t('notes.answer_first') : ''),
    ...(p.question ? ownWords(p, { given, words: ANSWER, send: (text) => send(true, text) }) : []),
  ], noteSwitch(p, WV.t('notes.fixed_or_open', { id: p.id }), p.fixed,
    [{ value: true, text: WV.t('notes.fixed'), off: !p.fixed && unanswered }, { value: false, text: WV.t('notes.open'), look: 'later' }], 'fixed', ifOther(p.fixed, flip)));
}

NOTES.spec = {
  file: () => N.data.spec.file,
  has: () => specPoints().length > 0,
  waits: () => specPoints().filter(SPEC_FILTERS.open).length,
  draw() {
    const all = specPoints(), shown = all.filter((p) => SPEC_FILTERS[N.filter](p) || N.kept.has(p.id));
    let area = null;
    const row = (p) => {
      const heading = p.area === area ? null : WV.el('h3', {}, p.area);
      area = p.area;
      return [heading, specRow(p)];
    };
    return [
      WV.el('div', { class: 'filters', role: 'group', 'aria-label': WV.t('notes.filter') }, Object.keys(SPEC_FILTERS).map((k) => WV.el('button', {
        class: N.filter === k ? 'on' : '', 'aria-pressed': String(N.filter === k), 'data-k': 'filter:' + k, onclick: () => setFilter(k),
      }, WV.t('notes.filter.' + k), WV.el('b', {}, String(all.filter(SPEC_FILTERS[k]).length))))),
      ...(shown.length ? WV.some(shown, 'switches.spec', ENTRIES_AT_ONCE, row).flat() : [WV.el('div', { class: 'card good' }, WV.t('notes.nothing_left'))]),
    ];
  },
};

// ---- what is open ----
function askRow(p) {
  const given = wordsOf(p), send = (text) => sendWords(p, { do: 'answer', mark: p.mark, text }, text);
  return entryRow(given === null ? 'ask' : 'good', [
    ...entryText(p.text, p.key), ...ownWords(p, { given, options: items(p.options), words: ANSWER, send, clear: () => send(null) }),
  ], null, given === null ? 'waits' : '');
}

const pointRow = (now) => (p) => entryRow('bullet', entryText(p.text, p.key), noteSwitch(p, WV.t('notes.when', { text: inShort(p.text) }), now,
  [{ value: 'next', text: WV.t('notes.group.next') }, { value: 'later', text: WV.t('notes.group.later'), look: 'later' }], 'to',
  ifOther(now, (to) => switchNote({ do: 'point', mark: p.mark, to }, inShort(p.text)))));

// What does not work is work for the next wave. It stands in the file among the tries, and only there.
const failedRow = (p) => entryRow('bad', [
  ...entryText(p.text, p.key),
  p.says ? WV.el('div', { class: 'given' }, WV.t('notes.instead.given', { text: p.says })) : null,
  WV.el('div', { class: 'small' }, WV.link(WV.t('notes.failed_try'), () => openLarge({ view: 'doc', key: 'try' }), { 'data-k': 'open:' + p.key })),
]);
const failedTries = () => pointsOf('try').filter((p) => p.state === 'fails');

// Groups that the page has no switches for look as in the document; without its text, their points stand alone.
function otherGroups(text) {
  const groups = N.data.open.groups.filter((g) => g.kind === 'other'), names = new Set(groups.map((g) => g.name));
  if (text !== null) return groupsOfPoints(chapters(WV.blocks(text))[1].filter((c) => names.has(c.title)), 'doc.open');
  return groups.flatMap((g) => [counted(g.name, g.points.length), ...entries(g.points, 'other.' + g.name, (p) => entryRow('bullet', entryText(p.text, 'other.' + p.text)))]);
}

NOTES.open = {
  file: () => N.data.open.file,
  // A file with groups of its own names alone is read as before.
  has: () => !!N.data.open && N.data.open.groups.some((g) => g.kind !== 'other'),
  waits: () => pointsOf('waiting').filter((p) => !p.answer).length,
  draw(text) {
    const asks = pointsOf('waiting'), next = pointsOf('next'), later = pointsOf('later'), failed = failedTries();
    return [
      counted(WV.t('notes.waiting'), asks.length), ...entries(asks, 'waiting', askRow),
      counted(WV.t('notes.next'), next.length + failed.length), ...failed.map(failedRow), ...(next.length || !failed.length ? entries(next, 'next', pointRow('next')) : []),
      counted(WV.t('notes.later'), later.length), ...entries(later, 'later', pointRow('later')),
      ...otherGroups(text),
    ];
  },
};

// ---- to try by hand ----
function tryRow(p) {
  const send = (state, says) => sendWords(p, { do: 'try', mark: p.mark, state, says }, says);
  const tried = p.state !== 'new';
  return entryRow({ works: 'good', fails: 'bad' }[p.state] || 'none', [
    ...entryText(p.text, p.key), p.how ? WV.el('div', { class: 'small' }, WV.inline(p.how)) : null,
    tried && p.date ? small(WV.t('notes.tried', { date: p.date })) : null,
    ...(p.state === 'fails' ? ownWords(p, { given: wordsOf(p), words: INSTEAD, send: (text) => send('fails', text) }) : []),
  // The state that is on goes back to a new one.
  ], noteSwitch(p, WV.t('notes.result', { text: inShort(p.text) }), p.state, ['works', 'fails'].map((value) => ({ value, text: WV.t('notes.state.' + value), look: value })),
    'state', (state) => send(state === p.state ? 'new' : state, null)));
}

NOTES.try = {
  file: () => NOTES.open.file(),
  has: () => !!N.data.open,
  waits: () => pointsOf('try').filter((p) => p.state === 'new').length,
  draw() {
    const all = pointsOf('try'), done = all.length - this.waits();
    if (!all.length) return [WV.el('div', { class: 'card' }, WV.t('notes.nothing_to_try'))];
    return [WV.el('div', { class: 'card' + (done === all.length ? ' good' : '') }, WV.t('notes.tried_of', { done, all: all.length })), ...entries(all, 'try', tryRow)];
  },
};
