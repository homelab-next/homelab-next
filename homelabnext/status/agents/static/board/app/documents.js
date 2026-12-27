// The project's knowledge: each document in the form it is written in, and beside it who changed and who read it in this
// wave. What has another form than its file asks for is shown as plain Markdown, and the rest beside it as it should be.
'use strict';

// The documents in their order: a bank of the board, or a file that has none.
const DOCS = ['agents', 'spec', 'decisions', 'contracts', 'wave', 'open', 'try', 'reds', 'rules', 'upkeep'];

// The bank `waves` is a folder; what it opens is this wave's plan.
WV.docOf = (bank) => (bank === 'waves' ? 'wave' : bank);
const bankOf = (doc) => ({ wave: 'waves', try: 'open' }[doc] || doc);
const docTitle = (doc) => WV.t(doc === 'try' ? 'docs.try' : 'bank.' + bankOf(doc));
function docFile(doc, run) {
  if (switchesOf(doc)) return NOTES[doc].file();
  // The server shows factory/SPEC.md as soon as there is one, with or without a point; else the project's own.
  if (doc === 'spec') return N.data && N.data.spec ? N.data.spec.file : 'SPEC.md';
  const [, file] = WV.BANKS.find(([k]) => k === bankOf(doc));
  return doc === 'wave' ? file + ((run && run.wave) || '…') + '.json' : file;
}

// The page with switches of a document, or nothing: many have none, and the notes may hold nothing for it.
const switchesOf = (doc) => (N.data && NOTES[doc] && NOTES[doc].has() ? NOTES[doc] : null);

// What stands above the first `## ` and the parts below them: { title, blocks }.
function chapters(blocks) {
  const out = [{ title: '', blocks: [] }];
  for (const b of blocks) {
    if (b.type === 'heading' && b.level === 2) out.push({ title: b.text, blocks: [] });
    else if (b.type !== 'heading' || b.level !== 1) out[out.length - 1].blocks.push(b);
  }
  return [out[0], out.slice(1)];
}

// How many chapters are drawn at first; their blocks are as many together as those of a text without chapters.
const CHAPTERS_AT_ONCE = 300;

// The first chapters as elements: `make(chapter, elements of its blocks)` gives a list of them.
function someChapters(list, key, make) {
  const [first, rest] = WV.first(list, key, CHAPTERS_AT_ONCE), room = { blocks: WV.BLOCKS_AT_ONCE, rows: WV.ROWS_OF_ALL };
  const out = first.flatMap((c, i) => {
    const n = Math.min(room.blocks, c.blocks.length);
    room.blocks -= n;
    return make(c, WV.someBlocks(c.blocks, `${key}.${i}`, n, room));
  });
  return [...out, rest];
}

const introOf = (intro, key) => WV.el('div', { class: 'intro' }, WV.someBlocks(intro.blocks, key + '.intro'));

const DATED = /^(.*\S) *\((\d{4}-\d{2}-\d{2})\)$/;

// Decisions as cards, the newest first, and below them as plain text what has no date. `fresh(title)`: whether this wave
// wrote it.
function decisions(blocks, key, fresh) {
  const [intro, list] = chapters(blocks);
  const all = list.map((c, i) => ({ ...c, i, m: c.title.length < 500 ? DATED.exec(c.title) : null }));
  const cards = all.filter((c) => c.m), others = all.filter((c) => !c.m);
  if (!cards.length) return null;
  // Of one day, the later entry stands further down in the file.
  cards.sort((a, b) => (a.m[2] === b.m[2] ? b.i - a.i : a.m[2] < b.m[2] ? 1 : -1));
  const day = (d) => new Date(d + 'T12:00:00').toLocaleDateString(WV.LOCALES[WV.lang], { day: '2-digit', month: '2-digit', year: 'numeric' });
  return [
    ...someChapters([...cards, ...others], key, (c, body) => (c.m
      ? WV.el('section', { class: 'decision' + (fresh(c.title) ? ' new' : '') },
        WV.el('h4', {}, WV.inline(c.m[1]), WV.el('small', {}, day(c.m[2])), fresh(c.title) ? WV.tag('t-ok', WV.t('docs.new')) : null),
        body)
      : [WV.el('h3', {}, WV.inline(c.title)), ...body])),
    introOf(intro, key),
  ];
}

// Groups of points, each with their number. Other text in a group stands between them.
const groupsOfPoints = (list, key) => someChapters(list, key, (c, body) => [
  WV.el('h3', {}, WV.inline(c.title), WV.el('small', {}, String(c.blocks.filter((b) => b.type === 'item').length))),
  ...(c.blocks.length ? body : [WV.dim(WV.t('docs.no_points'))])]);

function points(blocks, key) {
  const [intro, list] = chapters(blocks);
  return list.length ? [...groupsOfPoints(list, key), introOf(intro, key)] : null;
}

// The cells of a lane in a wave's plan. A lane that the owner took out stays in the file, and begins never.
function laneCells(l) {
  if (!l) return ['', '', ''];
  const spec = items(l.spec).map(asText).join(', ');
  return [asText(l.id), [asText(l.title), spec ? small(WV.t('notes.lane.spec', { ids: spec })) : null],
    l.off === true ? WV.t('notes.lane.out') : l.after ? WV.t('rack.after', { id: asText(l.after) }) : WV.t('docs.at_once')];
}

// A wave's plan: its goal and its lanes, and the tasks of those that are in it.
function plan(text, key) {
  let w;
  try {
    w = JSON.parse(text);
  } catch (e) {
    return [WV.el('div', { class: 'card warn' }, WV.t('docs.broken_plan')), WV.el('pre', {}, text)];
  }
  if (!w || typeof w.goal !== 'string' || !Array.isArray(w.lanes)) return [WV.el('pre', {}, text)];
  const row = (tag, r) => WV.el('tr', {}, ...r.map((x) => WV.el(tag, {}, x)));
  const [lanes, rest] = WV.first(w.lanes, key, CHAPTERS_AT_ONCE);
  return [
    title('docs.goal'), WV.el('p', {}, w.goal),
    title('panel.lanes'),
    WV.el('div', { class: 'wide' }, WV.el('table', {},
      WV.el('thead', {}, row('th', ['docs.lane', 'docs.task', 'docs.begins'].map((k) => WV.t(k)))),
      WV.el('tbody', {}, lanes.map((l) => row('td', laneCells(l)))))),
    rest,
    ...lanes.filter((l) => l && l.text && l.off !== true).map((l) => WV.el('details', {}, WV.el('summary', {}, WV.t('rack.lane', { id: asText(l.id) })), WV.el('div', { class: 'long' }, asText(l.text)))),
  ];
}

// The document as elements. `added`: the lines this wave added to it.
WV.document = function (doc, text, added) {
  const key = 'doc.' + doc;
  if (doc === 'wave') return plan(text, key);
  const open = (b) => points(b, key), own = { decisions: (b) => decisions(b, key, (name) => added.has('## ' + name)), open, try: open }[doc];
  return (own && own(WV.blocks(text))) || WV.markdown(text, key);
};

const addedLines = (changes) => new Set(changes.flatMap((c) => (c.patch ? WV.readDiff(c.patch) : [])).filter((r) => r.look === 'add').map((r) => r.text.trim()));

function docRow(doc, o, run, changed) {
  const n = switchesOf(doc) ? NOTES[doc].waits() : 0, says = WV.t('notes.waits', { n });
  return WV.el('div', { class: 'f' + (doc === o.key ? ' on' : '') },
    WV.el('button', { class: 'n', 'data-k': doc, 'aria-current': doc === o.key ? 'page' : null, onclick: () => openLarge({ view: 'doc', key: doc }) },
      WV.el('b', {}, docTitle(doc)),
      // One piece at the end of the row, so that the two never part.
      changed || n ? WV.el('span', { class: 'marks' }, changed ? WV.tag('t-ok', WV.t('docs.changed')) : null,
        n ? WV.el('span', { class: 'waiting', role: 'img', title: says, 'aria-label': says }, String(n)) : null) : null),
    WV.el('div', { class: 'at' }, docFile(doc, run)));
}

VIEWS.doc = {
  params: ['key'],
  opened: openNotes,
  build: () => [WV.el('div', { class: 'lst' }), WV.el('div', { class: 'main md' }), WV.el('div', { class: 'side' })],
  draw(o, columns, info) {
    // Without a wave on the board, the documents are read through the newest one there was: they are the project's own. The
    // switches need none.
    const run = (A.board && A.board.run) || A.runs[0] || null, name = WV.t('docs.title'), [, main] = columns;
    const doc = DOCS.includes(o.key) ? o.key : DOCS[0];
    if (!run && !DOCS.some(switchesOf)) {
      onlyCard([...columns, info], main, 'no wave', WV.el('div', { class: 'card' }, WV.t('large.no_wave')));
      return name;
    }
    this.fill(doc, run, columns, info);
    return name;
  },
  fill(doc, run, [list, main, side], info) {
    const switches = switchesOf(doc), waits = !!NOTES[doc] && N.status === null;
    // Without a run nothing but the notes can be asked for. A click changes the files, so all of it is asked for again then.
    const get = (place, url, args) => (run ? want(place, ofRun(url, run.id, args), stampOfAll() + '|' + N.version) : NOT_ASKED);
    // The plan of a wave that has not started is not the one of the wave on the board, which the document would be.
    const planned = doc === 'wave' && (waits || !!switches);
    const text = planned ? NOT_ASKED : get('view:doc', '/api/document', { key: doc === 'try' ? 'open' : doc });
    const files = get('view:files', '/api/changes');
    const paths = files.status === 200 ? files.data.files.map((f) => f.path) : [];
    const known = text.status === 200, notes = NOTES[doc] ? N.rev : 0;
    WV.fill(info, [text.rev, doc], () => (known && text.data.changed ? [WV.el('span', {}, WV.t('docs.last_changed', { t: WV.day(text.data.changed) }))] : []));
    WV.fill(list, [files.rev, doc, run && run.wave, N.rev], () => DOCS.map((d) => docRow(d, { key: doc }, run, paths.includes(docFile(d, run)))));
    const file = known ? text.data.file : switches ? switches.file() : null;
    const some = file && paths.includes(file) ? get('view:patches', '/api/changes', { file }) : null;
    const changes = some && some.status === 200 ? some.data.changes : [];
    WV.fill(main, [text.rev, doc, some && some.rev, notes, !!run], () => {
      const heading = WV.el('h2', {}, docTitle(doc));
      if (waits) return [heading, WV.dim(WV.t('panel.loading'))];
      const cards = NOTES[doc] ? noteCards(doc, switches) : [];
      if (switches) return [heading, ...cards, ...switches.draw(known && !text.data.missing ? text.data.text : null)];
      if (!run) return [heading, ...cards, WV.el('div', { class: 'card' }, WV.t('large.no_wave'))];
      const body = !known ? [noAnswer('view:doc', text)]
        : text.data.missing ? [WV.el('div', { class: 'card' }, WV.t('docs.missing', { file: text.data.file }))]
          : WV.document(doc, text.data.text, addedLines(changes));
      // Most documents begin with a heading of their own.
      const [first, ...rest] = body[0] && body[0].tagName === 'H2' ? body : [heading, ...body];
      return [first, ...cards, ...rest, known && text.data.cut ? WV.el('div', { class: 'card warn' }, WV.t('docs.cut')) : null];
    });
    toTop(main, switches ? [doc, N.filter] : [doc]);
    const readers = [...((A.board && A.board.banks[bankOf(doc)]) || { readers: [] }).readers];
    // The board counts who reads what lies in its banks. A project from before has its specification at another place.
    const counted = doc !== 'spec' || file === 'factory/SPEC.md';
    WV.fill(side, [files.rev, some && some.rev, doc, counted, readers, notes, !!run], () => [
      ...(switches ? ownChanges() : []),
      ...(run ? [title('docs.who_changed'),
        ...(files.status !== 200 ? [noAnswer('view:files', files)]
          : !some ? [WV.dim(WV.t('docs.nobody'))]
            : some.status !== 200 ? [noAnswer('view:patches', some)] : changeCards(some.data, false)),
        ...(!counted ? [] : [title('docs.who_read'), readers.length
          ? WV.el('div', { class: 'people' }, ...readers.map((id) => WV.person(WV.who(A.board, id)))) : WV.dim(WV.t('docs.nobody'))])] : []),
    ]);
    toTop(side, doc);
  },
};
