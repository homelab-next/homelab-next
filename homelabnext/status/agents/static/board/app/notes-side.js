// What stands around the switches: what the page has to say above them, and beside them what the owner changed since the
// desk's last commit, each with a way back.
'use strict';

// The lines the notes could not be read from, on the page of their file; those of no page's file stand on all.
const NOTES_FILES = { spec: ['factory/SPEC.md'], open: ['factory/OPEN.md'], try: ['factory/OPEN.md'], rules: ['factory/BUILD-RULES.md', 'factory/OPEN.md'], wave: ['factory/waves/'] };
function wrongLines(doc) {
  const of = (line, d) => NOTES_FILES[d].some((file) => line.startsWith(file));
  return items(N.data && N.data.wrong).map(String).filter((line) => of(line, doc) || !Object.keys(NOTES_FILES).some((d) => of(line, d)));
}

// A text that was typed for an entry which is gone.
const lostCard = (l) => WV.el('div', { class: 'card warn' }, WV.t('notes.lost', { text: l.what }), WV.el('div', { class: 'typed' }, l.text),
  WV.button('notes.lost.drop', () => updateNotes({ lost: N.lost.filter((x) => x !== l) }), { 'data-k': 'lost:' + l.what, 'data-then': 'changes' }));

const aboutSwitches = (doc) => WV.el('p', { class: 'about' }, WV.t('notes.about.' + doc));

// What stands above a page: `switches`, its entry in NOTES, or nothing where it has none.
function noteCards(doc, switches) {
  const wrong = wrongLines(doc), lost = N.status !== 200, { news } = N;
  if (news) news.seen = true;
  return [
    // Where it holds for one part of the page only, the page says it there.
    switches && !(switches.aboutInside && switches.aboutInside()) ? aboutSwitches(doc) : null,
    news ? newsCard(news, 'said') : null,
    ...N.lost.filter((l) => l.doc === doc).map(lostCard),
    lost ? WV.el('div', { class: 'card warn' }, WV.el('p', {}, WV.t(N.data ? 'notes.old' : 'notes.not_read') + ' ' + notReached(N.status)), WV.button('ask.again', loadNotes, { 'data-k': 'read-again' })) : null,
    switches && !N.data.writable ? WV.el('div', { class: 'card warn' }, notesWhy(N.data.why_not)) : null,
    // The demo is a replay whose files are its own.
    switches && A.mode === 'replay' && !A.info.demo ? WV.el('div', { class: 'card' }, WV.t('notes.today')) : null,
    wrong.length ? WV.el('div', { class: 'card warn' }, WV.el('b', {}, WV.t('notes.wrong')), wrong.map((l) => WV.el('div', { class: 'path' }, l))) : null,
  ].filter(Boolean);
}

// ---- the owner's changes ----
const TWO = { fixed: ['notes.fixed', 'notes.open'], in: ['notes.lane.in', 'notes.lane.out'], holds: ['notes.rule.holds', 'notes.rule.proposed'] };
const IN_WORDS = { group: 'notes.group.', state: 'notes.state.', size: 'size.' };
const OWN = { answer: 'notes.answer.given', says: 'notes.instead.given' };

// A value of a change in words; '' where there is none.
function noteWord(field, v) {
  if (v == null) return '';
  if (TWO[field]) return WV.t(TWO[field][v ? 0 : 1]);
  return IN_WORDS[field] ? WV.t(IN_WORDS[field] + v) : inShort(typeof v === 'object' ? v.text : v);
}

function changedLines({ from, to }) {
  const fields = [...new Set([...Object.keys(from || {}), ...Object.keys(to || {})])];
  return fields.map((field) => {
    const [a, b] = [from, to].map((side) => noteWord(field, (side || {})[field]));
    // A change of the state can carry the words that it has none of.
    if (!a && !b) return null;
    return OWN[field] ? WV.t(OWN[field], { text: a ? `${a} → ${b || WV.t('notes.nothing')}` : b }) : `${a || '–'} → ${b || '–'}`;
  }).filter(Boolean);
}

function changeRow(c) {
  // What is hidden here would be written back as it is shown.
  const u = c.undo, hidden = !!u && [u.answer, u.text, u.says].some(isHidden), what = inShort(c.text || WV.t('panel.size')), busy = !!u && !!onItsWay(u.mark, partOfWave(u));
  return WV.el('div', { class: 'item own-change' },
    changedLines(c).map((l) => WV.el('b', {}, l)), WV.el('div', {}, WV.inline(what)), WV.el('div', { class: 'at' }, c.file),
    hidden ? WV.dim(WV.t('notes.undo.hidden')) : null,
    u && !hidden && canSwitch() ? WV.link(WV.t(busy ? 'set.saving' : 'notes.undo'), () => switchNote(u, what),
      { 'data-k': `undo:${c.kind}:${c.text}`, 'data-then': 'changes', 'aria-disabled': busy ? 'true' : null, 'aria-label': WV.t('notes.undo.of', { text: what }) }) : null);
}

function ownChanges() {
  const all = items(N.data.changes);
  return [
    WV.el('h3', { tabindex: -1, 'data-k': 'changes' }, WV.t('notes.changes')), WV.dim(WV.t('notes.changes.about')),
    ...(all.length ? WV.some(all, 'switches.changes', ENTRIES_AT_ONCE, changeRow) : [WV.dim(WV.t('notes.changes.none'))]),
  ];
}
