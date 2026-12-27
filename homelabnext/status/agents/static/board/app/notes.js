// The state of the switches: what the project's notes say, as the server reads them, and the owner's clicks on their way
// there. A click is saved at once, one after the other: each answer is the whole state, so two on their way at the same
// time would overwrite each other. The page shows what the server confirmed and nothing else.
'use strict';

// How often the notes are read anew while a document is open, in ms: the desk writes in them, too.
const NOTES_EVERY = 4000;
// How long the server may take to answer, in ms. Without a limit one lost answer would hold up every later click.
const NOTES_WAIT = 30000;

// `data`: the server's latest state, `json` the same as it came. `version` counts the states after the first one: what
// else is shown of these files is asked for again by it. `queue`: the changes on their way, the first one is being sent:
// { change, what, typed }, `what` the entry in words, `typed` the field its text comes from. `turn`: a reading from before
// a change is worth nothing. `typed`: what stands in the fields for text, by the key of the field: { text, own }, `own` when
// the owner wrote it and not the page put it back; it stays until it is saved or thrown away. `lost`: what was typed for
// entries that are gone: { doc, what, text }. `news`: what became of the last clicks: { look, lines, seen }. `kept`: points
// that stay in the list although the filter no longer lets them through, so that nothing vanishes under the finger.
const N = {
  data: null, json: '', status: null, version: 0, queue: [], asking: false, turn: 0, polled: null,
  typed: new Map(), lost: [], news: null, filter: 'all', kept: new Set(), rev: 0,
};

// Every change of what the page shows goes through here: it is drawn anew only when `rev` says so.
function updateNotes(values) {
  Object.assign(N, values);
  N.rev++;
  drawLarge();
}

// ---- what the state says ----
const pointsIn = (data, kind) => (data.open ? data.open.groups : []).filter((g) => g.kind === kind).flatMap((g) => g.points);
const pointsOf = (kind) => pointsIn(N.data, kind);
const rulesIn = (data) => (data.rules ? data.rules.rules : []);
// The rules that are proposed, and behind them those that hold.
const allRules = (data) => [...pointsIn(data, 'rules'), ...rulesIn(data)];
// The entries that have a field for the owner's words, by the document they stand in.
const withField = (data) => ({ spec: data.spec ? data.spec.points.filter((p) => p.question) : [], open: pointsIn(data, 'waiting'), try: pointsIn(data, 'try') });
// The owner's words to an entry, or null.
const wordsOf = (p) => (p.answer ? p.answer.text : p.says || null);

// What the server puts where it hides something (`HIDDEN` in crates/wave-factory/src/secrets.rs). A text with it must not be
// written back as it is shown.
const HIDDEN_MARK = '•••';
const isHidden = (text) => typeof text === 'string' && text.includes(HIDDEN_MARK);
const whole = (text) => (text && !isHidden(text) ? text : '');

// Gives each entry a `key` of its own that stays when it is switched; its mark does not. Of entries that say the same, the
// place among them counts.
function nameEntries(kind, list, words) {
  const seen = new Map();
  for (const p of list) {
    const text = words(p), n = (seen.get(text) || 0) + 1;
    seen.set(text, n);
    p.key = `${kind}:${n}:${text}`;
  }
}

// Takes over a new state. One of another form than the interface's throws here, before it is taken over.
function takeNotes(data) {
  const json = JSON.stringify(data), old = N.data;
  if (json !== N.json) {
    if (data.spec) nameEntries('spec', data.spec.points, (p) => p.id);
    nameEntries('point', [...pointsIn(data, 'next'), ...pointsIn(data, 'later')], (p) => p.text);
    nameEntries('ask', pointsIn(data, 'waiting'), (p) => p.text);
    nameEntries('try', pointsIn(data, 'try'), (p) => p.text);
    nameEntries('rule', allRules(data), (r) => r.core || r.text);
    if (old) {
      N.version++;
      keepTyped(withField(old), withField(data));
    }
    Object.assign(N, { data, json });
  }
  N.status = 200;
}

// The owner writes in a field.
const typeWords = (key, text) => N.typed.set(key, { text, own: true });
// What stands in a field, '' where nothing does.
const typedIn = (key) => (N.typed.has(key) ? N.typed.get(key).text : '');

// Keeps what was typed for entries that are no longer there. A question whose words were changed is a new entry in the place
// of the old one: the text moves to it, and the page says so. Any other text stands by itself until the owner throws it away.
// What the page put back is no text the owner is writing: it goes with its entry, also with one whose words were changed, for
// nobody can tell that from another entry in its place; and it goes when the entry has words again.
function keepTyped(old, now) {
  for (const [doc, list] of Object.entries(old)) {
    const [before, after] = [list, now[doc]].map((all) => new Set(all.map((p) => p.key)));
    const gone = list.filter((p) => !after.has(p.key)), fresh = now[doc].filter((p) => !before.has(p.key));
    // The points of the specification keep their number: another one is another point.
    const same = doc !== 'spec' && gone.length === 1 && fresh.length === 1 && list.indexOf(gone[0]) === now[doc].indexOf(fresh[0]);
    for (const p of now[doc]) if (wordsOf(p) !== null && N.typed.has(p.key) && !N.typed.get(p.key).own) N.typed.delete(p.key);
    for (const { key, text: what } of gone) {
      const { text, own } = N.typed.get(key) || { text: '', own: false };
      N.typed.delete(key);
      if (!own || !text.trim()) continue;
      if (same) {
        typeWords(fresh[0].key, text);
        // The keyboard finds the field by its name when it is drawn anew.
        const { dataset } = document.activeElement || {};
        if (dataset && dataset.k === fieldOf(key)) dataset.k = fieldOf(fresh[0].key);
        sayNotes('warn', [WV.t('notes.reworded', { text: inShort(what) })]);
      } else N.lost.push({ doc, what: inShort(what), text });
    }
  }
}
// The `data-k` of an entry's field.
const fieldOf = (key) => key + ':text';

// ---- reading ----
const askNotes = (options) => ask('/api/notes', { ...options, signal: AbortSignal.timeout(NOTES_WAIT) });

async function readNotes() {
  const { turn } = N;
  N.asking = true;
  const { status, data } = await askNotes();
  N.asking = false;
  if (turn !== N.turn) return;
  if (status !== 200) return void (N.status = status);
  try {
    takeNotes(data);
  } catch (e) {
    console.error(e);
    N.status = 0;
  }
}

// Reads the notes anew, unless an answer with the new state is on its way already.
async function loadNotes() {
  if (N.asking || N.queue.length) return;
  const state = () => N.status + N.json, was = state();
  await readNotes();
  if (state() !== was) updateNotes();
}

// Called with every picture of the board: a browser draws none while the page is hidden, and then nothing is read either.
function pollNotes(now) {
  if (!A.open || A.open.view !== 'doc') return;
  if (N.polled !== null && now - N.polled < NOTES_EVERY) return;
  // The view has just been opened, and that has read them.
  const first = N.polled === null;
  N.polled = now;
  if (!first) loadNotes();
}

// A document was opened. What went wrong before is said until it was seen.
function openNotes() {
  N.kept.clear();
  if (N.news && N.news.seen) N.news = null;
  N.polled = null;
  N.rev++;
  loadNotes();
}

// ---- changing ----
const canSwitch = () => !!N.data && N.data.writable;

// All lanes of a wave and its size share the mark of the wave's file.
const partOfWave = (c) => (c.do === 'lane' ? 'lane.' + c.id : c.do === 'size' ? 'size' : '');

// The change of an entry that is on its way, or nothing.
const onItsWay = (mark, part = '') => (N.queue.find((j) => j.change.mark === mark && partOfWave(j.change) === part) || { change: null }).change;

// Sends a change of the interface, when its turn comes. `typed`: { key, text } when it is a text from a field.
function switchNote(change, what, typed = null) {
  if (!canSwitch() || onItsWay(change.mark, partOfWave(change))) return;
  if (!N.queue.length) N.news = null;
  N.queue.push({ change, what, typed });
  updateNotes();
  if (N.queue.length === 1) sendNotes();
}

function sayNotes(look, lines) {
  if (!lines.length) return;
  const old = N.news || { look, lines: [] };
  N.news = { look: old.look === 'warn' ? 'warn' : look, lines: [...old.lines, ...lines], seen: false };
}

// What `mark` became by a change of the page's own, for the clicks that still wait: each change of a wave gives its file a
// new mark, and a server from before gives the rules behind one that moves a new number and with it a new mark. A mark that
// somebody else's change made old stays old, and the server refuses the click: the owner did not see what stands there now.
// So a rule is the same one only where all of its text is, and where no other one says the same.
function marksAfter(change, old, now) {
  const marks = new Map();
  if (change.do === 'rule') {
    const [before, after] = [old, now].map((data) => {
      const byText = new Map();
      for (const { text, mark } of allRules(data)) byText.set(text, byText.has(text) ? null : mark);
      return byText;
    });
    for (const [text, mark] of before) if (mark && after.get(text)) marks.set(mark, after.get(text));
  } else if (partOfWave(change) && old.wave && now.wave && old.wave.name === now.wave.name) marks.set(old.wave.mark, now.wave.mark);
  return marks;
}

// Words of the owner that a click took out of the file go back into their field: they may stand nowhere else. `mark`: that of
// the entry that was changed.
function keepWords(mark, old, now) {
  for (const [doc, list] of Object.entries(withField(old))) {
    const was = list.find((p) => p.mark === mark), is = was && withField(now)[doc].find((p) => p.key === was.key);
    const words = is && wordsOf(is) === null ? whole(wordsOf(was)) : '';
    if (words && !typedIn(was.key).trim()) N.typed.set(was.key, { text: words, own: false });
  }
}

const notesWhy = (reason) => whyNot(reason, { file: 'notes.why_file' });
const notesError = (e) => (/^\w+\.\w+$/.test(e.text) ? notesWhy(e.text) : String(e.text));

// What a refusal says; the notes are read anew where the page can no longer be sure of them.
async function refusedNote({ what }, status, data) {
  const errors = items(data && data.errors);
  if (status !== 409 && errors.length) return sayNotes('warn', [WV.t('notes.not_saved', { what }), ...errors.map(notesError)]);
  // The server's own reason stands behind it: where two entries say the same, another click would not help.
  sayNotes('warn', status === 409 ? [WV.t('notes.not_saved', { what }), WV.t('notes.stale'), ...errors.map(notesError)] : [WV.t('notes.unsure', { what }), notReached(status)]);
  await readNotes();
}

async function sendNote(job) {
  N.turn++;
  const { status, data } = await askNotes(posting({ change: job.change }));
  if (status !== 200) return refusedNote(job, status, data);
  const { said, ...now } = data, old = N.data;
  takeNotes(now);
  // What was typed on meanwhile stays.
  if (job.typed && ['', job.typed.text].includes(typedIn(job.typed.key).trim())) N.typed.delete(job.typed.key);
  keepWords(job.change.mark, old, N.data);
  const marks = marksAfter(job.change, old, N.data);
  for (const j of N.queue.slice(1)) j.change = { ...j.change, mark: marks.get(j.change.mark) || j.change.mark };
  sayNotes('good', items(said).map(String));
}

// Whatever becomes of a click, the next one has its turn.
async function sendNotes() {
  while (N.queue.length) {
    const [job] = N.queue;
    try {
      await sendNote(job);
    } catch (e) {
      console.error(e);
      sayNotes('warn', [WV.t('notes.unsure', { what: job.what }), WV.t('large.broken')]);
    }
    N.queue.shift();
    updateNotes();
  }
}
