// The settings: what the server says holds, what the owner changed on the page and has not saved, and the saving. What
// was typed stays until the page is loaded again, also when the view is closed or somebody else changed a file meanwhile.
'use strict';

const nothingChanged = () => ({ machine: {}, project: {}, protect: [], unprotect: [] });

// `data`: the server's latest answer. `draft`: the owner's changes. `news`: the state of the last attempt to save, or
// what changed meanwhile: { look, lines }. `edit`: the entry of a list that is being typed: { list, old, name, text },
// `old` the entry as it was, null for a new one. `read`: each list as it stood in the file when it could be read last.
const S = { tab: 'machine', data: null, status: null, draft: nothingChanged(), news: null, edit: null, read: {}, folder: '', saving: false, turn: 0, rev: 0 };

// Every change of what the page shows goes through here: it is drawn anew only when `rev` says so.
function updateSettings(values) {
  Object.assign(S, values);
  S.rev++;
  drawLarge();
}

const listsOfSteps = ['precheck', 'gate_a', 'gate_b'];
// What the project uses: each entry has a note where a step has its command.
const listsOfThings = ['devices', 'programs'];
const FIELDS = { machine: ['memory_gb', 'slots', 'reserve_gb'], project: ['size', 'scout_model', 'jobs', 'min_free_gb', ...listsOfSteps, ...listsOfThings] };
const isList = (key) => listsOfThings.includes(key) || listsOfSteps.includes(key);
const alike = (a, b) => JSON.stringify(a) === JSON.stringify(b);

// What holds today. The machine's file may leave a value out, or say 0 for "you choose": then the default holds. A
// reserve of 0 is a reserve of nothing.
function holds(data, part, key) {
  if (part === 'project') return data.project.values[key];
  const { values, defaults } = data.machine;
  return values[key] == null || (values[key] === 0 && key !== 'reserve_gb') ? defaults[key] : values[key];
}
// What would hold after saving.
const chosen = (part, key) => (key in S.draft[part] ? S.draft[part][key] : holds(S.data, part, key));

function change(part, key, value) {
  if (locked(part, key)) return;
  if (alike(value, holds(S.data, part, key))) delete S.draft[part][key]; else S.draft[part][key] = value;
  updateSettings({ news: null });
}

// Nothing can be changed now: the files cannot be written, or a save is under way whose answer replaces the draft.
const frozen = () => !S.data.writable || S.saving;

// A value that the page must not write: the server says so, for all of the page or for one value. A list is written as a
// whole, so it is locked with any of its entries.
function locked(part, key) {
  if (frozen()) return true;
  return part === 'project' && isKeptBack(S.data, key);
}
// Whether the server keeps a value of the project to itself. What it says of a list then is not what the file holds.
const isKeptBack = (data, key) => data.project.locked.some((l) => l === key || (l.startsWith(key) && !/\w/.test(l[key.length])));

const known = () => S.data.machine.projects;
const isProtected = (p) => (p.protected ? !S.draft.unprotect.includes(p.path) : S.draft.protect.includes(p.path));
const lastPart = (path) => path.replace(/\/+$/, '').split('/').pop() || path;
const nameOfPath = (path) => (known().find((p) => p.path === path) || { name: lastPart(path) }).name;

function protect(path, on) {
  if (frozen()) return;
  const was = known().some((p) => p.path === path && p.protected);
  S.draft.protect = S.draft.protect.filter((x) => x !== path);
  S.draft.unprotect = S.draft.unprotect.filter((x) => x !== path);
  if (on && !was) S.draft.protect.push(path);
  if (!on && was) S.draft.unprotect.push(path);
  updateSettings({ news: null });
}

// ---- a value in words ----
function inWords(key, v) {
  if (key === 'memory_gb' || key === 'reserve_gb' || key === 'min_free_gb') return WV.t('number.gb', { x: v });
  if (key === 'size') return WV.word('size', v);
  if (key === 'scout_model') return v ? WV.caps(v[0]) + v.slice(1) : WV.t('set.model.session');
  if (key === 'jobs') return v ? String(v) : WV.t('set.jobs.auto');
  return String(v);
}
// An entry beside `other`, what it was or becomes. Of the fields that the page has no place for, those that differ are named
// as the file calls them: else a change of such a one would look like none.
const SHOWN = ['name', 'note', 'run'];
function entryWords(e, other) {
  if (!e) return '–';
  const more = Object.keys({ ...e, ...other }).filter((k) => other && !SHOWN.includes(k) && !alike(e[k], other[k])).map((k) => `${k}: ${asText(e[k]) || '–'}`);
  return [e.name, e.run === undefined ? e.note : e.run].filter(Boolean).join(': ') + (more.length ? ` (${more.join(', ')})` : '');
}

const entryNamed = (list, name) => list.find((e) => e.name === name);

// The entries of a list that differ, as [old, new]. An entry is found again by its name, which each list has once.
function changedEntries(old, now) {
  const names = [...new Set([...old, ...now].map((e) => e.name))];
  const out = names.map((name) => [entryNamed(old, name), entryNamed(now, name)]).filter(([a, b]) => !alike(a, b));
  return out.length || alike(old, now) ? out : [[{ name: old.map((e) => e.name).join(', ') }, { name: now.map((e) => e.name).join(', ') }]];
}

// The differences between two states, each { label, from, to }. `from` and `to` are functions that give a state's value for
// (part, key).
function differences(from, to) {
  const out = [];
  for (const [part, keys] of Object.entries(FIELDS)) {
    for (const key of keys) {
      const a = from(part, key), b = to(part, key), label = WV.t('set.' + key);
      if (alike(a, b)) continue;
      if (isList(key)) for (const [x, y] of changedEntries(a || [], b || [])) out.push({ label, from: entryWords(x, y), to: entryWords(y, x) });
      else out.push({ label, from: inWords(key, a), to: inWords(key, b) });
    }
  }
  return out;
}

const guarded = (on) => WV.t(on ? 'set.with' : 'set.without');

// Everything that saving would change.
function changesToSave() {
  return [
    ...differences((part, key) => holds(S.data, part, key), chosen),
    ...S.draft.protect.map((p) => ({ label: nameOfPath(p), from: guarded(false), to: guarded(true) })),
    ...S.draft.unprotect.map((p) => ({ label: nameOfPath(p), from: guarded(true), to: guarded(false) })),
  ];
}

const changeLine = (c) => WV.t('set.change', c);

// ---- the server ----

// Takes a new state of the files; the caller draws it. Changes of the owner that hold by now are none any more; the others
// stay, in a list each for itself. Gives what changed since the last state, for the case that the owner was not the one who
// changed it. A list that cannot be read now, because something in it is hidden, has not changed: the draft waits for the
// next state that shows it.
function takeState(data) {
  const old = S.data, before = S.read, lists = [...listsOfSteps, ...listsOfThings];
  const shown = lists.filter((key) => holds(data, 'project', key) && !isKeptBack(data, key));
  S.read = { ...before, ...Object.fromEntries(shown.map((key) => [key, holds(data, 'project', key)])) };
  const inFile = (state, read) => (part, key) => (part === 'project' && isList(key) ? read[key] : holds(state, part, key));
  const meanwhile = !old ? [] : [
    ...differences(inFile(old, before), inFile(data, S.read)),
    ...data.machine.projects.flatMap((p) => {
      const before = old.machine.projects.find((x) => x.path === p.path);
      return !!(before && before.protected) === p.protected ? [] : [{ label: p.name, from: guarded(!p.protected), to: guarded(p.protected) }];
    }),
  ].map(changeLine);
  S.data = data;
  S.status = 200;
  for (const key of shown) {
    if (key in S.draft.project) S.draft.project[key] = onTop(before[key] || [], S.draft.project[key], S.read[key]);
  }
  if (S.edit && shown.includes(S.edit.list)) editOnTop();
  for (const [part, keys] of Object.entries(FIELDS)) {
    for (const key of keys) {
      const waits = isList(key) && !shown.includes(key);
      if (!waits && key in S.draft[part] && alike(S.draft[part][key], holds(data, part, key))) delete S.draft[part][key];
    }
  }
  const now = (path) => known().some((p) => p.path === path && p.protected);
  S.draft.protect = S.draft.protect.filter((p) => !now(p));
  S.draft.unprotect = S.draft.unprotect.filter(now);
  return meanwhile;
}

// Reads the settings anew. Only the latest question counts. While a save is under way nothing is asked: its answer brings
// the new state, and must not be taken for an old one.
async function loadSettings() {
  if (S.saving) return;
  const mine = ++S.turn;
  const { status, data } = await ask('/api/settings');
  if (mine !== S.turn) return;
  if (status === 200) {
    const meanwhile = takeState(data);
    if (meanwhile.length && changesToSave().length) S.news = { look: 'warn', lines: [WV.t('set.meanwhile'), ...meanwhile, WV.t('set.kept')] };
  } else {
    S.status = status;
    // What was read before stays to be seen, with a word that it may be old.
    if (S.data) S.news = { look: 'warn', lines: [notReached(status)] };
  }
  updateSettings();
}

// Why nothing can be saved: a reason the page has words for, or that it cannot be. `own`: the phrases of another view, by
// the last part of the reason.
function whyNot(reason, own = {}) {
  const part = String(reason).split('.').pop(), key = own[part] || 'set.why.' + part;
  return WV.t(key) === key ? WV.t('set.why.other') : WV.t(key);
}

// What went wrong: `key` names the value, if it is about one; `text` is a reason why nothing can be saved, or the server's
// own words.
const errorLine = (e) => {
  if (/^settings\.\w+$/.test(e.text)) return whyNot(e.text);
  if (!e.key) return String(e.text);
  const [field] = String(e.key).match(/^\w*/);
  const named = [...FIELDS.machine, ...FIELDS.project].includes(field);
  return (named ? WV.t('set.' + field) : nameOfPath(String(e.key))) + ': ' + String(e.text);
};

// What stands above the server's errors, by its status: the values cannot be, nothing can be changed here, writing failed.
const REFUSED = { 403: 'set.refused', 422: 'set.refused', 500: 'set.failed' };

async function saveSettings() {
  if (frozen() || !changesToSave().length) return;
  // An answer to a question from before this save would bring the old state back.
  S.turn++;
  updateSettings({ saving: true, news: null });
  const { status, data } = await ask('/api/settings', posting({ seen: S.data.seen, ...S.draft }));
  S.saving = false;
  if (status === 200) {
    // What was saved is what the server says, not what was asked for.
    const guard = S.draft.protect.some((folder) => data.done.includes(folder));
    S.draft = nothingChanged();
    // The open entry has its name in the file by now, which another one may have had before.
    if (S.edit && S.edit.old) madeFrom(S.edit.old, S.edit.old.name);
    takeState(data);
    S.news = { look: 'good', lines: [WV.t('set.saved'), ...(data.uncommitted ? [WV.t('set.saved.project')] : []), ...(guard ? [WV.t('set.saved.protect')] : []), ...(data.said || []).map(String)] };
  } else if (status === 409) {
    S.news = { look: 'warn', lines: [WV.t('set.meanwhile'), WV.t('set.kept')] };
    await loadSettings();
  } else if (REFUSED[status] && data && Array.isArray(data.errors)) {
    S.news = { look: 'warn', lines: [WV.t(REFUSED[status]), ...data.errors.map(errorLine)] };
  } else S.news = { look: 'warn', lines: [WV.t('set.not_saved'), notReached(status)] };
  updateSettings();
}

function resetSettings() {
  if (S.saving) return;
  updateSettings({ draft: nothingChanged(), news: null, edit: null, folder: '' });
}
