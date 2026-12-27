// The settings of this project, as they stand in its wave-factory.toml.
'use strict';

// The stepper of the disk space ends here: more is a slip of the finger. The program allows it.
const MOST_FREE_GB = 1000;

const secondOf = (list) => (listsOfThings.includes(list) ? 'note' : 'run');

// ---- a list that somebody else changed too ----

// Which entry of the file one of the draft was made of, by its name there; null for a new one. An entry without a word here
// is one of the file.
const MADE_OF = new WeakMap();
const madeOf = (e) => (MADE_OF.has(e) ? MADE_OF.get(e) : e.name);
const madeFrom = (entry, name) => { MADE_OF.set(entry, name); return entry; };

// The owner's list `mine`, made of `old`, on top of `now`, which the file holds by now: only what the owner changed is put
// into it, field by field. A list is saved as a whole, and would else bring back what somebody else has changed since.
function onTop(old, mine, now) {
  const kept = new Map(), own = [];
  for (const e of mine) if (madeOf(e) !== null && entryNamed(old, madeOf(e))) kept.set(madeOf(e), e); else own.push(e);
  const out = now.flatMap((theirs) => {
    const was = entryNamed(old, theirs.name), e = kept.get(theirs.name);
    if (!was) return [theirs];
    if (!e) return [];
    const changed = Object.keys({ ...was, ...e }).filter((k) => !alike(e[k], was[k])).map((k) => [k, e[k]]);
    return [changed.length ? madeFrom({ ...theirs, ...Object.fromEntries(changed) }, theirs.name) : theirs];
  });
  // What the owner changed stays also when it was taken out of the file: it is a new entry then.
  for (const [name, e] of kept) if (!entryNamed(now, name) && !alike(e, entryNamed(old, name))) own.push(madeFrom({ ...e }, null));
  for (const e of own) {
    // Both may have entered the same thing: then what the owner left empty is no change of the other's words.
    const at = entryNamed(old, e.name) ? -1 : out.findIndex((x) => x.name === e.name);
    if (at < 0) out.push(e);
    else out[at] = madeFrom({ ...out[at], ...Object.fromEntries(Object.entries(e).filter(([, v]) => v !== '')) }, e.name);
  }
  return out;
}

// The entry that is being typed belongs to the list as it is now; what was not typed yet follows the file.
function editOnTop() {
  const { list, old, name, text } = S.edit, field = secondOf(list), entries = chosen('project', list) || [];
  const now = old && ((madeOf(old) !== null && entries.find((e) => madeOf(e) === madeOf(old))) || entryNamed(entries, old.name));
  if (!now) return;
  const typed = (value, k) => (value === (old[k] || '') ? now[k] || '' : value);
  Object.assign(S.edit, { old: now, name: typed(name, 'name'), text: typed(text, field) });
}

// ---- the open entry ----

// Whether something was typed into the open entry that is not in the draft yet.
function isTyped() {
  if (!S.edit) return false;
  const { list, old, name, text } = S.edit, e = old || {};
  return name !== (e.name || '') || text !== (e[secondOf(list)] || '');
}

// Opens an entry. What was typed into another one is taken over first; where it cannot be, that one stays open.
function editEntry(list, old) {
  if (locked('project', list) || (isTyped() && !takeEntry(false))) return;
  const e = old || {};
  updateSettings({ edit: { list, old, name: e.name || '', text: e[secondOf(list)] || '' } });
}

// Takes what was typed into the draft, and says whether it did: without a name, or a step without a command, there is
// nothing to take. What else stands in an entry, as the command of a program, stays in it.
function takeEntry(remove) {
  if (locked('project', S.edit.list)) return false;
  const { list, old, name, text } = S.edit, entries = (chosen('project', list) || []).slice();
  // Somebody may have changed the list meanwhile: then the entry stands elsewhere, or it is a new one.
  const at = entries.findIndex((e) => alike(e, old));
  const entry = madeFrom({ ...old, name: name.trim(), [secondOf(list)]: text.trim() }, old ? madeOf(old) : null);
  if (!remove && (!entry.name || (listsOfSteps.includes(list) && !entry.run))) return false;
  if (at < 0) entries.push(...(remove ? [] : [entry])); else entries.splice(at, 1, ...(remove ? [] : [entry]));
  S.edit = null;
  change('project', list, entries);
  return true;
}

function editor() {
  const { list, old } = S.edit, off = locked('project', list);
  const field = (tag, name, word) => {
    const e = WV.el(tag, { 'aria-label': WV.t(word), placeholder: WV.t(word), 'data-k': 'edit.' + name, disabled: off,
      // The foot says that there is something typed.
      oninput: (x) => { S.edit[name] = x.target.value; drawLarge(); } });
    e.value = S.edit[name];
    return e;
  };
  return WV.el('div', { class: 'edit' },
    field('input', 'name', 'set.entry.name'), field('textarea', 'text', secondOf(list) === 'note' ? 'set.entry.note' : 'set.entry.run'),
    WV.el('div', {},
      WV.button('set.entry.take', () => takeEntry(false), { class: 'on', disabled: off }),
      WV.button('set.entry.cancel', () => updateSettings({ edit: null }), { disabled: S.saving }),
      !old ? null : WV.button('set.remove', () => takeEntry(true), { disabled: off })));
}

// A list of the config: its entries, each to be changed, and a button for another one.
function listRows(list) {
  const entries = chosen('project', list) || [], off = locked('project', list), word = WV.t('set.' + list);
  const editing = S.edit && S.edit.list === list, at = editing ? entries.findIndex((e) => alike(e, S.edit.old)) : -1;
  const row = (e, i) => (at === i ? editor() : WV.el('div', { class: 'entry' },
    WV.el('span', {}, word), WV.el('div', {}, WV.el('b', {}, e.name), WV.el('code', {}, e[secondOf(list)] || '')),
    WV.button('set.edit', () => editEntry(list, e), { disabled: off, 'data-k': `${list}.${i}` })));
  const none_ = entries.length ? '' : WV.t(off && S.data.writable ? 'set.hidden' : 'set.no_entry');
  return [
    ...entries.map(row),
    editing && at < 0 ? editor() : WV.el('div', { class: 'entry' }, WV.el('span', {}, entries.length ? '' : word), WV.dim(none_),
      WV.button('set.add', () => editEntry(list, null), { disabled: off, 'data-k': list + '.add' })),
  ];
}

function projectPage() {
  const { locked: keys, auto_jobs: auto } = S.data.project;
  // A server from before does not know every list.
  const lists = [...listsOfSteps, ...listsOfThings].filter((list) => holds(S.data, 'project', list) !== undefined);
  const lock = WV.el('canvas', { class: 'padlock', width: 44, height: 48 });
  const g = lock.getContext('2d');
  g.scale(2, 2);
  WV.padlock(g, 11, 13, 'kept');
  return [
    WV.el('div', { class: 'sec' },
      WV.el('h3', {}, WV.t('set.waves')),
      settingRow('size', 'set.size.about', pick('size', ['small', 'lean', 'full'])),
      settingRow('scout_model', 'set.scout_model.about', pick('scout_model', ['', 'sonnet', 'haiku'])),
      settingRow('jobs', auto ? 'set.jobs.about' : 'set.jobs.about_plain', pick('jobs', [0, 2, 4, 8]), { n: auto }),
      settingRow('min_free_gb', 'set.min_free_gb.about', stepper('project', 'min_free_gb', 5, 0, MOST_FREE_GB))),
    WV.el('div', { class: 'sec' },
      WV.el('h3', {}, WV.t('set.checks')), WV.el('p', {}, WV.t('set.checks.about')), ...lists.flatMap(listRows)),
    keys.length ? WV.el('div', { class: 'card' }, WV.t('set.locked', { keys: keys.join(', ') })) : null,
    WV.el('div', { class: 'yes' }, lock, WV.el('div', {}, WV.el('b', {}, WV.t('set.yes')), ' ' + WV.t('set.yes.about'))),
  ];
}
