// The pieces that the side panel and the large view are built of.
'use strict';

WV.button = (key, act, more) => WV.el('button', { onclick: act, ...more }, WV.t(key));
WV.link = (text, act, more) => WV.el('button', { class: 'link', onclick: act, ...more }, text);
WV.tag = (look, text) => WV.el('span', { class: 'tag ' + look }, text);
WV.dim = (text) => WV.el('div', { class: 'sub' }, text);
const title = (key) => WV.el('h3', {}, WV.t(key));
const head = (name, sub) => [WV.el('h2', {}, name), sub ? WV.dim(sub) : null];
const table = (rows) => WV.el('div', { class: 'kv' }, ...rows.flatMap(([k, v]) => [WV.el('span', {}, WV.t(k)), WV.el('span', {}, v)]));

// What became of something the owner did: { look, lines }.
const newsCard = ({ look, lines }, more = '') => WV.el('div', { class: `card ${look} ${more}`.trim(), role: 'status' }, lines.map((l) => WV.el('div', {}, l)));

// Reports and plans are outside input: whatever stands where a text belongs becomes one.
const asText = (v) => (typeof v === 'string' ? v : v == null ? '' : JSON.stringify(v, null, 1));

// A place in the code, `src/lib.rs:41`; a click shows what the wave changed there.
const placeLink = (file, by) => WV.link(asText(file), () => openLarge({ view: 'changes', file: asText(file), by: by || '' }));

// Fills a part of the large view, only when `key` or the language says that it changed: a list that is rebuilt while
// somebody scrolls or types in it would jump. The element that had the keyboard gets it back by its `data-k`, a field with
// its cursor; when it is gone, the one that its `data-then` names. What cannot be made says so, and is tried again only
// with another key: the same one would fail again, twice a second.
WV.fill = function (at, key, make) {
  const text = JSON.stringify([WV.lang, A.unfolded, key]);
  if (at.wbKey === text) return;
  let kids;
  try {
    kids = make().filter(Boolean);
  } catch (e) {
    console.error(e);
    kids = [WV.el('div', { class: 'card warn' }, WV.t('large.broken'))];
  }
  const active = document.activeElement;
  const had = active && at.contains(active) ? active : null;
  // Only a field for text has a cursor.
  const cursor = had && typeof had.selectionStart === 'number' ? [had.selectionStart, had.selectionEnd, had.scrollTop] : null;
  at.wbKey = text;
  at.replaceChildren();
  for (const k of kids) at.append(k);
  const named = (k) => (k ? [...at.querySelectorAll('[data-k]')].find((e) => e.dataset.k === k) : null);
  const again = had && (named(had.dataset.k) || named(had.dataset.then));
  if (!again) return;
  again.focus({ preventScroll: true });
  if (cursor && again.dataset.k === had.dataset.k) [again.selectionStart, again.selectionEnd, again.scrollTop] = cursor;
};

// One of a few values, as buttons side by side: `options` are { value, text, look, off }, `look` the class of the button
// while its value holds. `more`: { key: what each button's `data-k` begins with, off: nothing can be pressed, busy: a
// change is under way, wanted: the value it asks for }. While busy the buttons only do nothing: a browser takes the
// keyboard from a button that is switched off.
WV.pick = function (name, now, options, act, { key, off, busy, wanted }) {
  const button = ({ value, text, look = '', off: never }) => {
    const on = value === now, asked_ = busy && value === wanted;
    return WV.el('button', {
      'data-k': key + value, class: (on ? 'on ' + look : asked_ ? 'wanted' : '').trim(), 'aria-pressed': String(on),
      disabled: off || never, 'aria-disabled': busy ? 'true' : null, onclick: () => { if (!busy) act(value); },
    }, text);
  };
  return WV.el('div', { class: 'pick', role: 'group', 'aria-label': name, 'aria-busy': busy ? 'true' : null }, options.map(button));
};

// A part that shows something else than before begins at its top. In a narrow window the parts stand below each other and
// scroll together.
function toTop(at, shows) {
  const text = JSON.stringify(shows);
  if (at.wbShows !== undefined && at.wbShows !== text) at.scrollTop = $('large-body').scrollTop = 0;
  at.wbShows = text;
}

const FOLD_LINES = 4, FOLD_CHARS = 320, FOLD_STEP = 1000;

function unfold(key, n) {
  if (n) A.more.set(key, n); else A.more.delete(key);
  A.unfolded++;
  redraw();
}

// The first lines of a long text, or nothing when it is short enough to be shown whole.
function firstLines(text) {
  let short = text.split('\n', FOLD_LINES + 1).slice(0, FOLD_LINES).join('\n');
  if (short.length > FOLD_CHARS) {
    const space = short.lastIndexOf(' ', FOLD_CHARS);
    // Without a space to cut at, not between the two halves of a character.
    const half = /[\uD800-\uDBFF]/.test(short[FOLD_CHARS - 1]) ? 1 : 0;
    short = short.slice(0, space > FOLD_CHARS / 2 ? space : FOLD_CHARS - half);
  }
  return short.length < text.length ? short : null;
}

// A text as it came, folded to its first lines with "more". `whole`: there is room for all of it.
WV.long = function (text, key, whole) {
  const short = whole ? null : firstLines(text);
  if (short === null) return WV.el('div', { class: 'long' }, text);
  const open = A.more.has(key);
  return WV.el('div', { class: 'long' }, open ? text : short + ' … ',
    WV.link(WV.t(open ? 'more.less' : 'more.more'), () => unfold(key, open ? 0 : 1), { 'data-k': key }));
};

// The first `n` of many elements and a button for more of them. `items` are made into elements only when shown.
WV.some = function (items, key, n, make) {
  const [first, rest] = WV.first(items, key, n);
  return [...first.map(make), rest].filter(Boolean);
};

// As many of a list as are shown, `n` until somebody asked for more, and the button for the others or null.
WV.first = function (list, key, n) {
  const shown = A.more.get(key) || n;
  return [list.slice(0, shown), WV.rest(list.length, shown, key)];
};

// The button for what is not shown yet of `all` things, or nothing.
WV.rest = (all, shown, key) => (all <= shown ? null : WV.el('div', { class: 'rest' },
  WV.link(WV.t('more.rest', { n: all - shown }), () => unfold(key, shown + FOLD_STEP), { 'data-k': key })));

// An agent's name in its colour; a click goes to the agent. Others are named only.
WV.person = (who, more) => (who.id
  ? WV.link(who.name, () => goToAgent(who.id), { style: 'color:' + who.color, ...more })
  : WV.el('span', { style: 'color:' + who.color }, who.name));
