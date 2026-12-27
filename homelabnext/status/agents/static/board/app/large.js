// The large view: one place over the board for documents, changes, tests, long reports and the settings. The board runs
// on behind it. `A.open` says what is open; the address says it too, so that a link leads there.
'use strict';

// Each view: `params`, the names of what its address holds; `build()`, its columns; `draw(o, columns, info)`, which fills
// them and gives the title.
const VIEWS = {};
const large = { view: '', columns: [], before: null };

// What a part of the board opens in the large view, if anything.
const viewOf = (p) => (p.type === 'bank' ? { view: 'doc', key: WV.docOf(p.key) } : { 'm:files': { view: 'changes' }, 'm:tests': { view: 'tests' } }[p.id]);

function openLarge(o) {
  if (!A.open) large.before = document.activeElement;
  if (!A.open || A.open.view !== o.view) forget('view:');
  const first = !A.open, inside = () => $('large-body').contains(document.activeElement), was = inside();
  A.open = o;
  A.wanted = null;
  $('tip').style.display = 'none';
  if (VIEWS[o.view].opened) VIEWS[o.view].opened();
  writeAddress();
  drawLarge();
  // What was pressed may be gone with the page it stood on: the keyboard stays in the view.
  if (first || (was && !inside())) $('large-sheet').focus({ preventScroll: true });
}

function closeLarge() {
  if (!A.open) return;
  closePicture();
  A.open = null;
  forget('view:');
  writeAddress();
  drawLarge();
  // Back to where the keyboard was.
  if (large.before && large.before.focus) large.before.focus({ preventScroll: true });
  large.before = null;
}

function drawLarge() {
  const o = A.open;
  $('large').classList.toggle('hidden', !o);
  $('mode-settings').classList.toggle('on', !!o && o.view === 'settings');
  if (!o) {
    large.view = '';
    $('large-body').replaceChildren();
    return;
  }
  const view = VIEWS[o.view];
  if (large.view !== o.view) {
    large.view = o.view;
    large.columns = view.build();
    $('large-body').className = 'cols ' + o.view;
    $('large-body').replaceChildren(...large.columns);
    $('large-info').wbKey = '';
    $('large-info').replaceChildren();
  }
  $('large-title').textContent = view.draw(o, large.columns, $('large-info'));
}

// After an answer or a click: whatever may show it.
function redraw() {
  showPanel();
  drawLarge();
}

function goToAgent(id) {
  closeLarge();
  setFocus({ type: 'agent', id });
}

// Fills the title's line. A view that knows only the wave's end says so in a replay that is not there yet; a live one
// can ask again.
function fillInfo(info, key, make) {
  const live = A.mode === 'live', early = !live && A.board.t < A.board.run.end;
  WV.fill(info, [live, early, key], () => [
    ...make(),
    live ? WV.button('ask.anew', () => { forget('view:'); drawLarge(); }, { 'data-k': 'anew' }) : null,
    early ? WV.el('span', {}, WV.t('large.at_end')) : null,
  ]);
}

// Leaves a view's parts empty but for one, which gets the card: there is no wave, or no answer.
function onlyCard(parts, at, key, card) {
  for (const p of parts) WV.fill(p, ['only', key], () => (p === at ? [card] : []));
}

// The answer a view stands on, or nothing: then the card says why.
function answerFor(parts, at, place, url) {
  const run = A.board && A.board.run;
  if (!run) {
    onlyCard(parts, at, 'no wave', WV.el('div', { class: 'card' }, WV.t('large.no_wave')));
    return null;
  }
  const a = want(place, ofRun(url, run.id), stampOfAll());
  const no = noAnswer(place, a);
  if (no) onlyCard(parts, at, a.rev, no);
  return no ? null : a;
}

// ---- the address ----
// `#replay=wf_…&at=120&open=changes&file=src/lib.rs`: the wave, the moment, and what is open.
function writeAddress() {
  const p = new URLSearchParams();
  if (A.mode === 'replay' && A.replay.data) {
    p.set('replay', A.replay.data.run.id);
    if (A.replay.at != null) p.set('at', A.replay.at);
  }
  const o = A.open || A.wanted;
  if (o) {
    p.set('open', o.view);
    for (const name of VIEWS[o.view].params) if (o[name]) p.set(name, o[name]);
  }
}

// What the address wants open, or nothing.
function openIn(p) {
  const view = p.get('open');
  if (!Object.hasOwn(VIEWS, view || '')) return null;
  return { view, ...Object.fromEntries(VIEWS[view].params.map((name) => [name, p.get(name) || ''])) };
}

// Opens what the address wants, as soon as there is a wave to show it of.
function openWanted() {
  if (A.wanted) openLarge(A.wanted);
}
