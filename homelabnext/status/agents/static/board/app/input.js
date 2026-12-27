// Mouse and keys: click to go in, wheel to zoom, drag to move, Escape to go back.
'use strict';

function partAt(x, y) {
  let best = null;
  for (const p of A.board ? A.board.L.parts.values() : []) {
    if (x < p.x || x > p.x + p.w || y < p.y || y > p.y + p.h) continue;
    if (!best || p.type === 'slot' || (best.type !== 'slot' && p.w * p.h < best.w * best.h)) best = p;
  }
  return best;
}

const inCanvas = (e) => {
  const r = cv.getBoundingClientRect();
  return [e.clientX - r.left, e.clientY - r.top];
};

function click(e) {
  const p = partAt(...toBoard(...inCanvas(e)));
  if (!p) return setFocus({ type: 'board' });
  if (p.type === 'slot') {
    const a = A.focus.type === 'board' ? null : WV.slotAgent(A.board, p);
    return setFocus(a ? { type: 'agent', id: a.id } : { type: 'rack', id: p.rack });
  }
  setFocus({ type: p.type === 'rack' ? 'rack' : 'part', id: p.id });
  const view = viewOf(p);
  if (view) openLarge(view);
}

function tooltip(e) {
  const tip = $('tip');
  const [x, y] = inCanvas(e);
  const p = e.target === cv && partAt(...toBoard(x, y));
  tip.style.display = p ? 'block' : 'none';
  if (!p) return;
  const lines = [];
  let name = WV.label(p);
  const a = p.type === 'slot' && WV.slotAgent(A.board, p);
  if (a) {
    const st = A.board.agentState(a, A.mode === 'live');
    name = WV.agentName(a) + ' · ' + WV.engineName(a);
    lines.push(WV.t('state.' + st) + (st === 'none' ? '' : ' · ' + WV.agentLine(a, st)[0]));
    const last = a.log[a.log.length - 1];
    if (last && last.detail) lines.push(last.detail);
  } else if (p.type === 'slot') name = WV.slotTitle(p);
  else if (p.type === 'rack') { name = WV.rackName(p); lines.push(p.title); } else lines.push(WV.sub(p));
  tip.replaceChildren(WV.el('b', {}, name), ...lines.filter(Boolean).map((l) => WV.el('span', { class: 's' }, l)));
  tip.style.left = Math.max(0, Math.min(x + 14, cv.clientWidth - 370)) + 'px';
  tip.style.top = Math.min(y + 14, cv.clientHeight - tip.offsetHeight - 4) + 'px';
}

let drag = null;

function dragTo(e) {
  const dx = e.clientX - drag.x, dy = e.clientY - drag.y;
  if (Math.abs(dx) + Math.abs(dy) > 4) { drag.moved = true; cv.classList.add('drag'); }
  if (!drag.moved) return;
  zoomTo({ scale: WV.view.scale, ox: drag.ox - dx / WV.view.scale, oy: drag.oy - dy / WV.view.scale }, true);
}

cv.addEventListener('mousedown', (e) => {
  if (e.button === 0) drag = { x: e.clientX, y: e.clientY, ox: WV.view.ox, oy: WV.view.oy, moved: false };
});
window.addEventListener('mouseup', (e) => {
  if (drag && !drag.moved) click(e);
  drag = null;
  cv.classList.remove('drag');
});
window.addEventListener('mousemove', (e) => (drag ? dragTo(e) : tooltip(e)));
cv.addEventListener('wheel', (e) => {
  e.preventDefault();
  const [x, y] = inCanvas(e), [bx, by] = toBoard(x, y);
  const scale = WV.clamp((WV.view.to || WV.view).scale * Math.exp(-e.deltaY * 0.0015), 0.2, 12);
  zoomTo({ scale, ox: bx - x / scale, oy: by - y / scale });
}, { passive: false });
window.addEventListener('keydown', (e) => {
  // The large view keeps the keys to itself, and closes before anything goes back a step.
  // A picture in full size closes before the view it lies on.
  if (pictureIsOpen()) { if (e.key === 'Escape') closePicture(); } else if (A.open) { if (e.key === 'Escape') closeLarge(); } else if (e.key === 'Escape') stepBack();
  else if (e.key === ' ' && A.mode === 'replay' && !['BUTTON', 'SELECT'].includes(e.target.tagName)) {
    e.preventDefault();
    setPlaying(!A.replay.playing);
  }
});
