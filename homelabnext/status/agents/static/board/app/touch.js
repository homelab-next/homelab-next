// On a touch screen one finger moves the board and two zoom it. A short touch is a click, which input.js has.
'use strict';
{
  const fingers = new Map();
  let was = null;
  const spot = () => {
    const all = [...fingers.values()], x = all.reduce((n, f) => n + f.x, 0) / all.length, y = all.reduce((n, f) => n + f.y, 0) / all.length;
    return { n: all.length, x, y, wide: all.length > 1 ? Math.hypot(all[0].x - all[1].x, all[0].y - all[1].y) : 0 };
  };
  const at = (e) => { const r = cv.getBoundingClientRect(); return { x: e.clientX - r.left, y: e.clientY - r.top }; };
  cv.addEventListener('pointerdown', (e) => { if (e.pointerType !== 'touch') return; fingers.set(e.pointerId, at(e)); was = spot(); });
  cv.addEventListener('pointermove', (e) => {
    if (!fingers.has(e.pointerId)) return;
    fingers.set(e.pointerId, at(e));
    const now = spot(), v = WV.view;
    if (now.n === 1 && Math.hypot(now.x - was.x, now.y - was.y) < 6) return;
    const scale = WV.clamp(v.scale * (now.wide && was.wide ? now.wide / was.wide : 1), 0.08, 12);
    zoomTo({ scale, ox: was.x / v.scale + v.ox - now.x / scale, oy: was.y / v.scale + v.oy - now.y / scale }, true);
    was = now;
  });
  const up = (e) => { if (fingers.delete(e.pointerId)) was = fingers.size ? spot() : null; };
  cv.addEventListener('pointerup', up);
  cv.addEventListener('pointercancel', up);
}
