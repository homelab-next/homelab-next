// Drawing primitives in the board's look: copper traces with rounded corners, chips with pins, LEDs, silkscreen.
'use strict';

WV.COPPER = '#2c6b52';
WV.COPPER_DIM = '#173a2d';
WV.SILK = '#9fd3bd';

WV.makePattern = function (ctx) {
  const c = document.createElement('canvas');
  c.width = c.height = 24;
  const g = c.getContext('2d');
  g.fillStyle = '#081510';
  g.fillRect(0, 0, 24, 24);
  g.fillStyle = '#0d2219';
  g.fillRect(11, 11, 2, 2);
  g.fillStyle = '#0a1b14';
  g.fillRect(0, 0, 24, 1);
  return ctx.createPattern(c, 'repeat');
};

WV.path = function (ctx, pts, r) {
  ctx.beginPath();
  ctx.moveTo(pts[0][0], pts[0][1]);
  for (let i = 1; i < pts.length - 1; i++) {
    const [x0, y0] = pts[i - 1], [x1, y1] = pts[i], [x2, y2] = pts[i + 1];
    const d = Math.min(r, Math.hypot(x1 - x0, y1 - y0) / 2, Math.hypot(x2 - x1, y2 - y1) / 2);
    ctx.arcTo(x1, y1, x2, y2, d);
  }
  const l = pts[pts.length - 1];
  ctx.lineTo(l[0], l[1]);
};

WV.trace = function (ctx, pts, color, width, alpha) {
  if (!pts || pts.length < 2) return;
  ctx.globalAlpha = alpha == null ? 1 : alpha;
  ctx.strokeStyle = color;
  ctx.lineWidth = width;
  ctx.lineCap = 'round';
  ctx.lineJoin = 'round';
  WV.path(ctx, pts, 9);
  ctx.stroke();
  ctx.globalAlpha = 1;
};

WV.via = function (ctx, x, y, r) {
  ctx.fillStyle = '#c9a84a';
  ctx.beginPath();
  ctx.arc(x, y, r, 0, Math.PI * 2);
  ctx.fill();
  ctx.fillStyle = '#061009';
  ctx.beginPath();
  ctx.arc(x, y, r * 0.45, 0, Math.PI * 2);
  ctx.fill();
};

WV.rrect = function (ctx, x, y, w, h, r) {
  ctx.beginPath();
  ctx.roundRect(x, y, w, h, Math.min(r, w / 2, h / 2));
};

// A chip body with pins on its long sides and a notch, as on a board.
WV.chip = function (ctx, x, y, w, h, opts) {
  const o = opts || {};
  const pins = o.pins !== false;
  if (pins) {
    ctx.fillStyle = '#8d8f86';
    const n = Math.max(2, Math.floor(w / 14));
    const step = w / n;
    for (let i = 0; i < n; i++) {
      const px = x + step * (i + 0.5) - 2.5;
      ctx.fillRect(px, y - 4, 5, 4);
      ctx.fillRect(px, y + h, 5, 4);
    }
  }
  const g = ctx.createLinearGradient(x, y, x, y + h);
  g.addColorStop(0, o.top || '#1c2522');
  g.addColorStop(1, o.bottom || '#101614');
  ctx.fillStyle = g;
  WV.rrect(ctx, x, y, w, h, o.r == null ? 4 : o.r);
  ctx.fill();
  ctx.strokeStyle = o.edge || '#2f4a40';
  ctx.lineWidth = o.edgeW || 1;
  ctx.stroke();
  if (o.notch !== false && h > 24) {
    ctx.fillStyle = '#0a0f0d';
    ctx.beginPath();
    ctx.arc(x + 9, y + 9, 3, 0, Math.PI * 2);
    ctx.fill();
  }
};

WV.glow = function (ctx, x, y, r, color, a) {
  const g = ctx.createRadialGradient(x, y, 0, x, y, r);
  g.addColorStop(0, WV.hexA(color, a));
  g.addColorStop(1, WV.hexA(color, 0));
  ctx.fillStyle = g;
  ctx.fillRect(x - r, y - r, 2 * r, 2 * r);
};

// A glow that adds its light to what is there.
WV.shine = function (ctx, x, y, r, color, a) {
  ctx.globalCompositeOperation = 'lighter';
  WV.glow(ctx, x, y, r, color, a);
  ctx.globalCompositeOperation = 'source-over';
};

WV.led = function (ctx, x, y, r, color, on) {
  if (on > 0) WV.shine(ctx, x, y, r * 4, color, 0.55 * on);
  ctx.fillStyle = on > 0 ? color : WV.hexA(color, 0.25);
  ctx.beginPath();
  ctx.arc(x, y, r, 0, Math.PI * 2);
  ctx.fill();
  if (on > 0) {
    ctx.fillStyle = 'rgba(255,255,255,0.8)';
    ctx.beginPath();
    ctx.arc(x - r * 0.3, y - r * 0.3, r * 0.35, 0, Math.PI * 2);
    ctx.fill();
  }
};

// Cut texts by font, width and text: zoomed in, every slot cuts its command lines on every frame, and measuring them
// anew each time would take longer than the frame has.
const fitCache = new Map();
function fit(ctx, t, max) {
  const key = ctx.font + '|' + Math.round(max * 8) + '|' + t;
  let hit = fitCache.get(key);
  if (hit !== undefined) return hit;
  if (ctx.measureText(t).width <= max) hit = t;
  else {
    let lo = 0, hi = t.length;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (ctx.measureText(t.slice(0, mid) + '…').width <= max) lo = mid;
      else hi = mid - 1;
    }
    hit = t.slice(0, Math.max(1, lo)) + '…';
  }
  if (fitCache.size > 6000) fitCache.clear();
  fitCache.set(key, hit);
  return hit;
}

WV.readable = (size) => size * WV.view.scale >= 4.2;

// Text that fits: ends in an ellipsis. Skipped when it would be unreadably small or lies outside the view.
WV.text = function (ctx, s, x, y, size, color, opts) {
  const o = opts || {};
  if (!WV.readable(size)) return;
  const vr = WV.viewRect;
  if (vr && (y + size < vr.y0 || y - size > vr.y1 || (o.max && (x - o.max > vr.x1 || x + o.max < vr.x0)))) return;
  ctx.font = `${o.bold ? '600 ' : ''}${size}px ${o.mono ? WV.MONO : WV.FONT}`;
  ctx.fillStyle = color;
  ctx.textAlign = o.align || 'left';
  ctx.textBaseline = o.base || 'middle';
  // Longer than any slot can show even at the closest zoom.
  let t = String(s).slice(0, 400);
  if (o.max) t = fit(ctx, t, o.max);
  ctx.fillText(t, x, y);
};

// Draws with another view than the board's: `rect` is what is visible of it (nothing: all), `scale` how large it is shown.
WV.within = function (rect, scale, draw) {
  const keep = [WV.viewRect, WV.view.scale];
  WV.viewRect = rect;
  WV.view.scale = scale;
  draw();
  [WV.viewRect, WV.view.scale] = keep;
};

// Whether a board rectangle touches the visible part of the board (with a margin for glows and labels).
WV.inView = function (x, y, w, h) {
  const vr = WV.viewRect;
  return !vr || (x - 40 < vr.x1 && x + w + 40 > vr.x0 && y - 40 < vr.y1 && y + h + 40 > vr.y0);
};

// A silkscreen frame around a board region.
WV.region = function (ctx, { x, y, w, h }) {
  ctx.strokeStyle = 'rgba(159,211,189,0.18)';
  ctx.setLineDash([6, 5]);
  ctx.lineWidth = 1.2;
  WV.rrect(ctx, x, y, w, h, 10);
  ctx.stroke();
  ctx.setLineDash([]);
};

// The region's title in a gap of its frame; drawn after the traces, which it interrupts.
WV.regionTitle = function (ctx, { x, y, word }) {
  if (!word) return;
  const title = WV.caps(WV.t(word));
  ctx.font = `600 13px ${WV.FONT}`;
  const tw = ctx.measureText(title).width;
  ctx.fillStyle = '#081510';
  ctx.fillRect(x + 14, y - 8, tw + 12, 16);
  WV.text(ctx, title, x + 20, y, 13, 'rgba(159,211,189,0.75)', { bold: true });
};

// Where along a route a fraction t lies.
WV.along = function (pts, t) {
  let total = 0;
  const seg = [];
  for (let i = 1; i < pts.length; i++) {
    const d = Math.hypot(pts[i][0] - pts[i - 1][0], pts[i][1] - pts[i - 1][1]);
    seg.push(d);
    total += d;
  }
  let want = total * WV.clamp(t, 0, 1);
  for (let i = 0; i < seg.length; i++) {
    if (want <= seg[i] || i === seg.length - 1) {
      const f = seg[i] ? want / seg[i] : 0;
      return [WV.lerp(pts[i][0], pts[i + 1][0], f), WV.lerp(pts[i][1], pts[i + 1][1], f)];
    }
    want -= seg[i];
  }
  return pts[pts.length - 1];
};

WV.length = function (pts) {
  let total = 0;
  for (let i = 1; i < pts.length; i++) total += Math.hypot(pts[i][0] - pts[i - 1][0], pts[i][1] - pts[i - 1][1]);
  return total;
};
