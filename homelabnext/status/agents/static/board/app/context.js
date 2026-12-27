// How full an agent's context is: what the model saw and wrote in its latest answer, and when it was summed up.
'use strict';

// From here on the context counts as nearly full.
WV.NEARLY = 0.85;

// The context at board time: { tokens, times }, or nothing before the first answer.
WV.contextOf = function (a, board, live) {
  const ended = live || (a.end && board.t >= a.end) || a.earlier;
  const past = (a.context_at || []).filter(([t]) => t <= board.t);
  const tokens = ended ? a.context : past.length ? past[past.length - 1][1] : null;
  if (tokens == null) return null;
  return { tokens, times: (a.compacted || []).filter((t) => ended || t <= board.t).length };
};

const thousands = (n) => Math.round(n / 1000) * 1000;

WV.contextText = function (c, full) {
  const tokens = thousands(c.tokens);
  const size = full ? WV.t('context.of', { tokens, full: thousands(full) }) : WV.t('context.tokens', { tokens });
  return c.times ? size + ', ' + WV.t('context.times', { n: c.times }) : size;
};

// The thin bar at the lower edge of an agent's slot.
WV.drawContext = function (ctx, p, ag, board, live) {
  const full = board.run && board.run.context_full;
  if (!full || p.h < 16) return;
  const c = WV.contextOf(ag, board, live);
  if (!c) return;
  const part = Math.min(1, c.tokens / full), w = p.w - 10, h = 2.5;
  ctx.fillStyle = '#143026';
  ctx.fillRect(p.x + 5, p.y + p.h - 4, w, h);
  ctx.fillStyle = part >= WV.NEARLY ? '#ffb347' : '#3f8f74';
  ctx.fillRect(p.x + 5, p.y + p.h - 4, w * part, h);
};

const CURVE = { w: 344, h: 170, left: 50, right: 8, top: 22, bottom: 20 };

// The curve of the context over time with its summings up. A canvas says nothing to a screen reader, so `text` does.
function curve(points, cuts, full, text) {
  const { w, h } = CURVE;
  // Twice the size it is shown in, for sharp screens. The points are an attribute, too: the panel compares elements.
  const c = WV.el('canvas', { class: 'curve', width: w * 2, height: h * 2, role: 'img', 'aria-label': text, 'data-points': points.join(' ') });
  WV.within(null, 1, () => drawCurve(c.getContext('2d'), points, cuts, full));
  return c;
}

function drawCurve(g, points, cuts, full) {
  const { w, h, left, right, top, bottom } = CURVE;
  g.scale(2, 2);
  const t0 = points[0][0], span = Math.max(1, points[points.length - 1][0] - t0);
  const max = Math.max(full || 0, ...points.map((p) => p[1])) * 1.08;
  const x = (t) => left + ((t - t0) / span) * (w - left - right);
  const y = (n) => h - bottom - (n / max) * (h - top - bottom);
  const line = (color, pts, dash) => {
    g.strokeStyle = color;
    g.setLineDash(dash || []);
    g.beginPath();
    pts.forEach(([px, py], i) => (i ? g.lineTo(px, py) : g.moveTo(px, py)));
    g.stroke();
  };
  g.lineWidth = 1;
  line('#2a5544', [[left, y(0)], [w - right, y(0)]]);
  const half = Math.round(max / 2 / 50000) * 50000 || Math.round(max / 2);
  WV.text(g, '0', left - 4, y(0), 10, '#7d9c8f', { align: 'right' });
  WV.text(g, WV.big(half), left - 4, y(half), 9, '#7d9c8f', { align: 'right', max: left - 4 });
  if (full) {
    line('#ffb347', [[left, y(full)], [w - right, y(full)]], [4, 4]);
    WV.text(g, WV.t('context.limit', { full: thousands(full) }), w - right, y(full) - 8, 10, '#ffd89a', { align: 'right', max: w - left - right });
  }
  const path = points.map(([t, n]) => [x(t), y(n)]);
  g.fillStyle = 'rgba(77,255,176,0.11)';
  g.beginPath();
  [[left, y(0)], ...path, [path[path.length - 1][0], y(0)]].forEach(([px, py], i) => (i ? g.lineTo(px, py) : g.moveTo(px, py)));
  g.fill();
  g.lineWidth = 2;
  line('#4dffb0', path);
  const mark = (px, py, r, color) => { g.fillStyle = color; g.beginPath(); g.arc(px, py, r, 0, Math.PI * 2); g.fill(); };
  for (const t of cuts) {
    // The first point after it: that low is what the summing up left.
    const next = points.find((p) => p[0] >= t);
    if (next) mark(x(next[0]), y(next[1]), 4, '#c9a2ff');
  }
  mark(...path[path.length - 1], 4, '#ffffff');
  WV.text(g, WV.t('context.start'), left, h - 8, 10, '#7d9c8f');
  WV.text(g, WV.t('context.after', { time: WV.span(span) }), w - right, h - 8, 10, '#7d9c8f', { align: 'right' });
}

// The panel's page about it.
WV.contextPage = function (a, board, live) {
  const c = WV.contextOf(a, board, live), full = board.run && board.run.context_full;
  if (!c) return [WV.el('div', { class: 'card' }, WV.t('context.none'))];
  const until = live ? Infinity : board.t;
  const points = (a.context_at || []).filter(([t]) => t <= until);
  const cuts = (a.compacted || []).filter((t) => t <= until);
  const number = (big, key) => WV.el('div', {}, WV.el('b', {}, big), WV.t(key));
  const part = full ? c.tokens / full : 0;
  return [
    WV.el('div', { class: 'nums' },
      number(thousands(c.tokens).toLocaleString(WV.LOCALES[WV.lang]), 'context.in'),
      full ? number(WV.t('number.percent', { x: Math.round(part * 100) }), 'context.filled') : null,
      number(c.times + '×', 'context.summed')),
    WV.dim(WV.contextText(c, full)),
    ...(points.length > 1 ? [title('context.curve'), curve(points, cuts, full, WV.contextText(c, full))] : []),
    part >= WV.NEARLY && ['running', 'idle'].includes(board.agentState(a, live)) ? WV.el('div', { class: 'card warn' }, WV.t('context.nearly')) : null,
    cuts.length ? WV.el('p', { class: 'why' }, WV.el('span', { style: 'color:#c9a2ff' }, '● '), WV.t('context.why')) : null,
  ];
};
