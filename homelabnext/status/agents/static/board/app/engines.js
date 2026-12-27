// Which engine runs an agent: Claude, a local model or Codex. A small mark at the right of the agent's name on the board,
// and its name wherever the page tells of the agent.
'use strict';

WV.ENGINES = { claude: '#f0a27d', local: '#9be3c4', codex: '#b9c2ff' };
const engineOf = (a) => (a && WV.ENGINES[a.engine] ? a.engine : '');
WV.engineName = (a) => (engineOf(a) ? WV.t('engine_' + a.engine) : '–');
WV.engineModel = (a) => (engineOf(a) ? WV.t('engine_' + a.engine + '.model') : a.model || '–');

// The mark's size in a slot; a narrow one has room for the first letters only.
function engineBox(p, ag, k, tall, close) {
  const size = 9 * k;
  // Where its word could not be read there is none, as with all text on the board.
  if (!engineOf(ag) || !tall || !WV.readable(size)) return null;
  const name = WV.engineName(ag), short = p.w < 190 && !close;
  const text = short && p.w < 125 ? name.slice(0, 2) : name;
  return { text, size, w: text.length * size * 0.62 + 8 * k, h: 13 * k };
}
WV.engineRoom = function (p, ag, k, tall, close) {
  const b = engineBox(p, ag, k, tall, close);
  return b ? b.w + 6 * k : 0;
};
WV.drawEngine = function (ctx, p, ag, y, k, bad, tall, close, st) {
  const b = engineBox(p, ag, k, tall, close);
  if (!b) return;
  const color = WV.ENGINES[ag.engine], x = p.x + p.w - 5 * k - (bad ? 22 : 0) - b.w;
  ctx.globalAlpha = st === 'none' ? 0.45 : 1;
  ctx.fillStyle = WV.hexA(color, 0.1);
  ctx.strokeStyle = WV.hexA(color, 0.75);
  ctx.lineWidth = 0.9 * k;
  WV.rrect(ctx, x, y - b.h / 2, b.w, b.h, 3.5 * k);
  ctx.fill();
  ctx.stroke();
  WV.text(ctx, b.text, x + b.w / 2, y + 0.4 * k, b.size, color, { align: 'center', bold: true, max: b.w });
  ctx.globalAlpha = 1;
};

const tagOf = (engine, text) => WV.el('span', { class: 'engine', style: `color:${WV.ENGINES[engine]}` }, text);
WV.engineTag = (a) => (engineOf(a) ? tagOf(a.engine, WV.engineName(a)) : '–');
WV.engineCounts = function (board) {
  const all = [...board.agents.values()];
  const n = (e) => all.filter((a) => a.engine === e).length;
  return Object.keys(WV.ENGINES).filter(n).map((e) => `${WV.t('engine_' + e)} ${n(e)}`).join(' · ') || '–';
};
WV.engineLegend = () => WV.el('div', { class: 'wide engines' }, WV.t('panel.engine') + ' ', ...Object.keys(WV.ENGINES).map((e) => tagOf(e, WV.t('engine_' + e))));

// The same letters as in the original's pictures, on every device; the board is drawn anew once they are there.
WV.FONT = '"Board Sans", "DejaVu Sans", sans-serif';
WV.MONO = '"Board Mono", "DejaVu Sans Mono", monospace';
if (document.fonts && document.fonts.load) {
  Promise.all(['12px "Board Sans"', '600 12px "Board Sans"', '12px "Board Mono"'].map((f) => document.fonts.load(f)))
    .then(() => { still.content = ''; still.sharpKey = ''; still.big = null; }).catch(() => {});
}
