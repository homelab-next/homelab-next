// Glowing balls running along the traces, one per real event, sized by its data amount.
'use strict';

WV.Balls = class {
  constructor() {
    this.list = [];
    this.max = 500;
    this.sprites = new Map();
  }

  spawn(b, delay) {
    if (!b.pts || b.pts.length < 2) return;
    if (this.list.length >= this.max) this.list.shift();
    const len = WV.length(b.pts);
    const r = 2.4 + Math.min(8, Math.log10((b.size || 0) + 10) * 1.6);
    this.list.push({
      pts: b.pts, color: b.bad ? WV.BAD : WV.kindColor(b.kind), r: b.bad ? r + 2 : r,
      born: performance.now() + (delay || 0), dur: WV.clamp(len / 750, 0.35, 1.8) * 1000, trail: [],
    });
  }

  // A pre-rendered glow per colour and size keeps 60 fps with hundreds of balls.
  sprite(color, r) {
    const key = color + Math.round(r * 2);
    let s = this.sprites.get(key);
    if (!s) {
      const R = Math.ceil(r * 4);
      s = document.createElement('canvas');
      s.width = s.height = R * 2;
      const g = s.getContext('2d');
      const grad = g.createRadialGradient(R, R, 0, R, R, R);
      grad.addColorStop(0, '#ffffff');
      grad.addColorStop(0.18, color);
      grad.addColorStop(0.4, WV.hexA(color, 0.35));
      grad.addColorStop(1, WV.hexA(color, 0));
      g.fillStyle = grad;
      g.fillRect(0, 0, R * 2, R * 2);
      this.sprites.set(key, s);
    }
    return s;
  }

  draw(ctx, now) {
    ctx.globalCompositeOperation = 'lighter';
    const keep = [];
    for (const b of this.list) {
      const f = (now - b.born) / b.dur;
      if (f < 0) { keep.push(b); continue; }
      if (f > 1.15) continue;
      const t = WV.ease(Math.min(f, 1));
      const [x, y] = WV.along(b.pts, t);
      b.trail.push([x, y]);
      if (b.trail.length > 9) b.trail.shift();
      for (let i = 0; i < b.trail.length - 1; i++) {
        const [tx, ty] = b.trail[i];
        const s = this.sprite(b.color, b.r * (0.35 + 0.06 * i));
        ctx.globalAlpha = 0.12 + 0.05 * i;
        ctx.drawImage(s, tx - s.width / 2, ty - s.height / 2);
      }
      ctx.globalAlpha = f > 1 ? (1.15 - f) / 0.15 : 1;
      const s = this.sprite(b.color, b.r);
      ctx.drawImage(s, x - s.width / 2, y - s.height / 2);
      if (f > 0.97 && f < 1.15) {
        const s2 = this.sprite(b.color, b.r * 1.8);
        ctx.globalAlpha = 0.5 * (1.15 - f) / 0.18;
        ctx.drawImage(s2, x - s2.width / 2, y - s2.height / 2);
      }
      ctx.globalAlpha = 1;
      keep.push(b);
    }
    this.list = keep;
    ctx.globalCompositeOperation = 'source-over';
  }

  clear() {
    this.list = [];
  }
};

// Rings that spread from a part: a red one when something failed, a yellow one when a lane joins.
WV.drawFlashes = function (ctx, board, now) {
  board.flashes = board.flashes.filter((f) => now - f.t < 1200);
  for (const f of board.flashes) {
    const k = (now - f.t) / 1200;
    ctx.strokeStyle = WV.hexA(f.color, 1 - k);
    ctx.lineWidth = 3 * (1 - k) + 1;
    ctx.beginPath();
    ctx.arc(f.x, f.y, f.r * (0.3 + k), 0, Math.PI * 2);
    ctx.stroke();
  }
};
