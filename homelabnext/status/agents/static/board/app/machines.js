// The machine hall: each machine drawn with its moving parts, driven by who uses it right now.
'use strict';

// The kind of work a machine is there for, which gives it its colour; every other machine is a program or a device.
const WORK_OF = { compiler: 'build', tests: 'test', precheck: 'precheck', web: 'web', files: 'read', git: 'git' };

WV.drawMachine = function (ctx, p, board, now, dt) {
  const m = board.counts(p), busy = board.busyAt(p);
  const flash = WV.fade(m.flash, now, 900), bad = WV.fade(m.badFlash, now, 1400);
  const color = WV.kindColor(WORK_OF[p.key] || (p.program ? 'app' : 'device'));
  // Drawn at its height at rest and scaled: many devices leave less room for each machine.
  ctx.save();
  ctx.translate(p.x, p.y);
  ctx.scale(p.k, p.k);
  const w = p.w / p.k, h = p.h / p.k;
  WV.within(null, WV.view.scale * p.k, () => {
    body(ctx, w, h, color, busy.length, bad);
    if (busy.length || flash) WV.shine(ctx, 70, h / 2, 120, color, 0.1 + 0.03 * Math.min(busy.length, 4) + 0.2 * flash);
    if (bad) WV.shine(ctx, w / 2, h / 2, w * 0.6, WV.BAD, 0.4 * bad);
    (WV.MACH[p.key] || (p.program ? WV.MACH.program : WV.MACH.device))(ctx, { w, h, id: p.key }, m, busy, now, dt, color, board);
    WV.text(ctx, WV.label(p), 150, 18, 15, '#fff', { bold: true, max: w - (p.fresh ? 230 : 160) });
    if (p.fresh) newMark(ctx, w, color);
    WV.text(ctx, WV.sub(p), 150, 35, 10, WV.SILK, { max: w - 160 });
    const who = busy.slice(-3).map((b) => WV.shortWho(board, b.who)).join(', ');
    const line = busy.length ? WV.t('machine.busy', { n: busy.length, who }) : WV.t('machine.idle');
    WV.text(ctx, line, 150, h - 13, 10.5, busy.length ? '#eafff5' : '#7d9a8e', { max: w - 160 });
  });
  ctx.restore();
};

function body(ctx, w, h, color, busy, bad) {
  const g = ctx.createLinearGradient(0, 0, 0, h);
  g.addColorStop(0, '#26302c'); g.addColorStop(1, '#151c19');
  ctx.fillStyle = g;
  WV.rrect(ctx, 0, 0, w, h, 8);
  ctx.fill();
  ctx.strokeStyle = bad ? WV.BAD : busy ? WV.hexA(color, 0.9) : '#33453e';
  ctx.lineWidth = bad ? 3 : busy ? 1.8 : 1.2;
  ctx.stroke();
  ctx.fillStyle = '#56645e';
  for (const x of [7, w - 7]) for (const y of [7, h - 7]) { ctx.beginPath(); ctx.arc(x, y, 2.2, 0, Math.PI * 2); ctx.fill(); }
}

function newMark(ctx, w, color) {
  ctx.strokeStyle = color; ctx.lineWidth = 1.2;
  WV.rrect(ctx, w - 66, 8, 54, 19, 9);
  ctx.stroke();
  WV.text(ctx, WV.t('program.new'), w - 39, 18, 11, color, { align: 'center', bold: true, max: 46 });
}

// A window with a prompt, at `x`.
function terminal(ctx, x, y, w, h) {
  ctx.fillStyle = '#0d1311'; ctx.strokeStyle = '#56645e'; ctx.lineWidth = 1.5;
  WV.rrect(ctx, x, y, w, h, 5); ctx.fill(); ctx.stroke();
  ctx.fillStyle = '#26302c'; ctx.fillRect(x + 1, y + 1, w - 2, 9);
  ctx.fillStyle = '#56645e';
  for (let i = 0; i < 3; i++) ctx.fillRect(x + 6 + i * 7, y + 4, 4, 3);
}

WV.shortWho = function (board, who) {
  if (who === 'desk') return WV.t('part.desk');
  const a = board.agents.get(who);
  if (!a) return who;
  return WV.t('role.' + a.role) + (a.role === 'integrate' ? '' : ' ' + a.lane);
};

function gear(ctx, x, y, r, teeth, angle, color) {
  ctx.save();
  ctx.translate(x, y);
  ctx.rotate(angle);
  ctx.fillStyle = color;
  ctx.beginPath();
  for (let i = 0; i < teeth * 2; i++) {
    const a = (i / (teeth * 2)) * Math.PI * 2;
    const rr = i % 2 ? r : r * 0.8;
    ctx.lineTo(Math.cos(a - 0.12) * rr, Math.sin(a - 0.12) * rr);
    ctx.lineTo(Math.cos(a + 0.12) * rr, Math.sin(a + 0.12) * rr);
  }
  ctx.closePath();
  ctx.fill();
  ctx.fillStyle = '#151c19';
  ctx.beginPath(); ctx.arc(0, 0, r * 0.35, 0, Math.PI * 2); ctx.fill();
  ctx.restore();
}

// Each drawing gets the machine's box at rest, its counts, who uses it, and its colour.
WV.MACH = {
  compiler(ctx, box, m, busy, now, dt, color) {
    m.angle += dt * (busy.length ? 0.8 + busy.length * 0.7 : 0.05);
    gear(ctx, 55, 62, 38, 12, m.angle, busy.length ? color : '#4a5550');
    gear(ctx, 105, 100, 22, 8, -m.angle * 1.7 + 0.2, busy.length ? '#ffc27a' : '#3e4743');
    // The meter: how many builds run at once.
    const cx = box.w - 50, cy = 104, r = 30;
    ctx.strokeStyle = '#3e4c46'; ctx.lineWidth = 6;
    ctx.beginPath(); ctx.arc(cx, cy, r, Math.PI, 2 * Math.PI); ctx.stroke();
    ctx.strokeStyle = color;
    const f = Math.min(busy.length, 8) / 8;
    ctx.beginPath(); ctx.arc(cx, cy, r, Math.PI, Math.PI + Math.PI * f); ctx.stroke();
    const a = Math.PI + Math.PI * f + Math.sin(now / 90) * 0.03 * busy.length;
    ctx.strokeStyle = '#fff'; ctx.lineWidth = 2;
    ctx.beginPath(); ctx.moveTo(cx, cy); ctx.lineTo(cx + Math.cos(a) * (r - 4), cy + Math.sin(a) * (r - 4)); ctx.stroke();
    WV.text(ctx, String(busy.length), cx, cy + 12, 12, '#fff', { align: 'center', bold: true });
    WV.text(ctx, WV.t('machine.built', { ok: m.ok, bad: m.bad }), 150, 60, 11, m.bad ? '#ffb0ba' : '#cfe8dc', { max: box.w - 160 });
  },
  tests(ctx, box, m, busy, now, dt, color) {
    for (let i = 0; i < 40; i++) {
      const on = busy.length && WV.hash('t' + i + Math.floor(now / 110)) % 4 === 0;
      ctx.fillStyle = on ? color : '#1f2d28';
      ctx.fillRect(16 + (i % 10) * 12, 28 + Math.floor(i / 10) * 17, 8, 8);
    }
    WV.text(ctx, WV.t('machine.green', { n: m.pass }), 150, 58, 12, '#3dffa8', { bold: true, max: 100 });
    WV.text(ctx, WV.t('machine.red', { n: m.fail }), 255, 58, 12, m.fail ? '#ff6b7c' : '#7d9a8e', { bold: true, max: box.w - 262 });
    WV.text(ctx, WV.t('machine.runs', { n: m.ok + m.bad }), 150, 76, 10.5, WV.SILK, { max: box.w - 160 });
  },
  precheck(ctx, box, m, busy, now, dt, color) {
    // A list that is ticked off line by line.
    for (let i = 0; i < 4; i++) {
      const y = 16 + i * 14, on = busy.length && Math.floor(now / 260) % 5 > i;
      ctx.strokeStyle = '#4b5a54'; ctx.lineWidth = 1.2;
      ctx.strokeRect(22, y, 9, 9);
      ctx.fillStyle = on ? color : '#26302c';
      ctx.fillRect(24, y + 2, 5, 5);
      ctx.fillRect(40, y + 3, 50 + (i % 2) * 22, 3);
    }
  },
  device(ctx, box, m, busy, now, dt, color, board) {
    const x = 18, y = 12, w = 90, h = box.h - 24;
    ctx.fillStyle = '#0d1311'; ctx.strokeStyle = '#56645e'; ctx.lineWidth = 1.5;
    WV.rrect(ctx, x, y, w, h, 4); ctx.fill(); ctx.stroke();
    ctx.fillStyle = '#26302c';
    for (let i = 0; i < 4; i++) ctx.fillRect(x + 8, y + 8 + i * 9, w - 40, 3);
    WV.led(ctx, x + w - 12, y + 11, 3.5, color, busy.length ? (Math.sin(now / 60) > 0 ? 1 : 0.3) : 0.15);
    const lock = board.locks().find((l) => l.id === box.id);
    if (lock) WV.padlock(ctx, x + w + 20, box.h / 2 + 4, lock.state);
  },
  program(ctx, box, m, busy, now, dt, color) {
    const x = 18, y = 10, h = box.h - 20;
    terminal(ctx, x, y, 104, h);
    const on = busy.length > 0, cy = y + 24;
    ctx.strokeStyle = on ? color : '#7d9a8e'; ctx.lineWidth = 3;
    ctx.beginPath(); ctx.moveTo(x + 12, cy - 6); ctx.lineTo(x + 19, cy); ctx.lineTo(x + 12, cy + 6); ctx.stroke();
    // At work it writes a line that grows; at rest only its cursor stands there.
    const wide = on ? 12 + (Math.floor(now / 90) % 6) * 9 : 0;
    ctx.fillStyle = on ? color : '#4a5550';
    ctx.fillRect(x + 27, cy + 3, Math.max(10, wide), 3);
    ctx.fillStyle = '#26302c';
    ctx.fillRect(x + 12, cy + 14, 52, 3);
    WV.text(ctx, WV.t('program.counts', { n: m.uses, bad: m.bad }), 150, 47, 10.5, m.bad ? '#ffb0ba' : '#cfe8dc', { max: box.w - 160 });
  },
  apps(ctx, box, m, ...rest) {
    for (const i of [2, 1]) terminal(ctx, 18 + i * 6, 10 - i * 4, 104, box.h - 20);
    WV.MACH.program(ctx, box, m, ...rest);
  },
  web(ctx, box, m, busy, now, dt, color) {
    const x = 60, y = box.h - 10;
    ctx.strokeStyle = '#7a8a84'; ctx.lineWidth = 3;
    ctx.beginPath(); ctx.moveTo(x - 14, y); ctx.lineTo(x, 18); ctx.lineTo(x + 14, y); ctx.stroke();
    WV.led(ctx, x, 16, 4, color, busy.length ? 1 : 0.2);
    for (let k = 0; busy.length && k < 3; k++) {
      const r = ((now / 8 + k * 14) % 42) + 6;
      ctx.strokeStyle = WV.hexA(color, 1 - r / 48); ctx.lineWidth = 2;
      ctx.beginPath(); ctx.arc(x, 16, r, -Math.PI * 0.8, -Math.PI * 0.2); ctx.stroke();
    }
  },
  files(ctx, box, m, busy, now, dt, color, board) {
    const recent = m.last.slice(-4);
    for (let i = 0; i < 4; i++) {
      const y = 11 + i * 16, e = recent[i];
      const fresh = e && board.t - e.t < 20000;
      ctx.fillStyle = fresh ? WV.hexA(WV.kindColor(e.kind), 0.5) : '#202b27';
      ctx.strokeStyle = '#4b5a54'; ctx.lineWidth = 1;
      WV.rrect(ctx, 14, y, 110, 13, 2); ctx.fill(); ctx.stroke();
      ctx.fillStyle = '#8d9a95'; ctx.fillRect(62, y + 5, 14, 3);
    }
  },
  git(ctx, box, m, busy, now, dt, color) {
    const x = 34, y0 = 18;
    ctx.strokeStyle = color; ctx.lineWidth = 3;
    ctx.beginPath(); ctx.moveTo(x, y0); ctx.lineTo(x, y0 + 56); ctx.stroke();
    ctx.beginPath(); ctx.moveTo(x, y0 + 40); ctx.bezierCurveTo(x, y0 + 20, x + 40, y0 + 30, x + 40, y0 + 10); ctx.stroke();
    for (const [cx, cy] of [[x, y0], [x, y0 + 56], [x + 40, y0 + 10], [x, y0 + 28]]) {
      WV.led(ctx, cx, cy, 5, color, busy.length ? 0.6 + 0.4 * Math.sin(now / 200 + cx) : 0.3);
    }
    WV.text(ctx, WV.t('machine.commits', { n: m.commits }), 150, 56, 11, '#ffe58a', { max: box.w - 160 });
  },
};
