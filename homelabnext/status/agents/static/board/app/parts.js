// The board's parts above and below the racks: owner, desk, locks, wave script, knowledge banks, racks, stations.
'use strict';

WV.fade = (since, now, ms) => WV.clamp(1 - (now - since) / ms, 0, 1);

// The board's regions: frames with a title.
WV.regions = function (L) {
  const banks = L.parts.get('b:upkeep');
  const list = [
    { x: 18, y: 26, w: 240, h: banks.y + banks.h - 14, word: 'region.knowledge' },
    { x: 540, y: 22, w: 1240, h: 156, word: 'region.desk' },
    { x: 286, y: 190, w: 1428, h: 104 },
    { x: 286, y: 312, w: 1428, h: L.y.racksEnd - 298, word: 'region.lanes' },
    { x: 1778, y: 312, w: 404, h: L.y.hallEnd - 298, word: 'region.machines' },
  ];
  if (L.integrator) list.push({ x: 286, y: L.y.int - 18, w: 1428, h: 227, word: 'region.join' });
  for (const { name, y, h } of L.rowsOf) list.push({ x: 310, y: y - 12, w: 1380, h: h + 24, word: 'region.' + name });
  return list;
};

WV.drawOwner = function (ctx, p, board, now) {
  const lit = WV.fade(board.station('owner').p, now, 2500);
  WV.chip(ctx, p.x, p.y, p.w, p.h, { pins: false, r: 14, edge: lit ? '#ffffff' : '#2f4a40', edgeW: 1 + lit * 2 });
  const cx = p.cx, cy = p.y + 52;
  if (lit) WV.glow(ctx, cx, cy, 60, '#ffffff', 0.3 * lit);
  ctx.fillStyle = '#d9efe5';
  ctx.beginPath(); ctx.arc(cx, cy - 12, 15, 0, Math.PI * 2); ctx.fill();
  ctx.beginPath(); ctx.ellipse(cx, cy + 22, 28, 17, 0, Math.PI, 0); ctx.fill();
  WV.text(ctx, WV.label(p), cx, p.y + p.h - 32, 17, '#fff', { align: 'center', bold: true });
  WV.text(ctx, WV.sub(p), cx, p.y + p.h - 13, 10.5, WV.SILK, { align: 'center', max: p.w - 10 });
};

WV.drawChip = function (ctx, p, lit, color) {
  WV.chip(ctx, p.x, p.y, p.w, p.h, { edge: lit > 0 ? color : '#2f4a40', edgeW: 1 + lit * 2 });
  if (lit > 0) WV.shine(ctx, p.cx, p.cy, Math.max(p.w, p.h) * 0.7, color, 0.25 * lit);
  const mid = p.type === 'station' ? p.cy - 4 : p.cy;
  WV.text(ctx, WV.label(p), p.cx, mid - 9, 14, '#e8fff4', { align: 'center', bold: true, max: p.w - (p.type === 'station' ? 40 : 20) });
  WV.text(ctx, WV.sub(p), p.cx, mid + 9, 10.5, WV.SILK, { align: 'center', max: p.w - 12 });
};

WV.drawDesk = function (ctx, p, board, now) {
  const lit = WV.fade(board.deskP, now, 1500);
  WV.chip(ctx, p.x, p.y, p.w, p.h, { top: '#22302b', bottom: '#121a17', edge: '#4dffb0', edgeW: 1.5 });
  WV.shine(ctx, p.cx, p.cy, 190, '#4dffb0', 0.08 + 0.2 * lit);
  WV.text(ctx, WV.caps(WV.label(p)), p.x + 22, p.y + 24, 18, '#fff', { bold: true, max: p.w - 60 });
  WV.text(ctx, WV.sub(p), p.x + 22, p.y + 44, 11, WV.SILK, { max: p.w - 40 });
  const busy = board.deskWorks(), { last, now: does } = board.desk;
  WV.led(ctx, p.x + p.w - 22, p.y + 22, 6, busy ? '#4dffb0' : '#5fb8ff', busy ? 0.6 + 0.4 * Math.sin(now / 200) : 0.4);
  const line = busy ? WV.say(does.say) : WV.t('desk.waits');
  WV.text(ctx, line, p.x + 22, p.y + 78, 12.5, busy ? '#bfffe0' : WV.SILK, { max: p.w - 40 });
  if (last) WV.text(ctx, WV.t('time.last', { t: WV.clock(last.t) }), p.x + 22, p.y + 100, 10.5, WV.SILK);
};

WV.drawLocks = function (ctx, p, board) {
  WV.chip(ctx, p.x, p.y, p.w, p.h, { pins: false, r: 8 });
  WV.text(ctx, WV.caps(WV.label(p)), p.x + 12, p.y + 16, 11, WV.SILK, { bold: true, max: p.w - 20 });
  // Held ones first when there is no room for all.
  const RANK = { held: 0, unknown: 1, free: 2 };
  const locks = board.locks().sort((a, b) => RANK[a.state] - RANK[b.state]);
  const room = locks.length > 4 ? 3 : 4;
  const [k, top, pitch] = locks.length > 2 ? [1, 38, 25] : [1.3, 48, 42];
  locks.slice(0, room).forEach((l, i) => {
    const y = p.y + top + i * pitch;
    const held = l.state === 'held';
    const state = held && l.who ? WV.t('lock.held_by', { who: l.who }) : WV.t('lock.' + l.state);
    WV.padlock(ctx, p.x + 18, y, l.state);
    WV.text(ctx, WV.lockName(l), p.x + 34, y - 4 * k, 11 * k, held ? '#ffd0d6' : '#cfe8dc', { max: p.w - 40 });
    WV.text(ctx, state, p.x + 34, y + 8 * k, 9.5 * k, LOCK_COLOR[l.state], { max: p.w - 40 });
  });
  if (locks.length > room) WV.text(ctx, WV.t('lock.more', { n: locks.length - room }), p.x + 34, p.y + 113, 9.5, WV.SILK);
};

const LOCK_COLOR = { held: '#ff8a9a', unknown: '#ffcf8a', free: WV.SILK };
// The gate's lock, else a device's: `dev-<name>`.
WV.lockName = (l) => (l.id === 'gate' ? WV.t('lock.gate') : l.id.slice(4));
WV.PADLOCK = { held: '#ff5a6e', unknown: '#8a9bb0', free: '#4dffb0', kept: '#4dffb0' };

WV.padlock = function (ctx, x, y, state) {
  const c = WV.PADLOCK[state], closed = state !== 'free';
  ctx.strokeStyle = c;
  ctx.lineWidth = 2;
  ctx.beginPath();
  ctx.arc(x, y - 5, 5, Math.PI, closed ? 0 : -0.5);
  ctx.stroke();
  ctx.fillStyle = c;
  ctx.fillRect(x - 7, y - 5, 14, 11);
  if (state === 'held') WV.glow(ctx, x, y, 16, c, 0.35);
};

WV.drawScript = function (ctx, p, board, now) {
  WV.chip(ctx, p.x, p.y, p.w, p.h, { top: '#1e2a26', bottom: '#0f1513' });
  const lit = WV.fade(board.station('script').p, now, 1500);
  if (lit) WV.shine(ctx, p.x + 120, p.cy, 160, '#ffffff', 0.18 * lit);
  WV.text(ctx, WV.caps(WV.label(p)), p.x + 22, p.y + 26, 16, '#fff', { bold: true, max: 205 });
  WV.text(ctx, WV.sub(p), p.x + 22, p.y + 46, 10.5, WV.SILK, { max: 205 });
  const run = board.run;
  if (!run) return;
  WV.text(ctx, run.wave || run.id, p.x + 22, p.y + 66, 11, '#bfffe0', { max: 205 });
  const x0 = p.x + 240, sw = (p.w - 260) / Math.max(1, run.phases.length);
  run.phases.forEach((phase, i) => {
    const began = board.phases.get(phase);
    const past = began <= board.t;
    const on = past && board.activePhases.has(phase);
    const x = x0 + i * sw;
    ctx.fillStyle = on ? 'rgba(77,255,176,0.18)' : past ? 'rgba(95,184,255,0.10)' : 'rgba(255,255,255,0.03)';
    WV.rrect(ctx, x + 4, p.y + 14, sw - 8, p.h - 28, 6);
    ctx.fill();
    ctx.strokeStyle = on ? '#4dffb0' : '#2f4a40';
    ctx.lineWidth = on ? 1.8 : 1;
    ctx.stroke();
    const glow = on ? 0.7 + 0.3 * Math.sin(now / 250) : past ? 0.5 : 0;
    WV.led(ctx, x + 18, p.cy, 5, past && !on ? '#5fb8ff' : '#4dffb0', glow);
    WV.text(ctx, WV.t('phase.' + phase), x + 30, p.cy - 6, 13, on ? '#fff' : '#cfe8dc', { bold: on, max: sw - 40 });
    const when = past ? WV.t('time.from', { t: WV.clock(began) }) : WV.t('time.not_yet');
    WV.text(ctx, when, x + 30, p.cy + 11, 10, WV.SILK, { max: sw - 40 });
  });
};

WV.drawBank = function (ctx, p, bank, now) {
  const r = WV.fade(bank.rP, now, 1600), w = WV.fade(bank.wP, now, 2200), lit = Math.max(r, w);
  const { read, write } = WV.KINDS;
  const color = w > r ? write : read;
  WV.chip(ctx, p.x + 14, p.y + 4, p.w - 28, p.h - 8, { edge: w ? write : r ? read : '#2f4a40', edgeW: 1 + 2 * lit });
  ctx.fillStyle = '#8d8f86';
  for (let y = p.y + 12; y < p.y + p.h - 12; y += 12) {
    ctx.fillRect(p.x + 6, y, 8, 4);
    ctx.fillRect(p.x + p.w - 14, y, 8, 4);
  }
  if (lit) WV.shine(ctx, p.cx, p.cy, 110, color, 0.35 * lit);
  // Memory cells: a few blink with each read or write.
  const y0 = p.y + p.h - 30;
  for (let i = 0; i < 16; i++) {
    const on = lit && WV.hash(p.id + i + Math.floor(now / 140)) % 3 === 0;
    ctx.fillStyle = on ? color : '#1d2c27';
    ctx.fillRect(p.x + 26 + (i % 8) * 10, y0 + Math.floor(i / 8) * 9, 7, 6);
  }
  WV.text(ctx, WV.label(p), p.x + 26, p.y + 22, 13.5, '#e8fff4', { bold: true, max: p.w - 50 });
  WV.text(ctx, WV.sub(p), p.x + 26, p.y + 40, 10, WV.SILK, { mono: true, max: p.w - 50 });
  WV.text(ctx, WV.t('bank.read', { n: bank.read }), p.x + 114, y0 + 2, 9.5, read, { max: 80 });
  WV.text(ctx, WV.t('bank.written', { n: bank.write }), p.x + 114, y0 + 14, 9.5, '#ff9de6', { max: 80 });
};

const STATION_COLOR = { g: '#3dffa8', r: '#ffd84a', x: '#ff9de6' };

WV.drawStation = function (ctx, p, board, now) {
  const s = board.stations.get(p.id);
  const lit = s ? WV.fade(s.p, now, 3000) : 0;
  const red = !!s && s.ok === false;
  const color = red ? '#ff4d5e' : STATION_COLOR[p.id[0]];
  WV.drawChip(ctx, p, lit, color);
  WV.led(ctx, p.x + p.w - 14, p.y + 14, 4.5, color, s ? (lit ? 0.6 + 0.4 * Math.sin(now / 150) : 0.35) : 0);
  if (!s) return;
  const running = p.id.startsWith('g:') && s.busy;
  const when = running ? 'station.running' : red ? 'station.red' : 'station.at';
  WV.text(ctx, WV.t(when, { t: WV.clock(s.t) }), p.cx, p.y + p.h - 11, 9.5, red ? '#ff8a9a' : '#cfe8dc', { align: 'center', max: p.w - 20 });
  if (running) WV.shine(ctx, p.cx, p.cy, p.w * 0.6, color, 0.12 + 0.08 * Math.sin(now / 300));
};
