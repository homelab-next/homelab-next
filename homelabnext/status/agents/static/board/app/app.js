// The page: the drawing loop, the two modes, the language, and the start.
'use strict';

let lastFrame = performance.now(), lastUi = 0;

// An answer of the server, or nothing when it has none.
async function getJson(url) {
  const { status, data } = await ask(url);
  if (status === 0) A.connected = false;
  return status === 200 ? data : null;
}

// What the page has to say above the board: about the setup, the address, and what could not be read. The setup and
// the wave may complain about the same.
function showNotes() {
  const notes = [...A.info.notes, ...A.notes].map(WV.say);
  if (A.missing) notes.push(WV.t('note.no_such_run', { id: A.missing }));
  if (A.skipped) notes.push(WV.t('note.skipped', { n: A.skipped }));
  $('notes').replaceChildren(...[...new Set(notes)].map((n) => WV.el('div', {}, n)));
}

function setNotes(skipped, notes) {
  Object.assign(A, { skipped, notes });
  showNotes();
}

// ---- drawing ----
const DRAW = {
  bank: (p, b, now) => WV.drawBank(ctx, p, b.banks[p.key], now),
  machine: (p, b, now, dt) => WV.drawMachine(ctx, p, b, now, dt),
  rack: (p, b, now) => WV.drawRack(ctx, p, b, now, A.mode === 'live'),
  station: (p, b, now) => WV.drawStation(ctx, p, b, now),
  person: (p, b, now) => WV.drawOwner(ctx, p, b, now),
  desk: (p, b, now) => WV.drawDesk(ctx, p, b, now),
  script: (p, b, now) => WV.drawScript(ctx, p, b, now),
  locks: (p, b) => WV.drawLocks(ctx, p, b),
  computer: (p, b, now) => WV.drawComputer(ctx, p, machineNow(), now),
  chip: (p, b, now) => WV.drawChip(ctx, p, WV.fade(b.station(p.id).p, now, 2000), '#ffffff'),
};

function draw(now, dt) {
  glide(dt);
  drawStill(now);
  const v = WV.view, s = v.scale * dpr, b = A.board;
  if (!b) return;
  ctx.setTransform(s, 0, 0, s, -v.ox * s, -v.oy * s);
  if (A.mode === 'live') b.t = Date.now();
  for (const u of b.used.values()) {
    const age = now - u.p;
    if (age > 2500 || !WV.inView(...box(u))) continue;
    ctx.globalCompositeOperation = 'lighter';
    WV.trace(ctx, u.pts, WV.kindColor(u.kind), 2.2, 0.55 * (1 - age / 2500));
    ctx.globalCompositeOperation = 'source-over';
  }
  for (const p of b.L.parts.values()) if (DRAW[p.type] && WV.inView(p.x, p.y, p.w, p.h)) DRAW[p.type](p, b, now, dt);
  A.balls.draw(ctx, now);
  WV.drawFlashes(ctx, b, now);
}

function frame(now) {
  const dt = WV.clamp((now - lastFrame) / 1000, 0, 0.1);
  lastFrame = now;
  if (A.mode === 'replay') advance(dt, now);
  draw(now, dt);
  if (now - lastUi > 400) {
    lastUi = now;
    header();
    if (A.mode === 'replay') showPlayHead();
    if (A.board) { WV.renderTicker(A.board); showPanel(); }
    pollNotes(now);
    drawLarge();
  }
  requestAnimationFrame(frame);
}

// ---- modes and language ----
// `at`: the moment a replay stops at; `wanted`: what to open once there is a wave.
function setMode(mode, at, wanted) {
  closeLarge();
  A.mode = mode;
  $('mode-live').classList.toggle('on', mode === 'live');
  $('mode-replay').classList.toggle('on', mode === 'replay');
  $('replay').classList.toggle('hidden', mode !== 'replay');
  A.balls.clear();
  A.board = null;
  A.focus = { type: 'board' };
  A.replay.data = null;
  A.missing = '';
  A.wanted = wanted || null;
  A.more.clear();
  setNotes(0, []);
  resize();
  if (mode === 'live') {
    writeAddress();
    connect();
    loadRuns().then(showEmpty);
  } else {
    if (A.stream) A.stream.close();
    A.connected = false;
    showEmpty();
    loadReplay($('run-pick').value, at);
  }
}

function setLanguage(lang) {
  WV.lang = lang;
  WV.translate();
  WV.legend();
  listRuns();
  phaseButtons();
  showNotes();
  showEmpty();
  showCrumbs();
  redraw();
}

// The command line's language, else the one chosen here before, else the browser's, else English.
function firstLanguage() {
  const wanted = [A.info.lang, localStorage.getItem('wave-viewer.lang'), ...(navigator.languages || []).map((l) => l.slice(0, 2))];
  return wanted.find((l) => l in WV.words) || 'en';
}

// `#replay=wf_…` opens a run, `&at=120` stops it two minutes into the wave, `&open=tests` opens a view. An address
// without a run opens the newest wave, and one that names a run nobody knows says so.
function openAddress() {
  const p = new URLSearchParams(location.hash.slice(1)), run = p.get('replay'), at = p.get('at'), wanted = openIn(p);
  if (run && A.runs.some((r) => r.id === run)) {
    $('run-pick').value = run;
    return setMode('replay', /^\d+$/.test(at || '') ? +at : null, wanted);
  }
  setMode(A.info.demo ? 'replay' : 'live', null, run ? null : wanted);
  A.missing = run ? run.slice(0, 40) : '';
  showNotes();
}

function listen() {
  $('mode-live').onclick = () => setMode('live');
  $('mode-replay').onclick = () => setMode('replay');
  $('mode-settings').onclick = () => (A.open && A.open.view === 'settings' ? closeLarge() : openLarge({ view: 'settings' }));
  $('large-close').onclick = closeLarge;
  $('large-veil').onclick = closeLarge;
  $('picture').onclick = closePicture;
  $('run-pick').onchange = () => setMode('replay');
  $('rp-play').onclick = () => {
    if (A.replay.data && A.replay.t >= A.replay.data.to) seek(A.replay.data.from);
    setPlaying(!A.replay.playing);
  };
  $('rp-speed').onchange = (e) => { A.replay.speed = +e.target.value; };
  $('rp-after').onchange = () => loadReplay($('run-pick').value);
  $('rp-slider').oninput = (e) => {
    const d = A.replay.data;
    if (d) seek(d.from + ((d.to - d.from) * e.target.value) / 1000);
  };
  for (const l of Object.keys(WV.words)) {
    $('lang-' + l).onclick = () => { localStorage.setItem('wave-viewer.lang', l); setLanguage(l); };
  }
  // The stage changes with the window, and also when a note appears above it.
  new ResizeObserver(() => { resize(); if (A.focus.type === 'board') home(true); }).observe($('stage'));
  // The address may name a wave that began after the list was read.
  window.addEventListener('hashchange', () => loadRuns().then(openAddress));
}

function showProject() {
  
  $('project').textContent = A.info.project;
}

async function start() {
  A.info = await getJson('/api/info');
  if (!A.info) return;
  showProject();
  $('demo-mark').classList.toggle('hidden', !A.info.demo);
  $('mode-live').classList.toggle('hidden', A.info.demo);
  $('mode-replay').classList.toggle('hidden', A.info.demo);
  $('run-pick').classList.toggle('hidden', A.info.demo);
  $('rp-after-box').classList.toggle('hidden', A.info.demo);
  // On a low screen the panel needs the room more than the legend.
  $('legend-box').open = window.innerHeight >= 900;
  resize();
  home(true);
  listen();
  await loadRuns();
  setLanguage(firstLanguage());
  // The first project gets the first colour.
  WV.projectColor(A.info.project);
  if (A.info.demo) connectDemo();
  openAddress();
  requestAnimationFrame(frame);
}

start();
