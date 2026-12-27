// Replay mode: a past run with a time slider. Quiet stretches are skipped.
'use strict';

const PAUSE_AT_END = 4000;

async function loadRuns() {
  const runs = await getJson('/api/runs');
  if (runs) A.runs = runs;
  listRuns();
}

const runName = (r) => `${r.wave || r.id} · ${WV.day(r.start || r.end)} · ${WV.word('status', r.status)}`;

// The list of runs; built again when the language changes.
function listRuns() {
  const pick = $('run-pick'), chosen = pick.value;
  pick.replaceChildren(...A.runs.map((r) => WV.el('option', { value: r.id }, runName(r))));
  if (A.runs.some((r) => r.id === chosen)) pick.value = chosen;
  pick.disabled = !A.runs.length;
  $('mode-replay').disabled = !A.runs.length;
}

// Loads a run; `at` is a moment in seconds after the wave's start to stop at.
async function loadReplay(id, at) {
  WV.panelText('panel.loading');
  // A large wave takes longer than a small one: only the answer to the newest question counts.
  const mine = ++A.loading;
  // Which programs count as noticed depends on the config of now, and a replay hears no news of it: both are asked for together.
  const [data, info] = await Promise.all([
    getJson(`/api/replay?run=${encodeURIComponent(id)}&after=${$('rp-after').value}`), getJson('/api/info'),
  ]);
  if (mine !== A.loading || A.mode !== 'replay') return;
  if (!data) return WV.panelText('panel.not_loaded');
  if (info) takeProject(info);
  A.replay = { data, lockRuns: WV.lockRuns(data.events), next: 0, t: data.from, playing: false, speed: +$('rp-speed').value, ended: 0, at };
  setNotes(data.skipped, data.notes);
  rebuildReplay();
  if (at != null) seek(data.run.start + at * 1000);
  setPlaying(at == null);
  phaseButtons();
  writeAddress();
  openWanted();
}

function phaseButtons() {
  const d = A.replay.data;
  if (!d || !A.board) return;
  const button = (text, t) => WV.el('button', { onclick: () => seek(t) }, text);
  $('rp-phases').replaceChildren(
    button(WV.t('replay.start'), d.from),
    ...d.run.phases.filter((p) => A.board.phases.has(p)).map((p) => button(WV.t('phase.' + p), A.board.phases.get(p) - 1000)),
    button(WV.t('replay.end'), d.run.end),
  );
}

function rebuildReplay() {
  const d = A.replay.data, old = A.board;
  A.board = new WV.Board(d.agents, d.run, projectNow(), !!machineNow());
  A.board.lockRuns = A.replay.lockRuns;
  A.board.t = d.from;
  A.replay.next = 0;
  A.balls.clear();
  keepFocus(old);
}

// Applies every event up to the play head; `each` gets the balls when they should run.
function applyUntil(t, each) {
  const { events } = A.replay.data;
  let n = 0;
  while (A.replay.next < events.length && events[A.replay.next].t <= t) {
    const balls = A.board.apply(events[A.replay.next++], !!each && n < 45);
    balls.forEach((b, i) => each(b, n + i));
    n += balls.length;
  }
  A.board.t = t;
}

function seek(wanted) {
  const d = A.replay.data;
  if (!d) return;
  const t = WV.clamp(wanted, d.from, d.to);
  if (t < A.replay.t) rebuildReplay();
  A.replay.t = t;
  A.replay.ended = 0;
  applyUntil(t);
  A.balls.clear();
  showPanel();
}

function advance(dt, now) {
  const r = A.replay, d = r.data;
  if (!d || !r.playing) return;
  if (r.t >= d.to) {
    // The demo begins again; a replay stops.
    if (!A.info.demo) return setPlaying(false);
    if (!r.ended) r.ended = now;
    if (now - r.ended > PAUSE_AT_END) { r.t = d.from; r.ended = 0; rebuildReplay(); }
    return;
  }
  r.t = Math.min(d.to, r.t + dt * 1000 * r.speed);
  // Never more than two seconds without anything happening.
  const next = d.events[r.next];
  if (next && next.t - r.t > 2000 * r.speed) r.t = next.t - 500 * r.speed;
  applyUntil(r.t, (ball, i) => A.balls.spawn(ball, i * 25));
}

function setPlaying(playing) {
  A.replay.playing = playing;
  $('rp-play').textContent = playing ? '❚❚' : '▶';
}

function showPlayHead() {
  const d = A.replay.data;
  if (!d) return;
  $('rp-slider').value = Math.round(((A.replay.t - d.from) / Math.max(1, d.to - d.from)) * 1000);
  const day = new Date(A.replay.t).toLocaleDateString(WV.LOCALES[WV.lang], { day: '2-digit', month: '2-digit' });
  $('rp-time').textContent = day + ' ' + WV.clock(A.replay.t);
}
