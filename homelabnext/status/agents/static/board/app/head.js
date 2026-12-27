// The head of the page: which project and wave, how far it is, and that all of it stays on one line in a wide window.
'use strict';

// From this width on the head is one line; below, it wraps (style.css).
const ONE_LINE = 1280;
// What the head gives up when it is too narrow, one after the other: long names are cut, then the tokens go, the connection,
// which the button that is lit tells as well, and the program's own name last. style.css says what each does.
const GIVES_UP = ['names-m', 'names-s', 'no-tokens', 'no-link', 'names-xs', 'no-words'];
const fitted = { to: '', steps: 0 };

function header() {
  const b = A.board, run = b && b.run, live = A.mode === 'live';
  const t = live ? Date.now() : A.replay.t;
  $('st-conn').textContent = WV.t(!live ? (A.info.demo ? 'link.demo' : 'link.replay') : A.connected ? 'link.live' : 'link.lost');
  if (!run) {
    for (const id of ['st-name', 'st-phase', 'st-time', 'st-agents', 'st-tokens']) $(id).textContent = '–';
    if (b) b.count(live);
    return fitHead();
  }
  const n = b.count(live);
  $('st-name').textContent = run.wave || run.id;
  const active = run.phases.filter((p) => b.activePhases.has(p)).map((p) => WV.t('phase.' + p));
  $('st-phase').textContent = active.join(', ') || '–';
  const end = run.live ? t : Math.min(t, run.end);
  $('st-time').textContent = run.start && end > run.start ? WV.span(end - run.start) : '–';
  $('st-agents').textContent = WV.t('top.agent_counts', { active: n.running + n.idle, done: n.done, all: b.agents.size });
  $('st-tokens').textContent = WV.big(run.tokens);
  fitHead();
}

// The times and counts grow while a wave runs. The head only ever gives up more for them, or it would jump to and fro; it
// begins anew when the window, the wave or the words change.
function fitHead() {
  const top = $('top'), pick = $('run-pick'), run = A.runs.find((r) => r.id === pick.value);
  const names = [A.info.project, $('st-name').textContent, $('st-phase').textContent, run ? runName(run) : ''];
  ['project', 'st-name', 'st-phase', 'run-pick'].forEach((id, i) => { if (names[i]) $(id).setAttribute('title', names[i]); });
  // That the connection is lost is never given up.
  $('in-link').classList.toggle('must', A.mode === 'live' && !A.connected);
  const to = JSON.stringify([window.innerWidth, WV.lang, A.mode, A.connected, names]);
  if (to !== fitted.to) {
    Object.assign(fitted, { to, steps: 0 });
    top.classList.remove(...GIVES_UP);
  }
  while (window.innerWidth >= ONE_LINE && fitted.steps < GIVES_UP.length && top.scrollWidth > top.clientWidth) {
    top.classList.add(GIVES_UP[fitted.steps++]);
  }
}
