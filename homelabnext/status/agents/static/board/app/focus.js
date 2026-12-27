// What the owner looks at: the board, a rack, an agent or another part. It moves the camera and fills the panel.
'use strict';

const rackOf = (agent) => {
  const slot = A.board.L.parts.get(A.board.L.slotOf.get(agent));
  return slot && slot.rack;
};

// The way from the board to what is in focus, for the breadcrumbs.
function focusPath(f) {
  const path = [{ id: 'board', label: WV.t('crumb.board') }];
  const parts = A.board ? A.board.L.parts : new Map();
  const rack = parts.get(f.type === 'rack' ? f.id : f.type === 'agent' ? rackOf(f.id) : '');
  if (rack) path.push({ id: rack.id, label: WV.rackName(rack) });
  if (f.type === 'agent') path.push({ id: f.id, label: WV.agentName(A.board.agents.get(f.id)) });
  if (f.type === 'part') path.push({ id: f.id, label: WV.label(parts.get(f.id)) });
  return path;
}

function showCrumbs() {
  WV.crumbs(focusPath(A.focus), (id) => {
    if (id === 'board') setFocus({ type: 'board' });
    else if (id.startsWith('rack:')) setFocus({ type: 'rack', id });
  });
}

// Whether the board still has what is in focus.
function exists(f) {
  if (f.type === 'board') return true;
  if (!A.board) return false;
  return f.type === 'agent' ? !!rackOf(f.id) : A.board.L.parts.has(f.id);
}

function setFocus(wanted) {
  const f = exists(wanted) ? wanted : { type: 'board' };
  A.focus = f;
  const parts = A.board ? A.board.L.parts : new Map();
  WV.view.focus = f.type === 'agent' ? A.board.L.slotOf.get(f.id) : f.id || null;
  if (f.type === 'agent') {
    const s = parts.get(WV.view.focus);
    zoomTo(fitRect(s.x - 30, s.y - 30, s.w + 60, s.h + 60, 40, 5));
    A.agentEvents = [];
    A.agentFetched = 0;
    A.tab = '';
    forget('panel:');
  } else if (f.type === 'rack') {
    const r = parts.get(f.id);
    zoomTo(fitRect(r.x, r.y, r.w, r.h, 24, 2.4));
  } else if (f.type === 'board') home();
  showCrumbs();
  showPanel();
}

// After the board was laid out anew: a new part must not throw the owner out of what they look at, nor move their view.
// Only a board of another height, or of another wave, is shown whole again.
function keepFocus(old) {
  const f = A.focus, { L, run } = A.board;
  if (f.type === 'part') f.id = WV.partFor(L, f.id);
  const other = !old || old.L.H !== L.H || (old.run && old.run.id) !== (run && run.id);
  if (!exists(f) || (f.type === 'board' && other)) return setFocus({ type: 'board' });
  WV.view.focus = f.type === 'agent' ? L.slotOf.get(f.id) : f.id || null;
  showCrumbs();
  showPanel();
}

// One step back: from an agent to its rack, from anything else to the board.
function stepBack() {
  setFocus(A.focus.type === 'agent' ? { type: 'rack', id: rackOf(A.focus.id) } : { type: 'board' });
}

function showPanel() {
  const b = A.board, f = A.focus, live = A.mode === 'live';
  if (!b) return WV.panelText('panel.loading');
  if (f.type === 'board') return WV.showPanel('board', b, live);
  if (f.type === 'rack') return WV.showPanel('rack', b, b.L.parts.get(f.id), live, (id) => setFocus({ type: 'agent', id }));
  if (f.type === 'agent') return WV.showPanel('agent', b, b.agents.get(f.id), () => eventsOf(f.id, live), live);
  const p = b.L.parts.get(f.id);
  if (p.type === 'computer') return WV.showPanel('computer', p, b, machineNow(), A.killedAt);
  const kind = p.program ? 'program' : p.type in PANELS ? p.type : 'station';
  WV.showPanel(kind, b, p);
}

// An agent's whole timeline: from the replay, or live asked for every few seconds.
function eventsOf(id, live) {
  if (!live) return A.replay.data.events.filter((e) => e.who === id && e.t <= A.replay.t);
  if (performance.now() - A.agentFetched > 3000 && A.live.run) {
    A.agentFetched = performance.now();
    getJson(`/api/agent?run=${encodeURIComponent(A.live.run.id)}&id=${encodeURIComponent(id)}`)
      .then((events) => { if (events && A.focus.id === id) A.agentEvents = events; });
  }
  return A.agentEvents;
}
