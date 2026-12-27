// The page's state, the canvas and its camera with three levels: the board, a rack, an agent.
'use strict';

const A = {
  mode: 'live', board: null, balls: new WV.Balls(), info: null, runs: [], stream: null, connected: false,
  skipped: 0, notes: [], missing: '', loading: 0,
  live: { run: null, agents: [], events: [], locks: [], noticed: [] },
  replay: { data: null, next: 0, t: 0, playing: false, speed: 60, at: null },
  focus: { type: 'board' }, agentEvents: [], agentFetched: 0,
  // The page of the agent's panel somebody chose; none: what fits its state.
  tab: '',
  // The order of the programs' cards, which stays while the page is open, and how often it was told of wave-factory.toml.
  order: [], told: 0,
  // The computer at this moment, and when this page saw the memory limit end a build.
  machine: null, killedAt: 0,
  // What is open in the large view, what the address wants open, and what was unfolded with "more".
  open: null, wanted: null, more: new Map(), unfolded: 0,
};
WV.view = { scale: 1, ox: 0, oy: 0, to: null, focus: null };
const $ = (id) => document.getElementById(id);
const cv = $('board');
const ctx = cv.getContext('2d');
let dpr = 1;

function resize() {
  dpr = window.devicePixelRatio || 1;
  cv.width = cv.clientWidth * dpr;
  cv.height = cv.clientHeight * dpr;
}

function fitRect(x, y, w, h, pad, max) {
  const cw = cv.clientWidth, ch = cv.clientHeight;
  const s = Math.min(cw / (w + pad * 2), ch / (h + pad * 2), max || 99);
  return { scale: s, ox: x + w / 2 - cw / s / 2, oy: y + h / 2 - ch / s / 2 };
}

function zoomTo(r, now) {
  WV.view.to = r;
  if (now) Object.assign(WV.view, r);
}

function home(now) {
  zoomTo(fitRect(0, 0, WV.W, A.board ? A.board.L.H : 1500, 10), now);
}

const toBoard = (sx, sy) => [sx / WV.view.scale + WV.view.ox, sy / WV.view.scale + WV.view.oy];

// Moves the view a step towards where it should be.
function glide(dt) {
  const v = WV.view;
  if (v.to) {
    const k = 1 - Math.exp(-dt * 7);
    for (const f of ['scale', 'ox', 'oy']) v[f] = WV.lerp(v[f], v.to[f], k);
  }
  WV.viewRect = { x0: v.ox, y0: v.oy, x1: v.ox + cv.clientWidth / v.scale, y1: v.oy + cv.clientHeight / v.scale };
}
