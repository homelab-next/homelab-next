// Shared constants and small helpers. Everything lives under one global, WV.
'use strict';
const WV = {};

// What an event is decides its colour.
WV.KINDS = {
  build: '#ff9d3a', test: '#3dffa8', precheck: '#b18cff', device: '#ff5a8a', app: '#b8f04a', git: '#ffd84a', web: '#4ab8ff',
  read: '#7fe3ff', write: '#ff7ad9', msg: '#ffffff', wait: '#8a9bb0', other: '#c0c8d0',
};
WV.kindColor = (k) => WV.KINDS[k] || WV.KINDS.other;
WV.BAD = '#ff3b4e';
WV.STATES = { running: '#4dffb0', idle: '#ffb347', done: '#5fb8ff', lost: '#ff4d5e', none: '#26382f' };
WV.FONT = 'Inter, "DejaVu Sans", sans-serif';
WV.MONO = '"DejaVu Sans Mono", monospace';

// The colour of who made something: an agent's role, the desk or the owner.
WV.ROLES = { build: '#4dffb0', fix: '#c9a2ff', integrate: '#5fb8ff', desk: '#e8cf9a', owner: '#ffffff' };
WV.roleColor = (role) => WV.ROLES[role] || '#a9c9bb';
WV.GB = 2 ** 30;

// The integrator's id, as the workflow labels it.
WV.INTEGRATOR = 'IN';

// The lenses every full wave checks with; a project may add its own for the lanes.
WV.LENSES = ['correctness', 'safety', 'tests', 'upkeep'];

// Builds an element. Children are elements or text, or lists of them: a list of many thousands is handed over as a list,
// because a call takes only so many arguments. Text always goes in as text, never as HTML. An attribute that is
// null or false is left out.
WV.el = (tag, attrs, ...kids) => {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') e.className = v;
    else if (k === 'style') e.style.cssText = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v);
  }
  for (const k of kids.flat()) if (k != null) e.append(k.nodeType ? k : document.createTextNode(String(k)));
  return e;
};
WV.dot = (color, more) => WV.el('span', { class: 'dot', style: `color:${color};background:${color};${more || ''}` });

WV.clamp = (x, a, b) => Math.max(a, Math.min(b, x));
WV.lerp = (a, b, t) => a + (b - a) * t;
WV.ease = (t) => (t < 0.5 ? 2 * t * t : 1 - Math.pow(-2 * t + 2, 2) / 2);
WV.hash = (s) => { let h = 7; for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) | 0; return Math.abs(h); };
WV.hexA = (hex, a) => {
  const n = parseInt(hex.slice(1), 16);
  return `rgba(${(n >> 16) & 255},${(n >> 8) & 255},${n & 255},${a})`;
};
