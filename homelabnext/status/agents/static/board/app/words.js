// Words, numbers and times in the page's language. Every visible word is in lang/en.js and lang/de.js.
'use strict';

WV.lang = 'en';
WV.LOCALES = { en: 'en-GB', de: 'de-DE' };
const dict = () => WV.words[WV.lang];

// The phrase for a key; `{name}` is filled from the values. A count of one may have its own phrase, `<key>.one`.
WV.t = function (key, args) {
  const a = args || {};
  const phrase = (a.n === 1 && dict()[key + '.one']) || dict()[key];
  if (phrase === undefined) return key;
  return phrase.replace(/\{(\w+)\}/g, (_, name) => {
    const v = a[name];
    if (v == null) return '';
    if (typeof v === 'object') return WV.say(v);
    return typeof v === 'number' ? v.toLocaleString(WV.LOCALES[WV.lang]) : v;
  });
};

// A phrase the server sent: a key and values.
WV.say = (s) => WV.t(s.key, s.args);

// A word of a family that the project can extend with its own names: a lens, a status.
WV.word = (family, name) => dict()[family + '.' + name] || name;

WV.clock = (t) => {
  if (!t) return '–';
  return new Date(t).toLocaleTimeString(WV.LOCALES[WV.lang], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
};
WV.day = (t) => {
  if (!t) return '–';
  return new Date(t).toLocaleString(WV.LOCALES[WV.lang], { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });
};
WV.span = (ms) => {
  const s = Math.max(0, Math.floor(ms / 1000));
  const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60);
  if (h) return WV.t('time.hours', { h, m });
  if (m) return WV.t('time.minutes', { m, s: s % 60 });
  return WV.t('time.seconds', { s });
};
WV.big = (n) => {
  const near = (x, digits) => x.toLocaleString(WV.LOCALES[WV.lang], { maximumFractionDigits: digits });
  if (n >= 1e6) return WV.t('number.millions', { x: near(n / 1e6, 1) });
  if (n >= 1e3) return WV.t('number.thousands', { x: near(n / 1e3, 0) });
  return String(n || 0);
};
WV.caps = (s) => s.toLocaleUpperCase(WV.LOCALES[WV.lang]);

// What a part of the board is called: its word in the page's language, or a name from the project.
WV.label = (p) => (p.word ? WV.t(p.word) : p.name || '');
WV.sub = (p) => (p.note != null ? p.note : p.word ? WV.t(p.word + '.sub') : '');

WV.rackName = (rack) => (rack.integ ? WV.t('role.integrate') : WV.t('rack.lane', { id: rack.lane }));

// An agent in words: `Checker Safety PA`.
WV.agentName = function (a) {
  let n = WV.t('role.' + a.role);
  if (a.lens) n += ' ' + WV.word('lens', a.lens);
  if (a.lane !== WV.INTEGRATOR) n += ' ' + a.lane;
  else if (a.role !== 'integrate') n += ' · ' + WV.t(a.post ? 'agent.post' : 'agent.joined');
  return a.retry ? n + ' ' + WV.t('agent.retry') : n;
};

// Fills the page's fixed text and tooltips.
WV.translate = function () {
  document.documentElement.lang = WV.lang;
  for (const e of document.querySelectorAll('[data-t]')) e.textContent = WV.t(e.dataset.t);
  for (const e of document.querySelectorAll('[data-tip]')) e.title = WV.t(e.dataset.tip);
  for (const l of Object.keys(WV.LOCALES)) document.getElementById('lang-' + l).classList.toggle('on', l === WV.lang);
};
