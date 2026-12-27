// What an event says in one line: who did what.
'use strict';

const actorName = (e, ag) => {
  if (ag) return WV.agentName(ag);
  return { desk: WV.t('part.desk'), git: WV.t('machine.git'), gate: WV.t('lock.gate') }[e.who] || e.who;
};

// Whether an event is worth a line; reads of ordinary files are not.
WV.isNews = function (e) {
  if (e.kind === 'other' || e.kind === 'wait') return false;
  if (e.kind === 'read') return e.target.startsWith('b:') && e.dir === 'back';
  if (e.dir === 'out' || e.who === 'gate') return true;
  // A program of a run in the background answers no call. Its numbers are on the test bench; red, it is news.
  return WV.failed(e) || (e.pass != null && !!e.call) || (e.kind === 'msg' && e.call === 'prompt');
};

WV.eventLine = function (e, ag) {
  const who = actorName(e, ag);
  const what = WV.say(e.say);
  if (e.call === 'prompt') {
    if (e.target === 'owner') return WV.t('line.owner', { who: WV.t('part.owner') });
    return WV.t(ag ? 'line.starts' : 'line.notice', { who, what: e.detail || what });
  }
  if (e.pass != null) return WV.t('line.tests', { who, pass: e.pass, fail: e.fail });
  if (WV.failed(e) && e.who !== 'gate') return WV.t('line.failed', { who, what });
  return WV.t('line.did', { who, what });
};

WV.renderTicker = function (board) {
  const ol = document.getElementById('ticker');
  const items = board.ticker.slice(-16).reverse();
  const lines = items.map(({ e, ag }) => [WV.clock(e.t), WV.eventLine(e, ag), WV.failed(e) ? WV.BAD : WV.kindColor(e.kind)]);
  const key = lines.join('|');
  if (ol.dataset.key === key) return;
  ol.dataset.key = key;
  // Only a line that was not there yet lights up.
  const told = new Set([...ol.children].map((li) => li.textContent));
  ol.replaceChildren(...lines.map(([t, line, color]) => WV.el(
    'li',
    { title: line, class: told.has(t + line) ? '' : 'new', style: `border-left:3px solid ${color};padding-left:6px` },
    WV.el('span', { class: 't' }, t), line,
  )));
};
