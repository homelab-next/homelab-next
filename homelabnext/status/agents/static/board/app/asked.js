// What the page asks the server for: once when something is opened, and again when what it is about has changed.
'use strict';

// An answer: its status and what it says. Status 0: the server could not be reached, or its answer broke off.
async function ask(url, options) {
  let r;
  try {
    r = await WV.server(url, options);
  } catch (e) {
    return { status: 0, data: null };
  }
  try {
    return { status: r.status, data: await r.json() };
  } catch (e) {
    // An error may come without a body; a good answer never does.
    return { status: r.ok ? 0 : r.status, data: null };
  }
}

// The options of a request that hands something over.
const posting = (body) => ({ method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });

// What stands in the place of an answer while nothing was asked.
const NOT_ASKED = { status: null, data: null, rev: 0 };

// The latest question of each place of the page, such as `panel:report`, with its answer.
const asked = new Map();
let answers = 0;

// What the server says to `url`: { status, data, rev }, the status null until the first answer is there. `stamp` tells
// when to ask again; the old answer then stays until the new one comes. An answer to a question that is no longer the
// latest of its place is dropped.
function want(place, url, stamp = '') {
  const old = asked.get(place);
  if (old && old.url === url && old.stamp === stamp) return old;
  const kept = old && old.url === url ? old : { status: null, data: null, rev: ++answers };
  const now = { url, stamp, status: kept.status, data: kept.data, rev: kept.rev };
  asked.set(place, now);
  ask(url).then((answer) => {
    if (asked.get(place) !== now) return;
    Object.assign(now, answer, { rev: ++answers });
    redraw();
  });
  return now;
}

// Forgets the answers of every place that begins like this, so that the next look asks anew.
function forget(places) {
  for (const place of [...asked.keys()]) if (place.startsWith(places)) asked.delete(place);
}

const notReached = (status) => (status ? WV.t('ask.failed', { status: String(status) }) : WV.t('ask.lost'));

// Says that a question got no answer; the button asks `again`.
const askAgain = (status, again) => WV.el('div', { class: 'card warn' }, WV.el('p', {}, notReached(status)), WV.button('ask.again', again));

// The page's answer to a question it could not get answered; nothing when the answer is there. `none` is the phrase for
// something that does not exist.
function noAnswer(place, a, none = 'ask.none') {
  if (a.status === 200) return null;
  if (a.status === null) return WV.dim(WV.t('panel.loading'));
  if (a.status === 404) return WV.el('div', { class: 'card' }, WV.t(none));
  return askAgain(a.status, () => { forget(place); redraw(); });
}

// A space goes as `%20`: a plus stands for one only in forms.
const ofRun = (path, run, args = {}) => path + '?' + String(new URLSearchParams({ run, ...args })).replaceAll('+', '%20');

// Live, an agent's state decides when to ask again; a replay's answers stay as they are.
const stampOf = (agents) => (A.mode === 'live' ? agents.map((a) => a.id + a.state + a.end).join() : '');
const stampOfAll = () => (A.board ? stampOf([...A.board.agents.values()]) : '');
