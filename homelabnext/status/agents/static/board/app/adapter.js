// SPDX-License-Identifier: Apache-2.0
// Answers the page from the hub's two data routes (docs/adr/0067), in place of wave-viewer's server: it asks
// /board/runs.json and /board/events.json and gives the page the shapes it expects. It only reads. Live, it asks every
// three seconds while the page is visible and not at all while it is hidden; no stream stays open.
'use strict';
{
  const RUNS = '/board/runs.json', EVENTS = '/board/events.json', EVERY = 3000, WAIT = 20000, MOST_PAGES = 40;
  // What a page left open keeps of the live run, and how often somebody joining may make it read everything again.
  const MOST_HELD = 20000, REREAD = 60000;
  // Every id of an agent from the hub gets a prefix, so that no session is taken for one of the page's own parts
  // (`desk`, `git`, `gate`, `owner`). lab.js takes it off where an id is shown.
  const OWN = 'a~', own = (id) => (id ? OWN + id : id);
  WV.hubId = (id) => (id.startsWith(OWN) ? id.slice(OWN.length) : id);
  // The hub's states as the page's own code knows them; lab.js adds the word and the colour of each.
  const STATES = { working: 'running', waiting: 'idle', done: 'done', stuck: 'stuck', errored: 'lost' };
  const INFO = { project: '', demo: false, notes: [], devices: [], programs: [], gate_b: true, release: true };

  const get = async (url) => {
    const r = await fetch(url, { credentials: 'same-origin', cache: 'no-store', signal: AbortSignal.timeout(WAIT) });
    if (!r.ok) throw Object.assign(new Error('not answered'), { status: r.status });
    return r.json();
  };

  // A tool without a part of the board keeps its name: it is aimed at a part that does not exist, so it has no trace.
  function event(sent) {
    const e = { ...sent, who: own(sent.who) };
    if (e.kind === 'other' && e.target === 'm:broker') return { ...e, kind: 'precheck' };
    if (e.kind === 'other') return { ...e, kind: 'tool', target: 'tool' };
    if (e.kind === 'msg' && e.call && !e.target) return { ...e, target: 'tool' };
    return e;
  }

  // A lane is called what the hub titles it; its long id is not shown.
  function shape(doc) {
    const names = new Map(), taken = new Set(['IN']);
    for (const lane of doc.run.lanes) {
      const title = lane.title || lane.id;
      let name = title;
      for (let n = 2; taken.has(name); n++) name = `${title} (${n})`;
      taken.add(name);
      names.set(lane.id, name);
    }
    return {
      run: { ...doc.run, lanes: doc.run.lanes.map((l) => ({ id: names.get(l.id), title: '', after: '' })) },
      agents: doc.agents.map((a) => ({ ...a, id: own(a.id), parent: own(a.parent), lane: names.get(a.lane), state: STATES[a.state] || 'stuck' })),
      events: doc.events.map(event),
      notes: doc.truncated ? [{ key: 'note.truncated' }] : [],
    };
  }

  const byTime = (events) => events.sort((a, b) => a.t - b.t);

  // The cursor `next` is the hub's own text: it is sent back as it came and never read. '0' is the start.
  const ask = (run, after) => get(`${EVENTS}?${new URLSearchParams({ run, after })}`);
  const ids = (doc) => new Set(doc.agents.map((a) => a.id));
  // Somebody who was not in the answer before may have earlier events that were not asked for.
  const joined = (doc, before) => doc.agents.some((a) => !before.has(a.id));

  // All of one run from its start, over as many answers as it takes. `first` is an answer that already starts there.
  // `stop` ends it between two of them.
  async function whole(run, stop = () => false, first = null) {
    let doc = first || await ask(run, '0'), events = [], before = null, again = true;
    for (let page = 0; page < MOST_PAGES; page++) {
      if (doc.reset) events = [];
      else if (again && before && joined(doc, before)) {
        events = [];
        again = false; // once: where somebody joins on every page there would be no end
        doc = await ask(run, '0');
        continue;
      }
      events = events.concat(doc.events);
      if (!doc.more) return { ...shape({ ...doc, events }), events: byTime(events.map(event)), next: doc.next, known: ids(doc), from: doc.from, to: doc.to };
      if (stop()) break;
      before = ids(doc);
      doc = await ask(run, String(doc.next));
    }
    throw new Error('not all of it');
  }

  // The events of the run that is followed live, for an agent's steps.
  let kept = [];

  WV.Stream = class {
    constructor() {
      this.on = {};
      this.readyState = 1;
      this.closed = this.busy = false;
      this.after = '0';
      this.known = null; // who was in the answer before
      this.behind = false; // somebody joined whose earlier events are not here
      this.reread = -Infinity; // when a join last made everything be read again
      this.timer = null;
      this.seen = () => this.next(0);
      document.addEventListener('visibilitychange', this.seen);
      this.next(0);
    }

    addEventListener(name, act) { (this.on[name] = this.on[name] || []).push(act); }

    close() {
      this.closed = true;
      clearTimeout(this.timer);
      document.removeEventListener('visibilitychange', this.seen);
    }

    // The next question, unless one is under way, the page is hidden or the stream is closed.
    next(ms) {
      clearTimeout(this.timer);
      if (!this.closed && !this.busy && !document.hidden) this.timer = setTimeout(() => this.poll(), ms);
    }

    tell(name, data) {
      if (!this.closed) for (const act of this.on[name] || []) act({ data: JSON.stringify(data) });
    }

    stopped() { return this.closed || document.hidden; }

    async anew(first) {
      const s = await whole('now', () => this.stopped(), first);
      if (this.closed) return;
      this.after = String(s.next);
      this.known = s.known;
      this.behind = false;
      kept = s.events.slice(-MOST_HELD);
      this.tell('snapshot', { run: s.agents.length ? s.run : null, agents: s.agents, events: kept, locks: [], noticed: [], machine: null, skipped: 0, notes: s.notes });
      loadRuns();
    }

    async more() {
      for (;;) {
        const doc = await ask('now', this.after);
        // The cursor was not good any more: the answer starts from the beginning and replaces what is held.
        if (doc.reset) return this.anew(doc);
        if (joined(doc, this.known)) this.behind = true;
        if (this.behind && Date.now() - this.reread >= REREAD) {
          this.reread = Date.now();
          return this.anew();
        }
        const s = shape(doc);
        this.after = String(doc.next);
        this.known = ids(doc);
        kept = kept.concat(s.events).slice(-MOST_HELD);
        this.tell('agents', s.agents);
        if (s.agents.length) this.tell('run', s.run);
        this.tell('events', byTime(s.events));
        if (!doc.more || this.stopped()) return null;
      }
    }

    async poll() {
      this.busy = true;
      try {
        // Without anybody on the board there is nothing to go on from.
        if (this.known && this.known.size) await this.more(); else await this.anew();
        if (this.onopen) this.onopen();
      } catch (e) {
        if (this.onerror && !this.stopped()) this.onerror();
      }
      this.busy = false;
      this.next(EVERY);
    }
  };

  const ANSWERS = {
    '/api/info': () => INFO,
    '/api/runs': () => get(RUNS),
    // The viewer's `after`, hours behind the end, has no meaning here: a replay is the whole run.
    '/api/replay': async (q) => {
      const s = await whole(q.get('run'));
      return { run: s.run, agents: s.agents, events: s.events, from: s.from, to: s.to, skipped: 0, noticed: [], notes: s.notes };
    },
    '/api/agent': (q) => kept.filter((e) => e.who === q.get('id')),
  };

  // Everything that would write, and everything the hub has no data for, is not there.
  WV.server = async function (url, options) {
    const { pathname, searchParams } = new URL(url, location.origin);
    let status = 404, data = null;
    if (options && options.method && options.method !== 'GET') status = 403;
    else if (Object.hasOwn(ANSWERS, pathname)) {
      try {
        data = await ANSWERS[pathname](searchParams);
        status = 200;
      } catch (e) {
        status = e.status || 0;
        if (!status) throw e;
      }
    }
    return { status, ok: status === 200, json: async () => data };
  };
}
