// The board's state at the play head: what each agent does, which machines are busy, which banks glow, which traces
// were used. Events are applied in time order; `animate` decides whether a ball runs for one.
'use strict';

const NEVER = -1e9;
const MINUTE = 60 * 1000;

WV.Board = class {
  // `computer`: whether the computer can be read, which gives it a part of the board.
  constructor(agents, run, info, computer) {
    this.run = run;
    this.agents = new Map(agents.map((a) => [a.id, { ...a, now: null, nowKind: '', waiting: null, waits: new Map(), log: [], last: null, bad: 0 }]));
    this.L = WV.layout(agents, run, info, computer);
    this.machines = {};
    for (const k of this.L.machines) {
      this.machines[k] = { busy: new Map(), ok: 0, bad: 0, pass: 0, fail: 0, commits: 0, flash: NEVER, badFlash: NEVER, uses: 0, users: new Set(), last: [], angle: 0 };
    }
    this.banks = {};
    for (const [k] of WV.BANKS) this.banks[k] = { read: 0, write: 0, rP: NEVER, wP: NEVER, last: null, readers: new Set() };
    this.stations = new Map();
    this.used = new Map();
    this.flashes = [];
    this.ticker = [];
    // The locks as somebody tells them, else the runs that show them: see `locks`.
    this.heldLocks = null;
    this.lockRuns = [];
    this.background = new WV.Background();
    this.t = 0;
    this.phases = WV.phaseTimes(agents);
    this.activePhases = new Set();
    // What the desk did: its steps, the last event of any kind, and the last thing it began.
    this.desk = { steps: 0, log: [], last: null, now: null };
    this.deskP = NEVER;
  }

  station(id) {
    if (!this.stations.has(id)) this.stations.set(id, { t: 0, p: NEVER, ok: null, say: null, count: 0, busy: false });
    return this.stations.get(id);
  }

  // Applies one event. Returns the balls to start (when animating) as {pts, kind, size, bad}.
  apply(e, animate) {
    this.t = Math.max(this.t, e.t);
    if (e.who === 'git') return this.applyGit(e, animate);
    const P = animate ? performance.now() : NEVER;
    const ag = this.agents.get(e.who);
    const actor = e.who === 'desk' ? 'desk' : this.L.slotOf.get(e.who);
    if (ag) this.noteAgent(ag, e);
    this.awaited(e);
    if (e.who === 'desk') {
      this.noteDesk(e);
      if (animate) this.deskP = P;
    }
    const targets = e.target === 'next' ? this.nextOf(ag) : e.target ? [e.target] : [];
    const balls = [];
    for (const target of targets) {
      this.applyTarget(e, ag, WV.targetKey(target), P);
      const part = WV.partFor(this.L, target), pts = actor && WV.route(this.L, actor, part);
      if (!pts) continue;
      this.used.set(actor + '|' + part, { pts, kind: e.kind, p: P });
      if (animate && WV.wantsBall(e)) {
        const back = e.dir === 'back';
        balls.push({ pts: back ? pts.slice().reverse() : pts, kind: e.kind, size: e.size, bad: back && e.ok === false });
      }
    }
    if (animate && actor && WV.failed(e)) {
      const p = this.L.parts.get(actor);
      this.flashes.push({ x: p.cx, y: p.cy, t: P, color: WV.BAD, r: 40 });
    }
    this.note(e, ag);
    return balls;
  }

  noteDesk(e) {
    const { desk } = this;
    const again = WV.sameCall(desk.last, e);
    desk.last = e;
    if (again) return;
    if (e.dir === 'out') { desk.steps++; if (e.kind !== 'other') desk.now = e; }
    if (e.kind !== 'other') WV.keep(desk.log, e, 160);
  }

  // Whether the desk works or waits: the board and its panel say the same.
  deskWorks() {
    return !!this.desk.now && this.t - this.desk.now.t < 5 * MINUTE;
  }

  noteAgent(ag, e) {
    // A call that uses several parts comes as several events, what it mainly does first: the others say nothing more about
    // the agent. `last` holds any event, the log only those with a part of the board.
    const before = ag.last, again = WV.sameCall(before, e);
    ag.last = e;
    if (e.dir === 'out') {
      if (again) return this.logCall(ag, e);
      if (e.kind !== 'other') { ag.now = e.say; ag.nowKind = e.kind; }
      if (e.kind === 'wait') ag.waits.set(e.call, e.t);
      ag.waiting = e.kind === 'wait' ? e.say : null;
    } else if (e.kind === 'wait') {
      ag.waits.delete(e.call);
      if (!ag.waits.size) ag.waiting = null;
    }
    if (WV.failed(e) && !(again && WV.failed(before))) ag.bad++;
    this.logCall(ag, e);
  }

  logCall(ag, e) {
    const last = ag.log[ag.log.length - 1];
    if (e.target && e.kind !== 'other' && !WV.sameCall(last, e)) WV.keep(ag.log, e, 40);
  }

  // A wait came back: a background run is over on every machine it uses, or it is known to run until now.
  awaited(e) {
    const over = this.background.take(e), now = this.background.newest(e.who);
    if (!over && e.kind !== 'wait') return;
    for (const m of Object.values(this.machines)) {
      if (over) m.busy.delete(over);
      else if (e.dir === 'back' && m.busy.has(now)) {
        const b = m.busy.get(now);
        b.until = Math.max(b.until, e.t + 8 * MINUTE);
      }
    }
  }

  // Whether this background run is waited for right now; a call takes ten minutes at most, a few are sent together.
  waitedFor(key, b) {
    const ag = this.agents.get(b.who);
    return !!ag && [...ag.waits.values()].some((t) => this.t - t < 30 * MINUTE) && this.background.newest(b.who) === key;
  }

  applyTarget(e, ag, target, P) {
    const [group, name] = [target.slice(0, 2), target.slice(2)];
    if (group === 'm:') this.applyMachine(this.machines[name], e, P);
    else if (group === 'b:') this.applyBank(this.banks[name], name, e, ag, P);
    else if (this.L.parts.has(target)) {
      this.light(target, e, P);
      if (target === 'owner' && e.dir === 'out') this.light(this.isOver(e.t) ? 'r:report' : 'quest', e, P);
      if (target === 'r:publish' || target === 'r:dry') this.light('r:scan', e, P);
    }
  }

  // Whether the wave has ended by then: only after it a question to the owner is about its result.
  isOver(t) {
    return !!this.run && !this.run.live && t >= this.run.end;
  }

  applyMachine(m, e, P) {
    if (!m) return;
    const key = WV.callKey(e);
    if (e.dir === 'out') {
      m.busy.set(key, { who: e.who, t: e.t, bg: e.bg });
      m.uses++;
      m.users.add(e.who);
      m.flash = P;
      WV.keep(m.last, e, 30);
      return;
    }
    const b = m.busy.get(key);
    if (b && b.bg && !e.over) b.until = e.t + 8 * MINUTE;
    else m.busy.delete(key);
    if (e.ok === false) {
      m.bad++;
      m.badFlash = P;
      // What a program complained about stands nowhere else.
      if (e.kind === 'app') WV.keep(m.last, e, 30);
    } else if (e.ok) m.ok++;
    m.pass += e.pass || 0;
    m.fail += e.fail || 0;
  }

  applyBank(b, name, e, ag, P) {
    if (!b) return;
    if (e.kind === 'write' && e.dir === 'out') {
      b.write++;
      b.wP = P;
      b.last = { e, ag };
      // The desk's notes are steps of the way back.
      const step = { open: 'x:open', rules: 'x:confirm', waves: 'x:next' }[name];
      if (step && e.who === 'desk') this.light(step, e, P);
    } else if (e.kind !== 'write' && e.dir === 'back') { b.read++; b.rP = P; b.readers.add(e.who); }
  }

  light(id, e, P) {
    const s = this.station(id);
    s.t = e.t;
    s.p = P;
    s.count += e.dir === 'out' ? 1 : 0;
    s.say = e.say;
    // A gate's record tells of every step; only its end ends the run.
    s.busy = e.dir === 'out' || (e.who === 'gate' && !e.over);
    if (e.dir === 'back' && e.ok != null) s.ok = e.ok;
    else if (e.dir === 'out') s.ok = null;
  }

  applyGit(e, animate) {
    const pts = WV.route(this.L, e.target, '');
    const P = animate ? performance.now() : NEVER;
    if (pts) this.used.set(e.target, { pts, kind: 'git', p: P });
    if (animate && e.target.startsWith('join:')) {
      const p = this.L.parts.get('rack:' + e.target.split('>')[1]);
      if (p) this.flashes.push({ x: p.cx, y: p.y, t: P, color: WV.KINDS.git, r: 60 });
    }
    WV.keep(this.machines.git.last, e, 30);
    this.machines.git.commits++;
    this.note(e, null);
    return animate && pts ? [{ pts, kind: 'git', size: e.size, bad: false }] : [];
  }

  // Where a finished agent's report goes: the next step that exists, else out of the rack.
  nextOf(ag) {
    if (!ag) return [];
    const rack = this.L.parts.get('rack:' + ag.lane);
    const pre = 'slot:' + ag.lane + ':';
    const to = (step) => rack.slots.filter((s) => s === pre + step || s.startsWith(pre + step + ':'));
    const ORDER = ['scope', 'scout', 'build', 'integrate', 'check', 'fix', 'second', 'branch', 'post:check', 'post:fix', 'post:second'];
    for (const step of ORDER.slice(ORDER.indexOf((ag.post ? 'post:' : '') + ag.role) + 1)) {
      const next = to(step);
      if (next.length) return next;
    }
    return rack.integ || !this.L.integrator ? ['g:A'] : ['rack:' + WV.INTEGRATOR];
  }

  note(e, ag) {
    const last = this.ticker[this.ticker.length - 1];
    if (WV.isNews(e) && !(last && WV.sameCall(last.e, e))) WV.keep(this.ticker, { e, ag }, 60);
  }

  // Busy entries of a machine at board time: a background run stays while its agent waits for it and a while after,
  // forgotten calls drop after 30 minutes.
  busy(k) {
    const busy = this.machines[k].busy;
    for (const [key, b] of busy) {
      const over = b.until ? b.until < this.t && !this.waitedFor(key, b) : this.t - b.t > 30 * MINUTE;
      if (over) busy.delete(key);
    }
    return [...busy.values()];
  }

  // Who uses what a card stands for, and its counts: one machine, or all the programs that share a card.
  busyAt(p) {
    return (p.holds || [p]).flatMap((m) => this.busy(m.key)).sort((a, b) => a.t - b.t);
  }

  counts(p) {
    if (!p.holds) return this.machines[p.key];
    const all = p.holds.map((m) => this.machines[m.key]);
    const sum = (f) => all.reduce((n, m) => n + m[f], 0), latest = (f) => Math.max(...all.map((m) => m[f]));
    return { uses: sum('uses'), bad: sum('bad'), flash: latest('flash'), badFlash: latest('badFlash') };
  }

  // Live, the kernel says which locks are held, or that it cannot; in a replay the runs that take them do. Whoever shows a
  // lock asks here, so that all say the same.
  locks() {
    if (this.heldLocks) return this.heldLocks.slice();
    return ['gate', ...this.L.machines.filter((k) => k.startsWith('dev-'))].map((id) => {
      const lock = WV.lockAt(this.lockRuns, id, this.t);
      return { ...lock, who: lock.by ? WV.shortWho(this, lock.by) : '' };
    });
  }

  // An agent's state at board time (replay) or from the server (live).
  agentState(a, live) {
    // What came with the run was there before anything in it.
    if (live || a.earlier) return a.state;
    if (!a.start || this.t < a.start) return 'none';
    if (this.t < a.end) return a.waiting ? 'idle' : 'running';
    return a.state;
  }

  laneCount(lane, live) {
    const c = { active: 0, done: 0, all: 0 };
    for (const a of this.agents.values()) {
      if (a.lane !== lane) continue;
      const st = this.agentState(a, live);
      c.all++;
      if (st === 'running' || st === 'idle') c.active++;
      else if (st === 'done') c.done++;
    }
    return c;
  }

  // The numbers of agents by state, and the phases that have one at work.
  count(live) {
    const states = { running: 0, idle: 0, done: 0, lost: 0, none: 0 };
    this.activePhases = new Set();
    for (const a of this.agents.values()) {
      const st = this.agentState(a, live);
      states[st]++;
      if (st === 'running' || st === 'idle') this.activePhases.add(a.phase);
    }
    return states;
  }
};

WV.keep = function (list, x, max) {
  list.push(x);
  if (list.length > max) list.shift();
};

// A call that uses several parts comes as one event for each of them; whoever lists calls lists the first.
WV.sameCall = (a, b) => !!a && a.t === b.t && a.who === b.who && a.dir === b.dir && a.call === b.call;

WV.callKey = (e) => e.who + '/' + e.call;

// The calls of each actor that go on after their answer, in the background. A wait does not say for which of them it is: it is
// taken to be for the newest one that is not known to be over. The board's machines and the locks of a replay both ask here.
WV.Background = class {
  constructor() {
    this.open = new Map();
    this.last = null;
  }

  // Takes the events in their order. Returns the call that is over with this one, or nothing.
  take(e) {
    if (e.dir !== 'back' || WV.sameCall(this.last, e)) return '';
    this.last = e;
    const its = this.open.get(e.who) || [];
    if (e.kind === 'wait') return (e.over && its.pop()) || '';
    if (e.bg && !e.over) this.open.set(e.who, [...its, WV.callKey(e)]);
    return '';
  }

  newest(who) {
    const its = this.open.get(who) || [];
    return its[its.length - 1] || '';
  }
};

WV.isWork = (k) => ['build', 'test', 'precheck', 'device', 'app', 'git', 'web'].includes(k);
WV.failed = (e) => e.dir === 'back' && e.ok === false && WV.isWork(e.kind);

WV.wantsBall = function (e) {
  switch (e.kind) {
    case 'read': return e.dir === 'back';
    case 'write': return e.dir === 'out';
    case 'msg': return e.dir === 'out' || e.target === 'script' || e.target === 'owner';
    case 'wait': case 'other': return false;
    default: return true;
  }
};

// When each phase began: its first agent's start.
WV.phaseTimes = function (agents) {
  const out = new Map();
  for (const a of agents) if (a.start > 0 && !(out.get(a.phase) <= a.start)) out.set(a.phase, a.start);
  return out;
};
