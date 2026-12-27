// Which lock was held from when to when in a wave that is over, worked out from the runs that take one. Nobody wrote the
// locks down, so a lock that no run shows is not known.
'use strict';

const GATES = ['g:A', 'g:B'];
// The lock that a call takes by itself, told by the part it talks to: `device hold` or `reds rerun`, also in a script of the
// agent's own. What a gate held, its record tells.
const lockOf = (target) => (target.startsWith('m:dev-') ? target.slice(2) : target === 'g:reds' ? 'gate' : '');

// The runs in the order in which they got their lock: {id, who, from, to, ends}. `who` is the actor, or empty when nobody can
// say it. Without `ends` nothing tells how the run ended, and `to` is the last that was heard of it.
WV.lockRuns = function (events) {
  const gates = new Map(), calls = [], asked = [], open = new Map(), heard = new Map(), background = new WV.Background();
  for (const e of events) {
    heard.set(e.who, e.t);
    if (e.who === 'gate') {
      // The record of a gate: `gate-a-2/start`, `gate-a-2/step0`, `gate-a-2/end`.
      const name = e.call.split('/')[0];
      if (!gates.has(name)) gates.set(name, { id: 'gate', who: '', from: e.t, to: e.t, ends: false, target: e.target });
      Object.assign(gates.get(name), { to: e.t, ends: !!e.over });
      continue;
    }
    // A call that uses several parts comes as one event for each of them, and may take more than one lock.
    const key = WV.callKey(e), its = open.get(key) || [], over = background.take(e);
    if (e.dir === 'out') {
      const id = lockOf(e.target), call = { id, target: e.target, who: e.who, from: e.t, to: Infinity, ends: false };
      if (!id && !GATES.includes(e.target)) continue;
      (id ? calls : asked).push(call);
      open.set(key, [...its, call]);
      continue;
    }
    // One in the background goes on after its answer.
    for (const ended of [!e.bg || e.over ? key : '', over]) {
      for (const c of open.get(ended) || []) Object.assign(c, { to: e.t, ends: true });
      open.delete(ended);
    }
  }
  for (const g of gates.values()) {
    // Several may have waited for the lock. Whoever was answered before the record ended had given up; of the others the one that
    // had it was answered first. One whose gate ran in the background is answered by its wait, which can come too late for that.
    const near = asked.filter((c) => c.target === g.target && !c.had && c.from <= g.from && g.from <= c.to).sort((a, b) => a.to - b.to);
    const by = (g.ends && near.find((c) => c.to >= g.to)) || near[0];
    if (!by) continue;
    by.had = true;
    g.who = by.who;
  }
  for (const c of calls) if (!c.ends) c.to = heard.get(c.who);
  // A gate's record begins when the gate has its lock. A call may first have waited for whoever had it, or in vain: as one at a
  // time holds a lock, those that ended before it or whose record says when they ran came first.
  const runs = [...gates.values()];
  for (const c of [...calls].sort((a, b) => a.to - b.to)) {
    const before = runs.filter((r) => r.id === c.id && r.from < c.to && r.to > c.from);
    const from = Math.max(c.from, ...before.map((r) => r.to));
    if (from < c.to || !before.length) runs.push({ ...c, from });
  }
  return runs.sort((a, b) => a.from - b.from);
};

// A lock at a moment of the replay, with the runs that had it until then.
WV.lockAt = function (runs, id, t) {
  const its = runs.filter((r) => r.id === id), begun = its.filter((r) => r.from <= t);
  const now = begun.filter((r) => t < r.to).pop(), last = begun[begun.length - 1];
  const lost = !its.length || (!now && !!last && !last.ends);
  return { id, state: now ? 'held' : lost ? 'unknown' : 'free', by: now ? now.who : '', since: now ? now.from : null, runs: begun };
};
