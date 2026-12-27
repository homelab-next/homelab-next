// The settings of this computer: the memory limit, the places for compilers and tests, the reserve, the projects.
'use strict';

// What Claude, the browser and the desktop need beyond what they use at the moment, in GB.
const SPARE_GB = 3;
// Where their use is not known, this part of the memory should stay free of builds.
const SPARE_PART = 0.2;
// Where the steppers end. The program allows more: these only stop a slip of the finger. More places than this for each
// core gain nothing; a reserve of more than half the memory would mostly let only one build run at a time.
const MOST_PER_CORE = 4, MOST_RESERVE_PART = 0.5;
// The same where the computer's cores or memory are not known.
const CORES_UNKNOWN = 16, MOST_RESERVE_GB = 64;

// The memory in GB: all of it, what the builds of each project use, and what everything else does (null: not known).
function memoryNow() {
  const total = S.data.machine.total == null ? null : gb(S.data.machine.total);
  const m = machineNow();
  const parts = m && m.used != null ? m.used_by.map((u) => ({ name: u.project, gb: gb(u.bytes) }))
    : known().filter((p) => p.used).map((p) => ({ name: p.name, gb: gb(p.used) }));
  const sum = parts.reduce((all, p) => all + p.gb, 0);
  const used = m && m.used != null ? Math.max(gb(m.used), sum) : sum;
  const others = m && m.available != null && total ? Math.max(0, total - gb(m.available) - used) : null;
  return { total, parts, used, others };
}

// What the limit means, as [look, phrase]: a warning when it is below what is in use, or leaves the app too little.
function aboutLimit(limit, now) {
  const left = Math.max(0, Math.round(now.total - limit)), values = { limit, left, used: Math.round(now.used), others: Math.round(now.others || 0) };
  if (limit < now.used) return ['warn', WV.t('set.memory.low', values)];
  if (now.others === null) return left < now.total * SPARE_PART ? ['warn', WV.t('set.memory.tight', values)] : ['', WV.t('set.memory.fine', values)];
  return left < now.others + SPARE_GB ? ['warn', WV.t('set.memory.tight_now', values)] : ['', WV.t('set.memory.fine_now', values)];
}

// The bar with the limit to drag. The slider is a real one, so the keyboard moves it, too; it is made once, because one
// that is replaced while it is dragged lets go.
function memorySection() {
  const big = WV.el('b', {}), segments = WV.el('div', { class: 'segments' }), message = WV.el('div', {});
  const top = WV.el('div', {});
  const slider = WV.el('input', { type: 'range', min: 0, step: 1, oninput: (e) => change('machine', 'memory_gb', Math.max(1, +e.target.value)) });
  const grip = WV.el('div', { class: 'grip' }, WV.el('span', {}));
  const bar = WV.el('div', { class: 'memory' }, segments, slider, grip);
  const at = WV.el('div', { class: 'sec' }, WV.el('div', { class: 'top' }, top, big), bar, message);
  const draw = () => {
    const now = memoryNow(), limit = chosen('machine', 'memory_gb');
    WV.fill(top, 'top', () => [WV.el('h3', {}, WV.t('set.memory')), WV.el('p', {}, WV.t('set.memory.about'))]);
    const scale = Math.max(Math.round(now.total || 0), limit, 1);
    WV.fill(big, [limit, now.total], () => [WV.el('span', {}, String(limit)), WV.el('em', {}, now.total ? WV.t('set.memory.of', { total: Math.round(now.total) }) : WV.t('number.gb', { x: '' }))]);
    slider.max = scale;
    slider.disabled = locked('machine', 'memory_gb');
    if (+slider.value !== limit) slider.value = limit;
    slider.setAttribute('aria-label', WV.t('set.memory_gb'));
    slider.setAttribute('aria-valuetext', WV.t('number.gb', { x: limit }));
    grip.style.left = (limit / scale) * 100 + '%';
    grip.children[0].textContent = WV.t('set.limit');
    WV.fill(segments, [now, limit], () => segmentsOf(now, limit, scale));
    const [look, text] = now.total ? aboutLimit(limit, now) : ['', ''];
    WV.fill(message, [look, text], () => [text ? WV.el('div', { class: 'card ' + look, role: 'status' }, text) : null]);
  };
  return { at, draw };
}

// From the left: what each project's builds use, what they may still take, what stays free, and what everything else uses.
function segmentsOf(now, limit, scale) {
  const segment = (look, width, name, amount, color) => (width <= 0 ? null : WV.el('div', { class: 'seg ' + look, style: `width:${(width / scale) * 100}%;${color ? 'background:' + color : ''}`, title: `${name} ${amount}` },
    // A narrow part has its words in the tooltip alone.
    ...(width / scale > 0.08 ? [name, WV.el('small', {}, amount)] : [])));
  const size = (x) => WV.size(x * WV.GB), others = now.others || 0;
  const known_ = now.parts.reduce((sum, p) => sum + p.gb, 0);
  const may = Math.min(limit, scale - others) - now.used, rest = scale - others - Math.max(limit, now.used);
  return [
    ...now.parts.map((p) => segment('', p.gb, p.name, size(p.gb), WV.projectColor(p.name))),
    segment('', now.used - known_ > 0.05 ? now.used - known_ : 0, WV.t('set.memory.unnamed'), size(now.used - known_), '#7d9c8f'),
    segment('free', may, WV.t('set.memory.may'), size(may)),
    segment('rest', rest, WV.t('set.memory.rest'), size(rest)),
    segment('used', others, WV.t('set.memory.others'), size(others)),
  ];
}

// Who holds places now, as [project, number], and how many wait (null: not known).
function placesNow() {
  const m = machineNow();
  if (!m) return { held: known().filter((p) => p.slots).map((p) => [p.name, p.slots]), waiting: null };
  const held = new Map();
  for (const h of m.holding) held.set(h.project, (held.get(h.project) || 0) + 1);
  return { held: [...held], waiting: m.waiting.length };
}

// More lights than this would only be a pattern.
const LIGHTS = 128, WAITING_LIGHTS = 12;

// The places as lights. They lie in an element of their own: they change with every build that starts or ends, and what is
// typed below them must stay as it is.
function lights({ held, waiting }) {
  const n = chosen('machine', 'slots'), colors = held.flatMap(([name, count]) => Array(count).fill(WV.projectColor(name)));
  const all = Array.from({ length: Math.min(n, LIGHTS) }, (_, i) => WV.el('i', { style: colors[i] ? 'background:' + colors[i] : '' }));
  return [...all, n > LIGHTS ? WV.el('span', {}, '+' + (n - LIGHTS)) : null,
    waiting === null ? null : WV.el('span', {}, WV.t('set.waiting', { n: waiting })),
    ...Array.from({ length: Math.min(waiting || 0, WAITING_LIGHTS) }, () => WV.el('i', { class: 'w' }))];
}

function projectRow(p) {
  const on = isProtected(p), was = !!p.protected;
  const state = on !== was ? WV.t(on ? 'set.protect.next' : 'set.protect.ends')
    : p.building_outside ? WV.t('set.outside')
      : [p.used ? WV.size(p.used) : '', p.slots ? WV.t('set.places', { n: p.slots }) : ''].filter(Boolean).join(' · ') || WV.t('machine.idle');
  return WV.el('div', { class: 'project' },
    WV.el('i', { style: on ? 'background:' + WV.projectColor(p.name) : '' }), WV.el('b', {}, p.name), WV.el('code', { title: p.path }, p.path),
    WV.el('span', { class: on !== was || p.building_outside ? 'warn' : '' }, state),
    WV.button(on ? 'set.remove' : 'set.add', () => protect(p.path, !on), { 'data-k': 'project.' + p.path, disabled: frozen() }));
}

function addFolder() {
  const path = S.folder.trim();
  if (!path || frozen()) return;
  S.folder = '';
  protect(path, true);
}

// `lightsAt`: the element of the lights.
function machinePage(lightsAt) {
  const { cores, projects, total } = S.data.machine;
  // Folders typed here are not known yet.
  const typed = S.draft.protect.filter((path) => !projects.some((p) => p.path === path)).map((path) => ({ name: lastPart(path), path, protected: false }));
  const all = [...projects, ...typed], inside = all.filter(isProtected), outside = all.filter((p) => !isProtected(p));
  const list = (rows, none_) => (rows.length ? rows.map(projectRow) : [WV.dim(WV.t(none_))]);
  const folder = WV.el('input', {
    type: 'text', placeholder: WV.t('set.folder.example'), 'aria-label': WV.t('set.folder'), 'data-k': 'folder', disabled: frozen(),
    oninput: (e) => { S.folder = e.target.value; }, onkeydown: (e) => { if (e.key === 'Enter') addFolder(); },
  });
  folder.value = S.folder;
  return [
    WV.el('div', { class: 'sec' },
      WV.el('div', { class: 'top' },
        WV.el('div', {}, WV.el('h3', {}, WV.t('set.slots.title')), WV.el('p', {}, WV.t('set.slots.about', { n: S.data.machine.defaults.slots }))),
        stepper('machine', 'slots', 1, 1, MOST_PER_CORE * (cores || CORES_UNKNOWN))),
      lightsAt),
    WV.el('div', { class: 'sec' }, settingRow('reserve_gb', 'set.reserve.about', stepper('machine', 'reserve_gb', 1, 0, total ? Math.floor(gb(total) * MOST_RESERVE_PART) : MOST_RESERVE_GB))),
    WV.el('div', { class: 'sec' },
      WV.el('h3', {}, WV.t('set.projects')), WV.el('p', {}, WV.t('set.projects.about')), ...list(inside, 'set.projects.none'),
      WV.el('h3', {}, WV.t('set.outside.title')), ...list(outside, 'set.outside.none'),
      WV.el('div', { class: 'add' }, folder, WV.button('set.add', addFolder, { 'data-k': 'folder.add', disabled: frozen() }))),
  ];
}
