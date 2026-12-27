// The settings page in the large view: its two pages, the foot with every change, and the controls they share.
'use strict';

// A number with − and +. `step` and the limits are in the value's own unit. What holds may lie above `most`, set by hand in
// the file: it must be possible to lower it step by step, and to come back to it.
function stepper(part, key, step, min, most) {
  const v = chosen(part, key), off = locked(part, key), max = Math.max(most, holds(S.data, part, key) || 0);
  const button = (sign, d, word) => WV.el('button', {
    'data-k': key + d, 'aria-label': WV.t(word), disabled: off || (d < 0 ? v <= min : v >= max),
    onclick: () => change(part, key, WV.clamp(v + d * step, min, max)),
  }, sign);
  return WV.el('div', { class: 'step', role: 'group', 'aria-label': WV.t('set.' + key) },
    button('−', -1, 'set.less'), WV.el('output', {}, inWords(key, v)), button('+', 1, 'set.more'));
}

// One of a few values. One that holds today and is none of them is offered, too.
function pick(key, options) {
  const v = chosen('project', key), today = holds(S.data, 'project', key);
  const all = today == null || options.includes(today) ? options : [...options, today];
  return WV.pick(WV.t('set.' + key), v, all.map((x) => ({ value: x, text: inWords(key, x) })), (x) => change('project', key, x),
    { key, off: locked('project', key) });
}

const settingRow = (key, about, control, values) => WV.el('div', { class: 'setting' },
  WV.el('div', {}, WV.el('strong', {}, WV.t('set.' + key)), WV.el('p', {}, WV.t(about, values))), control);

function tabButton(tab, about) {
  return WV.el('button', { class: S.tab === tab ? 'on' : '', 'data-k': 'tab.' + tab, onclick: () => updateSettings({ tab }) },
    WV.t('set.' + tab), WV.el('small', {}, about));
}

function foot() {
  const changes = changesToSave(), n = changes.length;
  const what = !S.data.writable ? [whyNot(S.data.why_not)]
    : n ? changes.map((c) => WV.el('span', { class: 'delta' }, c.label + ': ' + c.from + ' → ', WV.el('b', {}, c.to)))
      : [WV.t(S.tab === 'machine' ? 'set.when.machine' : 'set.when.project')];
  return [
    S.news ? newsCard(S.news) : null,
    isTyped() ? WV.el('div', { class: 'open' }, WV.t('set.entry.open', { list: WV.t('set.' + S.edit.list) })) : null,
    WV.el('div', { class: 'what' }, ...what),
    WV.button('set.reset', resetSettings, { disabled: (!n && !S.edit) || S.saving, 'data-k': 'reset' }),
    WV.button(S.saving ? 'set.saving' : 'set.save', saveSettings, { class: 'go', disabled: !n || frozen(), 'data-k': 'save' }),
  ];
}

VIEWS.settings = {
  params: [],
  // Read anew every time it is opened; what the owner changed before is still there.
  opened: loadSettings,
  build() {
    this.memory = memorySection();
    this.lights = WV.el('div', { class: 'lights' });
    return [WV.el('div', { class: 'lst' }), WV.el('div', { class: 'main' }, this.memory.at, WV.el('div', {})), WV.el('div', { class: 'foot' })];
  },
  draw(o, [nav, main, foot_], info) {
    const [memoryAt, rest] = main.children;
    WV.fill(info, 'none', () => []);
    memoryAt.classList.toggle('hidden', !S.data || S.tab !== 'machine');
    WV.fill(nav, [S.tab, S.data && S.data.project.name], () => [
      tabButton('machine', WV.t('set.machine.about')), tabButton('project', S.data ? S.data.project.name : ''),
    ]);
    if (!S.data) {
      WV.fill(foot_, 'none', () => []);
      WV.fill(rest, ['none', S.status], () => [S.status === null ? WV.dim(WV.t('panel.loading')) : askAgain(S.status, loadSettings)]);
      return WV.t('set.title');
    }
    if (S.tab === 'machine') {
      const now = placesNow();
      this.memory.draw();
      WV.fill(this.lights, [S.rev, now], () => lights(now));
    }
    WV.fill(rest, [S.rev, S.tab], () => (S.tab === 'machine' ? machinePage(this.lights) : projectPage()));
    WV.fill(foot_, [S.rev, S.tab, isTyped()], foot);
    toTop(main, S.tab);
    return WV.t('set.title');
  },
};
