// Who did something: an agent of the wave, the desk, the owner, or a label the page does not know.
'use strict';

// Fixed names of those who are no agents of the wave. A test somebody ran by hand has no name at all.
const NAMED = { desk: 'part.desk', owner: 'part.owner', 'gate a': 'station.g.A', 'gate b': 'station.g.B', '': 'who.person' };

// By the agent's id where there is one, else by the label. Labels repeat when an agent was started twice: the later one.
WV.who = function (board, id, label) {
  const agents = board ? [...board.agents.values()] : [];
  const a = agents.find((x) => x.id === id) || agents.filter((x) => label && x.label === label).pop();
  if (a) return { id: a.id, name: WV.agentName(a), color: WV.roleColor(a.role) };
  const known = label == null ? id || '' : label;
  return { id: '', name: NAMED[known] === undefined ? known : WV.t(NAMED[known]), color: WV.roleColor(known) };
};

// A project's colour: the shown project has the first, the others follow as they appear.
const PROJECT_COLORS = ['#4dffb0', '#5fb8ff', '#c9a2ff', '#ffb347', '#ff7ad9', '#ffd84a', '#7fe3ff', '#c0c8d0'];
const projects = [];
WV.projectColor = function (name) {
  if (!projects.includes(name)) projects.push(name);
  return PROJECT_COLORS[projects.indexOf(name) % PROJECT_COLORS.length];
};
