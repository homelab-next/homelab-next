// The stations below the racks: what happens to a wave's result, and the ways back to the next wave.
'use strict';

// The rows and their stations. Part B and the release exist only when the project has them.
WV.stationRows = function (info) {
  const gate = ['g:A', ...(info.gate_b ? ['g:B'] : []), 'g:reds', 'r:report', 'r:yes'];
  const back = ['x:try', 'x:open', 'x:next'];
  const loop = ['x:mistake', 'x:rule', 'x:confirm'];
  if (!info.release) return { gate, main: ['r:main', ...back], loop };
  return { gate, main: ['r:main', 'r:dry', 'r:scan', 'r:publish'], back, loop };
};

// Steps that leave no trace in a transcript: they happen in the owner's hands or in the desk's thoughts.
WV.UNSEEN = new Set(['x:try', 'x:mistake', 'x:rule']);

const ROW_X = 330, ROW_W = 1340;

WV.addStations = function (L, add) {
  L.rowsOf = [];
  let y = L.y.gate;
  Object.entries(WV.stationRows(L.info)).forEach(([name, ids], row) => {
    const h = name === 'loop' ? 66 : 84;
    const w = Math.min(270, (ROW_W - (ids.length - 1) * 50) / ids.length);
    const step = (ROW_W - w) / (ids.length - 1);
    ids.forEach((id, i) => add({ id, type: 'station', word: 'station.' + id.replace(':', '.'), row, x: ROW_X + i * step, y, w, h }));
    L.rowsOf.push({ name, ids, y, h });
    y += h + 51;
  });
  L.H = y - 51 + 30;
};
