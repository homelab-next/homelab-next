// How a list is sorted: what was chosen, kept in the browser like the language, and the sorting itself.
'use strict';

const sortPlace = (list) => 'wave-viewer.sort.' + list;

// What was chosen for a list the last time, { by, turned }; `ways` are the ways there are, the first one holds until
// somebody chooses. What stands in the browser can be from another version, or anything.
WV.sortOf = function (list, ways) {
  let kept = null;
  try {
    kept = JSON.parse(localStorage.getItem(sortPlace(list)));
  } catch (e) {
    console.warn(e);
  }
  return kept && ways.includes(kept.by) ? { by: kept.by, turned: kept.turned === true } : { by: ways[0], turned: false };
};
WV.keepSort = (list, sort) => localStorage.setItem(sortPlace(list), JSON.stringify(sort));

// Whether a list runs from the largest on: `ways[by].down` says so of a way as it is, and `turned` turns it round.
WV.falls = (ways, { by, turned }) => !!ways[by].down !== turned;

const collator = new Intl.Collator('en', { numeric: true });
const inOrder = (a, b) => (typeof a === 'string' ? collator.compare(a, b) : a - b);

// The rows by `value(row)`, a text or a number, from the smallest on or the other way round. Rows with the same value keep
// their order in both directions, and those without one (null) stand last in both.
WV.sorted = function (rows, value, down) {
  const all = rows.map((row, i) => ({ row, i, v: value(row) }));
  all.sort((a, b) => {
    if (a.v === null || b.v === null) return (a.v === null) - (b.v === null) || a.i - b.i;
    return (down ? inOrder(b.v, a.v) : inOrder(a.v, b.v)) || a.i - b.i;
  });
  return all.map((x) => x.row);
};
