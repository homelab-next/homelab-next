// Reads a unified diff, as git writes it, into rows: { look, n, text }. `look` is add, del, same, hunk or note; `n` the
// line's number, in the old file for a removed line. How many lines a hunk has is in its first line: only so a removed
// line `-- x` is told from the `--- x` that begins the next file.
'use strict';

const HUNK = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/;
// Lines before the first hunk that say nothing new: the path stands above the patch.
const PLAIN_HEAD = /^(diff |index |--- |\+\+\+ )/;

WV.readDiff = function (patch) {
  const rows = [];
  let before = 0, after = 0, left = 0, right = 0, head = true;
  const lines = patch.split('\n');
  // The last line ends with a line break, too: nothing stands behind it.
  if (lines[lines.length - 1] === '') lines.pop();
  for (const line of lines) {
    const row = (look, n, text) => rows.push({ look, n, text });
    const c = line[0];
    if (c === '\\') row('note', 0, line.slice(2));
    else if (left > 0 || right > 0) {
      if (c === '+' && right > 0) { right--; row('add', after++, line.slice(1)); } else if (c === '-' && left > 0) {
        left--;
        row('del', before++, line.slice(1));
      } else {
        left--;
        right--;
        before++;
        row('same', after++, line.slice(1));
      }
    } else {
      const m = HUNK.exec(line);
      if (m) {
        [before, left, after, right] = [+m[1], m[2] === undefined ? 1 : +m[2], +m[3], m[4] === undefined ? 1 : +m[4]];
        head = false;
        row('hunk', 0, line);
      } else if (line.startsWith('diff ')) head = true;
      // Everything else as it stands there, such as a merge's combined diff with its `@@@`.
      else if (!head || !PLAIN_HEAD.test(line)) row('note', 0, line);
    }
  }
  return rows;
};

const SIGN = { add: '+ ', del: '− ', same: '  ', hunk: '', note: '' };

// The diff as elements: the first `n` rows, the rest on request.
WV.diff = (rows, key, n) => WV.el('div', { class: 'diff' }, ...WV.some(rows, key, n, (r) => WV.el(
  'div', { class: r.look }, WV.el('s', {}, r.n || ''), SIGN[r.look] + r.text,
)));
