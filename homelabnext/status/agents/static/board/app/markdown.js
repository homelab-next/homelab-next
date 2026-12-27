// A small reader for Markdown: headings, paragraphs, lists, tables, code, bold, and links as text with their address.
// Everything is made with WV.el; HTML in the text stays text. The text can be a megabyte long and of any shape, so nothing
// here calls itself, and nothing looks through the same stretch twice.
'use strict';

// A line with another backtick behind the first ones is `code` in a line, and opens no block.
const FENCE = /^ *(```+(?=[^`]*$)|~~~+)/, HEADING = /^ {0,3}(#{1,6}) +(.*)$/s, ITEM = /^( *)([-*+]|\d{1,9}[.)])(?: +(.*))?$/s;
const RULE_LINE = /^ {0,3}([-*_])(?: *\1){2,} *$/, TABLE_LINE = /^ *\|?(?: *:?-+:? *\|)+(?: *:?-+:? *)?$/;
// A line above this length is no line of a table's dashes; the pattern would take long to find that out.
const DASHES = 2000;
// How deep lists may lie in each other; a deeper item stays at the last level.
const DEEPEST = 10;
// How much is drawn at first: blocks of a text, rows of a table. The rest comes on request.
WV.BLOCKS_AT_ONCE = 1500;
const ROWS_AT_ONCE = 400;
// The rows of all tables of a text together.
WV.ROWS_OF_ALL = 1500;
// How many columns a table has at most, and how many pieces of code, bold and plain text one paragraph; what comes behind
// them is named, or stays plain text. No text that somebody reads comes near them.
const MOST_COLUMNS = 50, MOST_PIECES = 1000;

// The text's blocks in order: { type, text, … } with `line`, where it begins. What stands between <!-- and --> is left out.
WV.blocks = function (text) {
  const out = [], lines = text.split(/\r\n?|\n/);
  let open = null;
  const add = (b) => { out.push(b); return b; };
  for (let i = 0; i < lines.length; i++) {
    let line = lines[i];
    const fence = FENCE.exec(line);
    if (fence) {
      const code = [], end = fence[1], at = i;
      while (++i < lines.length && !lines[i].trim().startsWith(end)) code.push(lines[i]);
      add({ type: 'code', text: code.join('\n'), line: at });
      open = null;
      continue;
    }
    const from = line.indexOf('<!--');
    // Inside `code` it is a word like others.
    if (from >= 0 && !line.slice(0, from).includes('`')) {
      let to = line.indexOf('-->', from + 4), rest = to >= 0 ? line.slice(to + 3) : '';
      while (to < 0 && ++i < lines.length) {
        to = lines[i].indexOf('-->');
        if (to >= 0) rest = lines[i].slice(to + 3);
      }
      line = line.slice(0, from) + rest;
      if (!line.trim()) continue;
    }
    if (!line.trim()) { open = null; continue; }
    const heading = HEADING.exec(line), item = ITEM.exec(line);
    if (heading) {
      add({ type: 'heading', level: heading[1].length, text: heading[2].trim(), line: i });
      open = null;
    } else if (RULE_LINE.test(line)) open = null;
    else if (item) open = add({ type: 'item', indent: item[1].length, number: parseInt(item[2], 10) || 0, text: item[3] || '', line: i });
    else if (line.includes('|') && i + 1 < lines.length && lines[i + 1].includes('|') && lines[i + 1].length < DASHES && TABLE_LINE.test(lines[i + 1])) {
      const table = add({ type: 'table', head: cells(line), rows: [], line: i++, text: '' });
      while (i + 1 < lines.length && lines[i + 1].includes('|')) table.rows.push(cells(lines[++i]));
      open = null;
    } else {
      const quote = line.trim().startsWith('>'), words = quote ? line.trim().slice(1).trim() : line.trim();
      if (open) open.text += ' ' + words; else open = add({ type: quote ? 'quote' : 'text', text: words, line: i });
    }
  }
  return out;
};

// A table's row; `\|` is a bar inside a cell.
function cells(line) {
  const out = [''];
  const s = line.trim().replace(/^\|/, '');
  for (let i = 0; i < s.length; i++) {
    if (s[i] === '\\' && s[i + 1] === '|') { out[out.length - 1] += '|'; i++; } else if (s[i] === '|') out.push('');
    else out[out.length - 1] += s[i];
  }
  if (!out[out.length - 1].trim()) out.pop();
  return out.map((c) => c.trim());
}

// Text with `code`, **bold** and [links](address) as elements and strings.
WV.inline = function (s) {
  const out = [], next = {};
  let bold = null, plain = '', pieces = 0;
  // Where a mark comes next, looked for once: a text of nothing but open marks must not take for ever.
  const find = (mark, from) => {
    if (next[mark] === undefined || (next[mark] >= 0 && next[mark] < from)) next[mark] = s.indexOf(mark, from);
    return next[mark];
  };
  const put = (x) => { pieces++; (bold || out).push(x); };
  const flush = () => { if (plain) put(plain); plain = ''; };
  for (let i = 0; i < s.length;) {
    if (pieces >= MOST_PIECES) {
      plain += s.slice(i);
      break;
    }
    if (s[i] === '`') {
      let ticks = '`';
      while (s[i + ticks.length] === '`') ticks += '`';
      const end = ticks.length < 4 ? find(ticks, i + ticks.length) : -1;
      if (end >= 0) {
        flush();
        put(WV.el('code', {}, s.slice(i + ticks.length, end).trim() || ' '));
        i = end + ticks.length;
      } else { plain += ticks; i += ticks.length; }
    } else if (s.startsWith('**', i) && (bold || find('**', i + 2) >= 0)) {
      flush();
      if (bold) { out.push(WV.el('b', {}, bold)); bold = null; pieces++; } else bold = [];
      i += 2;
    } else if (s[i] === '[') {
      const mid = find('](', i + 1), end = mid < 0 ? -1 : find(')', mid + 2);
      if (end < 0 || find(']', i + 1) !== mid) { plain += s[i++]; continue; }
      const name = s.slice(i + 1, mid), to = s.slice(mid + 2, end);
      plain += name.replace(/[`*]/g, '') + (name === to ? '' : ' (' + to + ')');
      i = end + 1;
    } else if (s[i] === '\\' && /[!-/:-@[-`{-~]/.test(s[i + 1] || '')) { plain += s[i + 1]; i += 2; } else plain += s[i++];
  }
  flush();
  // A mark that was opened and not closed is no bold text.
  return bold ? [...out, '**', ...bold] : out;
};

// A row that is shorter than the head ends with one cell over the rest of its width: filled up cell by cell, a small text
// could make millions of them. `room`: how many rows the text's tables may still have at once.
function tableOf(b, key, room) {
  const width = Math.min(b.head.length, MOST_COLUMNS), more = b.head.length - width;
  const row = (tag, r) => WV.el('tr', {}, r.slice(0, width).map((c) => WV.el(tag, {}, WV.inline(c))),
    r.length < width ? WV.el(tag, { colspan: width - r.length }) : null);
  const n = Math.min(ROWS_AT_ONCE, room.rows), [first, rest] = WV.first(b.rows, `${key}.table.${b.line}`, n);
  room.rows -= Math.min(n, b.rows.length);
  return WV.el('div', { class: 'wide' },
    WV.el('table', {}, WV.el('thead', {}, row('th', b.head)), WV.el('tbody', {}, first.map((r) => row('td', r)))),
    rest,
    more ? WV.dim(WV.t('docs.more_columns', { n: more })) : null,
    b.rows.length ? null : WV.dim(WV.t('docs.no_rows')));
}

const BLOCK = {
  heading: (b) => WV.el('h' + Math.min(6, b.level + 1), {}, WV.inline(b.text)),
  text: (b) => WV.el('p', {}, WV.inline(b.text)),
  quote: (b) => WV.el('blockquote', {}, WV.inline(b.text)),
  code: (b) => WV.el('pre', {}, b.text),
  table: tableOf,
};

// Blocks as elements; items that follow each other become lists in lists. `key`: for what is unfolded.
function blocksToElements(blocks, key, room) {
  const out = [];
  let lists = [];
  for (const b of blocks) {
    if (b.type !== 'item') {
      lists = [];
      out.push(BLOCK[b.type](b, key, room));
      continue;
    }
    while (lists.length > 1 && lists[lists.length - 1].indent > b.indent) lists.pop();
    const top = lists[lists.length - 1], tag = b.number ? 'ol' : 'ul';
    if (!top || (top.indent < b.indent && lists.length < DEEPEST) || (top.tag !== tag && top.indent >= b.indent)) {
      const list = { indent: b.indent, tag, at: WV.el(tag, {}), item: null };
      const deeper = top && top.indent < b.indent;
      if (top && !deeper) lists.pop();
      const parent = lists[lists.length - 1];
      if (parent) parent.item.append(list.at); else out.push(list.at);
      lists.push(list);
    }
    const list = lists[lists.length - 1];
    list.item = WV.el('li', { value: b.number || null }, WV.inline(b.text));
    list.at.append(list.item);
  }
  return out;
}

// The first `n` of many blocks as elements, and a button for more of them. Several parts of one text share their `room`.
WV.someBlocks = function (blocks, key, n = WV.BLOCKS_AT_ONCE, room = { rows: WV.ROWS_OF_ALL }) {
  const [first, rest] = WV.first(blocks, key, n);
  return [...blocksToElements(first, key, room), rest].filter(Boolean);
};

WV.markdown = (text, key) => WV.someBlocks(WV.blocks(text), key);
