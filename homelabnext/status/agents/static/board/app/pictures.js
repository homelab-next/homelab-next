// Pictures the wave changed: before and after side by side, and one alone in its full size over the view.
'use strict';

// One side of a change. Its size in pixels is known when it is there, and it is fetched only when it comes into view: the
// address must come after the word that says so.
function pictureOf(label, p, name) {
  const size = WV.fileSize(p.bytes || 0), says = WV.el('figcaption', {}, WV.t(label) + ' · ' + size);
  // Of a picture that Git keeps elsewhere there is only its size.
  if (!p.url) return WV.el('figure', {}, WV.el('div', { class: 'path sub' }, WV.t(p.why === 'lfs' ? 'changes.picture.elsewhere' : 'changes.picture.too_large')), says);
  const button = WV.el('button', { class: 'look', title: WV.t('changes.picture.whole'), onclick: () => showPicture(p.url, name, button) });
  // Without a word in its place a slow picture looks like an empty one.
  const wait = WV.el('span', { class: 'path sub' }, WV.t('panel.loading'));
  button.append(wait, WV.el('img', {
    loading: 'lazy', decoding: 'async', alt: name, src: p.url,
    onload: ({ target: { naturalWidth: w, naturalHeight: h } }) => {
      button.className = 'look there';
      wait.remove();
      // A drawing can come without a size of its own.
      if (w && h) says.textContent = [WV.t(label), WV.t('changes.picture.pixels', { w, h }), size].join(' · ');
    },
    onerror: () => button.replaceWith(WV.el('div', { class: 'path sub' }, WV.t('changes.picture.broken'))),
  }));
  return WV.el('figure', {}, button, says);
}

// The pictures of a change, `{ before, after }`, or nothing where it has none.
WV.pictures = function (picture, path) {
  if (!picture || (!picture.before && !picture.after)) return null;
  const { before, after } = picture, name = fileName(path);
  return WV.el('div', { class: 'pictures' },
    before ? pictureOf(after ? 'changes.picture.before' : 'changes.picture.deleted', before, name) : null,
    after ? pictureOf(before ? 'changes.picture.after' : 'changes.picture.new', after, name) : null);
};

// ---- in full size ----
let pictureFrom = null;

const pictureIsOpen = () => !$('picture').classList.contains('hidden');

// `from`: the button that opened it, which gets the keyboard back.
function showPicture(url, name, from) {
  pictureFrom = from;
  $('picture').replaceChildren(WV.el('button', { class: 'whole', title: WV.t('large.close'), 'aria-label': name + ' – ' + WV.t('large.close') }, WV.el('img', { alt: name, src: url })));
  $('picture').classList.remove('hidden');
  // Nothing behind it can be reached until it is closed.
  $('large-sheet').inert = true;
  $('picture').children[0].focus();
}

function closePicture() {
  if (!pictureIsOpen()) return;
  $('picture').classList.add('hidden');
  $('picture').replaceChildren();
  $('large-sheet').inert = false;
  // The list may have been drawn anew meanwhile, and the button with it.
  ($('large-body').contains(pictureFrom) ? pictureFrom : $('large-sheet')).focus({ preventScroll: true });
  pictureFrom = null;
}
