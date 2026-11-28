/* The polled parts of a page (htmx, hx-swap="outerHTML": the Jobs list, a job's lanes, the Scope domains, the analyst's
   status, the activity strip). A poll that finds nothing changed is answered 204 and htmx swaps nothing. When something did change, the
   new copy of the part replaces the old one, which would put every scrolled table inside it back at its start: so the
   scroll position of each scrolling box (.scroll) in the part is kept just before the swap and put back on the matching
   box of the new copy right after it, in the same task (htmx fires htmx:afterSwap synchronously after the DOM change,
   before the browser paints). Keyboard focus is kept by htmx itself: the links and buttons inside a polled part have
   stable ids, and htmx focuses the element with the same id after a swap. The activity strip (base.html) polls only
   while the tab is visible: its request is cancelled in htmx:beforeRequest while the document is hidden (htmx's own
   trigger filters are expressions, which need eval, and the page's htmx configuration turns eval off). */
(() => {
  'use strict';

  let kept = null;

  document.addEventListener('htmx:beforeRequest', (e) => {
    const elt = e.detail && e.detail.elt;
    if (document.hidden && elt && elt.id === 'activity-live') e.preventDefault();
  });

  document.addEventListener('htmx:beforeSwap', (e) => {
    const target = e.detail && e.detail.target;
    kept = null;
    if (!target || !target.id || !e.detail.shouldSwap) return;
    kept = { id: target.id, pos: [...target.querySelectorAll('.scroll')].map((box) => [box.scrollLeft, box.scrollTop]) };
  });

  document.addEventListener('htmx:afterSwap', (e) => {
    const part = e.target;
    if (!kept || !part || part.id !== kept.id) return;
    const boxes = part.querySelectorAll('.scroll');
    kept.pos.forEach(([left, top], i) => {
      const box = boxes[i];
      if (box && (left || top)) {
        box.scrollLeft = left;
        box.scrollTop = top;
      }
    });
    kept = null;
  });
})();
