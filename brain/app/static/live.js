/* The live run view's figures (the job page) and the activity strip (every signed-in page). On load and after each refresh of the lanes that changed something
   (htmx:afterSwap, in the same task as the swap, so no frame ever shows a slot without its figure; an unchanged poll is
   answered 204 and swaps nothing) it reads every lane's state and kind from data- attributes and draws one small figure
   per lane as inline SVG: a hooded scout who waits, works at the
   phase (looks, listens, knocks on ports, reads a certificate, checks a list), is done, sits a phase out (skipped),
   or has failed. Decoration only: every state is in the table as text, the figure is aria-hidden, and nothing here
   builds HTML or reads text from the page except the fixed data- values below. The "now" panel above the lanes gets the
   current lane's figure, large; the running lane gets a few packets moving toward its counters, and a counter that
   changed since the last refresh is briefly emphasized (a class, no layout change). One requestAnimationFrame clock poses
   every figure; it never runs when reduced motion is asked for (by the system or by the page's button), while the
   tab is hidden, or once the job is final. Colors come from the stylesheet's classes. The figure slots take room only
   once this script has marked <html> with live-figs, so without scripts there is no empty box. A running lane's time
   and the now panel's "elapsed" are ticked here once a second from the seconds the server rendered (data-elapsed,
   data-now-elapsed): the poll's hash leaves the clock out, and the server's text is the value at load for a reader
   without scripts.
   The activity strip (every signed-in page, base.html) is drawn here too, by the same code: its figure (one small scout
   in the pose the server named, in the strip's own slot, which is not part of the refreshed element), its status
   sentence (set only when the words change), and its ticking elapsed time. When the strip's job ends, or the strip
   moves on to another job, and that job was a scan, a page that refreshes its own data (the strip's data-refresh is
   "auto": Overview, Findings, Assets, Domains) fetches itself once with htmx and swaps in its new <main>; never twice
   for one job, and not while keyboard focus is in a field inside <main> (the strip then shows its Reload link). */
(() => {
  'use strict';

  const NS = 'http://www.w3.org/2000/svg';
  const KEY = 'momus-reduce-motion';
  const KINDS = ['look', 'listen', 'knock', 'read', 'check'];
  const STATES = ['waiting', 'running', 'done', 'skipped', 'failed'];
  const media = window.matchMedia ? window.matchMedia('(prefers-reduced-motion: reduce)') : null;

  let saved = false;
  try {
    saved = localStorage.getItem(KEY) === '1';
  } catch (_) {
    // Without storage the button still works for this page.
  }
  let figures = [];
  let packets = [];      // the dots travelling toward the running lane's counters
  let counts = null;     // lane key -> counter text at the last refresh, to emphasize a number that changed
  let frame = 0;
  let final = true;
  let times = [];        // [node, seconds at the last refresh, performance.now() then] for each ticking time
  let nowTime = null;    // the now panel's detail: [text without the time, seconds, performance.now() then]
  let stripFigs = [];    // the activity strip's figure (one, or none)
  let stripTimes = [];   // the strip's ticking elapsed time, as in times
  let shown = null;      // the job the strip showed last: { id, scan }
  const refreshed = new Set();   // jobs whose end has refreshed this page's data

  const reduced = () => saved || Boolean(media && media.matches);

  const el = (name, attrs, parent) => {
    const node = document.createElementNS(NS, name);
    for (const k of Object.keys(attrs)) node.setAttribute(k, String(attrs[k]));
    if (parent) parent.appendChild(node);
    return node;
  };

  const fmt = (n) => (Math.round(n * 100) / 100).toString();
  const rot = (deg, x, y) => `rotate(${fmt(deg)} ${x} ${y})`;
  const move = (x, y) => `translate(${fmt(x)} ${fmt(y)})`;

  // ---- drawing: one figure for one lane
  function prop(kind, arm) {
    const parts = {};
    if (kind === 'look') {            // a magnifying glass, held out to the side
      el('path', { d: 'M28.6 24.2 31.4 20.6', class: 'fig-line' }, arm);
      el('circle', { cx: 33.4, cy: 18, r: 3.4, class: 'fig-prop' }, arm);
      el('circle', { cx: 28.4, cy: 24.6, r: 1.9, class: 'fig-cloak' }, arm);
    } else if (kind === 'listen') {   // a hand cupped at the ear, and sound coming back
      el('circle', { cx: 28.6, cy: 16, r: 1.9, class: 'fig-cloak' }, arm);
      parts.waves = [
        el('path', { d: 'M32 12.5Q34.4 15.5 32 18.5', class: 'fig-wave' }, arm),
        el('path', { d: 'M34.6 10.5Q38.4 15.5 34.6 20.5', class: 'fig-wave' }, arm),
      ];
    } else if (kind === 'knock') {    // a door with three ports, and a fist
      parts.door = el('g', {}, arm.parentNode);
      el('rect', { x: 32.5, y: 13, width: 6, height: 23, rx: 1, class: 'fig-prop' }, parts.door);
      parts.ports = [17.5, 23.5, 29.5].map((y) => el('circle', { cx: 35.5, cy: y, r: 1.2, class: 'fig-lit', opacity: 0.25 }, parts.door));
      parts.fist = el('circle', { cx: 29.2, cy: 24, r: 2, class: 'fig-cloak' }, arm);
    } else if (kind === 'read') {     // a certificate with a seal
      parts.card = el('g', {}, arm);
      el('rect', { x: 22.5, y: 21, width: 13, height: 9.5, rx: 1, class: 'fig-prop' }, parts.card);
      el('path', { d: 'M24.8 24h6M24.8 26.6h4.4', class: 'fig-ink' }, parts.card);
      el('circle', { cx: 33.2, cy: 27.6, r: 1.6, class: 'fig-ok' }, parts.card);
    } else {                          // a clipboard, and a tick going down the list
      el('rect', { x: 24, y: 20, width: 10.5, height: 13, rx: 1, class: 'fig-prop' }, arm);
      el('path', { d: 'M28.6 23.4h3.8M28.6 26.6h3.8M28.6 29.8h3.8', class: 'fig-ink' }, arm);
      parts.tick = el('path', { d: 'M25.4 23.6l1 1 1.6-2', class: 'fig-tick', 'stroke-dasharray': 5, 'stroke-dashoffset': 5 }, arm);
    }
    return parts;
  }

  function badge(state, svg) {
    if (state !== 'done' && state !== 'failed') return;
    el('circle', { cx: 33, cy: 7, r: 5, class: state === 'done' ? 'fig-ok' : 'fig-err' }, svg);
    el('path', { d: state === 'done' ? 'M30.6 7.2l1.7 1.7 3.2-3.4' : 'M31 5l4 4M35 5l-4 4', class: 'fig-mark' }, svg);
  }

  function build(kind, state, index) {
    const svg = el('svg', { viewBox: '0 0 40 40', class: `fig fig-${state}`, 'aria-hidden': 'true', focusable: 'false' });
    el('ellipse', { cx: 20, cy: 37.6, rx: 9, ry: 1.6, class: 'fig-shadow' }, svg);
    const body = el('g', state === 'skipped' ? { class: 'fig-dim' } : {}, svg);
    el('path', { d: 'M11 36.6C11 27 13.6 21.4 20 21.4S29 27 29 36.6Z', class: 'fig-cloak' }, body);
    el('path', { d: 'M16.6 28.6h6.8v1.6h-6.8Z', class: 'fig-trim' }, body);
    const head = el('g', {}, body);
    el('path', { d: 'M10.6 16C10.6 8.4 14.6 3.6 20 3.6S29.4 8.4 29.4 16c0 3.4-3 5.4-9.4 5.4S10.6 19.4 10.6 16Z', class: 'fig-cloak' }, head);
    el('ellipse', { cx: 20, cy: 15.4, rx: 6, ry: 4.8, class: 'fig-face' }, head);
    const eyes = el('g', {}, head);
    if (state === 'skipped') {
      el('path', { d: 'M16.6 15.6h2M21.4 15.6h2', class: 'fig-line' }, eyes);          // dozing
    } else if (state === 'failed') {
      el('path', { d: 'M16.8 14.4l1.6 1.6M18.4 14.4l-1.6 1.6M21.6 14.4l1.6 1.6M23.2 14.4l-1.6 1.6', class: 'fig-line' }, eyes);
    } else {
      el('circle', { cx: 17.6, cy: 15.2, r: 1.1, class: 'fig-eye' }, eyes);
      el('circle', { cx: 22.4, cy: 15.2, r: 1.1, class: 'fig-eye' }, eyes);
    }
    const arm = el('g', {}, body);
    const parts = prop(kind, arm);
    badge(state, svg);
    return { svg, body, head, eyes, arm, parts, kind, state, seed: index * 1.7 };   // fixed per row: no jump at a refresh
  }

  // ---- posing: every figure from one clock (t in seconds); a still pose when t is null
  function pose(f, t) {
    const still = t === null;
    const s = still ? 0.6 : t + f.seed;
    const p = f.parts;
    if (f.state === 'failed') {
      f.body.setAttribute('transform', rot(9, 20, 37));
      f.arm.setAttribute('transform', rot(38, 25, 24));
      return;
    }
    if (f.state === 'skipped') {
      f.head.setAttribute('transform', rot(-8, 20, 20));
      f.arm.setAttribute('transform', rot(40, 25, 24));
      return;
    }
    if (f.state === 'done') {
      f.arm.setAttribute('transform', rot(-14, 25, 24));
      if (p.tick) p.tick.setAttribute('stroke-dashoffset', '0');
      if (p.ports) p.ports.forEach((c) => c.setAttribute('opacity', '1'));
      return;
    }
    if (f.state === 'waiting') {     // idle: breathing, an occasional blink
      f.body.setAttribute('transform', move(0, still ? 0 : Math.sin(s * 2.1) * 0.5));
      f.arm.setAttribute('transform', rot(34, 25, 24));
      f.eyes.setAttribute('transform', !still && (s % 4.2) < 0.14 ? 'matrix(1 0 0 0.15 0 12.9)' : '');
      return;
    }
    // running: the phase's own motion
    f.body.setAttribute('transform', move(0, Math.abs(Math.sin(s * 3)) * -0.6));
    if (f.kind === 'look') {
      f.arm.setAttribute('transform', rot(Math.sin(s * 1.5) * 16 - 4, 25, 24));
      f.eyes.setAttribute('transform', move(Math.sin(s * 1.5) * 1.2, -0.4));
      f.head.setAttribute('transform', rot(Math.sin(s * 1.5) * 4, 20, 20));
    } else if (f.kind === 'listen') {
      f.head.setAttribute('transform', rot(7 + Math.sin(s * 1.2) * 2, 20, 20));
      p.waves.forEach((w, i) => w.setAttribute('opacity', fmt(still ? 1 - i * 0.4 : (Math.sin(s * 4 - i * 1.3) + 1) / 2)));
    } else if (f.kind === 'knock') {
      const k = Math.max(0, Math.sin(s * 7));
      f.arm.setAttribute('transform', move(k * 1.8, 0));
      const lit = still ? 1 : Math.floor(s * 1.2) % 3;
      p.ports.forEach((c, i) => c.setAttribute('opacity', i === lit ? '1' : '0.25'));
    } else if (f.kind === 'read') {
      p.card.setAttribute('transform', rot(Math.sin(s * 1.1) * 4, 29, 26));
      f.eyes.setAttribute('transform', move(Math.sin(s * 2.4) * 0.8, 0.7));
    } else {
      const d = still ? 0 : Math.max(0, 5 - ((s % 1.4) / 0.8) * 5);
      p.tick.setAttribute('stroke-dashoffset', fmt(d));
      p.tick.setAttribute('transform', move(0, still ? 3.2 : (Math.floor(s / 1.4) % 3) * 3.2));
      f.arm.setAttribute('transform', move(0, Math.sin(s * 2) * 0.4));
    }
  }

  // ---- packets: three dots on a dotted track, moving toward the counters of the running lane
  function buildPackets(index) {
    const svg = el('svg', { viewBox: '0 0 44 10', 'aria-hidden': 'true', focusable: 'false' });
    el('path', { d: 'M1 5H43', class: 'fig-track' }, svg);
    const dots = [0, 1, 2].map(() => el('circle', { cx: 4, cy: 5, r: 2, class: 'fig-packet' }, svg));
    return { svg, dots, seed: index * 0.37 };
  }

  function posePackets(p, t) {
    p.dots.forEach((d, i) => {
      const x = t === null ? 8 + i * 14 : 4 + (((t + p.seed) * 0.8 + i / 3) % 1) * 36;
      d.setAttribute('cx', fmt(x));
    });
  }

  // ---- the clock
  const acting = (f) => f.state === 'running' || f.state === 'waiting';
  const moving = () => !reduced() && !document.hidden && ((!final && figures.some(acting)) || stripFigs.some(acting));

  function tick(now) {
    frame = 0;
    if (!moving()) return;
    const t = now / 1000;
    for (const f of figures.concat(stripFigs)) pose(f, t);
    for (const p of packets) posePackets(p, t);
    frame = requestAnimationFrame(tick);
  }

  function clock() {
    if (frame) {
      cancelAnimationFrame(frame);
      frame = 0;
    }
    if (moving()) {
      frame = requestAnimationFrame(tick);
    } else {
      for (const f of figures.concat(stripFigs)) pose(f, null);
      for (const p of packets) posePackets(p, null);
    }
  }

  // ---- the running times: the same words as the server's live.words
  const pad = (n) => String(n).padStart(2, '0');
  function words(s) {
    if (s < 60) return `${s} s`;
    if (s < 3600) return `${Math.floor(s / 60)} min ${pad(s % 60)} s`;
    return `${Math.floor(s / 3600)} h ${pad(Math.floor(s % 3600 / 60))} min`;
  }

  const seconds = (v) => (/^[0-9]{1,9}$/.test(v || '') ? Number(v) : null);

  function nowText(at) {
    if (!nowTime) return null;
    const [base, s, t0] = nowTime;
    return [base, `elapsed ${words(s + Math.floor((at - t0) / 1000))}`].filter(Boolean).join(', ');
  }

  function tickTimes() {
    const at = performance.now();
    for (const [node, s, t0] of times.concat(stripTimes)) {
      const text = words(s + Math.floor((at - t0) / 1000));
      if (node.textContent !== text) node.textContent = text;
    }
    const detail = document.getElementById('now-detail');
    const text = nowText(at);
    if (detail && text && detail.textContent !== text) detail.textContent = text;
  }

  // ---- on load and after every refresh of the lanes that changed something
  function draw() {
    const live = document.getElementById('job-live');
    if (!live) return;
    final = live.getAttribute('data-final') !== 'no';
    const at = performance.now();
    figures = [];
    packets = [];
    times = [];
    for (const node of live.querySelectorAll('.lane-elapsed')) {
      const s = seconds(node.getAttribute('data-elapsed'));
      if (s !== null && !final) times.push([node, s, at]);
    }
    const seen = new Map();
    for (const [index, row] of live.querySelectorAll('tr.lane').entries()) {
      const slot = row.querySelector('.lane-fig');
      const kind = row.getAttribute('data-figure');
      const state = row.getAttribute('data-state');
      if (!slot || !KINDS.includes(kind) || !STATES.includes(state)) continue;
      const f = build(kind, state, index);
      slot.replaceChildren(f.svg);
      figures.push(f);
      const track = row.querySelector('.lane-packets');
      if (track && state === 'running') {
        const p = buildPackets(index);
        track.replaceChildren(p.svg);
        packets.push(p);
      }
      const count = row.querySelector('.lane-count');
      const key = row.getAttribute('data-key') || '';
      if (count) {
        seen.set(key, count.textContent);
        if (counts && counts.has(key) && counts.get(key) !== count.textContent && state === 'running') {
          count.classList.add('count-bump');                 // a counter moved since the last refresh
          window.setTimeout(() => count.classList.remove('count-bump'), 1200);
        }
      }
    }
    counts = seen;
    // the "now" panel: the current lane's figure, large, in the pose the server named
    const slot = document.querySelector('.now-fig');
    const kind = live.getAttribute('data-now-kind');
    const nowPose = live.getAttribute('data-now-pose');
    if (slot && KINDS.includes(kind) && STATES.includes(nowPose)) {
      const f = build(kind, nowPose, 20);
      slot.replaceChildren(f.svg);
      figures.push(f);
    }
    const status = document.getElementById('live-status');
    const text = live.getAttribute('data-status') || '';
    if (status && text && status.textContent !== text) status.textContent = text;   // changes only when the words do
    const detail = document.getElementById('now-detail');
    const elapsed = seconds(live.getAttribute('data-now-elapsed'));
    nowTime = elapsed !== null && !final ? [live.getAttribute('data-now-detail') || '', elapsed, at] : null;
    const more = nowText(at) || live.getAttribute('data-now-detail') || '';
    if (detail && more && detail.textContent !== more) detail.textContent = more;
    tickTimes();
    // pose the new figures now, from the same clock the animation uses (a fixed seed per lane), so the swap shows them
    // in mid-motion and not in a default pose for a frame
    const t = moving() ? at / 1000 : null;
    for (const f of figures) pose(f, t);
    for (const p of packets) posePackets(p, t);
    clock();
  }

  function bindButton() {
    const button = document.querySelector('.live-motion');
    if (!button) return;
    const sync = () => {
      const system = Boolean(media && media.matches);
      button.setAttribute('aria-pressed', String(reduced()));
      button.disabled = system;
      button.title = system ? 'Your system asks for reduced motion' : '';
    };
    button.hidden = false;
    sync();
    button.addEventListener('click', () => {
      saved = !saved;
      try {
        localStorage.setItem(KEY, saved ? '1' : '0');
      } catch (_) {
        // The choice holds for this page only.
      }
      sync();
      clock();
    });
    if (media && media.addEventListener) media.addEventListener('change', () => { sync(); clock(); });
  }

  // ---- the activity strip
  function refreshData(bar) {
    const main = document.getElementById('main-content');
    if (bar.getAttribute('data-refresh') !== 'auto' || !main || !window.htmx) return;
    const a = document.activeElement;
    if (a && main.contains(a) && a.matches('input, textarea, select, [contenteditable]')) {
      bar.setAttribute('data-refresh', 'link');      // someone may be typing: offer the link instead
      return;
    }
    window.htmx.ajax('GET', location.pathname + location.search, { target: '#main-content', select: '#main-content', swap: 'outerHTML' });
  }

  function drawStrip() {
    const bar = document.getElementById('activity');
    const part = document.getElementById('activity-live');
    if (!bar || !part) return;
    const at = performance.now();
    const id = part.getAttribute('data-job') || '';
    const slot = bar.querySelector('.activity-fig');
    const kind = part.getAttribute('data-kind');
    const stance = part.getAttribute('data-pose');
    stripFigs = [];
    if (slot && id && KINDS.includes(kind) && STATES.includes(stance)) {
      const f = build(kind, stance, 0);
      slot.replaceChildren(f.svg);
      stripFigs.push(f);
    } else if (slot) {
      slot.replaceChildren();
    }
    const status = document.getElementById('activity-status');
    const text = id ? part.getAttribute('data-status') || '' : '';
    if (status && status.textContent !== text) status.textContent = text;   // changes only when the words do
    stripTimes = [];
    for (const node of part.querySelectorAll('.activity-elapsed')) {
      const s = seconds(node.getAttribute('data-elapsed'));
      if (s !== null) stripTimes.push([node, s, at]);
    }
    // the job shown before has ended (or the strip moved on to another job): a scan's end refreshes the page's data once
    const ended = part.getAttribute('data-ended') === 'yes';
    if (shown && shown.scan && id && (id !== shown.id || ended) && !refreshed.has(shown.id)) {
      refreshed.add(shown.id);
      refreshData(bar);
    }
    if (id) shown = { id, scan: part.getAttribute('data-scan') === 'yes' };
    tickTimes();
    const t = moving() ? at / 1000 : null;
    for (const f of stripFigs) pose(f, t);
    clock();
  }

  function start() {
    document.documentElement.classList.add('live-figs');        // the slots take their fixed size from here on
    bindButton();
    draw();
    drawStrip();
    // afterSwap runs right after the swap, before the browser paints
    document.body.addEventListener('htmx:afterSwap', (e) => {
      const id = e.target && e.target.id;
      if (id === 'job-live') draw();
      else if (id === 'activity-live') drawStrip();
    });
    document.addEventListener('visibilitychange', clock);
    if (media && media.addEventListener) media.addEventListener('change', clock);
    window.addEventListener('storage', (e) => {      // the choice made on a job page in another tab
      if (e.key !== KEY) return;
      saved = e.newValue === '1';
      clock();
    });
    window.setInterval(tickTimes, 1000);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', start, { once: true });
  } else {
    start();
  }
})();
