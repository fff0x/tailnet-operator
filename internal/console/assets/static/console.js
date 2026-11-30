// The page module of the pages with tables. Under every table that scrolls sideways it keeps a
// scrollbar at the bottom of the window. On the overview it adds tooltips to the map and reloads
// the live parts periodically, each section on its own. On Grants and Requests it only checks:
// when the list changed, a notice asks to reload, and the rows never move under the pointer.
// Without the module the map keeps its native <title> tooltips, a table keeps its own scrollbar
// and every page shows the state when it loaded. A check fetches the same server-rendered,
// escaped page; it never runs its scripts.

const root = document.querySelector("[data-poll]");
const parts = [...document.querySelectorAll("[data-live]")];
const notify = parts[0]?.dataset.live === "notify";
const notice = document.querySelector("[data-live-notice]");
const status = document.querySelector("[data-live-status]");

const tip = document.createElement("div");
tip.className = "map-tip";
tip.setAttribute("role", "tooltip");
tip.hidden = true;
document.body.append(tip);
let active = null;

function hide() {
  active = null;
  tip.hidden = true;
}

function show(node) {
  if (!node || !node.dataset.tip) return;
  active = node;
  tip.textContent = node.dataset.tip;
  tip.hidden = false;
  const r = node.getBoundingClientRect();
  const width = document.documentElement.clientWidth;
  const left = Math.max(8, Math.min(r.left, width - tip.offsetWidth - 8));
  tip.style.left = `${left + window.scrollX}px`;
  tip.style.top = `${r.bottom + window.scrollY + 6}px`;
}

// A table wider than its box scrolls under a bar that sticks to the bottom of the window while
// the table is in view (position: sticky in the stylesheet); the table's own scrollbar gives way.
// The script only keeps the bar's width and position equal to the table's.
const sized = new ResizeObserver((entries) => {
  for (const { target } of entries) {
    const box = target.closest(".scroll") ?? target;
    const bar = box.nextElementSibling;
    if (!bar?.classList.contains("hbar")) continue;
    bar.firstElementChild.style.width = `${box.scrollWidth}px`;
    bar.hidden = box.scrollWidth <= box.clientWidth;
    box.classList.toggle("scroll--bar", !bar.hidden);
    bar.scrollLeft = box.scrollLeft;
  }
});

function bars(within) {
  within.querySelectorAll(".scroll").forEach((box) => {
    const bar = document.createElement("div");
    bar.className = "hbar";
    bar.setAttribute("aria-hidden", "true");
    bar.hidden = true;
    bar.append(document.createElement("div"));
    box.after(bar);
    box.addEventListener("scroll", () => { bar.scrollLeft = box.scrollLeft; }, { passive: true });
    bar.addEventListener("scroll", () => { box.scrollLeft = bar.scrollLeft; }, { passive: true });
    sized.observe(box);
    if (box.firstElementChild) sized.observe(box.firstElementChild);
  });
}

function unbar(within) {
  within.querySelectorAll(".scroll").forEach((box) => {
    sized.unobserve(box);
    if (box.firstElementChild) sized.unobserve(box.firstElementChild);
  });
}

// The native tooltip would double the custom one, so its text moves into data-tip.
function enhance(root) {
  root.querySelectorAll(".map__node").forEach((node) => {
    const title = node.querySelector("title");
    if (title) {
      node.dataset.tip = title.textContent;
      title.remove();
    }
  });
}

const nodeOf = (event) => event.target.closest?.(".map__node");
document.addEventListener("pointerover", (e) => { if (e.pointerType !== "touch" && nodeOf(e)) show(nodeOf(e)); });
document.addEventListener("pointerout", (e) => { if (active && nodeOf(e) === active && !active.contains(document.activeElement)) hide(); });
document.addEventListener("focusin", (e) => { if (nodeOf(e)) show(nodeOf(e)); else hide(); });
document.addEventListener("focusout", (e) => { if (nodeOf(e) === active) hide(); });
document.addEventListener("click", (e) => { if (nodeOf(e)) show(nodeOf(e)); });
document.addEventListener("pointerdown", (e) => { if (!nodeOf(e)) hide(); });
document.addEventListener("keydown", (e) => { if (e.key === "Escape") hide(); });
window.addEventListener("blur", hide);

function say(text) {
  if (status) status.textContent = text;
}

// shown is what a check compares: the live part without the time left, which changes every minute.
function shown(root) {
  const copy = root.cloneNode(true);
  copy.querySelectorAll("[data-clock]").forEach((n) => n.remove());
  return copy.innerHTML;
}

// The undecided-request count in the navigation follows the fetched page.
function count(doc) {
  const selector = '.nav a[href="/requests"]';
  const here = document.querySelector(selector);
  const there = doc.querySelector(selector);
  if (here && there) here.replaceChildren(...document.adoptNode(there).childNodes);
}

// The session has ended and polling stops. The overview's map gives way to a notice; Grants and
// Requests keep their lists and show the notice above them.
function expire() {
  hide();
  const a = document.createElement("a");
  a.href = "/auth/login?return=" + encodeURIComponent(location.pathname);
  a.textContent = "Sign in again";
  if (notify && notice) {
    notice.className = "notice notice--bad";
    notice.replaceChildren("Session expired. ", a, ".");
    notice.hidden = false;
  } else {
    const p = document.createElement("p");
    p.className = "notice notice--bad";
    p.append("Session expired. ", a, ".");
    parts.forEach(unbar);
    root.replaceChildren(p);
  }
  say("Session expired.");
}

// refresh returns the live parts as last shown, or null when polling must stop.
async function refresh(last) {
  let resp;
  try {
    resp = await fetch(location.href, { redirect: "manual", cache: "no-store", credentials: "same-origin" });
  } catch {
    say("The console is unreachable; this is the last state it sent.");
    return last;
  }
  if (resp.type === "opaqueredirect" || resp.status === 401 || resp.status === 403) {
    expire();
    return null;
  }
  if (!resp.ok) {
    say(`The console answered ${resp.status}; this is the last state it sent.`);
    return last;
  }
  const doc = new DOMParser().parseFromString(await resp.text(), "text/html");
  const next = [...doc.querySelectorAll("[data-live]")];
  if (next.length === 0) {
    expire();
    return null;
  }
  // A page of another console version has other parts; it is loaded whole.
  if (next.length !== parts.length) {
    location.reload();
    return null;
  }
  if (notify) {
    count(doc);
    if (next.some((n, i) => shown(n) !== last[i])) {
      if (notice) notice.hidden = false;
      say("Live: the list changed; reload to see it.");
    } else {
      say(`Live: no change at ${new Date().toLocaleTimeString()}.`);
    }
    return last;
  }
  // A focused entry would lose its focus; the swap of its part waits for the next round.
  let waiting = false;
  next.forEach((n, i) => {
    const html = n.innerHTML;
    const part = parts[i];
    if (html === last[i]) return;
    if (part.contains(document.activeElement)) {
      waiting = true;
      return;
    }
    const scrolled = [...part.querySelectorAll(".scroll")].map((box) => box.scrollLeft);
    unbar(part);
    part.replaceChildren(...document.adoptNode(n).childNodes);
    part.querySelectorAll(".scroll").forEach((box, j) => { box.scrollLeft = scrolled[j] ?? 0; });
    enhance(part);
    bars(part);
    if (active && !active.isConnected) hide();
    last[i] = html;
  });
  say(waiting ? "Live: a change waits while an entry has the focus." : `Live: updated ${new Date().toLocaleTimeString()}.`);
  return last;
}

// The parts as sent, before the bars change them.
let last = parts.map((p) => (notify ? shown(p) : p.innerHTML));
bars(document);
if (root && parts.length > 0) {
  const every = Number(root.dataset.poll) || 0;
  parts.forEach(enhance);
  if (every > 0) {
    let timer;
    let busy = false;
    const tick = async () => {
      clearTimeout(timer);
      if (busy || last === null || document.hidden) return;
      busy = true;
      last = await refresh(last);
      busy = false;
      if (last !== null && !document.hidden) timer = setTimeout(tick, every);
    };
    document.addEventListener("visibilitychange", () => { if (!document.hidden) tick(); });
    const seconds = Math.round(every / 1000);
    say(notify ? `Live: checks for changes every ${seconds} s.` : `Live: updates every ${seconds} s.`);
    timer = setTimeout(tick, every);
  }
}
