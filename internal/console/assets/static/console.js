// The page module of the pages with tables. Under every table that scrolls sideways it keeps a
// bar at the bottom of the window and fades the table's hidden edges. In the audit log it marks
// the rows of the grant under the pointer. On the overview it adds tooltips to the map and reloads
// the live parts periodically, each section on its own. On Grants and Requests it only checks:
// when the list changed, a notice asks to reload, and the rows never move under the pointer. On
// the grant form it filters the people.
// Without the module the map keeps its native <title> tooltips, a table keeps its own scrollbar,
// every page shows the state when it loaded and the grant form lists all people. A check fetches the same server-rendered,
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
// The handle in the bar is as long as the share of the table in view, at least 40 px, and stands
// where the table stands. An edge that hides more of the table fades (scroll--left, --right).
function place(box) {
  const bar = box.nextElementSibling;
  if (!bar?.classList.contains("hbar")) return;
  const over = box.scrollWidth - box.clientWidth;
  bar.hidden = over <= 1;
  box.classList.toggle("scroll--bar", !bar.hidden);
  box.classList.toggle("scroll--left", !bar.hidden && box.scrollLeft > 1);
  box.classList.toggle("scroll--right", !bar.hidden && box.scrollLeft < over - 1);
  if (bar.hidden) return;
  const thumb = bar.firstElementChild;
  const width = Math.max(40, Math.round(box.clientWidth * box.clientWidth / box.scrollWidth));
  thumb.style.width = `${width}px`;
  thumb.style.transform = `translateX(${Math.round((box.clientWidth - width) * box.scrollLeft / over)}px)`;
}

const sized = new ResizeObserver((entries) => {
  for (const { target } of entries) place(target.closest(".scroll"));
});

const calm = matchMedia("(prefers-reduced-motion: reduce)");

function bars(within) {
  within.querySelectorAll(".scroll").forEach((box) => {
    const bar = document.createElement("div");
    const thumb = document.createElement("div");
    bar.className = "hbar";
    bar.setAttribute("aria-hidden", "true");
    bar.hidden = true;
    thumb.className = "hbar__thumb";
    bar.append(thumb);
    box.after(bar);
    box.addEventListener("scroll", () => place(box), { passive: true });
    bar.addEventListener("wheel", (e) => { box.scrollLeft += e.deltaX; }, { passive: true });
    // The handle drags the table; the pointer stays captured when it leaves the bar.
    let dragged = false;
    bar.addEventListener("pointerdown", (e) => {
      dragged = false;
      if (e.target !== thumb || e.button !== 0) return;
      e.preventDefault();
      const from = e.clientX;
      const at = box.scrollLeft;
      const ratio = (box.scrollWidth - box.clientWidth) / (box.clientWidth - thumb.offsetWidth);
      const move = (m) => {
        dragged = true;
        box.scrollLeft = at + (m.clientX - from) * ratio;
      };
      bar.classList.add("hbar--drag");
      thumb.setPointerCapture(e.pointerId);
      thumb.addEventListener("pointermove", move);
      thumb.addEventListener("lostpointercapture", () => {
        thumb.removeEventListener("pointermove", move);
        bar.classList.remove("hbar--drag");
      }, { once: true });
    });
    // A click beside the handle moves the table by most of its width in view.
    bar.addEventListener("click", (e) => {
      if (dragged || e.target === thumb) return;
      const left = e.clientX < thumb.getBoundingClientRect().left ? -0.9 : 0.9;
      box.scrollBy({ left: left * box.clientWidth, behavior: calm.matches ? "auto" : "smooth" });
    });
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
// Activating a map link uses native fragment navigation, including on touch.
document.addEventListener("click", (e) => { if (nodeOf(e)) hide(); });
document.addEventListener("pointerdown", (e) => { if (!nodeOf(e)) hide(); });
document.addEventListener("keydown", (e) => { if (e.key === "Escape") hide(); });
window.addEventListener("blur", hide);

// In the audit log every row of the same grant, spoke fragment, or gateway under the pointer is
// marked, so its lifecycle stands out. Each kind has its own data attribute, class and colour.
const rowGroups = [
  { key: "grant", cls: "row--same" },
  { key: "spoke", cls: "row--spoke" },
  { key: "gateway", cls: "row--gateway" },
];
const rowSelector = rowGroups.map((g) => `tr[data-${g.key}]`).join(",");
let marked = "";
function mark(row) {
  const tag = rowGroups.map((g) => row?.dataset[g.key] ?? "").join("\u0000");
  if (tag === marked) return;
  marked = tag;
  for (const g of rowGroups) {
    const want = row?.dataset[g.key] ?? "";
    document.querySelectorAll(`tr[data-${g.key}]`).forEach((r) => {
      r.classList.toggle(g.cls, want !== "" && r.dataset[g.key] === want);
    });
  }
}
document.addEventListener("pointerover", (e) => mark(e.target.closest?.(rowSelector) ?? null));
document.documentElement.addEventListener("pointerleave", () => mark(null));

// The filter over a list of the grant form shows the entries whose text has every word typed,
// whatever the case and the accents, and every ticked entry: a recipient that the form sends is
// never hidden. The texts are read once; an entry changes only when its visibility does.
// ponytail: every person is in the page and is compared on each input. That holds for some
// thousand people; beyond, let the server search and send the matches.
const fold = (s) => s.normalize("NFD").replace(/\p{M}/gu, "").toLowerCase();
// Search only targets the server already offered for this identity and request mode.
for (const picker of document.querySelectorAll("[data-target-picker]")) {
  const search = picker.querySelector("[data-target-search]");
  const input = search.querySelector("input");
  const switchMode = document.querySelector("[data-target-switch]");
  const groups = [...picker.querySelectorAll("[data-target-group]")].map(group => ({
    group, rows: [...group.querySelectorAll("tbody tr")].map(row => ({
      row, text: fold(`${group.dataset.targetGroup} ${Array.from(row.cells, cell => cell.textContent).join(" ")}`),
    })),
  }));
  const total = groups.reduce((n, group) => n + group.rows.length, 0);
  if (!total) continue;
  const apply = () => {
    const words = fold(input.value).trim().split(/\s+/).filter(Boolean);
    let shown = 0;
    for (const {group, rows} of groups) {
      let matches = 0;
      for (const {row, text} of rows) {
        row.hidden = !words.every(word => text.includes(word));
        if (!row.hidden) matches++;
      }
      group.hidden = words.length > 0 && !matches;
      shown += matches;
    }
    search.querySelector("[data-target-count]").textContent = shown ? `${shown} of ${total} targets shown` : "No matching target. Try another name or address.";
  };
  search.hidden = false;
  input.addEventListener("input", () => {
    if (switchMode) {
      const url = new URL(switchMode.href);
      const query = input.value.trim();
      if (query) url.searchParams.set("q", query); else url.searchParams.delete("q");
      switchMode.href = url;
    }
    apply();
  });
  apply();
}
for (const box of document.querySelectorAll("[data-filter]")) {
  const field = box.querySelector("input");
  const count = box.querySelector("[data-filter-count]");
  const list = document.getElementById(box.dataset.filter);
  if (!field || !list) continue;
  const entries = [...list.children].map((el) => ({ el, text: fold(el.textContent), tick: el.querySelector("input") }));
  const apply = () => {
    const words = fold(field.value).split(/\s+/).filter(Boolean);
    let shown = 0;
    for (const { el, text, tick } of entries) {
      const hide = !tick?.checked && !words.every((w) => text.includes(w));
      if (el.hidden !== hide) el.hidden = hide;
      if (!hide) shown++;
    }
    if (count) count.textContent = words.length ? `${shown} of ${entries.length} shown` : "";
  };
  field.addEventListener("input", apply);
  // Enter in the filter would send the form.
  field.addEventListener("keydown", (e) => { if (e.key === "Enter") e.preventDefault(); });
  box.hidden = false;
  apply();
}

// My access searches server-evaluated personal and everyone rules. Replace only the results
// so typing keeps its focus and caret; a slower answer must never undo a newer search.
const accessField = document.getElementById("access-search");
if (accessField) {
  const results = document.getElementById("access-results");
  const clear = accessField.form.querySelector("[data-access-clear]");
  const views = document.querySelectorAll("[data-access-view]");
  let timer, pending;

  function search(delay) {
    clearTimeout(timer);
    pending?.abort();
    pending = new AbortController();
    const {signal} = pending;
    const query = accessField.value.trim();
    const withQuery = href => {
      const url = new URL(href);
      if (query) url.searchParams.set("q", query); else url.searchParams.delete("q");
      return url;
    };
    const url = withQuery(clear.href);
    clear.hidden = !query;
    for (const link of views) link.href = withQuery(link.href);
    results.setAttribute("aria-busy", "true");
    timer = setTimeout(async () => {
      try {
        const resp = await fetch(url, {signal, redirect: "manual", cache: "no-store"});
        if (signal.aborted) return;
        if (resp.type === "opaqueredirect" || resp.status === 401 || resp.status === 403) {
          location.replace(url); // let the normal page handle sign-in
          return;
        }
        if (!resp.ok) throw new Error("Search unavailable");
        const doc = new DOMParser().parseFromString(await resp.text(), "text/html");
        if (signal.aborted) return;
        const next = doc.getElementById("access-results");
        if (!next) { location.replace(url); return; }
        unbar(results);
        results.replaceChildren(...document.adoptNode(next).childNodes);
        bars(results);
        history.replaceState(history.state, "", url);
      } catch {
        if (!signal.aborted) {
          unbar(results);
          results.textContent = "Search is unavailable. Press Enter to retry.";
        }
      } finally {
        if (!signal.aborted) results.removeAttribute("aria-busy");
      }
    }, delay);
  }
  accessField.addEventListener("input", () => search(200));
  accessField.form.addEventListener("submit", e => { e.preventDefault(); search(0); });
  clear.addEventListener("click", e => {
    if (e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    accessField.value = "";
    accessField.focus();
    search(0);
  });
}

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
