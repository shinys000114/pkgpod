// SPDX-License-Identifier: AGPL-3.0-only
// The console's behaviours. First the kit's, which any page uses by its
// markup: drawers ([data-drawer]), modals ([data-modal]), menus
// ([data-pop]), the toast (pkgpod.toast, or a pkgpod-toast HX-Trigger),
// "/" to search, rows' copy buttons (button.copyx). Then the pages' own:
// copy buttons, the open tab, filling a form in from what was picked (a
// dist's settings when its name is), the home page's filter and syncs.
// At the end, a section for each piece of work on the console.
(function () {
  "use strict";
  // The theme: as the system has it, or as chosen here (this browser
  // only). Set before the page is drawn: this file is loaded in <head>.
  var THEMES = ["system", "light", "dark"];
  function getTheme() {
    try {
      return localStorage.getItem("pkgpod-theme") || "system";
    } catch (e) {
      return "system";
    }
  }
  function applyTheme(t) {
    if (t === "light" || t === "dark") {
      document.documentElement.setAttribute("data-theme", t);
    } else {
      document.documentElement.removeAttribute("data-theme");
    }
    document.querySelectorAll(".theme-switch").forEach(function (b) {
      b.textContent = "Theme: " + t;
    });
  }
  applyTheme(getTheme());
  document.addEventListener("DOMContentLoaded", function () {
    applyTheme(getTheme());
  });
  // Whether a key goes to what is typed in.
  function typing(el) {
    return !!(el && (el.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName)));
  }
  // Drawers and modals: [data-drawer=ID] opens aside.drawer#ID,
  // [data-modal=ID] opens .modal#ID, over the scrim. A drawer with
  // data-src loads it once (into its [data-body], else itself). Escape,
  // the scrim or a [data-close] in it closes it; the focus goes back to
  // what opened it.
  var layer = null;
  var opener = null;
  function scrim(on) {
    var sc = document.getElementById("scrim");
    if (sc) sc.classList.toggle("on", on);
  }
  function openLayer(el, from) {
    if (!el) return;
    if (layer) closeLayer();
    layer = el;
    opener = from || document.activeElement;
    el.classList.add("on");
    scrim(true);
    var src = el.getAttribute("data-src");
    if (src && !el.hasAttribute("data-loaded") && window.htmx) {
      el.setAttribute("data-loaded", "");
      window.htmx.ajax("GET", src, { target: el.querySelector("[data-body]") || el, swap: "innerHTML" });
    }
    var first = el.querySelector("[autofocus], input, select, textarea, button, a[href]");
    if (first) first.focus();
  }
  function closeLayer() {
    if (!layer) return;
    layer.classList.remove("on");
    layer = null;
    scrim(false);
    if (opener && opener.focus) opener.focus();
    opener = null;
  }
  // Lane k (P12a): the layers and menus, for its section's palette.
  window.pkgpod = window.pkgpod || {};
  window.pkgpod.layer = { open: openLayer, close: closeLayer, unpop: function () { unpop(); } };
  // Menus: [data-pop=ID] shows #ID (one at a time); a click outside it
  // or Escape hides it.
  var popped = null;
  function pop(btn) {
    var menu = document.getElementById(btn.getAttribute("data-pop"));
    var open = popped && popped.menu === menu;
    unpop();
    if (!menu || open) return;
    menu.hidden = false;
    btn.setAttribute("aria-expanded", "true");
    popped = { menu: menu, btn: btn };
  }
  function unpop() {
    if (!popped) return;
    popped.menu.hidden = true;
    popped.btn.setAttribute("aria-expanded", "false");
    popped = null;
  }
  // The toast: a line at the bottom for a few seconds, with an action
  // (label) that posts values to post, as htmx would.
  var toastTimer = null;
  function toast(text, opt) {
    var box = document.getElementById("toast");
    if (!box || !text) return;
    opt = opt || {};
    var line = document.createElement("span");
    line.textContent = text;
    var parts = [line];
    if (opt.label && opt.post) {
      var b = document.createElement("button");
      b.type = "button";
      b.textContent = opt.label;
      b.addEventListener("click", function () {
        box.classList.remove("on");
        if (window.htmx) {
          window.htmx.ajax("POST", opt.post, { source: document.body, values: opt.values || {}, swap: "none" });
        }
      });
      parts.push(b);
    }
    box.replaceChildren.apply(box, parts);
    box.classList.add("on");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { box.classList.remove("on"); }, opt.label ? 8000 : 4000);
  }
  window.pkgpod = window.pkgpod || {};
  window.pkgpod.toast = toast;
  // An answer's HX-Trigger: {"pkgpod-toast": "text"}, or {"pkgpod-toast":
  // {"text": ..., "label": ..., "post": ..., "values": {...}}}.
  document.body ? listenToast() : document.addEventListener("DOMContentLoaded", listenToast);
  function listenToast() {
    document.body.addEventListener("pkgpod-toast", function (ev) {
      var d = ev.detail || {};
      toast(d.text || d.value, d);
    });
  }
  document.addEventListener("click", function (ev) {
    var t = ev.target;
    if (!t.closest) return;
    var p = t.closest("[data-pop]");
    if (p) {
      ev.preventDefault();
      pop(p);
      return;
    }
    if (popped && !popped.menu.contains(t)) unpop();
    var d = t.closest("[data-drawer], [data-modal]");
    if (d) {
      ev.preventDefault();
      openLayer(document.getElementById(d.getAttribute("data-drawer") || d.getAttribute("data-modal")), d);
      return;
    }
    if (layer && (t.id === "scrim" || t.closest("[data-close]") && layer.contains(t))) {
      ev.preventDefault();
      closeLayer();
      return;
    }
    // A row's copy button: its data-copy, said in a toast too.
    var cx = t.closest("button.copyx");
    if (cx) {
      copy(cx.getAttribute("data-copy") || "", function () {
        var label = cx.textContent;
        cx.textContent = "copied";
        setTimeout(function () { cx.textContent = label; }, 1400);
        toast("Copied " + cx.getAttribute("data-copy"));
      });
    }
  });
  document.addEventListener("keydown", function (ev) {
    if (ev.key === "Escape") {
      if (popped) {
        var b = popped.btn;
        unpop();
        b.focus();
      } else if (layer) {
        closeLayer();
      }
      return;
    }
    // "/" goes to the search box.
    if (ev.key === "/" && !ev.ctrlKey && !ev.metaKey && !ev.altKey && !typing(ev.target)) {
      var q = document.querySelector(".top-search input");
      if (q) {
        ev.preventDefault();
        q.focus();
      }
    }
  });
  // Tabs: arrow keys, Home and End move between them and open the one
  // reached.
  document.addEventListener("keydown", function (ev) {
    var tab = ev.target.closest && ev.target.closest('[role="tablist"] [role="tab"]');
    if (!tab) return;
    var tabs = Array.prototype.slice.call(tab.parentElement.querySelectorAll('[role="tab"]'));
    var i = tabs.indexOf(tab);
    var to = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: tabs.length - 1 }[ev.key];
    if (to === undefined) return;
    ev.preventDefault();
    var next = tabs[(to + tabs.length) % tabs.length];
    next.focus();
    next.click();
  });
  // Over plain http on a LAN address there is no navigator.clipboard.
  function fallback(text, done) {
    var t = document.createElement("textarea");
    t.value = text;
    t.setAttribute("readonly", "");
    t.className = "offscreen";
    document.body.appendChild(t);
    t.select();
    var ok = false;
    try {
      ok = document.execCommand("copy");
    } catch (e) {
      ok = false;
    }
    document.body.removeChild(t);
    if (ok) done();
  }
  function copy(text, done) {
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(done, function () {
        fallback(text, done);
      });
    } else {
      fallback(text, done);
    }
  }
  // data-prefill on a field: {value: {field: value}}; when the field takes
  // one of the values, the form's other fields get theirs.
  function prefill(el) {
    var all;
    try {
      all = JSON.parse(el.getAttribute("data-prefill"));
    } catch (e) {
      return;
    }
    var vals = all && all[el.value.trim()];
    if (!vals || el.dataset.filled === el.value) return;
    el.dataset.filled = el.value;
    Object.keys(vals).forEach(function (k) {
      var f = el.form && el.form.elements[k];
      var v = vals[k];
      // Checkboxes of one name: those whose values are listed.
      if (f && f.length !== undefined && !f.tagName && Array.isArray(v)) {
        Array.prototype.forEach.call(f, function (box) {
          if (box.type === "checkbox") box.checked = v.indexOf(box.value) >= 0;
        });
        return;
      }
      if (!f || f === el || f.length !== undefined && !f.tagName) return;
      if (f.type === "checkbox") {
        // A switch; or a choice of one, ticked when its value is listed.
        f.checked = Array.isArray(v) ? v.indexOf(f.value) >= 0 : v === true;
      } else if (Array.isArray(v)) {
        f.value = v.join(", ");
      } else {
        f.value = v === null || v === undefined ? "" : String(v);
      }
    });
  }
  ["input", "change"].forEach(function (t) {
    document.addEventListener(t, function (ev) {
      // What people change (not what prefill puts in) is sent.
      if (ev.isTrusted && ev.target.name) ev.target.dataset.dirty = "1";
      if (ev.target.hasAttribute && ev.target.hasAttribute("data-prefill")) {
        prefill(ev.target);
      }
    });
  });
  // Each cell knows its column's name, for narrow screens where a table
  // is shown a row at a time (the stylesheet puts the name before it).
  function labelTables(root) {
    (root || document).querySelectorAll(".table-wrap table").forEach(function (t) {
      var names = Array.prototype.map.call(t.querySelectorAll("thead th"), function (th) {
        return th.textContent.trim();
      });
      if (!names.length) return;
      t.querySelectorAll("tbody tr").forEach(function (tr) {
        Array.prototype.forEach.call(tr.children, function (td, i) {
          if (!td.hasAttribute("data-label")) td.setAttribute("data-label", names[i] || "");
        });
      });
    });
  }
  document.addEventListener("DOMContentLoaded", function () {
    labelTables(document);
  });
  document.addEventListener("htmx:afterSettle", function (ev) {
    labelTables(ev.detail.elt.closest ? ev.detail.elt.closest("main") || ev.detail.elt : document);
  });
  // A badge that does not load: its address does not reach the serving
  // listener from here (a console-only host, a proxy); the card says so.
  document.addEventListener("error", function (ev) {
    var img = ev.target;
    if (!img || img.tagName !== "IMG") return;
    var card = img.closest("#badges");
    var note = card && card.querySelector(".badge-broken");
    if (note) note.hidden = false;
  }, true);
  // A running job's log: its new lines come as a stream (Server-Sent
  // Events) and are added to what is shown, which is never replaced, so
  // a selection or the place read stay; followed at the bottom only when
  // the reader is there. The stream says when the job's state changes (a
  // queued job starts), and the end gives its final state.
  function streamLogs(root) {
    (root || document).querySelectorAll("[data-stream]").forEach(function (box) {
      if (box.dataset.streaming) return;
      box.dataset.streaming = "1";
      var pre = box.querySelector("pre.log");
      var es = new EventSource(box.dataset.stream);
      es.addEventListener("log", function (ev) {
        var atBottom = pre.scrollHeight - pre.scrollTop - pre.clientHeight < 24;
        // The log as written, line ends and all: a piece of a long line
        // ends without one, and the next event goes on with it.
        pre.appendChild(document.createTextNode(ev.data));
        if (atBottom) pre.scrollTop = pre.scrollHeight;
      });
      es.addEventListener("state", function (ev) {
        var badge = box.querySelector(".job-state");
        if (badge) badge.textContent = ev.data;
      });
      es.addEventListener("end", function (ev) {
        es.close();
        var badge = box.querySelector(".job-state");
        if (badge) {
          badge.textContent = ev.data;
          badge.classList.remove("run");
          badge.classList.add(ev.data === "ok" ? "ok" : "bad");
        }
        var stop = box.querySelector(".job-stop");
        if (stop) stop.remove();
      });
      // Gone (the server restarting, the page left): the browser tries
      // again by itself, from the last line it had.
    });
  }
  document.addEventListener("DOMContentLoaded", function () {
    streamLogs(document);
  });
  document.addEventListener("htmx:afterSettle", function (ev) {
    streamLogs(ev.detail.elt);
  });
  // A form with data-sparse sends only the fields changed in it (an
  // unticked switch as false, a choice of several with none ticked as
  // one empty value): an operation keeps what it is not given. What was
  // changed is sent again until the server says it is saved (an
  // HX-Trigger "pkgpod-saved"), or the form is reset.
  document.addEventListener("htmx:configRequest", function (ev) {
    var form = ev.detail.elt;
    if (!form || !form.hasAttribute || !form.hasAttribute("data-sparse")) return;
    sparseOf(form, ev.detail.formData, ev.detail.parameters);
  });
  // Lane k (P12a): what a sparse form would send now, to say it elsewhere.
  window.pkgpod.sparse = function (form) {
    var fd = new FormData(form);
    sparseOf(form, fd, null);
    return fd;
  };
  function sparseOf(form, fd, p) {
    var groups = {};
    Array.prototype.forEach.call(form.elements, function (el) {
      if (!el.name) return;
      var g = groups[el.name] || (groups[el.name] = { dirty: false, els: [] });
      g.els.push(el);
      if (el.dataset.dirty) g.dirty = true;
    });
    Object.keys(groups).forEach(function (n) {
      var g = groups[n];
      var boxes = g.els.filter(function (el) { return el.type === "checkbox"; });
      // A switch has no value of its own; a choice's box has one.
      var none = boxes.length === g.els.length && !boxes.some(function (b) { return b.checked; });
      var off = null;
      if (none && boxes.length === 1 && !boxes[0].hasAttribute("value")) off = "false";
      else if (none) off = "";
      if (!g.dirty) {
        if (fd) fd.delete(n);
        if (p) delete p[n];
      } else if (off !== null) {
        if (fd) fd.set(n, off);
        if (p) p[n] = off;
      }
    });
  }
  function sparseClean(form) {
    if (!form || !form.hasAttribute || !form.hasAttribute("data-sparse")) return;
    Array.prototype.forEach.call(form.elements, function (el) {
      delete el.dataset.dirty;
    });
  }
  document.addEventListener("pkgpod-saved", function (ev) {
    var t = ev.target;
    sparseClean(t && t.tagName === "FORM" ? t : t && t.closest && t.closest("form"));
  });
  document.addEventListener("reset", function (ev) {
    sparseClean(ev.target);
  });
  function bytes(s) {
    var m = /^([0-9.]+)\s*(B|KiB|MiB|GiB|TiB)?$/.exec(s.trim());
    if (!m) return null;
    var k = { B: 1, KiB: 1024, MiB: 1048576, GiB: 1073741824, TiB: 1099511627776 }[m[2] || "B"];
    return parseFloat(m[1]) * k;
  }
  function sortBy(th) {
    var table = th.closest("table");
    var i = Array.prototype.indexOf.call(th.parentElement.children, th);
    var up = th.getAttribute("aria-sort") !== "ascending";
    table.querySelectorAll("th[aria-sort]").forEach(function (h) {
      h.removeAttribute("aria-sort");
    });
    th.setAttribute("aria-sort", up ? "ascending" : "descending");
    var body = table.tBodies[0];
    var rows = Array.prototype.slice.call(body.rows);
    var key = function (r) {
      var c = r.cells[i];
      return c ? c.textContent.trim() : "";
    };
    rows.sort(function (a, b) {
      var x = key(a), y = key(b);
      var bx = bytes(x), by = bytes(y);
      var c = bx !== null && by !== null ? bx - by : x.localeCompare(y, undefined, { numeric: true });
      return up ? c : -c;
    });
    rows.forEach(function (r) {
      body.appendChild(r);
    });
  }
  document.addEventListener("change", function (ev) {
    if (!ev.target.classList || !ev.target.classList.contains("ver-pick")) return;
    var picked = document.querySelectorAll("input.ver-pick:checked");
    if (picked.length > 2) ev.target.checked = false;
    var b = document.querySelector("button.ver-compare");
    var n = document.querySelectorAll("input.ver-pick:checked").length;
    if (b) b.disabled = n === 0;
  });
  // Rows chosen for a bulk action: the count, and choosing all.
  document.addEventListener("change", function (ev) {
    var form = ev.target.closest && ev.target.closest("#pkg-pick");
    if (!form) return;
    if (ev.target.classList.contains("pick-all")) {
      form.querySelectorAll("input[name=path], input.pick-group").forEach(function (c) {
        c.checked = ev.target.checked;
      });
    }
    // A package's row: every file of it.
    if (ev.target.classList.contains("pick-group")) {
      var body = ev.target.closest("tbody");
      body.querySelectorAll("input[name=path]").forEach(function (c) {
        c.checked = ev.target.checked;
      });
    }
    var n = form.querySelectorAll("input[name=path]:checked").length;
    var out = form.querySelector(".pick-count");
    if (out) out.textContent = String(n);
  });
  // The home page's rows found by kind, format, and name or words of
  // their description.
  function filterRepos() {
    var q = document.getElementById("repo-q");
    if (!q) return;
    var f = document.getElementById("repo-format");
    var kb = document.querySelector('#repo-filter .seg [aria-pressed="true"]');
    var k = kb ? kb.getAttribute("data-kind") : "";
    var words = q.value.toLowerCase().split(/\s+/).filter(Boolean);
    var shown = 0, all = 0;
    document.querySelectorAll("#repo-list tbody tr").forEach(function (tr) {
      all++;
      var text = (tr.getAttribute("data-find") || "").toLowerCase();
      var ok = (!f || !f.value || tr.getAttribute("data-format") === f.value) &&
        (!k || tr.getAttribute("data-kind") === k) &&
        words.every(function (w) { return text.indexOf(w) >= 0; });
      tr.hidden = !ok;
      if (ok) shown++;
    });
    var none = document.querySelector(".repo-none");
    if (none) none.hidden = shown > 0;
    var c = document.querySelector(".repo-count");
    if (c) c.textContent = shown === all ? "" : shown + " of " + all;
  }
  document.addEventListener("input", function (ev) {
    if (ev.target.id === "repo-q" || ev.target.id === "repo-format") filterRepos();
  });
  document.addEventListener("click", function (ev) {
    var b = ev.target.closest && ev.target.closest("#repo-filter .seg [data-kind]");
    if (!b) return;
    b.parentElement.querySelectorAll("[data-kind]").forEach(function (o) {
      o.setAttribute("aria-pressed", o === b ? "true" : "false");
    });
    filterRepos();
  });
  // Mirrors' states on the home page follow their syncs: every 10 s
  // while one runs, every minute otherwise, not while the tab is hidden.
  // Only a cell whose state changed is touched, so nothing flickers and
  // the filter stays as it is.
  document.addEventListener("DOMContentLoaded", function followSyncs() {
    if (!document.querySelector("td[data-sync]")) return;
    var timer = null;
    function later() {
      clearTimeout(timer);
      var busy = document.querySelector("td[data-sync] .state.run");
      timer = setTimeout(poll, busy ? 10000 : 60000);
    }
    function poll() {
      if (document.hidden) { later(); return; }
      fetch("/c/repos/syncs", { credentials: "same-origin", cache: "no-store" })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (all) {
          if (!all) return;
          document.querySelectorAll("td[data-sync]").forEach(function (td) {
            var st = all[td.getAttribute("data-sync")];
            if (!st) return;
            var key = [st.state, st.text, st.href, st.link, st.contents].join("|");
            if (td.getAttribute("data-shown") === key) return;
            td.setAttribute("data-shown", key);
            var said = document.createElement("span");
            said.className = "state" + (st.state ? " " + st.state : "");
            said.textContent = st.text;
            var parts = [said];
            if (st.link) {
              var a = document.createElement("a");
              a.href = st.href;
              a.textContent = st.link;
              parts.push(" ", a);
            }
            td.replaceChildren.apply(td, parts);
            var cell = td.parentElement && td.parentElement.querySelector("td[data-contents]");
            if (cell) cell.textContent = st.contents;
          });
        })
        .catch(function () {})
        .then(later);
    }
    document.addEventListener("visibilitychange", function () {
      if (!document.hidden) poll();
    });
    later();
  });
  document.addEventListener("change", function (ev) {
    if (ev.target.id === "repo-format") filterRepos();
  });
  // Files dropped on an upload form, listed; its progress while sent.
  function listFiles(input) {
    var ul = input.closest(".dropzone").querySelector(".drop-list");
    if (!ul) return;
    ul.textContent = "";
    Array.prototype.forEach.call(input.files, function (f) {
      var li = document.createElement("li");
      li.textContent = f.name + " (" + Math.ceil(f.size / 1024) + " KiB)";
      ul.appendChild(li);
    });
  }
  document.addEventListener("change", function (ev) {
    if (ev.target.type === "file" && ev.target.closest(".dropzone")) listFiles(ev.target);
  });
  ["dragenter", "dragover"].forEach(function (t) {
    document.addEventListener(t, function (ev) {
      var z = ev.target.closest && ev.target.closest(".dropzone");
      if (!z) return;
      ev.preventDefault();
      z.classList.add("over");
    });
  });
  document.addEventListener("dragleave", function (ev) {
    var z = ev.target.closest && ev.target.closest(".dropzone");
    if (z && !z.contains(ev.relatedTarget)) z.classList.remove("over");
  });
  document.addEventListener("drop", function (ev) {
    var z = ev.target.closest && ev.target.closest(".dropzone");
    if (!z) return;
    ev.preventDefault();
    z.classList.remove("over");
    var input = z.querySelector("input[type=file]");
    input.files = ev.dataTransfer.files;
    listFiles(input);
  });
  document.addEventListener("htmx:xhr:progress", function (ev) {
    var form = ev.target.closest && ev.target.closest(".upload-form");
    if (!form || !ev.detail.lengthComputable) return;
    var bar = form.querySelector(".upload-progress");
    var pct = Math.round((ev.detail.loaded / ev.detail.total) * 100);
    bar.hidden = false;
    bar.value = pct;
    form.querySelector(".upload-pct").textContent = pct < 100 ? pct + "%" : "taking it in…";
  });
  document.addEventListener("htmx:afterRequest", function (ev) {
    var form = ev.target.closest && ev.target.closest(".upload-form");
    if (!form) return;
    form.querySelector(".upload-progress").hidden = true;
    form.querySelector(".upload-pct").textContent = "";
  });
  // Whether a request is a poll's (hx-trigger every …), which nobody
  // clicked.
  function polled(elt) {
    return !!(elt && elt.getAttribute && /\bevery\b/.test(elt.getAttribute("hx-trigger") || ""));
  }
  // An answer htmx does not show (an error page from a proxy in front: a
  // restart, a body too large) or no answer at all: said where the
  // request's result goes, else in its card, else at the bottom of the
  // page. Never in place of a tab. A poll's is said only at the bottom,
  // not over a result someone reads, and goes once a poll is answered.
  function failed(ev, text) {
    var poll = polled(ev.detail.elt);
    var to = ev.detail.target;
    var box = !poll && to && to.matches && to.matches(".result, .results, [id$='-result']") ? to : null;
    var card = !poll && !box && ev.detail.elt && ev.detail.elt.closest && ev.detail.elt.closest(".card");
    if (card) box = card.querySelector(".result, .results");
    // Not over what was clicked: a plan's Apply is in a result area, and
    // the plan must stay to be applied again.
    if (box && ev.detail.elt && box.contains(ev.detail.elt)) box = null;
    if (!box) {
      box = document.getElementById("answer-note");
      // A poll's does not take the place of a click's, which would then
      // go with the next poll answered, unread.
      if (poll && box && !box.dataset.poll) return;
      if (!box) {
        box = document.createElement("div");
        box.id = "answer-note";
        box.className = "answer-note";
        box.title = "Click to close";
        box.addEventListener("click", function () { box.remove(); });
        document.body.appendChild(box);
      }
      if (poll) box.dataset.poll = "1";
      else delete box.dataset.poll;
    }
    var plan = document.createElement("div");
    plan.className = "plan";
    var p = document.createElement("p");
    p.className = "error";
    p.textContent = text;
    plan.appendChild(p);
    box.replaceChildren(plan);
  }
  document.addEventListener("htmx:responseError", function (ev) {
    var x = ev.detail.xhr;
    failed(ev, "The server answered " + x.status + (x.statusText ? " " + x.statusText : "") +
      ". Try again, or reload the page.");
  });
  document.addEventListener("htmx:sendError", function (ev) {
    failed(ev, "No answer from the server. Try again when it can be reached.");
  });
  document.addEventListener("htmx:afterRequest", function (ev) {
    var note = document.getElementById("answer-note");
    // The element that asked: a poller that swaps its outerHTML is gone
    // from the page by now, and htmx says this of an element around it.
    var cfg = ev.detail.requestConfig;
    var elt = (cfg && cfg.elt) || ev.detail.elt;
    if (note && note.dataset.poll && ev.detail.successful && polled(elt)) note.remove();
  });
  document.addEventListener("click", function (ev) {
    var b = ev.target.closest("button.copy");
    if (b) {
      var src = b.parentElement.querySelector("pre, .copy-src");
      if (!src) return;
      copy(src.textContent.trim(), function () {
        var label = b.textContent;
        b.classList.add("done");
        b.textContent = "Copied";
        setTimeout(function () {
          b.classList.remove("done");
          b.textContent = label;
        }, 1400);
      });
      return;
    }
    var sw = ev.target.closest("button.theme-switch");
    if (sw) {
      var next = THEMES[(THEMES.indexOf(getTheme()) + 1) % THEMES.length];
      try {
        localStorage.setItem("pkgpod-theme", next);
      } catch (e) {
        /* not kept: this page only */
      }
      applyTheme(next);
      return;
    }
    // Compare the versions ticked (one: against the current).
    var cmp = ev.target.closest("button.ver-compare");
    if (cmp) {
      var seqs = Array.prototype.map.call(
        document.querySelectorAll("input.ver-pick:checked"),
        function (c) { return parseInt(c.value, 10); }
      ).sort(function (a, b) { return a - b; });
      if (!seqs.length || !window.htmx) return;
      var url = "/r/" + encodeURIComponent(cmp.getAttribute("data-repo")) + "/diff?from=" + seqs[0] +
        (seqs.length > 1 ? "&to=" + seqs[seqs.length - 1] : "");
      window.htmx.ajax("GET", url, "#ver-result");
      return;
    }
    // Sort a table by a column's text (sizes by their bytes).
    var th = ev.target.closest("table.sortable th");
    if (th && !th.classList.contains("pick")) {
      sortBy(th);
      return;
    }
    // A package's files, folded under its name.
    var toggle = ev.target.closest("button.pkg-toggle");
    if (toggle) {
      var group = toggle.closest("tbody");
      var open = group.classList.toggle("open");
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
      return;
    }
    // "change…" on a row: its name into the form, which fills the rest.
    var fill = ev.target.closest("button.fill");
    if (fill) {
      var to = document.getElementById(fill.getAttribute("data-for"));
      if (to) {
        // A form folded away is opened.
        var folded = to.closest("details");
        if (folded) folded.open = true;
        to.value = fill.getAttribute("data-value");
        prefill(to);
        to.focus();
        to.scrollIntoView({ block: "center" });
      }
      return;
    }
    var tab = ev.target.closest(".tabs .tab");
    if (tab) {
      tab.parentElement.querySelectorAll(".tab").forEach(function (t) {
        t.removeAttribute("aria-selected");
      });
      tab.setAttribute("aria-selected", "true");
    }
  });

  // == lane r: hosted, mirror, package ==
  // A repository's tabs (links that load a part into #tab): the one
  // clicked is the open one. A page's own panels (a package's tabs,
  // [aria-controls]) are shown one at a time.
  document.addEventListener("click", function (ev) {
    var t = ev.target.closest && ev.target.closest("#r-tabs > a[role=tab]");
    if (t) {
      t.parentElement.querySelectorAll("a[role=tab]").forEach(function (x) {
        x.setAttribute("aria-selected", x === t ? "true" : "false");
      });
      return;
    }
    var p = ev.target.closest && ev.target.closest(".r-panels [role=tab][aria-controls]");
    if (p) {
      p.parentElement.querySelectorAll("[role=tab][aria-controls]").forEach(function (x) {
        var on = x === p;
        x.setAttribute("aria-selected", on ? "true" : "false");
        var panel = document.getElementById(x.getAttribute("aria-controls"));
        if (panel) panel.hidden = !on;
      });
      return;
    }
    // The list's two views: the one asked for is pressed.
    var v = ev.target.closest && ev.target.closest(".r-view > button");
    if (v) {
      v.parentElement.querySelectorAll("button").forEach(function (x) {
        x.setAttribute("aria-pressed", x === v ? "true" : "false");
      });
    }
  });
  // The rows picked in a repository's list (#r-pick): their count in
  // the selection bar, shown while there are some; Select all.
  function rPicked(form) {
    return Array.prototype.filter.call(form.querySelectorAll("input[name=path]"), function (i) {
      return i.type !== "checkbox" || i.checked;
    });
  }
  document.addEventListener("change", function (ev) {
    var form = ev.target.closest && ev.target.closest("#r-pick");
    if (!form) return;
    if (ev.target.classList.contains("r-all")) {
      form.querySelectorAll("input[name=path]").forEach(function (c) {
        c.checked = ev.target.checked;
      });
    }
    var n = rPicked(form).length;
    var bar = document.getElementById("r-selbar");
    if (!bar) return;
    bar.classList.toggle("on", n > 0);
    var said = bar.querySelector("[data-sel]");
    if (said) said.textContent = String(n);
  });
  // A modal the selection bar opens says how many rows it acts on, the
  // version it makes, and (Move) the release they are in; it starts
  // without the answer of its last use.
  document.addEventListener("click", function (ev) {
    var b = ev.target.closest && ev.target.closest("[data-modal]");
    var m = b && document.getElementById(b.getAttribute("data-modal"));
    var form = document.getElementById("r-pick");
    if (!m || !form) return;
    var rows = rPicked(form);
    var n = rows.length;
    var one = m.getAttribute("data-one") || "package";
    var more = m.getAttribute("data-more") || "packages";
    m.querySelectorAll("[data-n]").forEach(function (e) {
      e.textContent = n + " " + (n === 1 ? one : more);
    });
    var meta = document.getElementById("r-meta");
    var cur = meta ? parseInt(meta.getAttribute("data-version"), 10) : NaN;
    if (!isNaN(cur)) {
      m.querySelectorAll("[data-cur]").forEach(function (e) { e.textContent = "v" + cur; });
      m.querySelectorAll("[data-next]").forEach(function (e) { e.textContent = "v" + (cur + 1); });
    }
    m.querySelectorAll("[id$='-result']").forEach(function (r) { r.replaceChildren(); });
    if (m.id !== "m-move") return;
    var dists = [];
    var specs = [];
    rows.forEach(function (r) {
      var d = r.getAttribute("data-dist") || "";
      if (dists.indexOf(d) < 0) dists.push(d);
      specs.push(r.getAttribute("data-spec") || "");
    });
    var f = m.querySelector("form");
    f.elements.packages.value = specs.join(", ");
    f.elements.from.value = dists.length === 1 ? dists[0] : "";
    m.querySelector("[data-from]").textContent = dists.join(", ");
    var to = f.elements.to;
    var first = null;
    Array.prototype.forEach.call(to.options, function (o) {
      o.disabled = o.value === dists[0];
      if (!o.disabled && !first) first = o;
    });
    if (first && to.selectedOptions[0] && to.selectedOptions[0].disabled) first.selected = true;
    var off = "";
    if (dists.length !== 1) off = "Pick packages of one release to move them together.";
    else if (!first) off = "There is no other release to move them to.";
    var why = m.querySelector("[data-why]");
    why.textContent = off;
    why.hidden = !off;
    f.querySelector("button[type=submit]").disabled = !!off;
  });
  // What loaded #tab last, to load it again.
  document.addEventListener("htmx:afterRequest", function (ev) {
    var d = ev.detail;
    var cfg = d.requestConfig;
    if (!d.successful || !d.target || d.target.id !== "tab" || !cfg || cfg.verb !== "get") return;
    var at = d.pathInfo && (d.pathInfo.finalRequestPath || d.pathInfo.requestPath);
    if (at) d.target.setAttribute("data-at", at);
  });
  // A change done from a drawer or a modal (a plan applied, a removal,
  // an Undo): the open tab is drawn again, and the head's numbers.
  function rReload() {
    var tab = document.getElementById("tab");
    if (tab && window.htmx) {
      var at = tab.getAttribute("data-at") || tab.getAttribute("hx-get");
      if (at) window.htmx.ajax("GET", at, { target: "#tab", swap: "innerHTML" });
    }
    var meta = document.getElementById("r-meta");
    if (!meta) return;
    fetch(location.href, { credentials: "same-origin", cache: "no-store" })
      .then(function (r) { return r.ok ? r.text() : null; })
      .then(function (html) {
        if (!html) return;
        var doc = new DOMParser().parseFromString(html, "text/html");
        var m2 = doc.getElementById("r-meta");
        if (m2) {
          meta.textContent = m2.textContent;
          meta.setAttribute("data-version", m2.getAttribute("data-version") || "");
        }
        var now = document.querySelectorAll("#r-tabs > a[role=tab]");
        var then = doc.querySelectorAll("#r-tabs > a[role=tab]");
        Array.prototype.forEach.call(now, function (a, i) {
          var s1 = a.querySelector("small");
          var s2 = then[i] && then[i].querySelector("small");
          if (s1 && s2) s1.textContent = s2.textContent;
        });
      })
      .catch(function () {});
  }
  document.body ? listenReload() : document.addEventListener("DOMContentLoaded", listenReload);
  function listenReload() {
    document.body.addEventListener("pkgpod-reload", rReload);
  }
  document.addEventListener("htmx:afterRequest", function (ev) {
    var d = ev.detail;
    var cfg = d.requestConfig;
    var elt = (cfg && cfg.elt) || d.elt;
    if (!d.successful || !cfg || !/^\/c\/plans\/[^/]+\/apply$/.test(cfg.path || "")) return;
    if (!d.xhr || d.xhr.responseText.indexOf('class="plan done"') < 0) return;
    // The element that asked is gone (its plan swapped): its layer is
    // the one open.
    if (document.querySelector("aside.drawer.on, .modal.on") || (elt && elt.closest && elt.closest(".drawer, .modal"))) rReload();
  });
  // A confirmed removal done: its modal closes (its answer is in the
  // toast).
  document.addEventListener("htmx:afterRequest", function (ev) {
    var d = ev.detail;
    var m = d.elt && d.elt.closest && d.elt.closest("#m-remove");
    if (!m || !d.successful) return;
    var res = document.getElementById("m-remove-result");
    if (!res || !res.querySelector(".plan.done")) return;
    res.replaceChildren();
    var x = m.querySelector("[data-close]");
    if (x) x.click();
  });
  // What a drawer's part answers in place of the tab (How to install's
  // ways, a token made) goes into the drawer, not over the page under it.
  document.addEventListener("htmx:beforeSwap", function (ev) {
    var d = ev.detail;
    var elt = d.requestConfig && d.requestConfig.elt;
    var drawer = elt && elt.closest && elt.closest("aside.drawer");
    if (!drawer || !d.target || drawer.contains(d.target)) return;
    var body = drawer.querySelector("[data-body]");
    if (body) d.target = body;
  });
  // Upload: on only once files are chosen (or dropped); then each file
  // with the version it went into, or that it was refused (why is said
  // under the list).
  function rUpState(f) {
    var input = f.querySelector("input[type=file]");
    var n = input && input.files ? input.files.length : 0;
    var b = f.querySelector(".r-upbtn");
    if (b) b.disabled = n === 0;
    var w = f.querySelector(".r-upwhy");
    if (w) w.hidden = n > 0;
  }
  document.addEventListener("change", function (ev) {
    var f = ev.target.closest && ev.target.closest(".r-upload");
    if (f && ev.target.type === "file") rUpState(f);
  });
  document.addEventListener("drop", function (ev) {
    var f = ev.target.closest && ev.target.closest(".r-upload");
    if (f) rUpState(f);
  });
  document.addEventListener("htmx:afterRequest", function (ev) {
    var f = ev.detail.elt && ev.detail.elt.closest && ev.detail.elt.closest(".r-upload");
    if (!f) return;
    var ul = f.querySelector(".up-results");
    var res = f.querySelector("#up-result");
    var input = f.querySelector("input[type=file]");
    if (!ul || !res || !input) return;
    var ok = !!res.querySelector(".plan.done");
    var said = /version (\d+)/.exec(res.textContent || "");
    ul.replaceChildren();
    Array.prototype.forEach.call(input.files, function (file) {
      var li = document.createElement("li");
      var c = document.createElement("code");
      c.textContent = file.name;
      var s = document.createElement("span");
      s.className = "state " + (ok ? "ok" : "bad");
      s.textContent = ok ? (said ? "Added in v" + said[1] : "Already there: nothing changed") : "Not added";
      li.appendChild(c);
      li.appendChild(s);
      ul.appendChild(li);
    });
    ul.hidden = !ul.children.length;
    if (ok && said) rReload();
  });


  // A job's log (a.r-log, its page's address) opens in the page's
  // drawer where it has one (a mirror's), loaded again each time.
  document.addEventListener("click", function (ev) {
    var a = ev.target.closest && ev.target.closest("a.r-log");
    var d = document.getElementById("d-log");
    var open = document.querySelector(".r-log-open");
    var m = a && /^\/jobs\/(\d+)$/.exec(a.getAttribute("href") || "");
    if (!m || !d || !open || ev.ctrlKey || ev.metaKey || ev.shiftKey) return;
    ev.preventDefault();
    d.setAttribute("data-src", "/jobs/" + m[1] + "/log?drawer=1");
    d.removeAttribute("data-loaded");
    open.click();
  });
  // A mirror's schedule: a choice is saved at once; another schedule
  // opens a box for its cron expression, saved by its button.
  document.addEventListener("htmx:confirm", function (ev) {
    var sel = ev.detail.elt;
    if (!sel || sel.tagName !== "SELECT" || !sel.closest(".r-sched")) return;
    var box = sel.closest(".r-sched").querySelector(".r-cron");
    var custom = sel.value === "custom";
    if (box) box.hidden = !custom;
    if (!custom) return;
    ev.preventDefault();
    var input = box && box.querySelector("input");
    if (input) input.focus();
  });

  // == lane x: proxy, group ==

  // A proxy's or a group's tabs ([data-x-tabs]): the one opened is
  // selected; [data-tab-go=ID] (a notice's "See requests") opens one.
  document.addEventListener("click", function (ev) {
    var t = ev.target.closest && ev.target.closest("[data-x-tabs] [role=tab], [data-x-tabs] .aside");
    if (t) {
      var bar = t.closest("[data-x-tabs]");
      bar.querySelectorAll("[role=tab]").forEach(function (o) {
        o.setAttribute("aria-selected", o === t ? "true" : "false");
      });
      var aside = bar.querySelector(".aside");
      if (aside) {
        if (aside === t) aside.setAttribute("aria-current", "page");
        else aside.removeAttribute("aria-current");
      }
      return;
    }
    var go = ev.target.closest && ev.target.closest("[data-tab-go]");
    if (!go) return;
    var tab = document.querySelector('[data-x-tabs] [data-tab="' + go.getAttribute("data-tab-go") + '"]');
    if (!tab) return;
    ev.preventDefault();
    tab.click();
    tab.scrollIntoView({ block: "nearest" });
  });
  // What a part's answer says, as text: its error's words.
  function answerText(xhr) {
    var doc = new DOMParser().parseFromString((xhr && xhr.responseText) || "", "text/html");
    return (doc.body.textContent || "").trim();
  }
  // A switch that saves at once ([data-x-save]: said once saved; a
  // refusal's words said instead), then shows what it changed: the
  // page again ([data-x-reload=page]), or a part ([data-x-part]) in
  // [data-x-reload].
  document.addEventListener("htmx:afterRequest", function (ev) {
    var elt = ev.detail.elt;
    if (!elt || !elt.hasAttribute || !elt.hasAttribute("data-x-save")) return;
    var xhr = ev.detail.xhr;
    if (!ev.detail.successful || !xhr) return;
    if (/class="error"/.test(xhr.responseText || "")) {
      toast(answerText(xhr) || "Not saved.");
      return;
    }
    toast(elt.getAttribute("data-x-save"));
    var to = elt.getAttribute("data-x-reload");
    if (to === "page") {
      window.location.reload();
    } else if (to && elt.getAttribute("data-x-part") && window.htmx) {
      window.htmx.ajax("GET", elt.getAttribute("data-x-part"), { target: to, swap: "innerHTML" });
    }
  });
  // A proxy's packages chosen (#cache-pick): all of them, how many, and
  // the bar of what to do with them.
  document.addEventListener("change", function (ev) {
    var form = ev.target.closest && ev.target.closest("#cache-pick");
    if (!form) return;
    if (ev.target.classList.contains("pick-all")) {
      form.querySelectorAll("input[name=path]").forEach(function (c) {
        c.checked = ev.target.checked;
      });
    }
    var n = form.querySelectorAll("input[name=path]:checked").length;
    var out = form.querySelector(".pick-count");
    if (out) out.textContent = String(n);
    var bar = form.querySelector(".selbar");
    if (bar) bar.classList.toggle("on", n > 0);
  });

  // == lane n: new repository, search ==

  // The new-repository page (#new-form): a question is open once those
  // before it are answered; a format leaves out the kinds it has not, a
  // kind the upstreams and the members of others; a picked upstream
  // fills in its address and settings, the answers the name. What is
  // hidden is disabled: not sent. The server drew the preset's answers.
  document.addEventListener("DOMContentLoaded", function newRepo() {
    var form = document.getElementById("new-form");
    if (!form) return;
    var one = function (s) { return form.querySelector(s); };
    var all = function (s) { return Array.prototype.slice.call(form.querySelectorAll(s)); };
    var name = one("#new-name");
    var lastUp = null;
    function shown(el) {
      return !(el.parentElement && el.parentElement.closest("[hidden]"));
    }
    function picked(n) {
      return all('[name="' + n + '"]:checked').filter(shown)[0] || null;
    }
    function off(sel, yes) {
      var el = one(sel);
      el.classList.toggle("off", yes);
      if (yes) el.setAttribute("inert", "");
      else el.removeAttribute("inert");
    }
    function refresh(prefill) {
      var f = picked("format");
      var fmt = f ? f.value : "";
      var kinds = fmt ? (f.getAttribute("data-kinds") || "").split(" ") : [];
      all("#new-kinds .choice").forEach(function (c) {
        var ok = !fmt || kinds.indexOf(c.getAttribute("data-k")) >= 0;
        c.hidden = !ok;
        if (!ok) c.querySelector("input").checked = false;
      });
      var k = fmt ? picked("kind") : null;
      var kind = k ? k.value : "";
      var up = kind === "mirror" || kind === "proxy";
      var grp = kind === "group";
      off("#new-q2", !fmt);
      off("#new-q3", !kind);
      one("#new-q3-h").textContent = grp ? "Which repositories does it read, in order?" : "Which upstream?";
      one("#new-q3-skip").hidden = kind !== "hosted";
      all("#new-ups .tile").forEach(function (t) {
        var ok = up && t.getAttribute("data-format") === fmt && t.getAttribute("data-kind") === kind;
        t.hidden = !ok;
        if (!ok) t.querySelector("input").checked = false;
      });
      var u = up ? picked("up") : null;
      one("#new-addr").hidden = !u;
      all("#new-addr [data-kind]").forEach(function (el) {
        el.hidden = el.getAttribute("data-kind") !== kind;
      });
      all("#new-addr [data-deb]").forEach(function (el) {
        el.hidden = !(fmt === "deb" && kind === "mirror");
      });
      var address = kind === "mirror" ? one("#new-source") : one("#new-upstream");
      if (u && u !== lastUp) {
        address.value = u.getAttribute("data-url") || "";
        ["dists", "components", "architectures"].forEach(function (n) {
          one("#new-" + n).value = u.getAttribute("data-" + n) || "";
        });
        if (!address.value) setTimeout(function () { address.focus(); });
      }
      lastUp = u;
      // A group: the repositories of its format, and the two made with it.
      one("#new-grp").hidden = !grp;
      var members = 0;
      all("#new-members .choice").forEach(function (c) {
        var ok = c.getAttribute("data-format") === fmt;
        c.hidden = !ok;
        if (ok) members++;
      });
      one("#new-members-none").hidden = !grp || members > 0;
      var registry = f ? f.getAttribute("data-registry") || "" : "";
      var cache = f ? f.getAttribute("data-cache") || "" : "";
      one("#new-team-on").hidden = !registry;
      if (registry) {
        one("#new-team-what").textContent = "team-" + fmt + " for your own packages, and " + cache +
          ", a cache of " + registry + ". Yours come first.";
      }
      // What the format needs besides.
      var needs = false;
      all("#new-need > [data-need]").forEach(function (b) {
        var ok = b.getAttribute("data-need") === fmt + " " + kind;
        b.hidden = !ok;
        if (ok) needs = true;
      });
      one("#new-need").hidden = !needs;
      var answered = !!(fmt && kind && (!up || u && address.value.trim()));
      off("#new-q4", !answered);
      if (answered && prefill !== false && !name.dataset.touched) {
        var n = u && u.getAttribute("data-name") || "";
        if (!n) n = kind === "hosted" ? "team-" + fmt : kind === "group" ? fmt + "-all" : fmt + "-" + kind;
        name.value = n;
      }
      one("#new-prev").textContent = name.value.trim() || "name";
      all("input, textarea, select").forEach(function (i) {
        if (i.type !== "hidden") i.disabled = !shown(i);
      });
      var filled = all("[data-must]").every(function (i) { return i.disabled || i.value.trim(); });
      var create = one("#new-create");
      create.disabled = !(answered && filled && name.value.trim());
      var why = one("#new-why");
      why.hidden = !create.disabled;
      why.textContent = !answered ? "Answer the questions above first." :
        !filled ? "Fill in what this format needs first." : "Give it a name first.";
    }
    form.addEventListener("change", function () { refresh(); });
    form.addEventListener("input", function (ev) {
      // A name typed is kept; one emptied is filled in again at the
      // next answer, not while it is being typed.
      if (ev.target === name) {
        if (name.value.trim()) name.dataset.touched = "1";
        else delete name.dataset.touched;
        refresh(false);
      } else {
        refresh();
      }
    });
    refresh();
  });
  // What a change made, said on the page it leads to (HX-Trigger
  // "pkgpod-made" with an HX-Redirect): kept over the redirect, then
  // toasted there, the drawer it names opened (as ?open= does).
  document.addEventListener("pkgpod-made", function (ev) {
    var d = ev.detail || {};
    try {
      sessionStorage.setItem("pkgpod-made", JSON.stringify({ text: d.text || "", open: d.open || "" }));
    } catch (e) {
      /* not kept: said nowhere */
    }
  });
  document.addEventListener("DOMContentLoaded", function () {
    var said = null;
    try {
      said = JSON.parse(sessionStorage.getItem("pkgpod-made") || "null");
      sessionStorage.removeItem("pkgpod-made");
    } catch (e) {
      said = null;
    }
    var open = said && said.open || new URLSearchParams(location.search).get("open");
    if (open) {
      var b = document.querySelector('[data-drawer="' + CSS.escape(open) + '"]');
      if (b) b.click();
    }
    if (said && said.text) toast(said.text);
  });
  // Search: what was asked stays in the top bar's box, which keeps
  // searching files inside packages where the page does.
  document.addEventListener("DOMContentLoaded", function () {
    var head = document.getElementById("search-head");
    var top = document.querySelector("form.top-search");
    if (!head || !top) return;
    var box = top.querySelector("input[name=q]");
    if (box && !box.value) box.value = head.getAttribute("data-q") || "";
    if (head.getAttribute("data-in") === "files" && !top.querySelector("input[name=in]")) {
      var i = document.createElement("input");
      i.type = "hidden";
      i.name = "in";
      i.value = "files";
      top.appendChild(i);
    }
  });

  // == lane a: people, activity, server ==

  // Activity's facets (form.facets[data-auto]) show what they pick at
  // once: a change sends the form, whose button is then not needed.
  document.addEventListener("DOMContentLoaded", function () {
    document.querySelectorAll("form.facets[data-auto]").forEach(function (f) {
      f.classList.add("js");
    });
  });
  document.addEventListener("change", function (ev) {
    var f = ev.target.closest && ev.target.closest("form.facets[data-auto]");
    if (f) {
      if (f.requestSubmit) f.requestSubmit(); else f.submit();
    }
  });

  // People's rows (table.people) by kind (#people-filter's .seg) and by
  // name (its .filter box).
  function peopleShown() {
    var bar = document.getElementById("people-filter");
    if (!bar) return;
    var on = bar.querySelector('.seg [aria-pressed="true"]');
    var kind = on ? on.getAttribute("data-kind") : "";
    var q = (bar.querySelector(".filter") || {}).value || "";
    q = q.trim().toLowerCase();
    document.querySelectorAll("table.people tbody tr").forEach(function (tr) {
      var k = !kind || tr.getAttribute("data-kind") === kind;
      var n = !q || (tr.getAttribute("data-name") || "").toLowerCase().indexOf(q) >= 0;
      tr.hidden = !(k && n);
    });
  }
  document.addEventListener("click", function (ev) {
    var b = ev.target.closest && ev.target.closest("#people-filter .seg [data-kind]");
    if (!b) return;
    b.parentElement.querySelectorAll("[data-kind]").forEach(function (x) {
      x.setAttribute("aria-pressed", x === b ? "true" : "false");
    });
    peopleShown();
  });
  document.addEventListener("input", function (ev) {
    if (ev.target.closest && ev.target.closest("#people-filter")) peopleShown();
  });

  // == C3: settings ==

  // A repository's settings screen (.set-page): its contents down the
  // side (nav.toc, the section in sight .on); the controls of #set-form
  // show the save bar once changed, and leaving with changes asks first;
  // a refusal is put under its field; sections that save at once
  // (#set-sched, modals) close or say so.
  function setForm() {
    return document.getElementById("set-form");
  }
  function setChanged() {
    var f = setForm();
    return !!(f && f.dataset.changed === "1");
  }
  function setClean() {
    var f = setForm();
    if (!f) return;
    delete f.dataset.changed;
    Array.prototype.forEach.call(f.elements, function (el) {
      delete el.dataset.dirty;
    });
    var bar = document.getElementById("set-bar");
    if (bar) bar.classList.remove("on");
  }
  function setErrsClear() {
    document.querySelectorAll(".set-page .set-f > .err").forEach(function (e) {
      e.remove();
    });
    document.querySelectorAll(".set-page .in.bad").forEach(function (e) {
      e.classList.remove("bad");
    });
  }
  // The addresses it answers at now that a change leaves out.
  function setUrlsGone() {
    var box = document.getElementById("set-urls");
    if (!box) return [];
    var split = function (t) {
      return t.split(/[\s,]+/).filter(function (x) { return x; }).map(function (x) {
        return x.replace(/\/+$/, "");
      });
    };
    var now = split(box.value);
    return (box.getAttribute("data-old") || "").split(/\s+/).filter(function (o) {
      return o && now.indexOf(o.replace(/\/+$/, "")) < 0;
    });
  }
  function setSaid() {
    var said = document.getElementById("set-bar-said");
    var warn = document.getElementById("set-urls-warn");
    var gone = setUrlsGone();
    var words = gone.length ? "Clients using " + gone.join(" and ") + " stop working after this." : "";
    if (warn) {
      warn.textContent = words;
      warn.hidden = !words;
    }
    if (!said) return;
    var parts = [document.createTextNode("You changed settings. Leaving this page asks first. ")];
    if (words) {
      var b = document.createElement("b");
      b.textContent = words;
      parts.push(b);
    }
    said.replaceChildren.apply(said, parts);
  }
  ["input", "change"].forEach(function (t) {
    document.addEventListener(t, function (ev) {
      var el = ev.target;
      if (!el.form || el.form.id !== "set-form" || !ev.isTrusted) return;
      el.form.dataset.changed = "1";
      var bar = document.getElementById("set-bar");
      if (bar) bar.classList.add("on");
      var f = el.closest(".set-f");
      var err = f && f.querySelector(":scope > .err");
      if (err) err.remove();
      el.classList.remove("bad");
      if (el.id === "set-urls" || t === "change") setSaid();
    });
  });
  document.addEventListener("reset", function (ev) {
    if (ev.target.id !== "set-form") return;
    setTimeout(function () {
      setClean();
      setErrsClear();
      setSaid();
    }, 0);
  });
  document.addEventListener("htmx:beforeRequest", function (ev) {
    if (ev.detail.elt && ev.detail.elt.id === "set-form") setErrsClear();
  });
  document.addEventListener("htmx:afterRequest", function (ev) {
    var elt = ev.detail.elt;
    var xhr = ev.detail.xhr;
    if (!elt || !ev.detail.successful || !xhr) return;
    var text = xhr.responseText || "";
    if (elt.id === "set-form") {
      var doc = new DOMParser().parseFromString(text, "text/html");
      var bad = doc.querySelector(".error[data-field]");
      var name = bad && bad.getAttribute("data-field");
      var at = bad && document.querySelector('.set-page [data-f~="' + name + '"]');
      if (at) {
        var res = document.getElementById("set-result");
        if (res) res.replaceChildren();
        var e = document.createElement("div");
        e.className = "err";
        e.textContent = bad.textContent;
        at.appendChild(e);
        var box = at.querySelector('[name="' + name + '"]') || at.querySelector(".in");
        if (box) box.classList.add("bad");
        var d = at.closest("details");
        if (d) d.open = true;
        at.scrollIntoView({ block: "center", behavior: "smooth" });
        if (box) box.focus({ preventScroll: true });
        return;
      }
      if (doc.querySelector(".error")) return;
      var ok = doc.querySelector("p");
      setClean();
      toast(ok ? ok.textContent : "Saved.");
      document.body.dispatchEvent(new CustomEvent("pkgpod-reload"));
      return;
    }
    // Give access… or the upstream's password done (no refusal in the
    // answer): its modal closes, emptied.
    var m = elt.closest && elt.closest("#m-give.on, #m-secret.on");
    if (m && elt.tagName === "FORM" && !/class="error"/.test(text)) {
      closeLayer();
      elt.reset();
      var user = elt.querySelector(".set-user");
      if (user) user.hidden = false;
    }
  });
  window.addEventListener("beforeunload", function (ev) {
    if (!setChanged()) return;
    ev.preventDefault();
    ev.returnValue = "";
  });
  // Another tab or page of the console while settings are changed: asked
  // first.
  document.addEventListener("htmx:confirm", function (ev) {
    var elt = ev.detail.elt;
    if (!setChanged() || !elt || !elt.getAttribute) return;
    if (elt.getAttribute("hx-target") !== "#tab" && !elt.hasAttribute("hx-push-url")) return;
    ev.preventDefault();
    if (window.confirm("Leave without saving your changes to the settings?")) {
      setClean();
      ev.detail.issueRequest(true);
    }
  });
  // The schedule: another one of your own opens its box (saved once it
  // is typed); its time is asked only where it has one.
  document.addEventListener("change", function (ev) {
    var sel = ev.target;
    if (sel.name !== "every" || !sel.closest("#set-sched")) return;
    var form = sel.closest("#set-sched");
    var at = form.querySelector(".set-at");
    var cron = form.querySelector(".set-cron");
    if (at) at.hidden = sel.value === "never" || sel.value === "custom";
    if (cron) cron.hidden = sel.value !== "custom";
  });
  document.addEventListener("htmx:confirm", function (ev) {
    var t = ev.detail.triggeringEvent && ev.detail.triggeringEvent.target;
    if (!t || t.name !== "every" || t.value !== "custom" || !t.closest("#set-sched")) return;
    ev.preventDefault();
    var input = t.closest("#set-sched").querySelector(".set-cron input");
    if (input) input.focus();
  });
  // The upstream's password: a token has no user.
  document.addEventListener("change", function (ev) {
    var r = ev.target;
    if (r.name !== "kind" || !r.closest("#m-secret")) return;
    var user = r.closest("form").querySelector(".set-user");
    if (user) user.hidden = r.value === "bearer";
  });
  // Delete repository…: only once its name is typed.
  document.addEventListener("input", function (ev) {
    var form = ev.target.closest && ev.target.closest("form[data-name]");
    if (!form || ev.target.name !== "confirm") return;
    var go = form.querySelector("button[type=submit]");
    if (go) go.disabled = ev.target.value.trim() !== form.getAttribute("data-name");
  });
  // The contents: a click scrolls to its section; the one in sight is
  // marked.
  document.addEventListener("click", function (ev) {
    var a = ev.target.closest && ev.target.closest(".set-page .toc a");
    if (!a) return;
    var to = document.getElementById(a.getAttribute("href").slice(1));
    if (!to) return;
    ev.preventDefault();
    to.scrollIntoView({ behavior: "smooth", block: "start" });
  });
  // The section in sight: the last whose top has passed under the
  // page's head (the last one at the page's end).
  var setTick = false;
  function setInSight() {
    setTick = false;
    var page = document.querySelector(".set-page");
    if (!page) return;
    var secs = page.querySelectorAll("section.group");
    var on = secs[0];
    var end = window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 4;
    secs.forEach(function (s) {
      if (s.getBoundingClientRect().top <= 140) on = s;
    });
    if (end && secs.length) on = secs[secs.length - 1];
    page.querySelectorAll(".toc a").forEach(function (a) {
      a.classList.toggle("on", !!on && a.getAttribute("href") === "#" + on.id);
    });
  }
  window.addEventListener("scroll", function () {
    if (setTick) return;
    setTick = true;
    window.requestAnimationFrame(setInSight);
  }, { passive: true });
  document.addEventListener("htmx:afterSettle", setInSight);
  document.addEventListener("DOMContentLoaded", setInSight);

  // == lane g: paths, writes, cost, polish ==

  // A repository's settings saved (its answer's pkgpod-saved): the page's
  // head (its description, who can read it, its links) and its address
  // line drawn again from the page as it is now; htmx's parts in them
  // (a mirror's schedule, Sync now) work again.
  function gHeadAgain() {
    if (!document.querySelector("main > .head")) return;
    fetch(location.href, { credentials: "same-origin", cache: "no-store" })
      .then(function (r) { return r.ok ? r.text() : null; })
      .then(function (html) {
        if (!html) return;
        var doc = new DOMParser().parseFromString(html, "text/html");
        ["main > .head", "main > .addr"].forEach(function (sel) {
          var now = document.querySelector(sel);
          var then = doc.querySelector(sel);
          if (!now || !then) return;
          var fresh = document.importNode(then, true);
          now.replaceWith(fresh);
          if (window.htmx) window.htmx.process(fresh);
        });
      })
      .catch(function () {});
  }
  document.addEventListener("pkgpod-saved", gHeadAgain);

  // == P9c lane c: supply chain ==

  // A modal or drawer asked about one row (a version's state, a file
  // to redact, a hook to change): the button that opens it names, in
  // its data-fill (JSON), the values of its controls of those names (a
  // choice's box ticked where its value is named) and of its
  // [data-what=KEY] words; of its blocks [data-for], the one its "for"
  // names shows, the others' controls off. What it said last is
  // cleared. Run before the kit opens it (a capturing listener).
  document.addEventListener("click", function (ev) {
    var b = ev.target.closest && ev.target.closest("[data-modal][data-fill], [data-drawer][data-fill]");
    if (!b) return;
    var m = document.getElementById(b.getAttribute("data-modal") || b.getAttribute("data-drawer"));
    if (!m) return;
    var vals = {};
    try {
      vals = JSON.parse(b.getAttribute("data-fill")) || {};
    } catch (e) {
      vals = {};
    }
    Object.keys(vals).forEach(function (k) {
      m.querySelectorAll("[data-what]").forEach(function (el) {
        if (el.getAttribute("data-what") === k) el.textContent = vals[k];
      });
      m.querySelectorAll("input, textarea, select").forEach(function (el) {
        if (el.name !== k) return;
        if (el.type === "radio" || el.type === "checkbox") el.checked = el.value === String(vals[k]);
        else el.value = vals[k];
      });
    });
    if ("for" in vals) {
      m.querySelectorAll("[data-for]").forEach(function (el) {
        el.hidden = el.getAttribute("data-for") !== vals["for"];
        el.querySelectorAll("input, textarea, select").forEach(function (x) {
          x.disabled = el.hidden;
        });
      });
    }
    kindsShow(m);
    m.querySelectorAll("[data-result]").forEach(function (el) {
      el.replaceChildren();
    });
  }, true);
  // A form's [data-kinds]: of its blocks [data-kind-of], the one its
  // ticked kind names shows, the others' controls off (not sent).
  function kindsShow(root) {
    root.querySelectorAll("[data-kinds]").forEach(function (box) {
      var on = box.querySelector("input[name=kind]:checked");
      box.querySelectorAll("[data-kind-of]").forEach(function (el) {
        el.hidden = !on || el.getAttribute("data-kind-of") !== on.value;
        el.querySelectorAll("input, textarea, select").forEach(function (x) {
          x.disabled = el.hidden;
        });
      });
    });
  }
  document.addEventListener("change", function (ev) {
    var box = ev.target.closest && ev.target.closest("[data-kinds]");
    if (box && ev.target.name === "kind") kindsShow(box.parentElement);
  });
  // A modal's form marked data-done-close: done (no refusal in the
  // answer), the modal closes, emptied, and its answer is said in a
  // toast.
  document.addEventListener("htmx:afterRequest", function (ev) {
    var elt = ev.detail.elt;
    var xhr = ev.detail.xhr;
    if (!elt || !elt.hasAttribute || !elt.hasAttribute("data-done-close")) return;
    var text = (xhr && xhr.responseText) || "";
    if (!ev.detail.successful || /class="error"/.test(text)) return;
    var p = new DOMParser().parseFromString(text, "text/html").querySelector("p");
    closeLayer();
    elt.reset();
    var said = document.querySelector(elt.getAttribute("hx-target"));
    if (said) said.replaceChildren();
    if (p) toast(p.textContent);
  });
})();

// == P9d lane c: an upload from the Upload drawer held for review is
// said so on each of its files (the drawer's own handler, above, ran
// first and said "nothing changed": nothing is published yet).
(function () {
  document.addEventListener("htmx:afterRequest", function (ev) {
    var f = ev.detail.elt && ev.detail.elt.closest && ev.detail.elt.closest(".r-upload");
    var res = f && f.querySelector("#up-result");
    if (!res || !res.querySelector("[data-held]")) return;
    f.querySelectorAll(".up-results li .state").forEach(function (s) {
      s.className = "state warn";
      s.textContent = "Held for review";
    });
  });
})();

// == lane a (P10c): signing in and My account. Security keys
// (navigator.credentials) at the second step, at the first enrolment
// the server asks for, added under My account, and touched there to
// confirm a change of one's second steps. The server's options come in
// a data attribute or from the API, binary values in base64url; the
// browser's answer goes back the same way, with the session's CSRF
// token. A challenge answered is spent: after a refusal the button
// reloads the page (or asks for a new one). The recovery codes' screen
// (codes.html): copy, download as a file, Continue once "I have put
// them somewhere safe" is ticked; filled here with the codes a key's
// registration answers. Lane x (P10d): Add a security key, of one who
// has a second step, sends one of them with the options asked for (a
// code typed, or a touch of a key they have, on a click of its own
// before Register: two touches on one click may be refused).
(function () {
  function b64u(buf) {
    var s = "";
    new Uint8Array(buf).forEach(function (b) { s += String.fromCharCode(b); });
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function unb64u(s) {
    var t = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
    var out = new Uint8Array(t.length);
    for (var i = 0; i < t.length; i++) out[i] = t.charCodeAt(i);
    return out.buffer;
  }
  function ids(list) {
    return (list || []).map(function (d) { return Object.assign({}, d, { id: unb64u(d.id) }); });
  }
  function creation(o) {
    var P = window.PublicKeyCredential;
    if (P && P.parseCreationOptionsFromJSON) return P.parseCreationOptionsFromJSON(o);
    return Object.assign({}, o, {
      challenge: unb64u(o.challenge),
      user: Object.assign({}, o.user, { id: unb64u(o.user.id) }),
      excludeCredentials: ids(o.excludeCredentials),
    });
  }
  function request(o) {
    var P = window.PublicKeyCredential;
    if (P && P.parseRequestOptionsFromJSON) return P.parseRequestOptionsFromJSON(o);
    return Object.assign({}, o, {
      challenge: unb64u(o.challenge),
      allowCredentials: ids(o.allowCredentials),
    });
  }
  // The session's CSRF token: the button's, else the page's (htmx's).
  function csrfOf(el) {
    var c = el.getAttribute("data-csrf");
    if (c) return c;
    try {
      return JSON.parse(document.body.getAttribute("hx-headers") || "{}")["X-CSRF-Token"] || "";
    } catch (e) {
      return "";
    }
  }
  function send(url, csrf, body) {
    return fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
      body: JSON.stringify(body),
    }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (v) {
        if (!r.ok) {
          var e = new Error(v.error || "The server refused the security key.");
          e.sent = true;
          throw e;
        }
        return v;
      });
    });
  }
  function around(btn) {
    return btn.closest(".key-way") || btn.parentElement;
  }
  // The current step a form holds: a key's answer put in its hidden
  // fields, and the code typed (none: {}).
  function stepOf(form) {
    var step = {};
    if (!form) return step;
    var val = function (n) {
      var i = form.querySelector('input[name="' + n + '"]');
      return i ? i.value : "";
    };
    if (val("credential_id")) {
      step.key = {
        credential_id: val("credential_id"),
        client_data_json: val("client_data_json"),
        authenticator_data: val("authenticator_data"),
        signature: val("signature"),
      };
    }
    if (val("code").trim()) step.code = val("code");
    return step;
  }
  // A key's answer spent: its fields emptied, its button as it was.
  function stepSpent(form) {
    if (!form) return;
    form.querySelectorAll("input[data-key-field]").forEach(function (i) { i.value = ""; });
    var b = form.querySelector("[data-key-step]");
    if (b && b.hasAttribute("data-was")) {
      b.textContent = b.getAttribute("data-was");
      b.removeAttribute("data-was");
      b.disabled = false;
    }
  }
  function waiting(btn, on) {
    var w = around(btn).querySelector(".waiting");
    if (w) w.hidden = !on;
  }
  function refused(btn, e) {
    waiting(btn, false);
    btn.disabled = false;
    var p = around(btn).querySelector(".key-error");
    if (!p) return;
    if (e && e.name === "NotAllowedError") {
      p.textContent = "The security key was not used. Try again.";
    } else {
      p.textContent = (e && e.message) || "The security key did not answer.";
    }
    p.hidden = false;
    if (e && e.sent && btn.hasAttribute("data-key-sign-in")) {
      btn.textContent = "Try again";
      btn.setAttribute("data-reload", "");
    }
  }
  // What the next page says in a toast (the kit's pkgpod-made).
  function made(text) {
    try {
      sessionStorage.setItem("pkgpod-made", JSON.stringify({ text: text, open: "" }));
    } catch (e) {
      /* not kept: said nowhere */
    }
  }
  function codesText(box) {
    var all = box.querySelectorAll(".codes li");
    return Array.prototype.map.call(all, function (li) { return li.textContent; }).join("\n") + "\n";
  }
  // The codes' screen of `scope` filled with `list`, in place of the
  // step that made them; Continue goes to `go`.
  function showCodes(scope, list, go) {
    var box = scope.querySelector("[data-codes]");
    if (!box) {
      location.assign(go);
      return;
    }
    scope.querySelectorAll("[data-step]").forEach(function (s) { s.hidden = true; });
    var ul = box.querySelector(".codes");
    ul.replaceChildren.apply(ul, list.map(function (c) {
      var li = document.createElement("li");
      li.textContent = c;
      return li;
    }));
    box.querySelector("[data-codes-go]").setAttribute("href", go);
    box.hidden = false;
    var tick = box.querySelector("[data-codes-saved]");
    if (tick) tick.focus();
  }
  function copyText(text, done) {
    function old() {
      var t = document.createElement("textarea");
      t.value = text;
      t.setAttribute("readonly", "");
      t.className = "offscreen";
      document.body.appendChild(t);
      t.select();
      try {
        if (document.execCommand("copy")) done();
      } catch (e) {
        /* not copied */
      }
      t.remove();
    }
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(done, old);
    } else {
      old();
    }
  }
  function codesClick(ev, t) {
    var c = t.closest("[data-codes-copy]");
    if (c) {
      copyText(codesText(c.closest("[data-codes]")), function () {
        c.textContent = "Copied";
        setTimeout(function () { c.textContent = "Copy"; }, 1400);
      });
      return true;
    }
    var d = t.closest("[data-codes-download]");
    if (d) {
      var blob = new Blob([codesText(d.closest("[data-codes]"))], { type: "text/plain" });
      var url = URL.createObjectURL(blob);
      var a = document.createElement("a");
      a.href = url;
      a.download = "pkgpod-recovery-codes.txt";
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
      return true;
    }
    var go = t.closest("[data-codes-go]");
    if (go) {
      var tick = go.closest("[data-codes]").querySelector("[data-codes-saved]");
      if (tick && !tick.checked) {
        ev.preventDefault();
        tick.focus();
      } else if (go.hasAttribute("data-made")) {
        made(go.getAttribute("data-made"));
      }
      return true;
    }
    return false;
  }
  document.addEventListener("change", function (ev) {
    var t = ev.target;
    if (!t.matches || !t.matches("[data-codes-saved]")) return;
    var go = t.closest("[data-codes]").querySelector("[data-codes-go]");
    if (go) go.setAttribute("aria-disabled", t.checked ? "false" : "true");
  });
  // A form a key's touch was put in: emptied of it once sent, so that
  // a code typed next is what goes.
  document.addEventListener("htmx:afterRequest", function (ev) {
    var f = ev.detail.elt;
    if (!f || !f.hasAttribute || !f.hasAttribute("data-step-form")) return;
    f.querySelectorAll("input[data-key-field]").forEach(function (i) { i.value = ""; });
  });
  document.addEventListener("click", function (ev) {
    var t = ev.target;
    if (!t.closest || codesClick(ev, t)) return;
    var btn = t.closest("[data-key-sign-in], [data-key-enrol], [data-key-add], [data-key-step]");
    if (!btn) return;
    ev.preventDefault();
    if (btn.hasAttribute("data-reload")) {
      location.reload();
      return;
    }
    var err = around(btn).querySelector(".key-error");
    if (err) err.hidden = true;
    if (!window.PublicKeyCredential || !navigator.credentials) {
      refused(btn, new Error("This browser cannot use security keys."));
      return;
    }
    var csrf = csrfOf(btn);
    var next = btn.getAttribute("data-next") || "";
    btn.disabled = true;
    waiting(btn, true);
    if (btn.hasAttribute("data-key-sign-in")) {
      var o = JSON.parse(btn.getAttribute("data-key-sign-in"));
      navigator.credentials.get({ publicKey: request(o) }).then(function (c) {
        return send("/login/second/key", csrf, {
          credential_id: b64u(c.rawId),
          client_data_json: b64u(c.response.clientDataJSON),
          authenticator_data: b64u(c.response.authenticatorData),
          signature: b64u(c.response.signature),
          next: next,
        });
      }).then(function (v) {
        location.assign(v.go || "/");
      }).catch(function (e) { refused(btn, e); });
      return;
    }
    if (btn.hasAttribute("data-key-step")) {
      // A change of one's second steps confirmed by a touch: the answer
      // goes in the form's hidden fields, and the form is sent.
      var form = btn.closest("form");
      send("/api/v1/me/keys/challenge", csrf, {}).then(function (o) {
        return navigator.credentials.get({ publicKey: request(o) });
      }).then(function (c) {
        var put = function (n, v) {
          var i = form.querySelector('input[name="' + n + '"]');
          if (i) i.value = v;
        };
        put("credential_id", b64u(c.rawId));
        put("client_data_json", b64u(c.response.clientDataJSON));
        put("authenticator_data", b64u(c.response.authenticatorData));
        put("signature", b64u(c.response.signature));
        waiting(btn, false);
        if (form.hasAttribute("data-key-add-form")) {
          // Kept for Register, which touches the new key.
          btn.setAttribute("data-was", btn.textContent);
          btn.textContent = "Your key answered";
          return;
        }
        btn.disabled = false;
        if (form.requestSubmit) form.requestSubmit();
        else form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
      }).catch(function (e) { refused(btn, e); });
      return;
    }
    // A key registered: at the enrolment the server asks for, or under
    // My account. The first second step comes with recovery codes.
    var scope = btn.closest("[data-key-scope]") || btn.closest(".two-step") || document.body;
    var name = scope.querySelector(".key-name");
    var add = btn.hasAttribute("data-key-add");
    var stepForm = add ? btn.closest("form[data-key-add-form]") : null;
    var step = stepOf(stepForm);
    send("/api/v1/me/keys/options", csrf, step).then(function (o) {
      stepSpent(stepForm);
      return navigator.credentials.create({ publicKey: creation(o) });
    }).then(function (c) {
      return send("/api/v1/me/keys", csrf, {
        name: (name && name.value) || "Security key",
        client_data_json: b64u(c.response.clientDataJSON),
        attestation_object: b64u(c.response.attestationObject),
      });
    }).then(function (v) {
      var go = next || (add ? location.pathname : "/");
      if (v.recovery_codes && v.recovery_codes.length) {
        showCodes(scope, v.recovery_codes, go);
      } else if (add) {
        made("Added the security key " + ((v.key && v.key.name) || "") + ".");
        location.reload();
      } else {
        location.assign(go);
      }
    }).catch(function (e) {
      // A key not registered spent no challenge the next one needs.
      if (e) e.sent = false;
      stepSpent(stepForm);
      refused(btn, e);
    });
  });
  // Lane x (P10d): Add a security key's form is the script's to send.
  document.addEventListener("submit", function (ev) {
    var f = ev.target;
    if (f && f.matches && f.matches("form[data-key-add-form]")) ev.preventDefault();
  });
})();
// == lane b (P10c): people, tokens, lock out, access review ==
(function () {
  "use strict";
  // The access review's repository: the list again as it is picked
  // (without the script, its Show button sends it).
  function reviewBars(root) {
    (root || document).querySelectorAll("form.review-bar").forEach(function (f) {
      f.classList.add("js");
    });
  }
  document.addEventListener("DOMContentLoaded", function () { reviewBars(document); });
  document.addEventListener("change", function (ev) {
    var sel = ev.target.closest && ev.target.closest("select[data-review-repo]");
    if (!sel || !sel.form) return;
    var go = sel.form.querySelector(".review-go");
    if (sel.form.requestSubmit) sel.form.requestSubmit(go || undefined);
    else sel.form.submit();
  });
})();
(function () {
  "use strict";
  // Make a token: a master token reads (its role and the tick hidden);
  // the tick only with Manage, where the maker may delete for good;
  // ticking it sets Expires to 7 days (not enforced).
  function tokForm(f, ev) {
    var master = f.querySelector("input[name=kind][value=master]");
    var isMaster = !!(master && master.checked);
    f.querySelectorAll("[data-tok-user]").forEach(function (el) { el.hidden = isMaster; });
    f.querySelectorAll("[data-tok-master]").forEach(function (el) { el.hidden = !isMaster; });
    var role = f.querySelector("input[name=role]:checked");
    var tick = f.querySelector("input[name=destroy]");
    if (!tick) return;
    var on = tick.hasAttribute("data-may") && !isMaster && !!role && role.value === "admin";
    tick.disabled = !on;
    if (!on) tick.checked = false;
    if (ev && ev.target === tick && tick.checked) {
      var exp = f.querySelector("select[name=expires_days]");
      if (exp) exp.value = "7";
    }
  }
  document.addEventListener("DOMContentLoaded", function () {
    document.querySelectorAll("form.tok-make").forEach(function (f) { tokForm(f, null); });
  });
  document.addEventListener("change", function (ev) {
    var f = ev.target.closest && ev.target.closest("form.tok-make");
    if (f) tokForm(f, ev);
  });
})();

// == lane c (P10c): what cannot be undone, asked in one modal
// (confirm.html). It is lifted out of the result area it was answered
// into, over the page and over a drawer or modal open there (which
// stays open under it); its buttons' answers go back to that result
// area. Escape, the scrim and Cancel close it alone. A repository's
// name typed turns its button on.
(function () {
  // An answer that asks first (a 428's modal) is not a form's answer
  // yet: the handlers that say a form done, clean it or close its modal
  // (#set-form's, data-done-close, data-x-save) see it as unsuccessful.
  // Capturing: before theirs.
  document.addEventListener("htmx:afterRequest", function (ev) {
    var xhr = ev.detail && ev.detail.xhr;
    if (xhr && / data-confirm="/.test(xhr.responseText || "")) ev.detail.successful = false;
  }, true);
  var open = null;
  var homes = 0;
  var asker = null;
  function others() {
    return document.querySelector("aside.drawer.on, .modal.on:not(.confirm-loss)");
  }
  function scrim(on) {
    var sc = document.getElementById("scrim");
    if (sc) sc.classList.toggle("on", !!on || !!others());
  }
  function close(keep) {
    if (!open) return;
    var o = open;
    open = null;
    o.box.classList.remove("on");
    // A form's submit button sends the form after this click: it stays
    // in the page, hidden, until the answer has come.
    if (keep) o.box.setAttribute("data-spent", "");
    else o.box.remove();
    scrim(false);
    if (o.from && o.from.focus && document.contains(o.from)) o.from.focus();
  }
  function lift(box) {
    if (box.hasAttribute("data-lifted")) return;
    var home = box.parentElement;
    if (!home) return;
    if (open) close();
    document.querySelectorAll(".confirm-loss[data-spent]").forEach(function (b) { b.remove(); });
    if (!home.id) home.id = "cf-home-" + (++homes);
    box.setAttribute("data-lifted", "");
    box.querySelectorAll("[hx-post]").forEach(function (b) {
      b.setAttribute("hx-target", "#" + home.id);
      b.setAttribute("hx-swap", "innerHTML");
    });
    document.body.appendChild(box);
    open = { box: box, from: asker };
    box.classList.add("on");
    scrim(true);
    var first = box.querySelector("input:not([type=hidden]), [data-close]");
    if (first) first.focus();
  }
  document.addEventListener("htmx:beforeRequest", function (ev) {
    var elt = ev.detail.elt;
    if (elt && !(open && open.box.contains(elt))) asker = elt;
  });
  document.addEventListener("htmx:load", function (ev) {
    var el = ev.detail.elt;
    if (!el || !el.matches) return;
    var box = el.matches(".confirm-loss") ? el : el.querySelector(".confirm-loss");
    if (box) lift(box);
  });
  // A button of the modal answered: what it said is in the result area
  // (a new question lifts itself in its place).
  document.addEventListener("htmx:afterRequest", function (ev) {
    var elt = ev.detail.elt;
    var box = open && open.box;
    if (!box || !elt || !box.contains(elt)) return;
    setTimeout(function () {
      if (open && open.box === box) close();
    }, 60);
  });
  document.addEventListener("input", function (ev) {
    var t = ev.target;
    if (!t.matches || !t.matches(".confirm-loss input[data-typed]")) return;
    var go = t.closest(".confirm-loss").querySelector("[data-go]");
    if (go) go.disabled = t.value.trim() !== t.getAttribute("data-typed");
  });
  document.addEventListener("keydown", function (ev) {
    if (!open || ev.key !== "Escape") return;
    ev.preventDefault();
    ev.stopPropagation();
    close();
  }, true);
  document.addEventListener("click", function (ev) {
    if (!open) return;
    var t = ev.target;
    if (t.id === "scrim" || (t.closest && t.closest("[data-close]") && open.box.contains(t))) {
      ev.preventDefault();
      ev.stopPropagation();
      close();
    }
  }, true);
  document.addEventListener("click", function (ev) {
    var b = open && ev.target.closest && ev.target.closest("button[type=submit][form]");
    if (b && open.box.contains(b)) close(true);
  });
})();

// == lane c (P10c): an upload refused for its repository's quota says
// so on each of its files (the drawer's own handler said "Not added").
(function () {
  document.addEventListener("htmx:afterRequest", function (ev) {
    var f = ev.detail.elt && ev.detail.elt.closest && ev.detail.elt.closest(".r-upload");
    var res = f && f.querySelector("#up-result");
    if (!res || !res.querySelector(".quota-refused")) return;
    f.querySelectorAll(".up-results li .state").forEach(function (s) {
      s.className = "state bad";
      s.textContent = "Not uploaded";
    });
  });
})();

// == lane c (P10c): Server → Sign-in's drawer: of its blocks
// [data-si-for="KIND ..."], those of the kind ticked show, the others'
// controls off (not sent); an LDAP person found by a pattern or a
// search ([data-si-find]); the address to send people back to, with the
// name typed; Change… posts to the service's own address.
(function () {
  function show(form) {
    var k = form.querySelector("input[name=kind]:checked");
    var kind = k ? k.value : "";
    form.querySelectorAll("[data-si-for]").forEach(function (el) {
      el.hidden = el.getAttribute("data-si-for").split(" ").indexOf(kind) < 0;
      if (el.querySelectorAll) {
        el.querySelectorAll("input, select, textarea").forEach(function (x) {
          x.disabled = el.hidden || !!x.closest("[data-si-for][hidden]");
        });
      }
    });
    var f = form.querySelector("input[name=ldap_find]:checked");
    form.querySelectorAll("[data-si-find]").forEach(function (el) {
      el.hidden = !f || el.getAttribute("data-si-find") !== f.value;
      el.querySelectorAll("input, select, textarea").forEach(function (x) {
        x.disabled = !!x.closest("[hidden]");
      });
    });
    var name = form.querySelector("input[name=name]");
    var back = form.querySelector("[data-si-back]");
    if (back && name) back.textContent = form.getAttribute("data-back-to") + (name.value.trim() || "NAME") + "/callback";
  }
  document.addEventListener("click", function (ev) {
    var b = ev.target.closest && ev.target.closest('[data-drawer="d-signin"][data-fill]');
    var form = b && document.querySelector("[data-si-form]");
    if (!form) return;
    var mode = form.querySelector("input[name=mode]");
    var name = form.querySelector("input[name=name]");
    var to = mode && mode.value === "change" ? "/c/signin/" + encodeURIComponent(name.value) : "/c/signin";
    if (form.getAttribute("hx-post") !== to) {
      form.setAttribute("hx-post", to);
      if (window.htmx) window.htmx.process(form);
    }
    show(form);
  });
  document.addEventListener("change", function (ev) {
    var form = ev.target.closest && ev.target.closest("[data-si-form]");
    if (form) show(form);
  });
  document.addEventListener("input", function (ev) {
    var form = ev.target.closest && ev.target.closest("[data-si-form]");
    if (form && ev.target.name === "name") show(form);
  });
  document.addEventListener("DOMContentLoaded", function () {
    document.querySelectorAll("[data-si-form]").forEach(show);
  });
})();

// == lane k (P12a): the command palette (Ctrl-K, ⌘K), shortcuts ==
(function () {
  "use strict";
  // The kit's layers (open, close) and menus (unpop).
  function kit() {
    return window.pkgpod && window.pkgpod.layer;
  }
  function typing(el) {
    return !!(el && (el.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName)));
  }
  // ⌘ where macOS has it for Ctrl.
  var mac = /Mac|iPhone|iPad|iPod/.test(navigator.platform || navigator.userAgent || "");
  document.addEventListener("DOMContentLoaded", function () {
    if (!mac) return;
    document.querySelectorAll("[data-mod-key]").forEach(function (k) {
      k.textContent = "⌘ K";
    });
  });
  // What the palette offers: the server's rows for the viewer (the
  // pages, repositories and actions it may use; read once, when it
  // first opens), then this page's.
  var GROUPS = ["Go to", "Repositories", "Actions", "Search"];
  var data = null;
  var asked = false;
  var rows = [];
  var at = 0;
  function pal() {
    return document.getElementById("palette");
  }
  function load(p) {
    if (asked) return;
    asked = true;
    fetch(p.getAttribute("data-from"), { credentials: "same-origin", headers: { Accept: "application/json" } })
      .then(function (r) {
        return r.ok ? r.json() : null;
      })
      .then(function (d) {
        data = d;
        if (p.classList.contains("on")) render();
      })
      .catch(function () {
        asked = false;
      });
  }
  function dark() {
    var t = document.documentElement.getAttribute("data-theme");
    return t ? t === "dark" : window.matchMedia("(prefers-color-scheme: dark)").matches;
  }
  function theme(t) {
    try {
      localStorage.setItem("pkgpod-theme", t);
    } catch (e) {
      /* this page only */
    }
    document.documentElement.setAttribute("data-theme", t);
    document.querySelectorAll(".theme-switch").forEach(function (b) {
      b.textContent = "Theme: " + t;
    });
  }
  function all() {
    var out = [];
    if (data) {
      (data.go || []).forEach(function (x) {
        out.push({ g: "Go to", t: x.t, k: x.k, href: x.href });
      });
      (data.repos || []).forEach(function (x) {
        out.push({ g: "Repositories", t: x.t, s: x.s, f: x.f, fl: x.fl, href: x.href });
      });
      (data.acts || []).forEach(function (x) {
        out.push({ g: "Actions", t: x.t, k: x.k, href: x.href, post: x.post });
      });
    } else {
      out.push({ g: "Go to", t: "Repositories", k: "g r", href: "/" });
    }
    var copy = document.querySelector(".addr .copyx");
    if (copy) {
      out.push({ g: "Actions", t: "Copy this repository's address", k: "y", run: function () { copy.click(); } });
    }
    var d = dark();
    out.push({
      g: "Actions",
      t: d ? "Switch to the light theme" : "Switch to the dark theme",
      run: function () { theme(d ? "light" : "dark"); }
    });
    out.push({ g: "Actions", t: "Keyboard shortcuts", k: "?", run: help });
    return out;
  }
  function render() {
    var input = document.getElementById("pal-q");
    var list = document.getElementById("pal-list");
    if (!input || !list) return;
    var typed = input.value.trim();
    var q = typed.toLowerCase();
    var hit = all().filter(function (x) {
      return !q || [x.t, x.s || "", x.fl || "", x.g].join(" ").toLowerCase().indexOf(q) >= 0;
    });
    hit.sort(function (a, b) {
      var d = GROUPS.indexOf(a.g) - GROUPS.indexOf(b.g);
      if (d || !q) return d;
      return (b.t.toLowerCase().indexOf(q) === 0) - (a.t.toLowerCase().indexOf(q) === 0);
    });
    // A few repositories until something is typed, more after.
    var cap = q ? 30 : 8;
    var n = 0;
    hit = hit.filter(function (x) {
      return x.g !== "Repositories" || n++ < cap;
    });
    if (typed) {
      hit.push({ g: "Search", t: "Search packages for “" + typed + "”", href: "/search?q=" + encodeURIComponent(typed) });
    }
    rows = hit;
    at = Math.min(at, Math.max(hit.length - 1, 0));
    list.replaceChildren();
    var g = "";
    hit.forEach(function (x, i) {
      if (x.g !== g) {
        g = x.g;
        var h = document.createElement("div");
        h.className = "pal-h";
        h.setAttribute("role", "presentation");
        h.textContent = g;
        list.appendChild(h);
      }
      var r = document.createElement("div");
      r.className = "pal-row";
      r.id = "pal-o" + i;
      r.setAttribute("role", "option");
      r.setAttribute("data-i", String(i));
      var t = document.createElement("span");
      t.className = "t";
      t.textContent = x.t;
      if (x.s) {
        var s = document.createElement("small");
        s.textContent = x.s;
        t.appendChild(s);
      }
      r.appendChild(t);
      if (x.f) {
        var f = document.createElement("span");
        f.className = "fmt fmt-" + x.f;
        f.textContent = x.fl;
        r.appendChild(f);
      }
      if (x.k) {
        var k = document.createElement("kbd");
        k.textContent = x.k;
        r.appendChild(k);
      }
      list.appendChild(r);
    });
    if (!hit.length) {
      var none = document.createElement("div");
      none.className = "pal-none";
      none.textContent = "Nothing matches.";
      list.appendChild(none);
    }
    mark();
  }
  function mark() {
    document.querySelectorAll("#pal-list .pal-row").forEach(function (r) {
      var on = Number(r.getAttribute("data-i")) === at;
      r.classList.toggle("on", on);
      r.setAttribute("aria-selected", on ? "true" : "false");
      if (on) r.scrollIntoView({ block: "nearest" });
    });
    var input = document.getElementById("pal-q");
    if (!input) return;
    if (rows.length) input.setAttribute("aria-activedescendant", "pal-o" + at);
    else input.removeAttribute("aria-activedescendant");
  }
  // The session's CSRF token, as htmx sends it (the body's hx-headers).
  function csrf() {
    try {
      return JSON.parse(document.body.getAttribute("hx-headers") || "{}")["X-CSRF-Token"] || "";
    } catch (e) {
      return "";
    }
  }
  // An action that changes something (Sync now): posted, its answer
  // said in a toast.
  function post(to) {
    var say = window.pkgpod.toast;
    fetch(to, { method: "POST", credentials: "same-origin", headers: { "X-CSRF-Token": csrf(), "HX-Request": "true" } })
      .then(function (r) {
        return r.text();
      })
      .then(function (t) {
        var d = new DOMParser().parseFromString(t, "text/html");
        say((d.body.textContent || "").trim().replace(/\s+/g, " ") || "Done.");
      })
      .catch(function () {
        say("Not sent: the server did not answer.");
      });
  }
  function run(i) {
    var x = rows[i];
    if (!x) return;
    kit().close();
    if (x.run) x.run();
    else if (x.post) post(x.post);
    else if (x.href) location.href = x.href;
  }
  // What the focus goes back to: the menu's button for an item of it.
  function from() {
    var a = document.activeElement;
    var menu = a && a.closest && a.closest(".pop");
    return (menu && document.querySelector('[data-pop="' + menu.id + '"]')) || a;
  }
  function openPalette() {
    var p = pal();
    var k = kit();
    if (!p || !k) return;
    var back = from();
    k.unpop();
    document.getElementById("pal-q").value = "";
    at = 0;
    load(p);
    k.open(p, back);
    render();
  }
  function help() {
    var m = document.getElementById("keys-help");
    var k = kit();
    if (!m || !k) return;
    var back = from();
    k.unpop();
    k.open(m, back);
  }
  // Keys: Ctrl-K (⌘K) anywhere; in the palette the arrows and Enter;
  // elsewhere, not while typing in a field nor over a drawer or a
  // window, ? (this list), g r, g a and y (a repository's address).
  // Lane s (P12b): on macOS, Ctrl-K in a text field stays the field's
  // (delete to the end of the line); ⌘K opens the palette there.
  var gAt = 0;
  document.addEventListener("keydown", function (ev) {
    var p = pal();
    if (!p) return;
    var mod = ev.metaKey || (ev.ctrlKey && !(mac && typing(ev.target)));
    if (mod && !ev.altKey && !ev.shiftKey && (ev.key === "k" || ev.key === "K")) {
      ev.preventDefault();
      if (p.classList.contains("on")) kit().close();
      else openPalette();
      return;
    }
    if (p.classList.contains("on")) {
      if (ev.target.id !== "pal-q") return;
      if (ev.key === "ArrowDown" || ev.key === "ArrowUp") {
        ev.preventDefault();
        if (rows.length) {
          at = (at + (ev.key === "ArrowDown" ? 1 : rows.length - 1)) % rows.length;
          mark();
        }
      } else if (ev.key === "Enter") {
        ev.preventDefault();
        run(at);
      }
      return;
    }
    if (ev.ctrlKey || ev.metaKey || ev.altKey || typing(ev.target)) return;
    if (document.querySelector(".drawer.on, .modal.on")) return;
    if (ev.key === "?") {
      ev.preventDefault();
      help();
      return;
    }
    if (gAt && Date.now() - gAt < 1500) {
      gAt = 0;
      if (ev.key === "r") {
        ev.preventDefault();
        location.href = "/";
      } else if (ev.key === "a" && document.querySelector('.top .nav a[href="/activity"]')) {
        ev.preventDefault();
        location.href = "/activity";
      }
      return;
    }
    if (ev.key === "g") {
      gAt = Date.now();
      return;
    }
    if (ev.key === "y") {
      var b = document.querySelector(".addr .copyx");
      if (b) {
        ev.preventDefault();
        b.click();
      }
    }
  });
  document.addEventListener("click", function (ev) {
    var t = ev.target;
    if (!t.closest) return;
    if (t.closest("[data-palette]")) {
      ev.preventDefault();
      openPalette();
      return;
    }
    if (t.closest("[data-keys]")) {
      ev.preventDefault();
      help();
      return;
    }
    var r = t.closest("#pal-list .pal-row");
    if (r) run(Number(r.getAttribute("data-i")));
  });
  document.addEventListener("mousemove", function (ev) {
    var r = ev.target.closest && ev.target.closest("#pal-list .pal-row");
    if (r && Number(r.getAttribute("data-i")) !== at) {
      at = Number(r.getAttribute("data-i"));
      mark();
    }
  });
  document.addEventListener("input", function (ev) {
    if (ev.target.id !== "pal-q") return;
    at = 0;
    render();
  });
})();

// == lane k (P12a): Server › Branding's preview ==
(function () {
  "use strict";
  // The name typed, in the preview's top bar and tab title.
  document.addEventListener("input", function (ev) {
    if (ev.target.id !== "br-name") return;
    var n = ev.target.value.trim() || ev.target.getAttribute("placeholder") || "";
    var name = document.getElementById("br-prev-name");
    var tab = document.getElementById("br-prev-tab");
    if (name) name.textContent = n;
    if (tab) tab.textContent = "Repositories · " + n;
  });
  // The accent picked, on the preview (its class, as the root's).
  document.addEventListener("change", function (ev) {
    if (ev.target.name !== "brand_accent") return;
    var p = document.getElementById("br-prev");
    if (!p) return;
    Array.prototype.slice.call(p.classList).forEach(function (c) {
      if (c.indexOf("acc-") === 0) p.classList.remove(c);
    });
    p.classList.add("acc-" + ev.target.value);
  });
})();

// == lane k (P12a): settings' (i) tips, the same change elsewhere ==
(function () {
  "use strict";
  // Each tip of a [data-tips] box goes beside its setting's control: in
  // its label, after a switch's name, or after the control itself. The
  // (i) is a link, so that a disabled fieldset (who may only read) does
  // not turn it off.
  function anchorOf(scope, k) {
    var f = scope.querySelector('[data-f~="' + k + '"]');
    if (f && f.getAttribute("data-f") === k) {
      var lab = f.querySelector(":scope > label:not(.switch), :scope > .lab");
      if (lab) return [lab, "append"];
      var b = f.querySelector(":scope > label.switch b");
      if (b) return [b, "after"];
    }
    var all = (f || scope).querySelectorAll('[name="' + k + '"]');
    var el = Array.prototype.find.call(all, function (x) {
      return x.type !== "hidden" && !x.closest("[data-tips]");
    });
    if (!el) return null;
    var sen = el.closest(".sentence");
    if (sen && el.closest("[hidden]")) return [sen, "append"];
    if (el.type === "radio" || el.type === "checkbox") {
      var sw = el.closest("label.switch");
      var sb = sw && sw.querySelector("b");
      if (sb) return [sb, "after"];
      var fs = el.closest("fieldset");
      var lg = fs && fs.querySelector(":scope > legend");
      if (lg) return [lg, "append"];
      var box = el.closest(".choices, .set-checks");
      if (box) return [box, "before"];
    }
    var lab2 = el.id && scope.querySelector('label[for="' + el.id + '"]');
    if (lab2) return [lab2, "append"];
    return [el, "after"];
  }
  function placeTips(root) {
    (root || document).querySelectorAll("[data-tips]:not([data-placed])").forEach(function (box) {
      box.setAttribute("data-placed", "");
      var scope = box.closest(".set-page, .srv-main") || document.body;
      Array.prototype.slice.call(box.children).forEach(function (tip) {
        var k = tip.getAttribute("data-k");
        var at = k && anchorOf(scope, k);
        if (!at) return;
        var wrap = document.createElement("span");
        wrap.className = "tipwrap";
        var i = document.createElement("a");
        i.href = "#";
        i.className = "tip-i";
        i.setAttribute("role", "button");
        i.setAttribute("data-pop", tip.id);
        i.setAttribute("aria-expanded", "false");
        i.setAttribute("aria-label", "About " + (tip.getAttribute("data-label") || k));
        i.textContent = "i";
        wrap.appendChild(i);
        wrap.appendChild(tip);
        if (at[1] === "append") at[0].appendChild(wrap);
        else if (at[1] === "before") at[0].parentNode.insertBefore(wrap, at[0]);
        else at[0].parentNode.insertBefore(wrap, at[0].nextSibling);
      });
    });
  }
  // A click in a tip (within a label) neither ticks nor focuses its
  // control.
  document.addEventListener("click", function (ev) {
    if (ev.target.closest && ev.target.closest(".pop.tip")) ev.preventDefault();
  });

  // The same change as the settings form's, from the command line and
  // the API: what Save would send now (window.pkgpod.sparse), said by
  // the server, a moment after each change.
  var timer = null;
  var as = "cli-as-sh";
  function said() {
    var form = document.getElementById("set-form");
    var box = document.getElementById("set-cli");
    var body = document.getElementById("set-cli-body");
    if (!form || !box || !body || !window.htmx || !window.pkgpod.sparse) return;
    if (!body.hasAttribute("data-empty")) body.setAttribute("data-empty", body.innerHTML);
    var dirty = Array.prototype.some.call(form.elements, function (el) { return el.dataset.dirty; });
    if (!dirty) {
      body.innerHTML = body.getAttribute("data-empty");
      return;
    }
    var fd = window.pkgpod.sparse(form);
    var values = { _sparse: "1" };
    fd.forEach(function (v, k) {
      if (typeof v !== "string") return;
      if (!(k in values)) values[k] = [];
      values[k].push(v);
    });
    var url = "/c/r/" + encodeURIComponent(box.getAttribute("data-repo")) + "/settings/cli";
    window.htmx.ajax("POST", url, { source: box, target: body, swap: "innerHTML", values: values });
  }
  function soon() {
    clearTimeout(timer);
    timer = setTimeout(said, 300);
  }
  ["input", "change"].forEach(function (t) {
    document.addEventListener(t, function (ev) {
      var el = ev.target;
      if (el.name === "cli-as") as = el.id;
      if (!ev.isTrusted || !el.form || el.form.id !== "set-form") return;
      soon();
    });
  });
  document.addEventListener("reset", function (ev) {
    if (ev.target.id === "set-form") setTimeout(said, 0);
  });
  // A saved change is no change to say any more.
  document.addEventListener("pkgpod-saved", function () {
    setTimeout(said, 0);
  });
  document.addEventListener("htmx:afterSettle", function (ev) {
    var t = ev.detail.target;
    if (t && t.id === "set-cli-body") {
      var r = document.getElementById(as);
      if (r) r.checked = true;
    }
    placeTips(t);
  });
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", function () { placeTips(document); });
  } else {
    placeTips(document);
  }
})();

// == lane l (P12a): lists in pages, the audit log, charts ==
// A whole page's page size and the audit log's menus and days
// (form[data-pg-auto]) are sent once picked; text is sent by Enter.
// Lane a (P12b): so is a day typed by keys, by Enter or Show: the
// browser says each key that leaves a whole date a change (a year
// typed passes 0002, 0020, 0202), and one picked is sent at once.
(function () {
  document.addEventListener("DOMContentLoaded", function () {
    document.querySelectorAll("form[data-pg-auto]").forEach(function (f) {
      f.classList.add("js");
    });
  });
  function dayIn(t) {
    return t.type === "date" && t.closest && t.closest("form[data-pg-auto]");
  }
  document.addEventListener("keydown", function (ev) {
    if (dayIn(ev.target) && ["Enter", "Tab", "Shift", "Escape"].indexOf(ev.key) < 0) {
      ev.target.dataset.typed = "1";
    }
  });
  document.addEventListener("pointerdown", function (ev) {
    if (dayIn(ev.target)) delete ev.target.dataset.typed;
  });
  document.addEventListener("change", function (ev) {
    var t = ev.target;
    var f = t.closest && t.closest("form[data-pg-auto]");
    if (f && (t.tagName === "SELECT" || (t.type === "date" && !t.dataset.typed))) {
      if (f.requestSubmit) f.requestSubmit(); else f.submit();
    }
  });
  // The audit log's ▸ opens a row's detail, the row under it.
  document.addEventListener("click", function (ev) {
    var b = ev.target.closest && ev.target.closest("table.audit button.exp");
    if (!b) return;
    var d = document.getElementById(b.getAttribute("aria-controls"));
    if (!d) return;
    var open = b.getAttribute("aria-expanded") !== "true";
    b.setAttribute("aria-expanded", open ? "true" : "false");
    b.textContent = open ? "▾" : "▸";
    d.hidden = !open;
  });
  // A chart's bar pointed at or focused says its words under the chart.
  function chartSay(ev) {
    var g = ev.target.closest && ev.target.closest(".chart g.b");
    if (!g) return;
    var r = g.closest(".chart").querySelector(".readout");
    if (r) r.textContent = g.getAttribute("aria-label");
  }
  document.addEventListener("focusin", chartSay);
  document.addEventListener("mouseover", chartSay);
})();
