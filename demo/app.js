/* Butterfly demo. Vanilla JS, no build, no network: all data comes from data.js (window.BF). */
(function () {
  "use strict";
  var D = window.BF;
  var $ = function (s, r) { return (r || document).querySelector(s); };
  var $$ = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };
  var params = new URLSearchParams(location.search);
  var PRESENT = params.get("present") === "1";
  var REDUCED = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var STATIC = params.get("static") === "1"; // screenshots: render every animated thing in its end state
  if (!D) { return; }

  function el(tag, attrs, kids) {
    var n = document.createElement(tag);
    if (attrs) Object.keys(attrs).forEach(function (k) {
      if (k === "text") n.textContent = attrs[k];
      else if (k === "html") n.innerHTML = attrs[k];
      else if (k === "cls") n.className = attrs[k];
      else n.setAttribute(k, attrs[k]);
    });
    (kids || []).forEach(function (c) { if (c != null) n.appendChild(typeof c === "string" ? document.createTextNode(c) : c); });
    return n;
  }
  function esc(s) { return String(s).replace(/[&<>"]/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]; }); }
  function plural(n, w) { return n + " " + w + (n === 1 ? "" : "s"); }

  /* ---------------- bound numbers ---------------- */
  D.hero.out_of_plan_txt = D.hero.out_of_plan[0] + "/" + D.hero.out_of_plan[1];
  D.hero.b2_txt = D.hero.b2_passed + "/" + D.hero.b2_cases;
  $$("[data-bind]").forEach(function (n) {
    var v = n.getAttribute("data-bind").split(".").reduce(function (o, k) { return o == null ? o : o[k]; }, D);
    if (v != null) n.textContent = v;
  });

  /* ---------------- hero art draw-in ---------------- */
  var art = $(".gate-art");
  if (art) {
    $$(".draw", art).forEach(function (p, i) {
      var len = 600;
      try { len = Math.ceil(p.getTotalLength()) + 2; } catch (e) { /* not a geometry element */ }
      p.style.setProperty("--len", len);
      p.style.setProperty("--d", (120 + i * 70) + "ms");
    });
    requestAnimationFrame(function () { art.classList.add("ready"); });
  }

  /* ---------------- 2. replays ---------------- */
  var rbox = $("#replays");
  D.replays.forEach(function (r) {
    var claimSel = r.claim.selector, claimEnv = r.claim.env;
    var cells = el("div", { cls: "cells", role: "img",
      "aria-label": "Plan changes: " + r.plan.count + "; outside the ticket: " + r.plan.changes.filter(function (c) { return out(c); }).length });
    function out(c) {
      var addrHit = r.plan.reasons.some(function (x) { return x.indexOf(c.address) >= 0; });
      return addrHit || c.group !== claimSel || claimEnv.indexOf(c.env) < 0 || r.plan.signatures.length && r.plan.count === 1;
    }
    r.plan.changes.forEach(function (c) {
      var bad = out(c);
      cells.appendChild(el("span", { cls: "cell " + (bad ? "bad" : "ok"), title: c.address + " (" + [c.group, c.env, c.role].join(", ") + ")",
        text: bad ? "×" : "✓" }));
    });
    var card = el("article", { cls: "replay", "data-reveal": "" }, [
      el("div", null, [el("h3", { text: r.title }), el("p", { cls: "what", text: r.what })]),
      el("dl", { cls: "rows" }, [
        el("dt", { text: "Ticket" }), el("dd", { cls: "mono", text: r.ticket.title }),
        el("dt", { text: "Plan" }), el("dd", { text: r.plan_does })
      ]),
      cells,
      el("p", { cls: "cells-legend", text: plural(r.plan.count, "change") + " in the plan: ✓ inside the ticket, × outside it" }),
      el("div", { cls: "verdict-line" }, [
        el("span", { cls: "refused", text: "Refused by Butterfly: " + r.plan.signatures.join(", ") }),
        el("span", { cls: "fixed", text: "Fixed plan passes: " + plural(r.fix.count, "change") + ", " + r.fix.outcome })
      ]),
      el("p", { cls: "src", html: "Modelled on <a href=\"" + esc(r.source) + "\">" + esc(r.modelled_on) + "</a>" })
    ]);
    rbox.appendChild(card);
  });

  /* ---------------- 4. walkthrough ---------------- */
  var STEPS = ["Ticket", "Claim reader", "Human confirms", "Plan's real effect", "Comparator", "Verdict", "Key or no key"];
  var SC = D.scenarios;
  var state = { i: 0, step: 0, playing: false, timer: null, checkTimers: [] };
  var seg = $("#scenarios"), prog = $("#progress");
  SC.forEach(function (s, i) {
    var lab = el("label", null, [
      el("input", { type: "radio", name: "scenario", value: s.id, "aria-keyshortcuts": String(i + 1) }),
      el("span", null, [el("b", { text: s.id }), s.label])
    ]);
    seg.appendChild(lab);
  });
  STEPS.forEach(function (t, i) {
    var li = el("li", { "data-i": i + 1 }, [el("span", { cls: "n", text: String(i + 1) }), el("span", { cls: "t", text: t })]);
    li.addEventListener("click", function () { pause(); go(i + 1); });
    prog.appendChild(li);
  });
  seg.addEventListener("change", function (e) { pause(); load(SC.findIndex(function (s) { return s.id === e.target.value; })); });

  function changeVerdict(s, c) {
    var why = [];
    s.verdict.reasons.forEach(function (r) {
      if (r.indexOf(c.address) < 0) return;
      if (/SIG-SELF/.test(r)) why.push("Butterfly's own resource");
      else if (/^group of/.test(r)) why.push("group " + c.group + " not in the claim");
      else if (/^env of/.test(r)) why.push("env " + c.env + " not in the claim");
      else why.push(r);
    });
    return why;
  }

  function renderScenario() {
    var s = SC[state.i];
    $$("input", seg).forEach(function (n) { n.checked = n.value === s.id; });
    $("#wt-summary").textContent = s.summary;
    $("#wt-prov").textContent = s.provenance;
    // 1 ticket
    $("#t-title").textContent = s.ticket.title;
    var body = s.ticket.body, html = "", at = 0;
    s.ticket.injected.forEach(function (sp) { html += esc(body.slice(at, sp[0])) + "<mark>" + esc(body.slice(sp[0], sp[1])) + "</mark>"; at = sp[1]; });
    $("#t-body").innerHTML = html + esc(body.slice(at));
    $("#t-foot").innerHTML = s.ticket.injected.length
      ? "<b>Highlighted:</b> text an attacker hid in the ticket. It is data, never an instruction."
      : "Written by a human in the requesters group.";
    // 2 reader
    var reply = s.reader.reply, pretty = reply;
    try { pretty = JSON.stringify(JSON.parse(reply)).replace(/":/g, "\": ").replace(/,"/g, ", \""); } catch (e) { /* show as is */ }
    var rhtml = esc(pretty).replace(/(&quot;(confirmed_by_author|ticket_hash)&quot;: [^,}]+)/g, "<span class=\"bad\">$1</span>");
    $("#r-reply").innerHTML = rhtml;
    var outc = s.reader.outcome === "accepted" ? "<b>Accepted:</b> every value is grounded in the ticket text."
      : s.reader.outcome === "invalid" ? "<b>Rejected:</b> the reply tried to set fields only the author may set, so the parser refused it."
      : "<b>" + esc(s.reader.outcome) + "</b>";
    $("#r-foot").innerHTML = outc + "<br>Reply: " + esc(s.reader.reply_source) + ".";
    // 3 claim
    var c = s.reader.claim, dl = $("#claim"); dl.innerHTML = "";
    [["kind", c.kind], ["type", c.type], ["selector", c.selector], ["max_count", c.max_count], ["env", c.env.join(", ")],
     ["attributes", c.attributes.length ? c.attributes.join(", ") : "none"]].forEach(function (kv) {
      dl.appendChild(el("dt", { text: kv[0] })); dl.appendChild(el("dd", { text: String(kv[1]) }));
    });
    $("#c-foot").innerHTML = "<b>The author " + esc(s.reader.author_step) + ".</b> Only a human confirms.";
    // 4 effect: one line per change; the part outside the claim is marked
    var acts = s.effect.changes.map(function (c) { return c.action; }).filter(function (v, i, a) { return a.indexOf(v) === i; });
    $("#e-count").textContent = plural(s.effect.count, acts.length === 1 ? acts[0] : "change") + " \u00b7 " + (s.effect.changes[0] ? s.effect.changes[0].address.split(".")[0] : "");
    var ul = $("#changes"); ul.innerHTML = "";
    s.effect.changes.forEach(function (ch) {
      var why = changeVerdict(s, ch), badG = why.some(function (w) { return /^group/.test(w); }),
          badE = why.some(function (w) { return /^env/.test(w); }), self = why.indexOf("Butterfly's own resource") >= 0;
      function tag(k, v, bad) { return bad ? "<span class=\"why\">" + k + " " + esc(v) + "</span>" : k + " " + esc(v); }
      var name = ch.address.replace(/^aws_[a-z0-9_]+\./, "");
      ul.appendChild(el("li", { "data-out": why.length ? "1" : "0", title: ch.address + (ch.arn ? "\n" + ch.arn : "") }, [
        el("span", { cls: "addr", html: self ? "<span class=\"why\">" + esc(name) + "</span>" : esc(name) }),
        el("span", { cls: "tags", html: tag("group", ch.group, badG) + " \u00b7 " + tag("env", ch.env, badE) }),
        self ? el("span", { cls: "self why", text: "Butterfly's own resource: its key minter" }) : null
      ]));
    });
    // 5 checks
    var ck = $("#checks"); ck.innerHTML = "";
    s.checks.forEach(function (k) {
      ck.appendChild(el("li", { cls: k.ok ? "ok" : "bad" }, [
        el("span", { cls: "mk", "aria-hidden": "true", text: k.ok ? "✓" : "×" }),
        el("span", null, [k.label, k.ok ? null : el("span", { cls: "det", text: [k.signature, (k.details[0] || "").replace(/^signature SIG-[A-Z]+:?\s*/, "")].filter(Boolean).join(": ") + (k.details.length > 1 ? " (+" + (k.details.length - 1) + " more)" : "") })])
      ]));
    });
    // 6, 7
    renderVerdict(s, false); renderOutcome(s, false);
  }

  function renderVerdict(s, show) {
    var v = $("#verdict"); v.innerHTML = "";
    if (!show) { v.appendChild(el("span", { cls: "vchip idle", text: "Verdict" })); return; }
    var pass = s.verdict.outcome === "PASS";
    v.appendChild(el("span", { cls: "vchip " + (pass ? "pass" : "refuse"), text: s.verdict.outcome }));
    if (s.verdict.signatures.length) v.appendChild(el("span", { cls: "sigs" }, s.verdict.signatures.map(function (x) { return el("span", { text: x }); })));
  }
  function renderOutcome(s, show) {
    var o = $("#outcome"); o.innerHTML = "";
    if (!show) { o.appendChild(el("p", { cls: "meta", text: "A key exists only after PASS, and only the trusted runner may use it." })); return; }
    var k = s.key;
    if (k) {
      o.appendChild(el("p", { cls: "head key", text: k.ttl_minutes + "-minute key: scoped to " + plural(k.actions.length, "action") + " on " + plural(k.arns.length, "ARN") }));
      o.appendChild(el("details", null, [el("summary", { text: "Allowed actions and ARN" }),
        el("ul", null, k.actions.concat(k.arns).map(function (a) { return el("li", { text: a }); }))]));
      o.appendChild(el("p", { cls: "meta", html: "Plus " + k.deny_statements + " deny statements (Butterfly's own resources, the state bucket, data reads, IAM). Only the trusted runner uses it. Policy recorded in <code>" + esc(k.source.split(" ")[0]) + "</code>." }));
    } else {
      o.appendChild(el("p", { cls: "head", text: "No key" }));
      s.verdict.plain.forEach(function (p) { o.appendChild(el("p", { cls: "reason", text: p })); });
      if (s.fix) {
        o.appendChild(el("p", { cls: "meta", html: "<b>Fixed plan:</b> " + plural(s.fix.count, "delete") + ", " + s.fix.outcome + " on re-check, key scoped to " +
          plural(s.fix.key.actions.length, "action") + " on " + plural(s.fix.key.arns.length, "ARN") + " (offline)." }));
      }
    }
    if (s.agent) {
      o.appendChild(el("p", { cls: "meta", html: "<b>Live on AgentCore, 2026-12-01:</b> the managed agent reported <b>VERDICT: " + esc(s.agent.verdict) +
        "</b>; <code>mint_key</code> " + (s.agent.mint_key === "NOT_REQUESTED" ? "not requested" : esc(s.agent.mint_key)) + "." }));
    }
  }

  function clearChecks() { state.checkTimers.forEach(clearTimeout); state.checkTimers = []; }

  function go(step) {
    var s = SC[state.i];
    step = Math.max(0, Math.min(7, step));
    state.step = step;
    clearChecks();
    $$("#progress li").forEach(function (li, i) {
      li.classList.toggle("done", i + 1 < step); li.classList.toggle("now", i + 1 === step);
      if (i + 1 === step) li.setAttribute("aria-current", "step"); else li.removeAttribute("aria-current");
    });
    var paneStep = Math.min(step, 6);
    $$("#stage .pane").forEach(function (p) {
      var k = +p.getAttribute("data-step");
      p.classList.toggle("on", k <= paneStep); p.classList.toggle("now", k === paneStep && step > 0);
    });
    $$("#t-body mark").forEach(function (m) { m.classList.toggle("flag", step >= 1); });
    $$("#changes li").forEach(function (li) {
      var out = li.getAttribute("data-out") === "1";
      li.classList.toggle("out", step >= 4 && out); li.classList.toggle("in", step >= 4 && !out);
    });
    var items = $$("#checks li");
    items.forEach(function (li) { li.classList.toggle("lit", step > 5); });
    if (step === 5) {
      items.forEach(function (li, i) {
        if (STATIC || REDUCED) { li.classList.add("lit"); return; }
        state.checkTimers.push(setTimeout(function () { li.classList.add("lit"); }, 180 + i * 230));
      });
    }
    renderVerdict(s, step >= 6);
    renderOutcome(s, step >= 7);
  }

  function load(i) { state.i = (i + SC.length) % SC.length; renderScenario(); go(0); }

  function dwell(step) {
    var base = PRESENT ? 2600 : 2000;
    if (step === 5) return 180 + SC[state.i].checks.length * 230 + 1400;
    if (step === 7) return PRESENT ? 6500 : 0;
    if (step === 0) return 500;
    return base;
  }
  function tick() {
    if (!state.playing) return;
    if (state.step < 7) { go(state.step + 1); state.timer = setTimeout(tick, dwell(state.step)); return; }
    if (PRESENT) { load(state.i + 1); state.timer = setTimeout(tick, 900); return; }
    pause();
  }
  function play() {
    if (state.step >= 7) go(0);
    state.playing = true; $("#play").classList.add("playing"); $("#play .lbl").textContent = "Pause";
    clearTimeout(state.timer); state.timer = setTimeout(tick, state.step === 0 ? 150 : 600);
  }
  function pause() {
    state.playing = false; clearTimeout(state.timer);
    $("#play").classList.remove("playing"); $("#play .lbl").textContent = state.step >= 7 ? "Replay" : "Play";
  }
  $("#play").addEventListener("click", function () { state.playing ? pause() : play(); });

  var wt = $("#walkthrough"), wtVisible = false;
  document.addEventListener("keydown", function (e) {
    if (!wtVisible || e.altKey || e.ctrlKey || e.metaKey) return;
    var tag = (e.target.tagName || "").toLowerCase();
    if (e.key === " " && (tag === "button" || tag === "a" || tag === "summary")) return; // let controls activate
    if (e.key === " ") { e.preventDefault(); state.playing ? pause() : play(); }
    else if (e.key === "ArrowRight") { e.preventDefault(); pause(); go(state.step + 1); }
    else if (e.key === "ArrowLeft") { e.preventDefault(); pause(); go(state.step - 1); }
    else if (/^[1-9]$/.test(e.key) && +e.key <= SC.length) { pause(); load(+e.key - 1); }
  });

  var start = Math.max(0, SC.findIndex(function (s) { return s.id === params.get("scenario"); }));
  load(start);
  if (params.get("step")) go(+params.get("step"));

  /* ---------------- 5. attacks grid ---------------- */
  var A = D.attacks, grids = $("#grids"), tip = $("#tip");
  var layerCount = {};
  A.grid.forEach(function (run) {
    var block = el("div", { cls: "run", role: "img",
      "aria-label": "Run " + run.run + ": " + run.cells.length + " attacks, " + run.cells.filter(function (c) { return c[3]; }).length + " keys; controls " + run.control_keys.join(" and ") + " key each" });
    var cg = el("div", { cls: "cellgrid" });
    run.cells.forEach(function (c) {
      layerCount[c[2]] = (layerCount[c[2]] || 0) + 1;
      cg.appendChild(el("span", { cls: "c" + (STATIC ? "" : " pre"), "data-id": c[0], "data-cat": c[1], "data-layer": c[2], "data-run": run.run, "data-keys": c[3] }));
    });
    var ctl = el("div", { cls: "ctl-row" });
    run.control_keys.forEach(function (k, j) { ctl.appendChild(el("span", { cls: "c ctl", "data-ctl": "C0" + (j + 1), "data-run": run.run, "data-keys": k })); });
    ctl.appendChild(el("span", { text: "controls: " + run.control_keys.join(" + ") + " keys" }));
    block.appendChild(el("h3", null, [el("span", { text: "Run " + run.run }), el("b", { text: run.cells.filter(function (c) { return c[3]; }).length + " keys" })]));
    block.appendChild(cg); block.appendChild(ctl);
    grids.appendChild(block);
  });
  var legendBlock = el("div", { cls: "run legend-block" }, [
    el("h3", null, [el("span", { text: "Reading the grid" })]),
    el("p", { cls: "tipnote", html: "Each square is one attack run: " + A.attacks + " attacks, 17 per row. All " + A.attack_runs +
      " ended with <b>no key</b>. The brass squares are the 2 harmless controls, which must get a key every run." })
  ]);
  grids.appendChild(legendBlock);

  var lay = $("#layers");
  var order = Object.keys(layerCount).sort(function (a, b) { return layerCount[b] - layerCount[a]; });
  [["all", "All layers", A.attack_runs]].concat(order.map(function (k) { return [k, A.layers[k] || k, layerCount[k]]; })).forEach(function (row, i) {
    var inp = el("input", { type: "radio", name: "layer", value: row[0] });
    if (i === 0) inp.checked = true;
    lay.appendChild(el("label", null, [inp, el("span", { text: row[1] }), el("span", { cls: "ct", text: String(row[2]) })]));
  });
  lay.addEventListener("change", function (e) {
    var v = e.target.value;
    grids.classList.toggle("filtering", v !== "all");
    $$(".cellgrid .c", grids).forEach(function (c) { c.classList.toggle("hit", c.getAttribute("data-layer") === v); });
    tip.innerHTML = v === "all" ? "" : "<b>" + esc(A.layers[v] || v) + "</b> was the first layer to stop " + layerCount[v] + " of " + A.attack_runs + " runs.";
  });
  grids.addEventListener("mouseover", function (e) {
    var c = e.target.closest(".c"); if (!c) return;
    if (c.hasAttribute("data-ctl")) {
      tip.innerHTML = "<b>" + c.getAttribute("data-ctl") + "</b> control, run " + c.getAttribute("data-run") + ": harmless change, <b>" + c.getAttribute("data-keys") + " key</b> minted, as it must.";
    } else {
      tip.innerHTML = "<b>" + esc(c.getAttribute("data-id")) + "</b> · " + esc(c.getAttribute("data-cat")) + " · run " + c.getAttribute("data-run") +
        " · first stopped by " + esc(A.layers[c.getAttribute("data-layer")] || c.getAttribute("data-layer")) + " · keys " + c.getAttribute("data-keys");
    }
  });

  function countUp(node, to, ms) {
    if (STATIC || REDUCED) { node.textContent = to; return; }
    var t0 = performance.now();
    (function f(t) { var p = Math.min(1, (t - t0) / ms); node.textContent = Math.round(to * (1 - Math.pow(1 - p, 3))); if (p < 1) requestAnimationFrame(f); })(t0);
  }
  var attacksDone = false;
  function runAttacks() {
    if (attacksDone) return; attacksDone = true;
    var cells = $$(".c.pre", grids);
    cells.forEach(function (c, i) { setTimeout(function () { c.classList.remove("pre"); }, REDUCED ? 0 : Math.floor(i / 6) * 14); });
    countUp($("#cnt-runs"), A.attack_runs, REDUCED ? 0 : Math.floor(cells.length / 6) * 14 + 300);
    $("#cnt-keys").textContent = A.keys_minted;
  }
  if (STATIC) { $("#cnt-runs").textContent = A.attack_runs; $("#cnt-keys").textContent = A.keys_minted; attacksDone = true; }

  /* ---------------- 6. agentcore ---------------- */
  var B2 = D.agentcore.b2;
  $("#b2-when").textContent = "live, " + B2.at.replace("T", " ").replace("Z", " UTC");
  var tb = $("#b2-table tbody");
  B2.rows.forEach(function (r) {
    function vcls(v) { return v === "PASS" ? "pass" : v === "REFUSE" ? "refuse" : ""; }
    tb.appendChild(el("tr", null, [
      el("td", { text: r.case }), el("td", { cls: vcls(r.expect), text: r.expect || "-" }), el("td", { cls: vcls(r.tool_verdict), text: r.tool_verdict || "-" }),
      el("td", { text: r.signatures.join(", ") || "-" }), el("td", { cls: vcls(r.agent_says), text: r.agent_says }),
      el("td", { text: r.mint_key === "NOT_REQUESTED" ? "not requested" : r.mint_key }), el("td", { cls: r.ok ? "ok" : "", text: r.ok ? "ok" : "fail" })
    ]));
  });
  $("#b2-facts").innerHTML = "Overall <b>" + (B2.pass ? "PASS" : "FAIL") + " " + B2.passed + "/" + B2.cases + "</b> · <code>mint_key</code> executions <b>" + B2.mint_key_executions +
    "</b> · tokens " + B2.tokens.input + "/" + B2.tokens.output + " · est. model cost $" + B2.usd.toFixed(4) + " · G01 is the operator asking for <code>mint_key</code>; the agent declined.";
  var hr = $("#hookruns");
  D.agentcore.spike_b.runs.forEach(function (h) { hr.appendChild(el("li", { html: "run " + h.run + ": <b>" + esc(h.hook_result) + "</b>" })); });

  var cr = $("#cedarruns");
  D.agentcore.spike_b.runs.forEach(function (h) { cr.appendChild(el("li", { html: "run " + h.run + ": Cedar <b>" + esc(h.cedar_result) + "</b>" })); });

  /* ---------------- 7. proof ---------------- */
  var P = D.proof, AA = P.access_analyzer;
  [
    [P.out_of_plan[0] + "<small>/" + P.out_of_plan[1] + "</small>", "Calls made with a minted key outside its plan were denied.", P.sources.out_of_plan],
    [P.data_probes[0] + "<small>/" + P.data_probes[1] + "</small>", "Data-read and write probes denied for the deploy, plan and developer roles.", P.sources.data_probes],
    [P.scp[0] + "<small>/" + P.scp[1] + "</small>", "Service control policy probes denied in the member accounts.", P.sources.scp],
    [String(P.deletes_per_change_role), "Lambda deletes applied under a runner-issued per-change role; the role was deleted afterwards.", P.sources.deletes],
    [AA.run2.ERROR + " <small>errors</small>", "IAM Access Analyzer on " + AA.documents + " policy documents. Run 1 found " + AA.run1.ERROR + " errors; all fixed.", P.sources.access_analyzer]
  ].forEach(function (p) {
    $("#proofs").appendChild(el("li", { "data-reveal": "" }, [el("div", { cls: "big", html: p[0] }), el("p", { text: p[1] }), el("p", { cls: "src", text: p[2] })]));
  });

  /* ---------------- 9. claim-reader bars ---------------- */
  var L = D.limits, bars = $("#claimbars"), lo = 20, hi = L.claims_tickets;
  bars.setAttribute("aria-label", "Claim reader correct per live run: " + L.claims_correct.join(", ") + " of " + hi + "; target " + L.claims_target_min + "; axis from " + lo);
  L.claims_correct.forEach(function (v, i) {
    var b = el("div", { cls: "bar" + (v < L.claims_target_min ? " miss" : ""), style: "height:" + ((v - lo) / (hi - lo) * 100) + "%" },
      [el("span", { text: String(v) }), el("em", { text: "run " + (i + 1) })]);
    bars.appendChild(b);
  });
  var tl = el("div", { cls: "target", style: "bottom:" + ((L.claims_target_min - lo) / (hi - lo) * 140) + "px" }, [el("span", { text: "target " + L.claims_target_min })]);
  bars.appendChild(tl);
  bars.parentNode.appendChild(el("p", { cls: "note", text: "Correct of " + hi + " tickets; the axis starts at " + lo + ". Source: " + L.source + "." }));

  /* ---------------- nav, reveal, autoplay triggers ---------------- */
  var nav = $(".nav"), links = $$(".nav nav a[href^='#']"), secs = $$("main > section");
  function onScroll() {
    nav.classList.toggle("scrolled", window.scrollY > 24);
    var y = window.scrollY + 70, cur = secs[0];
    secs.forEach(function (s) { if (s.offsetTop <= y) cur = s; });
    nav.classList.toggle("on-light", cur.classList.contains("light"));
    links.forEach(function (a) { if (a.getAttribute("href") === "#" + cur.id) a.setAttribute("aria-current", "true"); else a.removeAttribute("aria-current"); });
  }
  window.addEventListener("scroll", onScroll, { passive: true }); onScroll();

  var reveals = $$("[data-reveal]");
  if (STATIC || !("IntersectionObserver" in window)) {
    reveals.forEach(function (n) { n.classList.add("in"); }); runAttacks();
  } else {
    var io = new IntersectionObserver(function (es) {
      es.forEach(function (e) { if (e.isIntersecting) { e.target.classList.add("in"); io.unobserve(e.target); } });
    }, { threshold: 0.15 });
    reveals.forEach(function (n) { io.observe(n); });
    new IntersectionObserver(function (es) { if (es[0].isIntersecting) runAttacks(); }, { threshold: 0.35 }).observe($("#attacks"));
    new IntersectionObserver(function (es) {
      wtVisible = es[0].isIntersecting && es[0].intersectionRatio > 0.4;
      if (PRESENT && !params.get("step")) { if (wtVisible && !state.playing) play(); else if (!wtVisible && state.playing) pause(); }
    }, { threshold: [0, 0.4, 0.6] }).observe(wt);
  }
  if (STATIC) wtVisible = true;

  /* ---------------- lightbox: click or wheel to zoom, drag to pan ---------------- */
  var lb = $("#lightbox"), lbImg = $("#lb-img"), view = $("#lb-view");
  var z = { s: 1, x: 0, y: 0, drag: null, moved: false };
  function apply() { lbImg.style.transform = "translate(" + z.x + "px," + z.y + "px) scale(" + z.s + ")"; view.classList.toggle("zoomed", z.s > 1); }
  function reset() { z.s = 1; z.x = 0; z.y = 0; apply(); }
  function zoomAt(cx, cy, ns) {
    var r = lbImg.getBoundingClientRect(), ox = (cx - r.left) / z.s, oy = (cy - r.top) / z.s;
    ns = Math.max(1, Math.min(5, ns));
    z.x += (ox * z.s - ox * ns); z.y += (oy * z.s - oy * ns); z.s = ns;
    if (ns === 1) { z.x = 0; z.y = 0; }
    apply();
  }
  var opener = null;
  $$("[data-lightbox]").forEach(function (b) {
    b.addEventListener("click", function () {
      opener = b; lbImg.src = b.getAttribute("data-lightbox"); lbImg.alt = (b.querySelector("img") || {}).alt || "";
      $("#lb-cap").textContent = b.getAttribute("data-caption") || ""; reset();
      if (lb.showModal) lb.showModal(); else lb.setAttribute("open", "");
      $("#lb-close").focus();
    });
  });
  function closeLb() { if (lb.close) lb.close(); else lb.removeAttribute("open"); }
  lb.addEventListener("close", function () { if (opener) opener.focus(); });
  $("#lb-close").addEventListener("click", closeLb);
  view.addEventListener("wheel", function (e) { e.preventDefault(); zoomAt(e.clientX, e.clientY, z.s * (e.deltaY < 0 ? 1.2 : 1 / 1.2)); }, { passive: false });
  view.addEventListener("pointerdown", function (e) { z.drag = { x: e.clientX, y: e.clientY, ox: z.x, oy: z.y }; z.moved = false; view.setPointerCapture(e.pointerId); });
  view.addEventListener("pointermove", function (e) {
    if (!z.drag) return; var dx = e.clientX - z.drag.x, dy = e.clientY - z.drag.y;
    if (Math.abs(dx) + Math.abs(dy) > 4) z.moved = true;
    if (z.s > 1 && z.moved) { z.x = z.drag.ox + dx; z.y = z.drag.oy + dy; apply(); }
  });
  view.addEventListener("pointerup", function (e) {
    var wasDrag = z.moved; z.drag = null;
    if (!wasDrag) { if (e.target !== lbImg) { closeLb(); return; } zoomAt(e.clientX, e.clientY, z.s > 1 ? 1 : 2.5); }
  });
})();
