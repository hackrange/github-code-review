/* Reachability checker on the finding page.  Everything from the server is
 * written with textContent: the lines shown come out of a repository. */
(function () {
  "use strict";
  var panel = document.getElementById("package-use-modal");
  var form = document.getElementById("package-use-form");
  if (!panel || !form) { return; }

  var url = panel.getAttribute("data-url");
  var csrf = (document.querySelector('meta[name="gcr-csrf"]') || {}).content || "";
  var statusBox = document.getElementById("pu-status");
  var result = document.getElementById("pu-result");
  var run = document.getElementById("pu-run");
  var timer = null;
  var current = 0;

  var VERDICTS = {
    reachable: ["Used by the code", "bad"],
    unlikely: ["Not in what ships", "ok"],
    unknown: ["Cannot tell from the code alone", "warn"]
  };
  var ANSWERS = {no: "bad", tests: "warn", yes: "ok", manifest_only: "warn",
                 not_alone: "warn", unsure: "info", not_here: "info"};

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) { node.className = cls; }
    if (text !== undefined && text !== null) { node.textContent = text; }
    return node;
  }

  function say(text, kind) {
    statusBox.className = "notice " + (kind || "info");
    statusBox.textContent = text;
    statusBox.hidden = !text;
  }

  function section(title) {
    var box = el("div", "pu-section");
    box.appendChild(el("h4", "", title));
    result.appendChild(box);
    return box;
  }

  function lines(box, hits) {
    var list = el("div", "pu-lines");
    hits.forEach(function (hit) {
      var row = el("div", "pu-line");
      var where = hit.file + (hit.line ? ":" + hit.line : "");
      row.appendChild(el("span", "mono small pu-where", where));
      if (hit.test) { row.appendChild(el("span", "badge info", "test or tooling")); }
      if (hit.note) { row.appendChild(el("span", "badge info", hit.note)); }
      if (hit.text) { row.appendChild(el("code", "pu-code", hit.text)); }
      list.appendChild(row);
    });
    box.appendChild(list);
  }

  function show(data) {
    result.textContent = "";
    var removal = data.removal || {};
    var head = el("div", "notice " + (ANSWERS[removal.answer] || "info") + " pu-answer");
    var inner = el("div");
    inner.appendChild(el("strong", "", removal.headline || ""));
    if (removal.steps && removal.steps.length) {
      var steps = el("ol", "pu-steps");
      removal.steps.forEach(function (step) { steps.appendChild(el("li", "", step)); });
      inner.appendChild(steps);
    }
    head.appendChild(inner);
    result.appendChild(head);

    var verdict = VERDICTS[data.verdict] || VERDICTS.unknown;
    var facts = section("Reachability");
    var line = el("p");
    line.appendChild(el("span", "badge " + (verdict[1] === "bad" ? "critical" : verdict[1] === "ok" ? "ok" : "low"), verdict[0]));
    line.appendChild(document.createTextNode(" " + (data.reason || "")));
    facts.appendChild(line);
    var summary = [];
    if (data.ecosystem_name) { summary.push(data.ecosystem_name); }
    if (data.versions && data.versions.length) {
      summary.push("installed: " + data.versions.slice(0, 8).join(", "));
    }
    if (data.version && data.version_found === false) {
      summary.push("version " + data.version + " is not on this branch");
    }
    if (data.dev_only === true) { summary.push("marked development only"); }
    if (data.dev_only === false) { summary.push("part of what ships"); }
    summary.push(data.files_read + " files read");
    facts.appendChild(el("p", "small faint", summary.join("  ·  ")));

    if (data.declared && data.declared.length) {
      lines(section("Declared in"), data.declared.map(function (d) {
        return {file: d.file, line: d.line, text: d.spec,
                note: d.scope === "development" ? "development" :
                      d.scope === "transitive" ? "indirect" : ""};
      }));
    }

    if (data.chains && data.chains.length) {
      var chainBox = section("What pulls it in");
      data.chains.forEach(function (chain) {
        chainBox.appendChild(el("div", "mono small pu-chain", chain.join("  →  ")));
      });
    } else if (data.parents && data.parents.length) {
      section("Needed by").appendChild(el("div", "mono small", data.parents.join(", ")));
    }

    (data.roots || []).forEach(function (root) {
      if (!root.hits || !root.hits.length) { return; }
      lines(section("Where the code uses " + root.name), root.hits);
    });

    var uses = data.uses || {};
    var useBox = section("Where the code uses " + data.package);
    if (uses.hits && uses.hits.length) {
      lines(useBox, uses.hits);
      if (uses.files > uses.hits.length) {
        useBox.appendChild(el("p", "small faint", uses.files + " files in all."));
      }
    } else if (!uses.looked) {
      useBox.appendChild(el("p", "small faint",
        "Not searched: its name in source code could not be worked out."));
    } else {
      useBox.appendChild(el("p", "small faint", "No import or require of it anywhere."));
    }

    if (data.mentions && data.mentions.length) {
      lines(section("Named in scripts and pipelines"), data.mentions);
    }

    if (data.ai && (data.ai.text || data.ai.error)) {
      var aiBox = section("AI second read");
      aiBox.appendChild(el("p", "small faint",
        "An opinion from a language model.  The facts above are what was read from the code."));
      aiBox.appendChild(el("p", "pu-ai-text", data.ai.text || data.ai.error));
    }

    (data.notes || []).forEach(function (note) {
      result.appendChild(el("p", "small faint", note));
    });
  }

  function done() {
    if (timer) { clearTimeout(timer); timer = null; }
    run.disabled = false;
  }

  function poll(token, mine, tries) {
    fetch(url + "/" + encodeURIComponent(token), {credentials: "same-origin"})
      .then(function (r) { return r.json().then(function (d) { return {ok: r.ok, data: d}; }); })
      .then(function (res) {
        if (mine !== current) { return; }
        var data = res.data || {};
        if (!res.ok || data.error) {
          say(data.error || data.detail || "That did not work.", "bad"); done(); return;
        }
        if (data.state === "done") { say(""); show(data.result); done(); return; }
        if (data.state === "error") { say(data.error || "That did not work.", "bad"); done(); return; }
        if (tries > 400) { say("This is taking too long.  Try again.", "bad"); done(); return; }
        say((data.step || "Working") + "...");
        timer = setTimeout(function () { poll(token, mine, tries + 1); }, 1500);
      })
      .catch(function () {
        if (mine !== current) { return; }
        say("Could not reach the server.", "bad"); done();
      });
  }

  form.addEventListener("submit", function (event) {
    event.preventDefault();
    var mine = ++current;
    if (timer) { clearTimeout(timer); timer = null; }
    result.textContent = "";
    run.disabled = true;
    say("Starting...");
    var ai = form.querySelector('[name="ai"]');
    fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: {"Content-Type": "application/json", "X-CSRF-Token": csrf},
      body: JSON.stringify({
        package: form.elements["package"].value.trim(),
        version: form.elements["version"].value.trim(),
        ecosystem: form.elements["ecosystem"].value,
        ai: !!(ai && ai.checked)
      })
    }).then(function (r) {
      return r.json().catch(function () { return {error: "The server sent something unexpected."}; })
        .then(function (d) { return {ok: r.ok, data: d}; });
    }).then(function (res) {
      if (mine !== current) { return; }
      var data = res.data || {};
      if (!res.ok || !data.token) {
        say(data.error || data.detail || "That did not work.", "bad"); done(); return;
      }
      poll(data.token, mine, 0);
    }).catch(function () {
      if (mine !== current) { return; }
      say("Could not reach the server.", "bad"); done();
    });
  });
})();
