// Incident Triage Engine page. Plain script, no build step, no third-party code.
// Every string from a log, a runbook or a report is set with textContent (or a text node),
// never parsed as HTML, so a log line cannot inject markup or script.
"use strict";

(() => {
  const SVG_NS = "http://www.w3.org/2000/svg";
  const SEVERITY = {
    SEV1: { word: "Critical", icon: "i-sev1" },
    SEV2: { word: "High", icon: "i-sev2" },
    SEV3: { word: "Medium", icon: "i-sev3" },
    SEV4: { word: "Low", icon: "i-sev4" },
  };
  const STATUS = { action_required: "Action required", escalate: "Escalate", no_incident: "No incident" };
  const ERROR_PREFIX = {
    400: "The request was not valid",
    404: "Not found",
    413: "Too large",
    415: "Not a text log",
    429: "Too many requests",
  };

  const byId = (id) => document.getElementById(id);
  const form = byId("triage-form");
  const button = byId("triage-button");
  const busyLine = byId("busy-line");
  const busyIdleText = busyLine.textContent;
  const results = byId("results");
  const resultsBody = byId("results-body");
  const statusLine = byId("status");
  const errorBox = byId("form-error");
  const errorText = byId("form-error-text");
  const sampleSelect = byId("sample");
  const fileInput = byId("logs");
  const logText = byId("log_text");
  let busy = false;

  // --- small DOM helpers ------------------------------------------------------------------

  /** Build an element. `text` sets textContent; children may be nodes or plain strings. */
  function el(tag, props, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(props || {})) {
      if (value === null || value === undefined || value === false) continue;
      if (key === "text") node.textContent = String(value);
      else if (key === "class") node.className = value;
      else node.setAttribute(key, value === true ? "" : String(value));
    }
    for (const child of children.flat()) {
      if (child === null || child === undefined || child === false) continue;
      node.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return node;
  }

  /** A decorative icon from the sprite in index.html; the meaning is always in nearby text. */
  function icon(id) {
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("aria-hidden", "true");
    svg.setAttribute("focusable", "false");
    const use = document.createElementNS(SVG_NS, "use");
    use.setAttribute("href", `#${id}`);
    svg.append(use);
    return svg;
  }

  function announce(message) {
    statusLine.textContent = "";
    window.setTimeout(() => {
      statusLine.textContent = message;
    }, 50);
  }

  function plural(count, word) {
    return `${count} ${word}${count === 1 ? "" : "s"}`;
  }

  /** "02:13:40" from an ISO timestamp; the raw value when it is not ISO; a dash when missing. */
  function clock(timestamp) {
    if (!timestamp) return "–";
    const match = /T(\d{2}:\d{2}:\d{2})/.exec(timestamp);
    return match ? match[1] : timestamp;
  }

  function day(timestamp) {
    const match = /^(\d{4}-\d{2}-\d{2})T/.exec(timestamp || "");
    return match ? match[1] : "";
  }

  // --- copy to clipboard --------------------------------------------------------------------

  async function copyText(text, what) {
    try {
      await navigator.clipboard.writeText(text);
      announce(`Copied ${what}.`);
      return true;
    } catch {
      announce(`Could not copy ${what}. Select the text and copy it by hand.`);
      return false;
    }
  }

  function copyButton(text, what, label) {
    const control = el("button", { type: "button", class: "btn-quiet", "aria-label": `Copy ${what}`, text: label });
    control.addEventListener("click", async () => {
      const done = await copyText(text, what);
      control.textContent = done ? "Copied" : "Copy failed";
      window.setTimeout(() => {
        control.textContent = label;
      }, 2000);
    });
    return control;
  }

  // --- errors and busy state ------------------------------------------------------------

  function showError(message) {
    errorText.textContent = message;
    errorBox.hidden = false;
    errorBox.focus();
  }

  function clearError() {
    errorBox.hidden = true;
    errorText.textContent = "";
  }

  function setBusy(on) {
    busy = on;
    results.setAttribute("aria-busy", on ? "true" : "false");
    button.setAttribute("aria-disabled", on ? "true" : "false");
    button.textContent = on ? "Triaging…" : "Triage";
    if (!on) busyLine.textContent = busyIdleText;
  }

  function startTimer() {
    const started = Date.now();
    const tick = () => {
      const seconds = Math.round((Date.now() - started) / 1000);
      busyLine.textContent = `Working: ${seconds} s. Gemini can take up to 90 s; if it fails, the offline engine answers.`;
    };
    tick();
    return window.setInterval(tick, 1000);
  }

  async function errorMessage(response) {
    let detail = "";
    try {
      const body = await response.json();
      detail = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail);
    } catch {
      detail = response.statusText;
    }
    const prefix = ERROR_PREFIX[response.status] || `Server error ${response.status}`;
    const retry = response.headers.get("Retry-After");
    return `${prefix}: ${detail}${retry ? ` Try again in ${retry} s.` : ""}`;
  }

  // --- start-up: engine state and samples ---------------------------------------------------

  async function loadHealth() {
    const target = byId("engine-state");
    try {
      const response = await fetch("/api/health");
      const health = await response.json();
      target.textContent =
        health.mode === "llm"
          ? "Engine: Gemini configured, offline fallback ready"
          : "Engine: offline (no Gemini key configured)";
    } catch {
      target.textContent = "Engine: unreachable";
    }
  }

  async function loadSamples() {
    try {
      const response = await fetch("/api/samples");
      if (!response.ok) throw new Error(String(response.status));
      const samples = await response.json();
      sampleSelect.replaceChildren(
        el("option", { value: "", text: "Choose a sample…" }),
        ...samples.map((sample) => el("option", { value: sample.name, text: sample.title })),
      );
    } catch {
      sampleSelect.replaceChildren(el("option", { value: "", text: "Samples unavailable" }));
    }
  }

  async function loadSample() {
    clearError();
    const name = sampleSelect.value;
    if (!name) {
      showError("Choose a sample incident first.");
      return;
    }
    try {
      const response = await fetch(`/api/samples/${encodeURIComponent(name)}`);
      if (!response.ok) throw new Error(await errorMessage(response));
      logText.value = await response.text();
      fileInput.value = "";
      const lines = logText.value.split("\n").filter(Boolean).length;
      const title = sampleSelect.options[sampleSelect.selectedIndex].textContent;
      announce(`Loaded sample: ${title}, ${lines} lines. Press Triage.`);
    } catch (error) {
      showError(`Could not load the sample. ${error.message}`);
    }
  }

  // --- triage -------------------------------------------------------------------------------

  function buildRequest() {
    const data = new FormData();
    const file = fileInput.files && fileInput.files[0];
    if (file) data.append("logs", file);
    else data.append("log_text", logText.value);
    for (const name of ["environment", "service", "change_note", "window_start", "window_end"]) {
      const value = form.elements[name].value.trim();
      if (value) data.append(name, value);
    }
    return data;
  }

  async function runTriage(event) {
    event.preventDefault();
    if (busy) return;
    clearError();
    const hasFile = Boolean(fileInput.files && fileInput.files.length);
    if (!hasFile && !logText.value.trim()) {
      showError("Add a log first: load a sample, upload a file or paste log text.");
      return;
    }
    setBusy(true);
    announce("Triaging. This can take up to 90 seconds.");
    const timer = startTimer();
    try {
      const response = await fetch("/api/triage", { method: "POST", body: buildRequest() });
      if (!response.ok) {
        showError(await errorMessage(response));
        announce("Triage failed.");
        return;
      }
      const report = await response.json();
      const meta = {
        mode: response.headers.get("X-Triage-Mode") || report.mode,
        latencyMs: Number(response.headers.get("X-Triage-Latency-Ms")),
      };
      renderReport(report, meta);
    } catch (error) {
      showError(`Could not reach the server. ${error.message}`);
      announce("Triage failed.");
    } finally {
      window.clearInterval(timer);
      setBusy(false);
    }
  }

  // --- report rendering -------------------------------------------------------------------

  function renderHeadline(report) {
    const incident = report.incident;
    const severity = SEVERITY[incident.severity] || { word: "", icon: "i-info" };
    const owner = report.escalation.owner_hint;
    const window_ = incident.time_window;
    const windowText = window_.start
      ? `${clock(window_.start)} to ${clock(window_.end)} UTC ${day(window_.start)}`.trim()
      : "No timestamps in the signal";
    const first = report.remediation_checklist[0];
    return el(
      "section",
      { class: "panel", "aria-labelledby": "results-heading" },
      el(
        "div",
        { class: "headline" },
        el(
          "div",
          { class: `sev-badge sev-${incident.severity}` },
          icon(severity.icon),
          el("span", {}, `${incident.severity} `, el("small", { text: severity.word })),
        ),
        el(
          "div",
          {},
          el("h2", { id: "results-heading", tabindex: "-1", text: incident.title }),
          el(
            "p",
            { class: "status-line" },
            el("span", {}, "Status: ", el("strong", { text: STATUS[incident.status] || incident.status })),
            owner ? el("span", {}, "Owner: ", el("strong", { text: owner })) : null,
            el("span", { class: "muted", text: report.inputs.context.environment }),
          ),
        ),
        el(
          "dl",
          { class: "facts" },
          el("div", {}, el("dt", { text: "Services" }), el("dd", { text: incident.affected_services.join(", ") || "–" })),
          el("div", {}, el("dt", { text: "Window" }), el("dd", { text: windowText })),
          el("div", {}, el("dt", { text: "Severity rule" }), el("dd", { class: "small", text: incident.severity_rule })),
          el(
            "div",
            {},
            el("dt", { text: "Escalation" }),
            el("dd", { text: report.escalation.required ? "Required" : "Not needed: a runbook covers this" }),
          ),
        ),
        first
          ? el(
              "p",
              { class: "first-step" },
              el("a", { href: "#step-1", text: `Start with step 1: ${first.action}` }),
            )
          : null,
      ),
    );
  }

  function renderMode(report, meta) {
    const seconds = Number.isFinite(meta.latencyMs) ? `Answered in ${(meta.latencyMs / 1000).toFixed(1)} s.` : "";
    let kind = "notice-neutral";
    let title = "Mode: offline engine";
    let body = "No Gemini key is configured, so the deterministic offline engine chose the steps.";
    if (report.mode === "llm") {
      const usage = report.llm_usage;
      kind = "notice-llm";
      title = `Mode: Gemini${usage ? ` (${usage.model})` : ""}`;
      body =
        "Gemini picked IDs only; the commands come from the runbooks." +
        (usage ? ` ${usage.prompt_tokens} tokens in, ${usage.output_tokens} out.` : "");
    } else if (report.fallback_reason) {
      kind = "notice";
      title = "Mode: offline fallback";
      body = `${report.fallback_reason}.`;
      if (report.remediation_checklist.length) body += " Every command below is still copied from a cited runbook line.";
    }
    return el(
      "section",
      { class: `notice ${kind}`, role: "region", "aria-labelledby": "mode-title" },
      icon(report.mode === "llm" ? "i-check" : "i-info"),
      el(
        "div",
        {},
        el("h2", { class: "notice-title", id: "mode-title", text: title }),
        el("p", {}, `${body} `, el("span", { class: "muted", text: seconds })),
      ),
    );
  }

  function renderEscalation(report) {
    const escalation = report.escalation;
    if (!escalation.required) return null;
    return el(
      "section",
      { class: "notice notice-escalate", role: "region", "aria-labelledby": "escalation-title" },
      icon("i-sev1"),
      el(
        "div",
        {},
        el("h2", { class: "notice-title", id: "escalation-title", text: "Escalation required" }),
        el("p", { text: escalation.reason || "No runbook covers this incident." }),
        escalation.owner_hint ? el("p", {}, "Page: ", el("strong", { text: escalation.owner_hint })) : null,
      ),
    );
  }

  function renderRootCause(report) {
    const cause = report.root_cause;
    const section = el("section", { class: "panel", "aria-labelledby": "rc-heading" });
    if (!cause) {
      section.append(
        el("h2", { id: "rc-heading", text: "Root cause" }),
        el("p", {
          text:
            report.incident.status === "escalate"
              ? "No root cause: some log lines mention failures in a format the engine does not read. See the escalation."
              : "No root cause: the logs carry no incident signal.",
        }),
      );
      return section;
    }
    section.append(
      el(
        "div",
        { class: "row-between" },
        el("h2", { id: "rc-heading", text: "Root cause" }),
        el("span", { class: "small muted", text: `Confidence ${cause.confidence.toFixed(2)} · cluster ${cause.cluster_id}` }),
      ),
      el("p", { text: cause.summary }),
      el(
        "ul",
        { class: "evidence", "aria-label": "Evidence log lines" },
        cause.evidence.map((item) =>
          el(
            "li",
            {},
            el("div", { class: "meta", text: `${item.cluster_id} · log lines ${item.log_lines.join(", ")}` }),
            el("pre", { class: "well", text: item.excerpt }),
          ),
        ),
      ),
      el(
        "details",
        {},
        el("summary", { text: `How it was found (${plural(cause.reasoning_trail.length, "step")})` }),
        el("ol", { class: "small" }, cause.reasoning_trail.map((line) => el("li", { text: line }))),
      ),
    );
    return section;
  }

  function renderStep(item) {
    const cite = item.citation;
    const flag = item.requires_approval
      ? el("p", { class: "caution" }, icon("i-sev2"), "Approval required · destructive")
      : item.destructive
        ? el("p", { class: "caution" }, icon("i-sev2"), "Destructive")
        : null;
    return el(
      "li",
      { class: "step", id: `step-${item.order}`, tabindex: "-1" },
      el("span", { class: "step-no", "aria-hidden": "true", text: item.order }),
      el(
        "div",
        {},
        flag,
        el("p", { class: "step-action", text: item.action }),
        item.command
          ? el(
              "div",
              { class: "command" },
              el("pre", { class: "well", text: item.command }),
              copyButton(item.command, `the step ${item.order} command`, "Copy"),
            )
          : el("p", { class: "small muted", text: "No command: a manual step." }),
        el(
          "p",
          { class: "citation" },
          "Cited: ",
          el("strong", { text: cite.file }),
          ` › ${cite.section} › lines ${cite.line_start}–${cite.line_end} · sha256 ${cite.sha256.slice(0, 12)}`,
        ),
        el("p", { class: "step-why", text: `Why: ${item.rationale}` }),
        el(
          "p",
          { class: "terms", text: `Matched terms: ${item.retrieval.matched_terms.join(", ")} · BM25 ${item.retrieval.score.toFixed(2)}` },
        ),
      ),
    );
  }

  function renderChecklist(report) {
    const steps = report.remediation_checklist;
    const gated = steps.filter((item) => item.requires_approval).length;
    const section = el(
      "section",
      { class: "panel", "aria-labelledby": "cl-heading" },
      el(
        "div",
        { class: "row-between" },
        el("h2", { id: "cl-heading", text: "Remediation checklist" }),
        el("span", { class: "small muted", text: `${plural(steps.length, "step")} · ${gated} need approval` }),
      ),
    );
    if (!steps.length) {
      section.append(el("p", { text: "No runbook step matched. The engine escalates instead of inventing a fix." }));
      return section;
    }
    section.append(el("ol", { class: "checklist" }, steps.map(renderStep)));
    return section;
  }

  function renderTimeline(report) {
    const events = report.timeline;
    const section = el("section", { class: "panel", "aria-labelledby": "tl-heading" }, el("h2", { id: "tl-heading", text: "Timeline" }));
    if (!events.length) {
      section.append(el("p", { text: "No correlated events." }));
      return section;
    }
    const head = el(
      "tr",
      {},
      ["Time (UTC)", "Service", "Level", "Event", "Line"].map((name) => el("th", { scope: "col", text: name })),
    );
    const rows = events.map((event) =>
      el(
        "tr",
        {},
        el("td", { text: clock(event.timestamp) }),
        el("td", { text: event.service }),
        el("td", { class: "level", text: event.level }),
        el("td", { class: "event", text: event.event }),
        el("td", { text: event.log_line }),
      ),
    );
    section.append(
      el(
        "div",
        { class: "table-wrap" },
        el(
          "table",
          {},
          el("caption", { text: "Correlated events in log order" }),
          el("thead", {}, head),
          el("tbody", {}, rows),
        ),
      ),
    );
    return section;
  }

  function renderNoise(report) {
    const noise = report.noise_stats;
    return el(
      "section",
      { class: "panel", "aria-labelledby": "noise-heading" },
      el("h2", { class: "h3-size", id: "noise-heading", text: "Noise removed" }),
      el("p", { class: "big-number", text: `${(noise.noise_ratio * 100).toFixed(1)}%` }),
      el("p", {
        class: "small muted",
        text:
          `${noise.noise_records_removed} of ${noise.records} records were background noise. ` +
          `${noise.total_lines} lines → ${noise.clusters} clusters → ${noise.signal_clusters} with signal.`,
      }),
    );
  }

  function renderGrounding(report) {
    const grounding = report.grounding;
    const count = report.remediation_checklist.length;
    const rejected = grounding.rejected;
    return el(
      "section",
      { class: "panel", "aria-labelledby": "ground-heading" },
      el("h2", { class: "h3-size", id: "ground-heading", text: "Grounding" }),
      el(
        "p",
        { class: "check-line" },
        icon(grounding.all_steps_cited ? "i-check" : "i-cross"),
        grounding.all_steps_cited ? `All ${plural(count, "step")} cited` : "Some steps are not cited",
      ),
      el("p", { class: "small muted", text: `${plural(rejected.length, "AI output")} rejected by the guard.` }),
      rejected.length
        ? el(
            "ul",
            { class: "flag-list" },
            rejected.map((item) => el("li", { text: `${item.kind}: ${item.value} (${item.reason})` })),
          )
        : null,
    );
  }

  function renderSecurity(report) {
    const security = report.security;
    const redactions = Object.entries(security.redactions);
    const redacted = redactions.reduce((sum, [, count]) => sum + count, 0);
    const flags = security.injection_flags;
    return el(
      "section",
      { class: "panel", "aria-labelledby": "sec-heading" },
      el("h2", { class: "h3-size", id: "sec-heading", text: "Security" }),
      el(
        "p",
        { class: "small" },
        el("strong", { text: `${plural(redacted, "redaction")}` }),
        redactions.length ? ` (${redactions.map(([kind, count]) => `${kind} ${count}`).join(", ")})` : "",
        " before any AI call. ",
        el("strong", { text: `${plural(flags.length, "injection flag")}` }),
        flags.length ? ": flagged input is fenced as data, never followed." : ".",
      ),
      flags.length
        ? el(
            "ul",
            { class: "flag-list mono" },
            flags.map((flag) => el("li", { text: `${flag.location} · ${flag.pattern}` })),
          )
        : null,
    );
  }

  function renderRaw(report) {
    const json = JSON.stringify(report, null, 2);
    return el(
      "section",
      { class: "panel", "aria-label": "Raw JSON report" },
      el(
        "details",
        {},
        el("summary", { text: `Raw JSON report (schema ${report.schema_version})` }),
        el(
          "div",
          { class: "row-between raw-bar" },
          el("span", { class: "small muted", text: `report_id ${report.report_id}` }),
          copyButton(json, "the JSON report", "Copy JSON"),
        ),
        el("pre", { class: "well raw-json", tabindex: "0", role: "region", "aria-label": "JSON report", text: json }),
      ),
    );
  }

  function renderReport(report, meta) {
    const incident = report.incident;
    resultsBody.replaceChildren(
      ...[
        renderHeadline(report),
        renderEscalation(report),
        renderMode(report, meta),
        renderRootCause(report),
        renderChecklist(report),
        renderTimeline(report),
        el("div", { class: "trio" }, renderNoise(report), renderGrounding(report), renderSecurity(report)),
        renderRaw(report),
      ].filter(Boolean),
    );
    const severity = SEVERITY[incident.severity];
    announce(
      `Triage done. ${incident.severity}${severity ? ` ${severity.word}` : ""}, ` +
        `${STATUS[incident.status] || incident.status}. ` +
        `${plural(report.remediation_checklist.length, "step")}. Mode ${report.mode}.`,
    );
    byId("results-heading").focus();
  }

  // --- wiring -------------------------------------------------------------------------------

  form.addEventListener("submit", runTriage);
  byId("load-sample").addEventListener("click", loadSample);
  fileInput.addEventListener("change", () => {
    const file = fileInput.files && fileInput.files[0];
    if (file) announce(`File chosen: ${file.name}. It is used instead of pasted text.`);
  });
  loadHealth();
  loadSamples();
})();
