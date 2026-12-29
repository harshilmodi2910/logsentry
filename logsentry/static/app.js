"use strict";

// Log content is attacker controlled. Everything on this page is built with
// createElement and textContent, and nothing is ever parsed as HTML.

const MAX_BYTES = 25 * 1024 * 1024;
const MAX_LANES = 8;
const PAGE_SIZE = 100;
const LANE_ROW = 28;
const SVG_NS = "http://www.w3.org/2000/svg";
const SEVERITY_LABEL = { high: "High", medium: "Medium", low: "Low" };
const SEVERITY_RANK = { high: 3, medium: 2, low: 1 };
const CONTEXT_NOTE = "Not an alert. Shift workers and timezone differences cause false positives.";
const TOO_LARGE = "That file is over 25 MB. Try a smaller slice of the log.";

const ICONS = {
  upload: "M8 10.5V3m0 0L5 6m3-3 3 3M3 10v3h10v-3",
  copy: "M6 6h7v7H6zM3.5 10V3H10",
  download: "M8 3v7.5m0 0 3-3m-3 3-3-3M3 12.5h10",
  file: "M4 1.5h5l3 3v10H4zM9 1.5v3h3M6 8.5h4M6 11h4",
  check: "m3.5 8.5 3 3 6-7",
  high: "M8 2 14.5 13.5H1.5zM8 6.5v3.5M8 11.9v.1",
  medium: "M8 1.5 14.5 8 8 14.5 1.5 8z",
  low: "M13 8A5 5 0 1 1 3 8a5 5 0 0 1 10 0",
};

const SOURCES = {
  auth: {
    label: "SSH auth log",
    hint: "auth.log or similar syslog format",
    zero: "No lines in this file matched the expected format. Check that it is an auth.log style file with syslog timestamps and sshd lines.",
  },
  access: {
    label: "Web access log",
    hint: "Apache or Nginx combined format",
    zero: "No lines in this file matched the expected format. Check that it is an Apache or Nginx combined format access log.",
  },
};

const byId = (id) => document.getElementById(id);

const state = {
  meta: null,
  // load goes up whenever a source changes, so a slow file read that
  // finishes after the user moved on can be ignored.
  sources: {
    auth: { mode: "file", file: null, pasted: "", error: "", load: 0 },
    access: { mode: "file", file: null, pasted: "", error: "", load: 0 },
  },
  busy: false,
  result: null,
  findings: [],
  filters: new Set(),
  view: "rule",
};

/* DOM helpers */

function setProps(node, props) {
  for (const [name, value] of Object.entries(props || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (name === "text") node.textContent = value;
    else if (name.startsWith("on")) node.addEventListener(name.slice(2), value);
    else node.setAttribute(name, value === true ? "" : String(value));
  }
}

function el(tag, props, ...children) {
  const node = document.createElement(tag);
  setProps(node, props);
  node.append(...children.filter((child) => child !== null && child !== undefined));
  return node;
}

function svg(tag, props, ...children) {
  const node = document.createElementNS(SVG_NS, tag);
  setProps(node, props);
  node.append(...children);
  return node;
}

function icon(name) {
  return svg("svg", { class: "icon", viewBox: "0 0 16 16", "aria-hidden": "true" }, svg("path", { d: ICONS[name] }));
}

function severityLabel(severity) {
  return el("span", { class: `severity sev-${severity}` }, icon(severity), SEVERITY_LABEL[severity]);
}

function plural(count, one, many) {
  return `${count.toLocaleString("en-US")} ${count === 1 ? one : many || `${one}s`}`;
}

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

function announce(message) {
  byId("status").textContent = message;
}

function showError(message) {
  byId("error").textContent = message;
  byId("error").hidden = !message;
}

/* Tooltip, shared by the timeline marks and the context tags */

const tooltip = byId("tooltip");
let tooltipTarget = null;

function showTooltip(target, text) {
  tooltipTarget = target;
  tooltip.textContent = text;
  tooltip.hidden = false;
  const box = target.getBoundingClientRect();
  const tip = tooltip.getBoundingClientRect();
  const left = Math.min(Math.max(8, box.left + box.width / 2 - tip.width / 2), innerWidth - tip.width - 8);
  const above = box.top - tip.height - 8;
  tooltip.style.left = `${left}px`;
  tooltip.style.top = `${above >= 8 ? above : box.bottom + 8}px`;
}

function hideTooltip() {
  tooltipTarget = null;
  tooltip.hidden = true;
}

// Tabbing to a mark can scroll the page, and that should not hide the tooltip
// the focus just opened.
function onScroll() {
  if (tooltipTarget && tooltipTarget === document.activeElement) showTooltip(tooltipTarget, tooltip.textContent);
  else hideTooltip();
}

function addTooltip(node, text) {
  node.addEventListener("mouseenter", () => showTooltip(node, text));
  node.addEventListener("mouseleave", hideTooltip);
  node.addEventListener("focus", () => showTooltip(node, text));
  node.addEventListener("blur", hideTooltip);
}

/* Copy buttons */

async function copyText(text, button, label) {
  let message = "Copied";
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    message = "Copy failed";
  }
  button.replaceChildren(icon(message === "Copied" ? "check" : "copy"), message);
  announce(message);
  clearTimeout(button.resetTimer);
  button.resetTimer = setTimeout(() => button.replaceChildren(...label()), 1500);
}

function copyButton(text, name) {
  const label = () => [icon("copy")];
  const button = el("button", { type: "button", class: "copy", "aria-label": name }, ...label());
  button.addEventListener("click", () => copyText(text, button, label));
  return button;
}

/* Input panel */

function sourceText(key) {
  const source = state.sources[key];
  if (source.mode === "paste") return source.pasted.trim() ? source.pasted : null;
  return source.file ? source.file.text : null;
}

function updateRunButton() {
  const run = byId("run");
  run.disabled = state.busy || !state.meta || (sourceText("auth") === null && sourceText("access") === null);
  run.textContent = state.busy ? "Analyzing..." : "Run analysis";
}

async function loadFile(key, file) {
  const source = state.sources[key];
  const load = ++source.load;
  source.error = "";
  if (file.size > MAX_BYTES) {
    source.error = TOO_LARGE;
  } else {
    try {
      const text = await file.text();
      if (load !== source.load) return;
      source.file = { name: file.name, size: file.size, text };
      announce(`${file.name} loaded`);
    } catch {
      if (load !== source.load) return;
      source.error = "The browser could not read that file.";
    }
  }
  renderSource(key, true);
}

function renderSource(key, moveFocus) {
  const source = state.sources[key];
  const info = SOURCES[key];
  const box = byId(`source-${key}`);
  const pasting = source.mode === "paste";
  let body;

  if (pasting) {
    body = el("textarea", {
      id: `paste-${key}`, "aria-label": `${info.label} text`, spellcheck: "false", autocomplete: "off",
      oninput: (event) => { source.pasted = event.target.value; updateRunButton(); },
    });
    body.value = source.pasted;
  } else if (source.file) {
    body = el("div", { class: "loaded" }, icon("file"),
      el("div", { class: "loaded-name" },
        el("div", { class: "mono", text: source.file.name }),
        el("div", { class: "hint", text: formatBytes(source.file.size) })),
      el("button", {
        type: "button", class: "button", "aria-label": `Remove ${info.label}`, text: "Remove",
        onclick: () => {
          source.file = null;
          source.error = "";
          source.load += 1;
          announce(`${info.label} removed`);
          renderSource(key, true);
        },
      }));
  } else {
    const input = el("input", {
      type: "file", class: "visually-hidden", "aria-label": `${info.label} file. ${info.hint}`,
      "aria-describedby": source.error ? `source-error-${key}` : null,
      onchange: (event) => { if (event.target.files[0]) loadFile(key, event.target.files[0]); },
    });
    body = el("label", { class: "drop" }, input, icon("upload"),
      el("span", { class: "drop-text" },
        el("strong", { text: "Choose a file or drop it here" }),
        el("span", { class: "hint", text: info.hint })));
  }

  box.replaceChildren(
    el("div", { class: "source-head" },
      el("span", { class: "source-title", text: info.label }),
      el("button", {
        type: "button", class: "link-button",
        "aria-label": `${info.label}: ${pasting ? "use a file instead" : "paste text instead"}`,
        text: pasting ? "use a file instead" : "paste text instead",
        onclick: () => {
          source.mode = pasting ? "file" : "paste";
          source.error = "";
          renderSource(key, true);
        },
      })),
    body);
  if (source.error) {
    box.append(el("p", { class: "field-error", id: `source-error-${key}`, role: "alert", text: source.error }));
  }
  if (moveFocus) {
    const target = body.matches("textarea") ? body : body.querySelector("input, button");
    target.focus();
  }
  updateRunButton();
}

function setUpDrop(key) {
  const box = byId(`source-${key}`);
  const highlight = (on) => {
    const zone = box.querySelector(".drop");
    if (zone) zone.classList.toggle("dragging", on);
  };
  box.addEventListener("dragover", () => highlight(true));
  box.addEventListener("dragleave", () => highlight(false));
  box.addEventListener("drop", (event) => {
    highlight(false);
    const file = event.dataTransfer.files[0];
    if (!file) return;
    state.sources[key].mode = "file";
    loadFile(key, file);
  });
}

function resetThresholds() {
  for (const [name, value] of Object.entries(state.meta.thresholds)) byId(name).value = value;
}

function setExpanded(expanded) {
  byId("accordion").setAttribute("aria-expanded", String(expanded));
  byId("input-panel").classList.toggle("collapsed", !expanded);
}

async function useSamples() {
  const button = byId("use-samples");
  button.disabled = true;
  showError("");
  try {
    const sample = await callApi("/api/sample");
    for (const [key, name, text] of [["auth", "auth.log", sample.auth_log], ["access", "access.log", sample.access_log]]) {
      const source = state.sources[key];
      source.load += 1;
      source.mode = "file";
      source.error = "";
      source.file = { name, size: new Blob([text]).size, text };
      renderSource(key);
    }
    announce("Sample logs loaded");
  } catch (error) {
    showError(`The sample logs did not load. Details: ${error.message}`);
  } finally {
    button.disabled = false;
  }
}

/* Talking to the server */

async function callApi(path, options) {
  let response;
  try {
    response = await fetch(path, options);
  } catch {
    throw new Error("The LogSentry server is not responding. Check that it is still running.");
  }
  let data = null;
  try {
    data = await response.json();
  } catch {
    // Handled below, a reply without JSON is an error either way.
  }
  if (!response.ok || data === null) {
    throw new Error((data && data.error) || `The server answered with status ${response.status}.`);
  }
  return data;
}

async function runAnalysis() {
  if (byId("run").disabled) return;
  const form = byId("form");
  if (!form.checkValidity()) {
    // The browser can't point at a field inside a collapsed panel.
    setExpanded(true);
    form.reportValidity();
    return;
  }

  const sent = { auth: sourceText("auth"), access: sourceText("access") };
  const thresholds = {};
  for (const name of Object.keys(state.meta.thresholds)) thresholds[name] = Number(byId(name).value);
  const body = new Blob([JSON.stringify({ auth_log: sent.auth, access_log: sent.access, thresholds })]);
  showError("");
  if (body.size > MAX_BYTES) {
    showError("These logs add up to more than 25 MB once they are packed into one request. Try smaller slices, or run them one at a time.");
    return;
  }

  state.busy = true;
  updateRunButton();
  announce("Analyzing...");
  byId("results").setAttribute("aria-busy", "true");
  try {
    const result = await callApi("/api/analyze", {
      method: "POST", headers: { "Content-Type": "application/json" }, body,
    });
    showResult(result, sent);
  } catch (error) {
    showError(`The analysis did not finish. Details: ${error.message}`);
    announce("");
    byId("error").scrollIntoView({ block: "nearest" });
  } finally {
    state.busy = false;
    byId("results").removeAttribute("aria-busy");
    updateRunButton();
  }
}

/* Findings */

// Timestamps are shown the way the log wrote them. Date would convert them to
// this computer's timezone, so the text is taken apart by hand instead.
function parseTime(iso) {
  const match = /^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.\d+)?(?:([+-])(\d\d):(\d\d)(?::\d\d)?)?$/.exec(iso);
  if (!match) return null;
  const [year, month, day, hour, minute, second] = match.slice(1, 7).map(Number);
  const wall = new Date(0);
  wall.setUTCFullYear(year, month - 1, day);
  wall.setUTCHours(hour, minute, second);
  const offset = match[7] ? (match[7] === "-" ? -1 : 1) * (Number(match[8]) * 60 + Number(match[9])) : null;
  return {
    date: iso.slice(0, 10),
    clock: iso.slice(11, 19),
    zone: match[7] ? ` ${match[7]}${match[8]}:${match[9]}` : "",
    offset,
    // Position on the axis. Web times line up by the real moment, SSH times
    // have no offset, so their wall clock is all there is.
    at: wall.getTime() - (offset || 0) * 60000,
  };
}

function formatRange(start, end) {
  if (start.at === end.at) return `${start.date} ${start.clock}${start.zone}`;
  if (start.date === end.date && start.zone === end.zone) {
    return `${start.date} ${start.clock} to ${end.clock}${end.zone}`;
  }
  return `${start.date} ${start.clock}${start.zone} to ${end.date} ${end.clock}${end.zone}`;
}

const DESCRIBE = {
  brute_force: (f) => ({
    clock: "ssh", start: f.window_start, end: f.window_end,
    sentence: `${plural(f.count, "failed SSH login")} from this IP.`,
    badge: `${f.count.toLocaleString("en-US")} failed`,
  }),
  login_after_failures: (f) => ({
    clock: "ssh", start: f.login_time, moment: true,
    sentence: `Logged in as ${f.username} after ${plural(f.failure_count, "failed attempt")}.`,
    badge: `${f.failure_count.toLocaleString("en-US")} failed`,
  }),
  web_scanning: (f) => ({
    clock: "web", start: f.window_start, end: f.window_end,
    sentence: `${plural(f.count, "request")} answered with 403 or 404.`,
    badge: plural(f.count, "response"),
  }),
  sensitive_paths: (f) => ({
    clock: "web", start: f.first_seen, end: f.last_seen, paths: f.paths,
    sentence: `${plural(f.count, "request")} for ${plural(f.paths.length, "sensitive path")}.`,
    badge: plural(f.count, "request"),
  }),
  offhours_logins: (f) => ({
    clock: "ssh", start: f.login_time, moment: true,
    sentence: `Logged in as ${f.username} during off-hours.`,
    badge: "1 login",
  }),
};

function flattenFindings(findings) {
  const items = [];
  for (const rule of state.meta.rules) {
    for (const finding of findings[rule.key]) {
      const item = { ...DESCRIBE[rule.key](finding), ip: finding.ip, rule };
      item.start = parseTime(item.start);
      item.end = item.moment ? item.start : parseTime(item.end);
      item.time = formatRange(item.start, item.end);
      items.push(item);
    }
  }
  return items;
}

function visibleFindings() {
  return state.filters.size ? state.findings.filter((f) => state.filters.has(f.rule.key)) : state.findings;
}

function visibleRules() {
  return state.meta.rules.filter((rule) => !state.filters.size || state.filters.has(rule.key));
}

function groupByIp(findings) {
  const groups = new Map();
  for (const finding of findings) {
    if (!groups.has(finding.ip)) groups.set(finding.ip, []);
    groups.get(finding.ip).push(finding);
  }
  return [...groups].map(([ip, items]) => ({
    ip, items,
    rules: new Set(items.map((item) => item.rule.key)),
    rank: Math.max(...new Set(items.map((item) => SEVERITY_RANK[item.rule.severity]))),
  })).sort((a, b) => b.rank - a.rank || b.items.length - a.items.length);
}

/* Results */

function showResult(result, sent) {
  state.result = result;
  state.findings = flattenFindings(result.findings);
  state.filters.clear();
  state.view = "rule";

  const events = result.meta.events_parsed;
  byId("run-chips").replaceChildren(
    ...[[events.ssh.toLocaleString("en-US"), "SSH events parsed"],
      [events.web.toLocaleString("en-US"), "web requests parsed"],
      [`${result.meta.elapsed_ms} ms`, "elapsed"]]
      .map(([value, label]) => el("span", { class: "chip" }, el("strong", { text: value }), label)));

  const notices = [];
  if (sent.auth !== null && events.ssh === 0) notices.push(`${SOURCES.auth.label}: ${SOURCES.auth.zero}`);
  if (sent.access !== null && events.web === 0) notices.push(`${SOURCES.access.label}: ${SOURCES.access.zero}`);
  if (!state.findings.length && events.ssh + events.web > 0) {
    notices.push("Nothing flagged with these settings. That does not mean the logs are clean, only that none of the five rules fired. Lowering a threshold may surface more.");
  }

  byId("empty").hidden = true;
  const output = byId("output");
  output.hidden = false;
  output.replaceChildren(
    ...(notices.length ? [el("div", {}, ...notices.map((text) => el("p", { class: "notice", text })))] : []),
    renderSummary(),
    el("section", { class: "card", id: "timeline", "aria-labelledby": "timeline-heading" }),
    renderViews());
  setExpanded(false);
  renderFiltered();

  announce(`Analysis finished. ${plural(state.findings.length, "finding")}.`);
  byId("results-heading").focus({ preventScroll: true });
  window.scrollTo(0, matchMedia("(max-width: 1023px)").matches
    ? byId("results").getBoundingClientRect().top + scrollY - document.querySelector(".site-header").offsetHeight
    : 0);
}

function renderFiltered() {
  hideTooltip();
  renderTimeline();
  renderPanels();
}

function renderSummary() {
  const clear = el("button", { type: "button", class: "link-button", text: "Clear filters", hidden: true });
  const cards = state.meta.rules.map((rule) => {
    const count = state.result.findings[rule.key].length;
    const card = el("button", { type: "button", class: "summary-card", "aria-pressed": "false" },
      severityLabel(rule.severity),
      el("span", { class: `summary-count${count ? "" : " zero"}`, text: count.toLocaleString("en-US") }),
      el("span", { text: rule.title }));
    card.addEventListener("click", () => {
      if (!state.filters.delete(rule.key)) state.filters.add(rule.key);
      card.setAttribute("aria-pressed", String(state.filters.has(rule.key)));
      clear.hidden = !state.filters.size;
      renderFiltered();
      announce(`Showing ${plural(visibleFindings().length, "finding")}`);
    });
    return card;
  });
  clear.addEventListener("click", () => {
    state.filters.clear();
    cards.forEach((card) => card.setAttribute("aria-pressed", "false"));
    cards[0].focus();
    clear.hidden = true;
    renderFiltered();
    announce("Filters cleared");
  });
  return el("section", { "aria-label": "Findings per rule" },
    el("div", { class: "summary" }, ...cards),
    el("div", { class: "clear-row" }, clear));
}

/* Timeline */

const CLOCKS = [
  { key: "ssh", title: "SSH (server local time, no timezone in the log)" },
  { key: "web", title: "Web (as logged, with UTC offset)" },
];

function renderTimeline() {
  const card = byId("timeline");
  if (!card) return;
  const findings = visibleFindings();
  card.replaceChildren(
    el("div", { class: "card-head" },
      el("h3", { id: "timeline-heading", text: "Timeline" }),
      el("div", { class: "legend" }, ...["high", "medium", "low"].map(severityLabel))));

  for (const clock of CLOCKS) {
    const items = findings.filter((f) => f.clock === clock.key);
    const row = el("div", { class: "clock-row" }, el("h4", { class: "clock-title", text: clock.title }));
    card.append(row);
    if (!items.length) {
      row.append(el("p", { class: "muted", text: "No findings to show in this row." }));
      continue;
    }
    const groups = groupByIp(items);
    const chart = el("div", { class: "chart" });
    row.append(chart);
    drawChart(chart, groups.slice(0, MAX_LANES), clock);
    if (groups.length > MAX_LANES) {
      row.append(el("p", { class: "hint more-lanes", text: `+${groups.length - MAX_LANES} more` }));
    }
  }
}

function pickStep(span, maxTicks) {
  const minute = 60000;
  const steps = [1 / 60, 1 / 12, 1 / 4, 1 / 2, 1, 2, 5, 10, 15, 30, 60, 120, 180, 360, 720, 1440].map((m) => m * minute);
  const day = 1440 * minute;
  return steps.find((step) => span / step <= maxTicks) || Math.ceil(span / maxTicks / day) * day;
}

// Marks of one rule that would touch are drawn as one, so a busy log does not
// turn into thousands of overlapping shapes and tab stops.
function clusterMarks(items, x) {
  const clusters = [];
  for (const item of [...items].sort((a, b) => a.start.at - b.start.at)) {
    const last = clusters[clusters.length - 1];
    const from = x(item.start.at);
    const to = Math.max(from, x(item.end.at));
    if (last && from - last.to < 44) {
      last.items.push(item);
      last.to = Math.max(last.to, to);
      if (item.end.at > last.end.at) last.end = item.end;
    } else {
      clusters.push({ items: [item], from, to, start: item.start, end: item.end });
    }
  }
  return clusters;
}

function drawChart(box, groups, clock) {
  const width = Math.max(240, box.clientWidth);
  const narrow = width < 560;
  const left = narrow ? 16 : 152;
  const right = width - 46;
  const items = groups.flatMap((group) => group.items);
  let min = Infinity;
  let max = -Infinity;
  for (const item of items) {
    min = Math.min(min, item.start.at);
    max = Math.max(max, item.end.at);
  }
  const padding = Math.max((max - min) * 0.04, 60000);
  min -= padding;
  max += padding;
  const x = (at) => left + ((at - min) / (max - min)) * (right - left);

  // Mixed offsets can't share one local clock, so the axis falls back to UTC.
  const offsets = new Set(items.map((item) => item.start.offset));
  const offset = offsets.size === 1 ? items[0].start.offset || 0 : 0;
  const zone = clock.key === "web" ? (offsets.size === 1 ? items[0].start.zone.trim() : "+00:00") : "";

  const root = svg("svg", { width, role: "group", "aria-label": `Timeline, ${clock.title}` });
  const marks = [];
  let y = 0;
  for (const group of groups) {
    const rules = state.meta.rules.filter((rule) => group.rules.has(rule.key));
    const top = y + (narrow ? 24 : 4);
    const height = rules.length * LANE_ROW;
    const label = group.ip.length > 17 && !narrow ? `${group.ip.slice(0, 16)}\u2026` : group.ip;
    root.append(
      svg("rect", { class: "lane", x: 0, y, width, height: top + height + 4 - y, rx: 6 }),
      svg("text", { class: "lane-label", x: 12, y: narrow ? y + 18 : top + height / 2 + 4, text: label }));
    rules.forEach((rule, index) => {
      const middle = top + index * LANE_ROW + LANE_ROW / 2;
      const clusters = clusterMarks(group.items.filter((item) => item.rule.key === rule.key), x);
      for (const cluster of clusters) {
        // With several marks in a row the names would run into each other.
        marks.push(drawMark(cluster, rule, group.ip, middle, clusters.length === 1 ? { left, width } : null));
      }
    });
    y = top + height + 8;
  }

  const withDate = max - min > 20 * 3600000;
  const step = pickStep(max - min, Math.max(2, Math.floor((right - left) / (withDate ? 110 : 80))));
  const shift = offset * 60000;
  for (let at = Math.ceil((min + shift) / step) * step; at <= max + shift; at += step) {
    const text = new Date(at).toISOString();
    const position = x(at - shift);
    const label = (withDate ? `${text.slice(5, 10)} ` : "") + text.slice(11, step < 60000 ? 19 : 16);
    root.append(svg("line", { class: "tick", x1: position, x2: position, y1: 0, y2: y }));
    const half = label.length * 3.6;
    root.append(svg("text", {
      x: Math.min(Math.max(position, half), width - half), y: y + 18, "text-anchor": "middle", text: label,
    }));
  }
  // Marks go last so the grid lines stay behind them.
  root.append(...marks);
  const first = new Date(items.reduce((low, item) => Math.min(low, item.start.at), Infinity) + shift).toISOString().slice(0, 10);
  root.append(svg("text", { x: 12, y: y + 36, text: `from ${first}${zone ? `, UTC${zone}` : ""}` }));
  root.setAttribute("height", y + 42);
  box.replaceChildren(root);
}

function drawMark(cluster, rule, ip, y, room) {
  const time = formatRange(cluster.start, cluster.end);
  const count = cluster.items.length;
  const lines = [ip, `${rule.title} (${SEVERITY_LABEL[rule.severity]})`, time];
  if (count > 1) lines.push(`${plural(count, "finding")} close together`);
  const isDot = count === 1 && cluster.items[0].moment;
  const start = isDot ? cluster.from - 5 : cluster.from;
  const width = isDot ? 10 : Math.max(28, cluster.to - cluster.from);
  const end = start + width;
  const mark = svg("g", { class: `mark sev-${rule.severity}`, tabindex: "0", role: "img", "aria-label": lines.join(", ") },
    svg("rect", { class: "ring", x: start - 3, y: y - 12, width: width + 6, height: 24, rx: 8 }),
    isDot
      ? svg("circle", { class: "shape", cx: cluster.from, cy: y, r: 5 })
      : svg("rect", { class: "shape", x: start, y: y - 9, width, height: 18, rx: 5 }),
    svg("text", { x: end + 6, y: y + 4, text: SEVERITY_LABEL[rule.severity][0] }));

  // Two rules can cover the same minutes, so name the mark wherever it fits.
  const nameWidth = rule.title.length * 6.6;
  if (width > nameWidth + 16) {
    mark.append(svg("text", { class: "in-bar", x: start + 8, y: y + 4, text: rule.title }));
  } else if (room && end + 20 + nameWidth < room.width) {
    mark.append(svg("text", { class: "rule-name", x: end + 20, y: y + 4, text: rule.title }));
  } else if (room && start - 8 - nameWidth > room.left) {
    mark.append(svg("text", { class: "rule-name", x: start - 8, y: y + 4, "text-anchor": "end", text: rule.title }));
  }
  addTooltip(mark, lines.join("\n"));
  return mark;
}

/* By rule and by IP */

function renderViews() {
  const views = [["rule", "By rule"], ["ip", "By IP"]];
  const tabs = views.map(([key, label]) => el("button", {
    type: "button", role: "tab", id: `tab-${key}`, "aria-controls": `panel-${key}`, text: label,
    onclick: () => selectView(key),
  }));
  const list = el("div", { class: "segments", role: "tablist", "aria-label": "Group findings" }, ...tabs);
  list.addEventListener("keydown", (event) => {
    const current = tabs.indexOf(document.activeElement);
    const next = {
      ArrowRight: (current + 1) % tabs.length,
      ArrowLeft: (current + tabs.length - 1) % tabs.length,
      Home: 0,
      End: tabs.length - 1,
    }[event.key];
    if (next === undefined || current < 0) return;
    event.preventDefault();
    selectView(views[next][0]);
    tabs[next].focus();
  });

  const copyLabel = () => [icon("copy"), "Copy text report"];
  const copy = el("button", { type: "button", class: "button" }, ...copyLabel());
  copy.addEventListener("click", () => copyText(state.result.report_text, copy, copyLabel));
  return el("section", { "aria-label": "Findings" },
    el("div", { class: "view-bar" }, list,
      el("div", { class: "actions" },
        el("button", { type: "button", class: "button", onclick: downloadJson }, icon("download"), "Download JSON"),
        copy)),
    ...views.map(([key]) => el("div", {
      class: "panel", role: "tabpanel", id: `panel-${key}`, "aria-labelledby": `tab-${key}`, tabindex: "0",
    })));
}

function selectView(view) {
  state.view = view;
  for (const key of ["rule", "ip"]) {
    byId(`tab-${key}`).setAttribute("aria-selected", String(key === view));
    byId(`tab-${key}`).tabIndex = key === view ? 0 : -1;
    byId(`panel-${key}`).hidden = key !== view;
  }
}

function renderPanels() {
  const findings = visibleFindings();
  byId("panel-rule").replaceChildren(...visibleRules().map((rule) =>
    renderRule(rule, findings.filter((f) => f.rule.key === rule.key))));
  const groups = groupByIp(findings);
  const ipPanel = byId("panel-ip");
  ipPanel.replaceChildren();
  if (groups.length) renderInPages(ipPanel, groups, renderIpCard, ipPanel);
  else ipPanel.append(el("p", { class: "muted", text: "No findings to show." }));
  selectView(state.view);
}

function renderInPages(list, items, render, buttonParent) {
  let shown = 0;
  const more = el("button", { type: "button", class: "button show-more" });
  const addPage = () => {
    const page = items.slice(shown, shown + PAGE_SIZE).map(render);
    if (more.parentNode === list) more.before(...page);
    else list.append(...page);
    shown += page.length;
    more.textContent = `Show more (${(items.length - shown).toLocaleString("en-US")} left)`;
    if (shown < items.length) {
      if (!more.parentNode) buttonParent.append(more);
    } else {
      more.remove();
    }
    return page;
  };
  addPage();
  more.addEventListener("click", () => {
    const button = addPage()[0].querySelector("button");
    if (button) button.focus();
  });
}

function contextTag() {
  const tag = el("button", { type: "button", class: "tag", "aria-label": `Context only. ${CONTEXT_NOTE}`, text: "Context only" });
  addTooltip(tag, CONTEXT_NOTE);
  return tag;
}

function ipCell(ip) {
  return el("div", { class: "ip-cell" }, el("span", { class: "ip", text: ip }), copyButton(ip, `Copy ${ip}`));
}

function pathChips(paths) {
  const list = el("ul", { class: "paths", "aria-label": "Sensitive paths" });
  const fill = (all) => list.replaceChildren(...(all ? paths : paths.slice(0, 6)).map((path) => el("li", { text: path })));
  fill(false);
  if (paths.length <= 6) return list;
  const label = (open) => (open ? "show fewer" : `show all ${paths.length}`);
  const toggle = el("button", { type: "button", class: "link-button", "aria-expanded": "false", text: label(false) });
  toggle.addEventListener("click", () => {
    const open = toggle.getAttribute("aria-expanded") !== "true";
    toggle.setAttribute("aria-expanded", String(open));
    toggle.textContent = label(open);
    fill(open);
  });
  return el("div", {}, list, toggle);
}

function renderRule(rule, findings) {
  const heading = `rule-${rule.key}`;
  const section = el("section", { class: `card rule-card${findings.length ? "" : " quiet"}`, "aria-labelledby": heading },
    el("div", { class: "rule-title" }, el("h3", { id: heading, text: rule.title }), severityLabel(rule.severity)),
    el("p", { class: "rule-description", text: rule.description }));
  if (!findings.length) {
    section.append(el("p", { class: "none", text: "No findings." }));
    return section;
  }
  const rows = el("ul", { class: "rows" });
  section.append(rows);
  renderInPages(rows, findings, (finding) => el("li", { class: "row" },
    ipCell(finding.ip),
    el("div", { class: "sentence" }, finding.sentence, " ",
      rule.context_only ? contextTag() : null,
      finding.paths ? pathChips(finding.paths) : null),
    el("div", { class: "time", text: finding.time }),
    el("span", { class: "badge", text: finding.badge })), section);
  return section;
}

function renderIpCard(group) {
  const combined = group.rules.has("web_scanning") && group.rules.has("sensitive_paths");
  const severity = Object.keys(SEVERITY_RANK).find((key) => SEVERITY_RANK[key] === group.rank);
  const lines = el("ul", { class: "compact" });
  const card = el("article", { class: `card ip-card${combined ? " combined" : ""}`, "aria-label": group.ip },
    el("div", { class: "card-head" }, ipCell(group.ip),
      el("div", { class: "chips" }, severityLabel(severity),
        el("span", { class: "chip", text: `${plural(group.rules.size, "rule")} fired` }))),
    combined ? el("p", { class: "combined-note", text: "Scanned the server and asked for sensitive paths." }) : null,
    lines);
  renderInPages(lines, group.items, (item) => el("li", {},
    severityLabel(item.rule.severity),
    el("div", { class: "sentence" }, el("strong", { text: item.rule.title }), `: ${item.sentence} `,
      item.rule.context_only ? contextTag() : null),
    el("div", { class: "time", text: item.time })), card);
  return card;
}

function downloadJson() {
  const url = URL.createObjectURL(new Blob([`${JSON.stringify(state.result.findings, null, 2)}\n`], { type: "application/json" }));
  const link = el("a", { href: url, download: "logsentry-report.json" });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  announce("Report downloaded");
}

/* Start */

function setUpEvents() {
  byId("form").addEventListener("submit", (event) => { event.preventDefault(); runAnalysis(); });
  byId("use-samples").addEventListener("click", useSamples);
  byId("empty-samples").addEventListener("click", async () => {
    await useSamples();
    if (!byId("run").disabled) byId("run").focus();
  });
  byId("reset-thresholds").addEventListener("click", () => {
    if (!state.meta) return;
    resetThresholds();
    announce("Thresholds reset");
  });
  byId("accordion").addEventListener("click", () =>
    setExpanded(byId("accordion").getAttribute("aria-expanded") !== "true"));
  byId("open-limits").addEventListener("click", () => byId("limits").showModal());
  byId("close-limits").addEventListener("click", () => byId("limits").close());

  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") hideTooltip();
    if (event.key === "Enter" && (event.ctrlKey || event.metaKey) && !byId("limits").open) {
      event.preventDefault();
      runAnalysis();
    }
  });
  window.addEventListener("scroll", onScroll, { passive: true });
  // A file dropped next to a drop zone would otherwise replace the page.
  for (const name of ["dragover", "drop"]) window.addEventListener(name, (event) => event.preventDefault());

  let width = 0;
  new ResizeObserver(() => {
    const next = byId("results").clientWidth;
    if (next === width) return;
    width = next;
    if (state.result) renderTimeline();
  }).observe(byId("results"));
}

async function start() {
  renderSource("auth");
  renderSource("access");
  setUpDrop("auth");
  setUpDrop("access");
  setUpEvents();
  try {
    state.meta = await callApi("/api/meta");
  } catch (error) {
    showError(`The page could not load its settings. Details: ${error.message}`);
    return;
  }
  byId("version").textContent = `v${state.meta.version}`;
  byId("version").hidden = false;
  byId("use-samples").hidden = !state.meta.sample_available;
  byId("empty-samples").hidden = !state.meta.sample_available;
  byId("rule-preview").replaceChildren(...state.meta.rules.map((rule) => el("li", {},
    severityLabel(rule.severity),
    el("div", {}, el("strong", { text: rule.title }), el("p", { class: "muted", text: rule.description })))));
  resetThresholds();
  updateRunButton();
}

start();
