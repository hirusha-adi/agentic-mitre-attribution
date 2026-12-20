import { $, el, icon, toast } from "./ui.mjs";
import { readJSON } from "./parse.mjs";

const stages = {
  connect: ["plug", "Connect"],
  model: ["box", "Model"],
  ready: ["terminal", "Ready"],
  catalog: ["database", "Catalog"],
  start: ["file-text", "Input"],
  analyze: ["scan-text", "Analyze"],
  keywords: ["tags", "Keywords"],
  search: ["search", "Search"],
  select: ["list-filter", "Compare"],
  expand: ["list-tree", "Expand"],
  verify: ["shield-check", "Verify"],
  retry: ["rotate-cw", "Retry"],
  finish: ["circle-check", "Match"],
  error: ["circle-alert", "Error"],
  done: ["check-check", "Complete"],
  stopped: ["circle-x", "Stopped"],
};
const log = $("#log");
const toggleOutput = $("#toggle-output");
const records = [];
let elapsed, startTime, lastRow;
let expandOutput = true;
let active = false;
let hasRun = false;
let failed = 0;
let total = 0;
let globalError = false;

const following = () => log.scrollHeight - log.clientHeight - log.scrollTop < 32;
function updateLog(change) {
  const follow = following();
  const bottom = log.getBoundingClientRect().bottom;
  change();
  if (!follow || $("#activity").hidden) return;
  log.scrollTop = log.scrollHeight;
  if (active && bottom <= innerHeight + 32 && log.getBoundingClientRect().bottom > innerHeight) {
    log.scrollIntoView({ block: "nearest" });
  }
}
function outputControls() {
  const results = !$("#results").hidden;
  const hasOutput = !!log.querySelector("details");
  const collapse = !!log.querySelector("details[open]");
  toggleOutput.hidden = results || !hasOutput;
  toggleOutput.title = (collapse ? "Collapse" : "Expand") + " all model output";
  toggleOutput.setAttribute("aria-label", toggleOutput.title);
  const glyph = collapse ? "chevrons-down-up" : "chevrons-up-down";
  if (toggleOutput.firstElementChild.dataset.icon !== glyph) toggleOutput.replaceChildren(icon(glyph));
  $("#copy").title = results
    ? "Copy results as JSON"
    : hasOutput
      ? "Copy activity including model output"
      : "Copy activity";
  $("#copy").setAttribute("aria-label", $("#copy").title);
}
toggleOutput.onclick = () => {
  expandOutput = !log.querySelector("details[open]");
  updateLog(() => {
    for (const panel of log.querySelectorAll("details")) panel.open = expandOutput;
  });
  outputControls();
};

// Each request follows its own progress row, including retries. Append text literally,
// keeping provider reasoning separate from the JSON the agent validates.
function modelDelta(channel, text) {
  if (!lastRow || !["reasoning", "content"].includes(channel)) return;
  updateLog(() => {
    let panel = lastRow.querySelector("details." + channel);
    if (!panel) {
      panel = el("details", "", "model-output " + channel);
      panel.open = expandOutput;
      panel.ontoggle = outputControls;
      const summary = el("summary");
      const label = channel === "reasoning" ? "Model reasoning" : "Model response";
      summary.append(icon("chevron-down"), label, el("small"));
      const body = el("pre");
      body.setAttribute("aria-live", "off");
      body.append(document.createTextNode(""));
      panel.append(summary, body);
      lastRow.append(panel);
      outputControls();
    }
    if (!panel.classList.contains("live")) {
      const previous = lastRow.querySelector(".live");
      if (previous) {
        previous.classList.remove("live");
        previous.querySelector("small").textContent = "";
      }
      panel.classList.add("live");
      panel.querySelector("small").textContent = "Streaming";
    }
    panel.querySelector("pre").firstChild.appendData(text);
  });
}
function settle(nextStage) {
  if (!lastRow) return;
  lastRow.classList.remove("current");
  lastRow.firstChild.replaceWith(icon(stages[lastRow.dataset.stage][0]));
  for (const panel of lastRow.querySelectorAll("details")) {
    panel.classList.remove("live");
    const status = panel.querySelector("small");
    status.textContent = "";
    if (["error", "stopped"].includes(nextStage)) status.textContent = "Interrupted";
    if (nextStage === "retry") status.textContent = "Rejected";
    if (panel.classList.contains("content")) {
      const body = panel.querySelector("pre");
      try {
        body.textContent = JSON.stringify(readJSON(body.textContent), null, 2);
      } catch {
        // Keep malformed or interrupted replies available for inspection.
      }
    }
  }
  lastRow = null;
}
export function line(stage, detail) {
  const [glyph, label] = stages[stage];
  const row = el("li", "", stage);
  row.dataset.stage = stage;
  const clock = new Date().toTimeString().slice(0, 8);
  row.append(icon(glyph), el("span", label, "title"), el("span", detail, "detail"), el("time", clock));
  updateLog(() => {
    settle(stage);
    if (active && ["catalog", "analyze", "select", "verify", "retry"].includes(stage)) {
      row.classList.add("current");
      row.firstChild.replaceWith(icon("loader-circle"));
      lastRow = row;
    }
    log.append(row);
  });
}
export function resetOutput() {
  hasRun = false;
  expandOutput = true;
  log.replaceChildren();
  records.length = 0;
  $("#cards").replaceChildren();
  $(".empty").hidden = false;
  $(".empty p").textContent = "Run an analysis to see techniques for each alert.";
  $(".run-summary").hidden = true;
  $("#timer").textContent = "00:00";
  $("#result-count").textContent = "0";
  $("#result-count").classList.remove("has-results");
  tab(false);
}
export function ready(settings, connected, name) {
  if (hasRun) return;
  log.replaceChildren();
  if (connected) line("connect", name === "Ollama" ? "Ollama API connected" : "Model API connected");
  else line("error", "Could not list models. Check the API endpoint in Settings.");
  line("model", settings.model + " selected");
  line("ready", "Waiting for alert input");
}
function tab(results) {
  for (const id of ["activity", "results"]) {
    const current = (id === "results") === results;
    const button = $("#" + id + "-tab");
    button.setAttribute("aria-selected", String(current));
    button.tabIndex = current ? 0 : -1;
    $("#" + id).hidden = !current;
  }
  outputControls();
  $("#copy").disabled = results && !records.length;
  $("#download").hidden = !results || !records.length;
  if (!results) log.scrollTop = log.scrollHeight;
}
$("#activity-tab").onclick = () => tab(false);
$("#results-tab").onclick = () => tab(true);
$(".tabs").onkeydown = (e) => {
  if (["ArrowRight", "ArrowLeft"].includes(e.key)) {
    tab($("#results").hidden);
    $(".tabs [aria-selected=true]").focus();
  }
};
function techniqueRow(t) {
  const row = el("tr");
  const name = el("td");
  const link = el("a", t.id);
  link.href = "https://attack.mitre.org/techniques/" + t.id.replace(".", "/") + "/";
  link.target = "_blank";
  link.rel = "noopener noreferrer";
  link.append(icon("arrow-up-right"));
  name.append(el("strong", t.name), link);
  const reason = el("td", t.reason);
  const evidence = el("details");
  evidence.append(el("summary", "View evidence"), el("blockquote", t.evidence));
  reason.append(evidence);
  const confidence = el("td", Math.round(t.confidence * 100) + "%", "confidence");
  confidence.title = "Model confidence, not alert severity";
  const bar = el("progress");
  bar.value = t.confidence;
  bar.setAttribute("aria-label", "Model confidence");
  bar.style.setProperty(
    "--score",
    t.confidence >= 0.8 ? "var(--green)" : t.confidence >= 0.5 ? "var(--blue)" : "#efb962",
  );
  confidence.append(bar);
  row.append(name, reason, confidence);
  return row;
}
function card(index, data, error, original) {
  const article = el("article", "", "result");
  const header = el("div", "", "result-heading");
  const id = original.event_id ?? original.id ?? original.alert_id;
  const showId = ["number", "string"].includes(typeof id) && String(id) !== String(index + 1);
  const label = "Alert " + (index + 1) + (showId ? " · " + String(id).slice(0, 52) : "");
  const info = data?.mitre_attack;
  const count = info?.techniques.length;
  const badge = error ? "Failed" : count + (count === 1 ? " technique" : " techniques");
  header.append(el("h3", label), el("span", badge, "count" + (count ? " has-results" : "")));
  const toggle = el("button", "View input");
  const source = el("pre");
  source.hidden = true;
  toggle.setAttribute("aria-expanded", "false");
  toggle.onclick = () => {
    source.hidden = !source.hidden;
    source.textContent = source.hidden ? "" : JSON.stringify(original, null, 2);
    toggle.textContent = source.hidden ? "View input" : "Hide input";
    toggle.setAttribute("aria-expanded", String(!source.hidden));
  };
  header.append(toggle);
  article.append(header, source);
  if (error) article.append(el("p", error, "error"));
  if (info?.description) article.append(el("p", info.description));
  if (count === 0) article.append(el("p", "No technique had enough supporting evidence."));
  if (count) {
    const table = el("table");
    table.setAttribute("aria-label", label + " techniques");
    const headings = table.createTHead().insertRow();
    for (const title of ["Technique", "Reason", "Confidence"]) headings.append(el("th", title));
    const body = table.createTBody();
    for (const item of info.techniques) body.append(techniqueRow(item));
    article.append(table);
  }
  $("#cards").append(article);
}
function timer() {
  const seconds = Math.floor((performance.now() - startTime) / 1000);
  $("#timer").textContent = [Math.floor(seconds / 60), seconds % 60]
    .map((n) => String(n).padStart(2, "0"))
    .join(":");
}
export function begin(count) {
  resetOutput();
  hasRun = active = true;
  total = count;
  failed = 0;
  globalError = false;
  startTime = performance.now();
  timer();
  elapsed = setInterval(timer, 500);
  $(".empty p").textContent = "Results will appear as each alert finishes.";
  $(".run-summary").hidden = false;
  $("#run-label").textContent = "Preparing analysis…";
  $("#progress-count").textContent = "0 of " + count + " processed";
  $("#progress").max = count;
  $("#progress").removeAttribute("value");
}
export function eventReceived(event, alerts) {
  const { type, stage, index, detail, result } = event;
  if (type === "model_delta") {
    modelDelta(event.channel, event.text);
    return;
  }
  if (type === "progress") {
    if (stage === "start") $("#run-label").textContent = "Analyzing alert " + (index + 1) + " of " + total;
    line(stage, detail);
    return;
  }
  if (type === "error") {
    line("error", detail);
    if (index === null) {
      globalError = true;
      return;
    }
    failed++;
  }
  records.push(result || { alert: alerts[index], error: detail });
  card(index, result, detail, alerts[index]);
  $("#result-count").textContent = records.length;
  $("#result-count").classList.add("has-results");
  $(".empty").hidden = true;
  $("#progress").value = records.length;
  $("#progress-count").textContent = records.length + " of " + total + " processed";
  if (!$("#results").hidden) tab(true);
}
export function finish(interruption) {
  clearInterval(elapsed);
  timer();
  active = false;
  $("#progress").value = records.length;
  const summary =
    interruption ||
    (globalError
      ? "Analysis failed"
      : failed
        ? "Completed with " + failed + (failed === 1 ? " error" : " errors")
        : "Analysis complete");
  $("#run-label").textContent = summary;
  if (interruption || globalError) {
    if (interruption) line("stopped", interruption);
    if (!records.length) $(".empty p").textContent = "No results available for this run.";
    tab(false);
  } else {
    line("done", summary);
    // Leave the log in place if the user scrolled back to inspect an earlier response.
    if (!$("#activity").hidden && !following()) return;
    tab(true);
  }
  const panel = $(".output");
  if (panel.getBoundingClientRect().bottom > innerHeight) {
    panel.scrollIntoView({ block: panel.offsetHeight > innerHeight - 40 ? "start" : "nearest" });
  }
}
const asJson = () => JSON.stringify(total === 1 ? records[0] : records, null, 2);
$("#download").onclick = () => {
  const url = URL.createObjectURL(new Blob([asJson()], { type: "application/json" }));
  const a = el("a");
  a.download = "mitre-attribution.json";
  a.href = url;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
};
$("#copy").onclick = async () => {
  const text = $("#results").hidden
    ? [...log.children]
        .map((row) => {
          const heading = [...row.querySelectorAll("span,time")].map((n) => n.textContent).join(" · ");
          const output = [...row.querySelectorAll("details")].map(
            (panel) =>
              panel.querySelector("summary").innerText + "\n" + panel.querySelector("pre").textContent,
          );
          return [heading, ...output].join("\n");
        })
        .join("\n")
    : asJson();
  try {
    await navigator.clipboard.writeText(text);
    toast("Copied to clipboard");
  } catch {
    toast("Clipboard access unavailable");
  }
};
