import { resultCard, downloadJson } from "./results.mjs";
import { showHistory, trackRun } from "./history.mjs";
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
  discard: ["list-filter", "Evidence"],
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
  $("#history-warning").hidden = true;
  $("#timer").textContent = "00:00";
  $("#result-count").textContent = "0";
  $("#result-count").classList.remove("has-results");
  tab("activity");
}
export function ready(settings, connected, name) {
  if (hasRun) return;
  log.replaceChildren();
  if (connected) line("connect", name === "Ollama" ? "Ollama API connected" : "Model API connected");
  else line("error", "Could not list models. Check the API endpoint in Settings.");
  line("model", settings.model + " selected");
  line("ready", "Waiting for alert input");
}
const panels = ["activity", "results", "history"];
function tab(name) {
  for (const id of panels) {
    const current = id === name;
    const button = $("#" + id + "-tab");
    button.setAttribute("aria-selected", String(current));
    button.tabIndex = current ? 0 : -1;
    $("#" + id).hidden = !current;
  }
  $(".output-bar .tools").hidden = name === "history";
  outputControls();
  $("#copy").disabled = name === "results" && !records.length;
  $("#download").hidden = name !== "results" || !records.length;
  if (name === "activity") log.scrollTop = log.scrollHeight;
  if (name === "history") showHistory();
}
for (const id of panels) $("#" + id + "-tab").onclick = () => tab(id);
$(".tabs").onkeydown = (e) => {
  if (["ArrowRight", "ArrowLeft"].includes(e.key)) {
    e.preventDefault();
    const current = panels.findIndex((id) => !$("#" + id).hidden);
    const step = e.key === "ArrowRight" ? 1 : -1;
    tab(panels[(current + step + panels.length) % panels.length]);
    $(".tabs [aria-selected=true]").focus();
  }
};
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
  if (type === "history_warning") {
    $("#history-warning").hidden = false;
    return;
  }
  if (type === "model_delta") {
    modelDelta(event.channel, event.text);
    return;
  }
  if (type === "progress") {
    if (event.run_id) trackRun(event.run_id);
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
  $("#cards").append(resultCard(index, result, detail, alerts[index]));
  $("#result-count").textContent = records.length;
  $("#result-count").classList.add("has-results");
  $(".empty").hidden = true;
  $("#progress").value = records.length;
  $("#progress-count").textContent = records.length + " of " + total + " processed";
  if (!$("#results").hidden) tab("results");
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
  const inspectingHistory = !$("#history").hidden;
  trackRun(null);
  if (interruption || globalError) {
    if (interruption) line("stopped", interruption);
    if (!records.length) $(".empty p").textContent = "No results available for this run.";
    if (!inspectingHistory) tab("activity");
  } else {
    line("done", summary);
    // Leave the log in place if the user scrolled back to inspect an earlier response.
    if (!$("#activity").hidden && !following()) return;
    if (!inspectingHistory) tab("results");
  }
  if (inspectingHistory) return;
  const panel = $(".output");
  if (panel.getBoundingClientRect().bottom > innerHeight) {
    panel.scrollIntoView({ block: panel.offsetHeight > innerHeight - 40 ? "start" : "nearest" });
  }
}
const resultData = () => (total === 1 ? records[0] : records);
$("#download").onclick = () => downloadJson(resultData(), "mitre-attribution.json");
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
    : JSON.stringify(resultData(), null, 2);
  try {
    await navigator.clipboard.writeText(text);
    toast("Copied to clipboard");
  } catch {
    toast("Clipboard access unavailable");
  }
};
