import { $, api, el, icon, toast } from "./ui.mjs";
import { readJSON } from "./parse.mjs";
import { downloadJson, resultCard } from "./results.mjs";

const list = $("#history-list");
const detail = $("#history-detail");
const entries = $("#history-entries");
const search = $("#history-search");
const status = $("#history-status");
const pageSize = 12;
let offset = 0;
let revision = 0;
let debounce;
let selected;
let currentRun;

export function trackRun(id) {
  if (currentRun === id) return;
  const previous = currentRun;
  currentRun = id;
  if ($("#history").hidden) return;
  if (!list.hidden) showHistory();
  else if (selected?.id === previous) openRun(previous);
}

const states = {
  completed: "Completed",
  partial: "Partial",
  failed: "Failed",
  stopped: "Stopped",
  incomplete: "Incomplete",
};
const date = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });
const count = (n, label) => n + " " + label + (n === 1 ? "" : "s");
const state = (run) =>
  el("span", run.id === currentRun ? "Running" : states[run.status], "run-state " + run.status);

function summary(run) {
  const row = el("span", "", "history-summary");
  const when = el("time", date.format(new Date(run.started_at)));
  when.dateTime = run.started_at;
  const alerts =
    run.processed === run.total ? count(run.total, "alert") : run.processed + "/" + run.total + " processed";
  row.append(when, el("span", run.model), el("span", alerts), el("span", count(run.techniques, "technique")));
  return row;
}

function entry(run) {
  const item = el("div", "", "history-entry");
  const open = el("button", "", "history-open");
  const title = el("span", run.preview || "Untitled run", "history-title");
  open.append(title, summary(run), state(run));
  open.onclick = () => openRun(run.id);
  const remove = el("button", "", "icon-btn history-delete");
  remove.title = "Delete run";
  remove.setAttribute("aria-label", "Delete run from " + date.format(new Date(run.started_at)));
  remove.append(icon("trash-2"));
  remove.onclick = () => removeRuns(run.id);
  item.append(open, remove);
  return item;
}

export async function showHistory() {
  clearTimeout(debounce);
  const request = ++revision;
  selected = null;
  detail.hidden = true;
  $("#history-cards").replaceChildren();
  list.hidden = false;
  status.textContent = "Loading history…";
  try {
    const query = search.value.trim();
    const response = await api("history/search", { query, offset, limit: pageSize });
    const { runs, total } = await response.json();
    if (request !== revision) return;
    if (offset && offset >= total) {
      offset = Math.max(0, Math.floor((total - 1) / pageSize) * pageSize);
      return showHistory();
    }
    entries.replaceChildren(...runs.map(entry));
    status.textContent = total
      ? ""
      : query
        ? "No saved runs match this search."
        : "No saved runs yet. New analyses will appear here when history is enabled.";
    $("#history-clear").hidden = !!query || !total;
    $("#history-pages").hidden = total <= pageSize;
    $("#history-range").textContent = offset + 1 + "–" + (offset + runs.length) + " of " + total;
    $("#history-prev").disabled = offset === 0;
    $("#history-next").disabled = offset + runs.length >= total;
  } catch {
    if (request !== revision) return;
    entries.replaceChildren();
    $("#history-pages").hidden = $("#history-clear").hidden = true;
    status.textContent = "Could not load local history. Try refreshing.";
  }
}

async function openRun(id) {
  clearTimeout(debounce);
  const request = ++revision;
  try {
    const response = await api("history/" + id);
    // Use the same large-integer handling as the live results and editor.
    const run = readJSON(await response.text());
    if (request !== revision) return;
    const outcomes = new Map(run.outcomes.map((item) => [item.index, item]));
    const cards = run.alerts.map((alert, i) => {
      const outcome = outcomes.get(i);
      return resultCard(i, outcome?.result, outcome?.error, alert);
    });
    selected = run;
    const meta = $("#history-meta");
    const info = summary(run);
    info.append(el("span", run.target ? "Target " + run.target + "+" : "Strict review"));
    meta.replaceChildren(state(run), info);
    if (run.error) meta.append(el("p", run.error, "error"));
    $("#history-cards").replaceChildren(...cards);
    $("#history-download").disabled = !run.outcomes.length;
    detail.hidden = false;
    list.hidden = true;
    $("#history-back").focus({ preventScroll: true });
    $(".output-bar").scrollIntoView({ block: "nearest" });
  } catch {
    if (request === revision) {
      toast("Could not open this run. Refresh history and try again.");
      showHistory();
    }
  }
}

async function removeRuns(id) {
  const prompt = id
    ? "Delete this saved run and its alerts?"
    : "Delete all saved runs and their alerts? This cannot be undone.";
  if (!confirm(prompt)) return;
  try {
    const response = await fetch(id ? "/api/history/" + id : "/api/history", {
      method: "DELETE",
      headers: { "X-History-Action": "delete" },
    });
    if (!response.ok) throw Error();
    if (!id) offset = 0;
    await showHistory();
    toast(id ? "Run deleted" : "History cleared");
  } catch {
    toast("Could not delete saved history.");
  }
}

export const savedInputs = () => (selected.total === 1 ? selected.alerts[0] : selected.alerts);

$("#history-download").onclick = () => {
  const records = selected.outcomes.map(
    ({ index, result, error }) => result || { alert: selected.alerts[index], error },
  );
  downloadJson(selected.total === 1 ? records[0] : records, "mitre-" + selected.id + ".json");
};
$("#history-clear").onclick = () => removeRuns();
$("#history-refresh").onclick = showHistory;
$("#history-back").onclick = () => {
  showHistory();
  search.focus({ preventScroll: true });
};
search.oninput = () => {
  revision++;
  clearTimeout(debounce);
  offset = 0;
  $("#history-clear").hidden = true;
  debounce = setTimeout(showHistory, 200);
};
function page(step) {
  offset = Math.max(0, offset + step * pageSize);
  showHistory();
  $(".output-bar").scrollIntoView({ block: "nearest" });
}
$("#history-prev").onclick = () => page(-1);
$("#history-next").onclick = () => page(1);
