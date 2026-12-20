import { $, icon, menu, closeMenu } from "./ui.mjs";
import { initSettings, settings, updateHeader } from "./settings.mjs";
import { setMotion } from "./wave.mjs";
import { parseAlerts, readJSON } from "./parse.mjs";
import { ready, begin, eventReceived, finish, resetOutput } from "./output.mjs";
import { savedInputs } from "./history.mjs";

const input = $("#input");
const composer = $(".composer");
let format = "auto";
let controller;
const formats = {
  auto: "Auto-detect",
  json: "JSON",
  jsonl: "JSON Lines",
  text: "Plain text",
  lines: "Text per line",
};
const examples = [
  {
    label: "PowerShell discovery",
    glyph: "terminal",
    value: {
      event_id: "demo-101",
      host: { name: "workstation-17" },
      event: { message: "An unauthorized PowerShell script enumerated running processes on this host." },
    },
  },
  {
    label: "Scheduled task",
    glyph: "clock-3",
    value: {
      id: "demo-102",
      alert: "Unauthorized task created in Windows Task Scheduler to run every day.",
    },
  },
  {
    label: "Multi-action alert",
    glyph: "activity",
    value: {
      id: "multi-activity",
      message:
        "An unauthorized PowerShell script enumerated running processes, listed all local user accounts and local groups, queried the computer's OS version and network adapter configuration, and created a scheduled task in Windows Task Scheduler.",
    },
  },
  {
    label: "Batch of three alerts",
    glyph: "layers-3",
    value: [
      { id: 1, rule: "One failed login", count: 1 },
      {
        id: 2,
        win: {
          event: {
            code: 4720,
            summary: "An unexpected new local user account was created on a workstation.",
          },
        },
      },
      {
        id: 3,
        event: {
          type: "discovery",
          message: "An unauthorized process enumerated all existing local user accounts.",
        },
      },
    ],
  },
];
function inputError(text) {
  $("#input-error").textContent = text;
  $("#input-error").hidden = !text;
  input.setAttribute("aria-invalid", String(!!text));
}
function inputChanged() {
  inputError("");
  const count = input.value.split("\n").length;
  const gutter = $("#gutter");
  gutter.textContent = Array.from({ length: count }, (_, i) => i + 1).join("\n");
  gutter.scrollTop = input.scrollTop;
  $("#clear").hidden = !input.value;
  $("#alert-count").textContent = "";
  if (input.value.trim()) {
    try {
      const n = parseAlerts(input.value, format).length;
      $("#alert-count").textContent = n + (n === 1 ? " alert" : " alerts");
    } catch {
      /* Wait for submission before showing errors for incomplete input. */
    }
  }
}
function setFormat(value) {
  format = value;
  $("#format-label").textContent = formats[format];
  inputChanged();
}
function setText(value) {
  input.value = value;
  input.scrollTop = input.scrollLeft = 0;
  setFormat("auto");
  input.focus({ preventScroll: true });
}
$("#history-reuse").onclick = () => {
  if (controller) return;
  const text = JSON.stringify(savedInputs(), null, 2);
  if (
    input.value.trim() &&
    input.value !== text &&
    !confirm("Replace the current editor contents with these saved alerts?")
  )
    return;
  setText(text);
  composer.scrollIntoView({ block: "center" });
};
input.oninput = inputChanged;
input.onscroll = () => {
  $("#gutter").scrollTop = input.scrollTop;
};
$("#clear").onclick = () => {
  setText("");
  resetOutput();
  updateHeader();
};
$("#example").onclick = () =>
  menu($("#example"), "Example alerts", examples, (value) => setText(JSON.stringify(value, null, 2)));
$("#format").onclick = () => {
  const options = Object.entries(formats).map(([value, label]) => ({
    value,
    label,
    checked: format === value,
    glyph: ["text", "lines"].includes(value) ? "file-text" : "braces",
  }));
  menu($("#format"), "Input format", options, setFormat);
};
$("#upload").onclick = () => $("#file").click();
async function loadFile(file) {
  if (!file || controller) return;
  try {
    const content = await file.text();
    if (content.includes("\0")) return inputError("Choose a text, JSON or JSONL file.");
    if (!controller) setText(content);
  } catch {
    inputError("Could not read the selected file.");
  }
}
$("#file").onchange = (e) => {
  loadFile(e.target.files[0]);
  e.target.value = "";
};
composer.ondragover = (e) => {
  if (!e.dataTransfer.types.includes("Files")) return;
  e.preventDefault();
  if (!controller) composer.classList.add("drag");
};
composer.ondragleave = (e) => {
  if (!composer.contains(e.relatedTarget)) composer.classList.remove("drag");
};
composer.ondrop = (e) => {
  if (!e.dataTransfer.files.length) return;
  e.preventDefault();
  composer.classList.remove("drag");
  loadFile(e.dataTransfer.files[0]);
};
function expand(open) {
  composer.classList.toggle("expanded", open);
  const button = $("#expand");
  button.title = open ? "Restore editor" : "Expand editor";
  button.setAttribute("aria-label", button.title);
  button.replaceChildren(icon(open ? "minimize-2" : "maximize-2"));
  input.focus({ preventScroll: true });
}
$("#expand").onclick = () => expand(!composer.classList.contains("expanded"));

function running(active) {
  input.readOnly = active;
  for (const id of ["clear", "example", "expand", "model", "format", "settings", "upload", "history-reuse"]) {
    $("#" + id).disabled = active;
  }
  $("#run").classList.toggle("running", active);
  $("#run").title = active ? "Stop after the current model request" : "Run analysis (Ctrl or ⌘ + Enter)";
  $("#run span").textContent = active ? "Stop analysis" : "Run analysis";
  $("#run svg").replaceWith(icon(active ? "square" : "play"));
  setMotion(active);
}

async function analyze() {
  closeMenu();
  if (controller) return controller.abort();
  if ($("#run").disabled) return;
  let alerts;
  try {
    alerts = parseAlerts(input.value, format);
  } catch (e) {
    inputError(e.message);
    input.focus();
    return;
  }
  if (composer.classList.contains("expanded")) expand(false);
  inputError("");
  controller = new AbortController();
  running(true);
  begin(alerts.length);
  if ($(".output").getBoundingClientRect().bottom > innerHeight) {
    $(".output").scrollIntoView({ block: "nearest" });
  }
  let interruption;
  try {
    const response = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ alerts, settings }),
      signal: controller.signal,
    });
    if (!response.ok) {
      const problem = await response.json().catch(() => ({}));
      interruption = problem.error || "Could not start the analysis.";
      return;
    }
    // A single network chunk may contain part of a line or multiple complete events.
    const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
    let buffer = "";
    while (true) {
      const { value, done } = await reader.read();
      if (done) throw Error("Stream ended unexpectedly");
      const lines = (buffer + value).split("\n");
      buffer = lines.pop();
      for (const line of lines) {
        if (!line.trim()) continue;
        const event = readJSON(line);
        if (event.type === "done") return;
        eventReceived(event, alerts);
      }
    }
  } catch {
    interruption = controller.signal.aborted
      ? "Stopped · A pending model call may still finish"
      : "Connection interrupted. Check the local server.";
    controller.abort();
  } finally {
    finish(interruption);
    running(false);
    controller = null;
  }
}
$("#run").onclick = analyze;
$("#run").title = "Run analysis (Ctrl or ⌘ + Enter)";
document.addEventListener("keydown", (e) => {
  if ($("#preferences").open) return;
  if (e.key === "Escape" && composer.classList.contains("expanded")) expand(false);
  if (e.key === "Enter" && (e.ctrlKey || e.metaKey) && !controller && !e.repeat) {
    e.preventDefault();
    analyze();
  }
});
const compact = matchMedia("(max-width: 570px)");
const placeholder = input.placeholder;
function updateHint() {
  input.placeholder = compact.matches ? "Paste alerts here…" : placeholder;
  $("#history-search").placeholder = compact.matches
    ? "Search history"
    : "Search alerts, techniques or models";
}
compact.onchange = updateHint;
updateHint();
inputChanged();
$("#run").disabled = true;
await initSettings(ready);
$("#run").disabled = false;
