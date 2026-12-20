import { $, api, menu, toast } from "./ui.mjs";

const form = $("#settings-form");
const field = form.elements;
const dialog = $("#preferences");
const defaults = {
  base_url: "http://127.0.0.1:11434/v1",
  model: "qwen3.5:9b",
  include_description: true,
  stream_model: true,
  technique_target: 5,
  save_history: true,
  reasoning_effort: "",
  api_key: "",
  catalog_mode: "auto",
  catalog_path: "",
};
let serverKey = false;
let models = [];
let draftModels = [];
let enabled = false;
let configLoaded = false;
let edited = false;
let notify;
export let settings = { ...defaults };

function historyPreference() {
  try {
    return localStorage.getItem("mitre.saveHistory") !== "false";
  } catch {
    return defaults.save_history;
  }
}

const local = (url) => {
  try {
    return ["localhost", "127.0.0.1", "[::1]"].includes(new URL(url).hostname);
  } catch {
    return false;
  }
};
export function updateHeader() {
  const url = settings.base_url;
  const name = local(url) && new URL(url).port === "11434" ? "Ollama" : "API";
  $("#connection").className = enabled ? "online" : "offline";
  $("#connection-label").textContent = name + (enabled ? " connected" : " unavailable");
  $("#connection").title = url;
  $("#model-label").textContent = settings.model;
  $("#model").title = settings.model;
  const destination = local(url) ? "Local endpoint" : "Alerts will be sent to " + new URL(url).host;
  $("#privacy").textContent =
    destination + (settings.save_history ? " · History saved locally" : " · History off");
  notify(settings, enabled, name);
}
function sourceChanged() {
  const file = field.catalog_mode.value === "file";
  $("#file-path").hidden = !file;
  field.catalog_path.required = file;
  $("#refresh-catalog").disabled = file;
}
function fill(values) {
  field.base_url.setCustomValidity("");
  for (const [name, value] of Object.entries(values)) {
    const input = field.namedItem(name);
    if (input.type === "checkbox") input.checked = value;
    else input.value = value;
  }
  field.api_key.placeholder =
    serverKey && values.base_url === defaults.base_url ? "Using server key" : "Optional for local Ollama";
  $("#remote-note").hidden = local(values.base_url);
  $("#model-status").hidden = $("#catalog-status").hidden = true;
  draftModels = values.base_url === settings.base_url ? models : [];
  showModels(draftModels);
  sourceChanged();
}
function showModels(list) {
  $("#model-names").replaceChildren(...list.map((name) => new Option(name, name)));
}
function openSettings() {
  fill(settings);
  dialog.showModal();
}
function status(id, text) {
  $(id).hidden = false;
  $(id).textContent = text;
}
function modelList({ base_url, api_key }) {
  return api("models", { base_url, api_key })
    .then((r) => r.json())
    .then((data) => data.models);
}
export async function initSettings(onChange) {
  notify = onChange;
  settings.save_history = historyPreference();
  try {
    const info = await (await api("config")).json();
    defaults.model = info.model;
    defaults.base_url = info.base_url;
    serverKey = info.has_api_key;
    if (!edited) {
      models = info.models;
      enabled = info.connected;
      settings = { ...defaults, save_history: settings.save_history };
    }
  } catch {
    toast("Could not read the server configuration. Check settings.");
  }
  configLoaded = true;
  updateHeader();
}

$("#settings").onclick = openSettings;
$("#close").onclick = () => dialog.close();
$("#reset").onclick = () => fill(defaults);
field.catalog_mode.onchange = sourceChanged;
field.base_url.oninput = () => {
  field.base_url.setCustomValidity("");
  // Require a fresh key whenever the destination changes.
  field.api_key.value = "";
  field.api_key.placeholder =
    serverKey && field.base_url.value === defaults.base_url ? "Using server key" : "API key";
  $("#remote-note").hidden = local(field.base_url.value);
  draftModels = [];
  showModels([]);
  $("#model-status").hidden = true;
};
field.base_url.onchange = () => {
  try {
    const url = new URL(field.base_url.value);
    if (!["http:", "https:"].includes(url.protocol) || url.username || url.password || url.search || url.hash)
      throw Error();
    field.base_url.setCustomValidity("");
  } catch {
    field.base_url.setCustomValidity("Enter an HTTP(S) API base URL without credentials.");
  }
};
$("#discover").onclick = async () => {
  if (!field.base_url.reportValidity()) return;
  const url = field.base_url.value;
  $("#discover").disabled = true;
  $("#discover svg").classList.add("spin");
  status("#model-status", "Requesting available models…");
  try {
    const names = await modelList({ base_url: url, api_key: field.api_key.value });
    if (url !== field.base_url.value) return;
    draftModels = names;
    showModels(names);
    status("#model-status", names.length + " models available. Choose one or enter a model ID.");
  } catch (err) {
    status("#model-status", err.message);
  } finally {
    $("#discover").disabled = false;
    $("#discover svg").classList.remove("spin");
  }
};
$("#refresh-catalog").onclick = async () => {
  $("#refresh-catalog").disabled = true;
  status("#catalog-status", "Downloading and validating the latest catalog…");
  try {
    const data = await (await api("catalog", {})).json();
    status("#catalog-status", "Updated catalog with " + data.count + " active techniques.");
  } catch (err) {
    status("#catalog-status", err.message);
  } finally {
    sourceChanged();
  }
};
form.onsubmit = async (e) => {
  e.preventDefault();
  const next = Object.fromEntries([...new FormData(form)].map(([k, v]) => [k, v.trim()]));
  next.include_description = field.include_description.checked;
  next.stream_model = field.stream_model.checked;
  next.technique_target = Number(field.technique_target.value);
  next.save_history = field.save_history.checked;
  next.base_url = next.base_url.replace(/\/+$/, "");
  if (!next.model || (next.catalog_mode === "file" && !next.catalog_path)) {
    return status("#model-status", "Enter a model and any required catalog path.");
  }
  edited = true;
  settings = next;
  models = draftModels;
  dialog.close();
  try {
    localStorage.setItem("mitre.saveHistory", String(next.save_history));
    toast("Settings saved");
  } catch {
    toast("Browser storage unavailable. Settings apply to this page only.");
  }
  enabled = false;
  updateHeader();
  try {
    const names = await modelList(next);
    if (next !== settings) return;
    models = names;
    enabled = true;
  } catch {
    /* Custom endpoints can support chat even without model discovery. */
  }
  if (next === settings) updateHeader();
};
$("#model").onclick = () => {
  const options = [...new Set([settings.model, ...models])].map((value) => ({
    value,
    label: value,
    glyph: "box",
    checked: settings.model === value,
  }));
  options.push({ value: null, label: "Model settings", glyph: "settings-2", separate: true });
  menu($("#model"), "Model", options, (value) => {
    if (value === null) return openSettings();
    edited = true;
    settings.model = value;
    if (configLoaded) updateHeader();
  });
};
