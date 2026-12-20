import { el, icon } from "./ui.mjs";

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
  if (t.confidence < 0.5) confidence.append(el("small", "Low confidence"));
  row.append(name, reason, confidence);
  return row;
}
export function resultCard(index, data, error, original) {
  const article = el("article", "", "result");
  const header = el("div", "", "result-heading");
  const id = original?.event_id ?? original?.id ?? original?.alert_id;
  const showId = ["number", "string"].includes(typeof id) && String(id) !== String(index + 1);
  const label = "Alert " + (index + 1) + (showId ? " · " + String(id).slice(0, 52) : "");
  const info = data?.mitre_attack;
  const count = info?.techniques.length;
  const badge = error
    ? "Failed"
    : !info
      ? "Not processed"
      : count + (count === 1 ? " technique" : " techniques");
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
  return article;
}

export function downloadJson(data, filename) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
  const a = el("a");
  a.download = filename;
  a.href = url;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
