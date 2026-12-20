export const $ = (selector) => document.querySelector(selector);
export function el(tag, text = "", className = "") {
  const node = document.createElement(tag);
  if (text) node.textContent = text;
  if (className) node.className = className;
  return node;
}
export function icon(name) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.dataset.icon = name;
  svg.setAttribute("aria-hidden", "true");
  const use = document.createElementNS(ns, "use");
  use.setAttribute("href", "/static/icons.svg#" + name);
  svg.append(use);
  return svg;
}
document.querySelectorAll("i[data-icon]").forEach((i) => i.replaceWith(icon(i.dataset.icon)));

export async function api(path, body) {
  const response = await fetch(
    "/api/" + path,
    body === undefined
      ? {}
      : {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        },
  );
  if (!response.ok) {
    const message = await response.json().catch(() => ({}));
    throw new Error(message.error || "Request failed (HTTP " + response.status + ").");
  }
  return response;
}

let toastTimeout;
export function toast(message) {
  clearTimeout(toastTimeout);
  $("#toast").textContent = message;
  $("#toast").hidden = false;
  toastTimeout = setTimeout(() => {
    $("#toast").hidden = true;
  }, 3000);
}

const popup = $("#popup");
let source;
export function closeMenu() {
  source?.setAttribute("aria-expanded", "false");
  popup.hidden = true;
  source = null;
}
export function menu(button, title, options, choose) {
  if (source === button) return closeMenu();
  closeMenu();
  source = button;
  source.setAttribute("aria-expanded", "true");
  popup.replaceChildren(el("small", title));
  for (const { value, label, glyph, checked, separate } of options) {
    const item = el("button");
    item.title = label;
    item.append(icon(glyph), el("span", label));
    if (checked) {
      item.append(icon("check"));
      item.classList.add("chosen");
    }
    if (separate) item.classList.add("separate");
    item.onclick = () => {
      closeMenu();
      button.focus({ preventScroll: true });
      choose(value);
    };
    popup.append(item);
  }
  popup.hidden = false;
  const rect = button.getBoundingClientRect();
  const edge = 12,
    gap = 6;
  const above = rect.top - gap - edge;
  const below = innerHeight - rect.bottom - gap - edge;
  popup.style.setProperty("--room", Math.max(above, below) + "px");
  const { width, height } = popup.getBoundingClientRect();
  const left = Math.min(rect.left, document.documentElement.clientWidth - edge - width);
  popup.style.left = Math.max(edge, left) + "px";
  popup.style.top = (height <= below ? rect.bottom + gap : rect.top - gap - height) + "px";
  popup.scrollTop = 0;
  popup.querySelector("button").focus({ preventScroll: true });
}
document.addEventListener("pointerdown", (e) => {
  if (!popup.contains(e.target) && !source?.contains(e.target)) closeMenu();
});
document.addEventListener("focusin", (e) => {
  if (source && !popup.contains(e.target) && !source.contains(e.target)) closeMenu();
});
popup.onkeydown = (e) => {
  if (e.key === "Escape") {
    e.stopPropagation();
    source?.focus();
    closeMenu();
  }
  if (!["ArrowDown", "ArrowUp"].includes(e.key)) return;
  e.preventDefault();
  const items = [...popup.querySelectorAll("button")];
  const step = e.key === "ArrowDown" ? 1 : -1;
  items[(items.indexOf(document.activeElement) + step + items.length) % items.length].focus();
};
window.addEventListener("resize", closeMenu);
window.addEventListener("scroll", closeMenu);
