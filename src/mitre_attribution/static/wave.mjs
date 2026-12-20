// A screen of blue dots folded into two ridges. Only animate during an analysis.
const canvas = document.querySelector("#wave");
const ctx = canvas.getContext("2d");
const reduced = matchMedia("(prefers-reduced-motion: reduce)");
let moving = false;
let frame = 0;
let last = 0;

function draw(time = 0) {
  const { width, height } = canvas.getBoundingClientRect();
  const scale = Math.min(2, window.devicePixelRatio || 1);
  canvas.width = Math.round(width * scale);
  canvas.height = Math.round(height * scale);
  ctx.scale(scale, scale);
  const pitch = Math.min(width / 75, 4.7);
  if (!pitch) return;
  const phase = time / 2300;
  const ridge = (x, center, spread) => Math.exp(-(((x - center) / spread) ** 2));
  for (let i = 0; i < 39; i++) {
    const z = i / 38;
    const dz = z - 0.5;
    const offset = Math.sin(phase + z * 3.5) * 0.026;
    for (let j = -12; j * pitch <= width + 12 * pitch; j++) {
      const x = (j * pitch) / width + dz * 0.12;
      if (x < 0 || x > 1) continue;
      const y =
        0.6 +
        dz * 0.36 -
        0.23 * ridge(x, 0.36 + 0.18 * dz + offset, 0.105) +
        0.13 * ridge(x, 0.5 + 0.16 * dz + offset, 0.11) -
        0.28 * ridge(x, 0.69 - 0.15 * dz + offset, 0.115) +
        0.067 * Math.sin(15 * x + z * 3 + phase * 0.65);
      const fade = Math.min(1, x * 3.2, (1 - x) * 4.5);
      const light = Math.pow(Math.sin((0.08 + 0.86 * z) * Math.PI), 1.5);
      const crest = Math.max(0, 0.7 - y);
      ctx.fillStyle = "rgba(61,137,255," + Math.max(0, fade * (0.19 + light * 0.6 + crest * 0.5)) + ")";
      ctx.beginPath();
      ctx.arc(x * width, y * height, pitch * (0.127 + 0.095 * light + 0.09 * crest), 0, Math.PI * 2);
      ctx.fill();
    }
  }
}
function animate(time) {
  if (time - last > 65) {
    draw(time);
    last = time;
  }
  frame = requestAnimationFrame(animate);
}
export function setMotion(active) {
  moving = active;
  cancelAnimationFrame(frame);
  if (active && !reduced.matches) frame = requestAnimationFrame(animate);
  else draw();
}
new ResizeObserver(() => draw()).observe(canvas);
reduced.onchange = () => setMotion(moving);
