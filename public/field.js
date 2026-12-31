// The 32 x 32 dot field: each dot is one byte, drawn larger the higher its value.
const N = 32;
const CELL = 32;
const MS_PER_COLUMN = 20;
const canvas = document.getElementById('field');
const ctx = canvas.getContext('2d');
const still = matchMedia('(prefers-reduced-motion: reduce)');
const sizes = new Float32Array(N * N);
const mouse = { x: 0, y: 0, near: false, strength: 0 }; // position in dots
let waves = []; // each new picture sweeps in from the left, where the person is typing
let running = false;
let last = 0;

const inKeyhole = (x, y) => Math.hypot(x - 15.5, y - 12.5) < 4.6 || (y > 12 && y < 23 && Math.abs(x - 15.5) < 1 + (y - 12) * 0.28);

export function drawField(bytes, state) {
  const target = Float32Array.from({ length: N * N }, (_, i) => {
    if (state === 'gone' || (state === 'locked' && inKeyhole(i % N, Math.floor(i / N)))) return 0;
    return state === 'locked' ? 0.5 + (bytes[i] / 255) * 0.5 : bytes[i] / 255;
  });
  waves.push({ target, start: performance.now() });
  if (!running) requestAnimationFrame(frame);
  running = true;
}

addEventListener('pointermove', (event) => {
  const box = canvas.getBoundingClientRect();
  const x = ((event.clientX - box.left) / box.width) * N - 0.5;
  const y = ((event.clientY - box.top) / box.height) * N - 0.5;
  mouse.near = x > -4 && x < N + 4 && y > -4 && y < N + 4;
  if (mouse.near) Object.assign(mouse, { x, y });
});
document.documentElement.addEventListener('pointerleave', () => { mouse.near = false; });

function frame(now) {
  const step = still.matches ? 1 : 1 - Math.exp(-Math.max(0, now - last) / 130);
  last = now;
  mouse.strength += ((mouse.near ? 1 : 0) - mouse.strength) * step * 0.6;

  ctx.clearRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = getComputedStyle(canvas).color;
  for (let x = 0; x < N; x++) {
    const wave = waves.findLast(({ start }) => still.matches || now - start >= x * MS_PER_COLUMN);
    for (let y = 0; y < N; y++) {
      const i = y * N + x;
      if (wave) sizes[i] += (wave.target[i] - sizes[i]) * step;
      let size = sizes[i];
      if (!still.matches) {
        // A slow swell crosses the field, and dots rise under the mouse. Both only scale the real picture.
        size *= 1 + 0.22 * Math.sin(now / 900 - x * 0.32 - y * 0.2);
        size += mouse.strength * Math.exp(-((x - mouse.x) ** 2 + (y - mouse.y) ** 2) / 14) * (0.35 + sizes[i] * 0.5);
      }
      size = Math.min(size, 1.2);
      ctx.globalAlpha = Math.min(1, 0.22 + size * 0.78);
      ctx.beginPath();
      ctx.arc((x + 0.5) * CELL, (y + 0.5) * CELL, 2.5 + size * 10.5, 0, 7);
      ctx.fill();
    }
  }
  // Keep the newest picture that has crossed the whole field, and everything after it.
  const done = waves.findLastIndex(({ start }) => still.matches || now - start >= N * MS_PER_COLUMN);
  if (done > 0) waves = waves.slice(done);
  // Browsers pause this by themselves while the page is hidden.
  running = !still.matches;
  if (running) requestAnimationFrame(frame);
}
