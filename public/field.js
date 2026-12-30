// The 32 x 32 dot field: each dot is one byte, drawn larger the higher its value.
const N = 32;
const CELL = 32;
const MS_PER_COLUMN = 14;
const canvas = document.getElementById('field');
const ctx = canvas.getContext('2d');
const still = matchMedia('(prefers-reduced-motion: reduce)');
const sizes = new Float32Array(N * N);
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
  if (!running) {
    last = performance.now();
    requestAnimationFrame(frame);
  }
  running = true;
}

function frame(now) {
  running = now - waves.at(-1).start < N * MS_PER_COLUMN + 600;
  // The last frame lands exactly on the picture, however slow the screen is.
  const step = still.matches || !running ? 1 : 1 - Math.exp(-Math.max(0, now - last) / 80);
  last = now;
  ctx.clearRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = getComputedStyle(canvas).color;
  for (let x = 0; x < N; x++) {
    const wave = waves.findLast(({ start }) => still.matches || now - start >= x * MS_PER_COLUMN);
    for (let y = 0; y < N; y++) {
      const i = y * N + x;
      if (wave) sizes[i] += (wave.target[i] - sizes[i]) * step;
      ctx.globalAlpha = 0.22 + sizes[i] * 0.78;
      ctx.beginPath();
      ctx.arc((x + 0.5) * CELL, (y + 0.5) * CELL, 2.5 + sizes[i] * 10.5, 0, 7);
      ctx.fill();
    }
  }
  // Keep the newest picture that has crossed the whole field, and everything after it.
  const done = waves.findLastIndex(({ start }) => now - start >= N * MS_PER_COLUMN);
  if (done > 0) waves = waves.slice(done);
  if (running) requestAnimationFrame(frame);
}
