import { useEffect, useRef } from "react";

// Fluid-silk "aurora" behind the page hero: huge, soft, slowly drifting
// diagonal folds of steel-blue and pale silver light. The generator is the
// Hash Cracker webpage's AuroraBackground, ported verbatim (same seed, shuffle
// and formulas), so the dashboard shows the same silk as the landing: seeded
// value-noise fBm (3 octaves) with two levels of domain warping, evaluated per
// pixel on a low-resolution Canvas 2D surface (capped at ~40k pixels) that CSS
// blurs and upscales, so no pixel blocks or banding are ever visible. It draws
// a single static frame under prefers-reduced-motion, pauses when the tab is
// hidden or the layer is scrolled off-screen, swaps palettes with the
// dark/light theme, and is capped at 30 fps. Dependency-free; its styles live
// in global.css (.aurora / .aurora-canvas).

const MIN_WIDTH = 120;
const MAX_WIDTH = 320;
const WIDTH_DIVISOR = 5.5;
const PIXEL_BUDGET = 40_000;
const FRAME_MS = 1000 / 30;
const PHASE_RATE = 0.000045; // noise-space units per ms
// The landing page's field and its first frame, so the dashboard opens on the
// same composition and then drifts away from it.
const START_PHASE = 0;
const LACUNARITY = 2.03;
const GAIN = 0.5;

// base, mid, light, high — the stops each pixel lerps through.
const DARK_PALETTE = [
  0x07, 0x0a, 0x11, 0x20, 0x37, 0x53, 0xa6, 0xbe, 0xd8, 0xeb, 0xf3, 0xfa,
];
const LIGHT_PALETTE = [
  0xf3, 0xf6, 0xfb, 0xc6, 0xd6, 0xe9, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];

// The landing page's permutation table: its seed, generator and shuffle, so
// the noise field is identical. LATTICE is the same table as 0..1 values.
const PERM = new Uint8Array(512);
const LATTICE = new Float64Array(512);
{
  let state = 0x9e3779b9 >>> 0;
  const random = () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const table = new Uint8Array(256);
  for (let i = 0; i < 256; i++) table[i] = i;
  for (let i = 255; i > 0; i--) {
    const j = (random() * (i + 1)) | 0;
    [table[i], table[j]] = [table[j], table[i]];
  }
  for (let i = 0; i < 512; i++) {
    PERM[i] = table[i & 255];
    LATTICE[i] = table[i & 255] / 255;
  }
}

function clamp01(x) {
  if (x < 0) return 0;
  if (x > 1) return 1;
  return x;
}

function smoothstep(edge0, edge1, x) {
  let t = (x - edge0) / (edge1 - edge0);
  if (t < 0) t = 0;
  else if (t > 1) t = 1;
  return t * t * (3 - 2 * t);
}

// Smoothstep-interpolated value noise in 0..1 on a 256-wide lattice. Every
// coordinate stays within ±30, so shifting by a multiple of the period keeps
// it positive and lets | 0 stand in for Math.floor.
function noise2(x, y) {
  const xi = (x + 4096) | 0;
  const yi = (y + 4096) | 0;
  const fx = x + 4096 - xi;
  const fy = y + 4096 - yi;
  const u = fx * fx * (3 - 2 * fx);
  const v = fy * fy * (3 - 2 * fy);
  const p0 = PERM[xi & 255];
  const p1 = PERM[(xi + 1) & 255];
  const y0 = yi & 255;
  const y1 = (y0 + 1) & 255;
  const a = LATTICE[p0 + y0];
  const b = LATTICE[p1 + y0];
  const top = a + (b - a) * u;
  const bottom =
    LATTICE[p0 + y1] + (LATTICE[p1 + y1] - LATTICE[p0 + y1]) * u;
  return top + (bottom - top) * v;
}

// Three-octave fBm in 0..1.
function fbm(x, y) {
  const n0 = noise2(x, y);
  const n1 = noise2(x * LACUNARITY, y * LACUNARITY);
  const n2 = noise2(x * LACUNARITY * LACUNARITY, y * LACUNARITY * LACUNARITY);
  return (n0 + n1 * GAIN + n2 * GAIN * GAIN) / (1 + GAIN + GAIN * GAIN);
}

export default function AuroraBackground() {
  const rootRef = useRef(null);
  const canvasRef = useRef(null);

  useEffect(() => {
    const root = rootRef.current;
    const canvas = canvasRef.current;
    if (!root || !canvas) return;

    const ctx = canvas.getContext("2d", { alpha: false });
    if (!ctx) return;

    // The inline <head> script has already applied the theme by now. Accept
    // both the attribute and a class on <html>, like the landing page.
    const lightTheme = () => {
      const root = document.documentElement;
      const attr = (
        root.getAttribute("data-theme") ||
        root.getAttribute("data-bs-theme") ||
        ""
      ).toLowerCase();
      if (attr.includes("light")) return true;
      if (attr.includes("dark")) return false;
      const classes = root.classList;
      return (
        classes.contains("light") ||
        classes.contains("theme-light") ||
        classes.contains("light-theme")
      );
    };
    const themePalette = () => (lightTheme() ? LIGHT_PALETTE : DARK_PALETTE);

    const motionQuery = window.matchMedia("(prefers-reduced-motion: reduce)");
    let reduced = motionQuery.matches;

    let width = 0, height = 0, image = null;
    let colSx, colSy, colDiag, colEdge;
    let rowSx, rowSy, rowDiag, rowFloor, rowEdge;
    let palette = themePalette();
    let phase = START_PHASE, lastTick = 0, raf = 0, resizeRaf = 0;
    let running = true, pageVisible = !document.hidden, onScreen = true;
    let painted = false;

    // One putImageData per call; nothing is allocated in here.
    const draw = () => {
      if (!image) return;
      const pixels = image.data;
      const w = width, h = height, t = phase, p = palette;
      const bR = p[0], bG = p[1], bB = p[2];
      const mR = p[3], mG = p[4], mB = p[5];
      const lR = p[6], lG = p[7], lB = p[8];
      const hR = p[9], hG = p[10], hB = p[11];
      let i = 0;

      for (let y = 0; y < h; y++) {
        const sxv = rowSx[y], syv = rowSy[y];
        const dv = rowDiag[y], fv = rowFloor[y], ev = rowEdge[y];
        for (let x = 0; x < w; x++) {
          // Anisotropic, diagonally sheared noise coordinates.
          const sx = colSx[x] + sxv;
          const sy = colSy[x] + syv;
          const n1 = fbm(sx + 1.3, sy + t);
          const n2 = fbm(sx + n1 * 1.8 + 4.7, sy + n1 * 1.2 + t * 0.85);
          const raw = fbm(sx * 0.88 + n2 * 2.1, sy * 0.88 - n2 * 1.7 + 9.1);

          // Contrast stretch, then three soft picks of it.
          const f = clamp01((raw - 0.46) * 2.85 + 0.5);
          const haze = smoothstep(0.22, 0.62, f);
          const light = smoothstep(0.5, 0.88, f);
          const high = smoothstep(0.7, 0.96, f);

          // Light falls off towards the bottom-right and dies at the bottom.
          const diag = clamp01(1.28 - (colDiag[x] + dv));
          const floor = clamp01(1.4 - fv);
          const hz = haze * (0.5 + 0.75 * diag);
          const lt = light * (0.18 + diag) * (0.25 + 0.85 * floor);
          const hi = high * diag * (0.2 + 0.9 * floor) * 0.9;

          let r = bR + (mR - bR) * hz;
          let g = bG + (mG - bG) * hz;
          let b = bB + (mB - bB) * hz;
          r += (lR - r) * lt;
          g += (lG - g) * lt;
          b += (lB - b) * lt;
          r += (hR - r) * hi;
          g += (hG - g) * hi;
          b += (hB - b) * hi;

          // Soft edge vignette: 0.90 at the rim, 1.0 inside.
          const k = 0.9 + 0.1 * (colEdge[x] * ev);
          pixels[i++] = r * k;
          pixels[i++] = g * k;
          pixels[i++] = b * k;
          pixels[i++] = 255;
        }
      }

      ctx.putImageData(image, 0, 0);
      if (!painted) {
        // Reveals the canvas over its CSS fallback gradient.
        painted = true;
        canvas.style.opacity = "1";
      }
    };

    const resize = () => {
      const layerW = root.clientWidth || window.innerWidth;
      const layerH = root.clientHeight || window.innerHeight;
      let w = Math.round(
        Math.min(MAX_WIDTH, Math.max(MIN_WIDTH, window.innerWidth / WIDTH_DIVISOR)),
      );
      let h = Math.round((w * layerH) / layerW);
      const scale = Math.min(1, Math.sqrt(PIXEL_BUDGET / (w * h)));
      if (scale < 1) {
        w = Math.max(1, Math.floor(w * scale));
        h = Math.max(1, Math.floor(h * scale));
      }
      width = w;
      height = h;
      canvas.width = w;
      canvas.height = h;
      image = ctx.createImageData(w, h);

      // Per-column (u) and per-row (v) terms of the per-pixel math.
      const invW = 1 / Math.max(1, w - 1);
      const invH = 1 / Math.max(1, h - 1);
      colSx = new Float64Array(w);
      colSy = new Float64Array(w);
      colDiag = new Float64Array(w);
      colEdge = new Float64Array(w);
      for (let x = 0; x < w; x++) {
        const u = x * invW;
        colSx[x] = u * 2.35;
        colSy[x] = u * 0.5;
        colDiag[x] = u * 0.55;
        colEdge[x] = smoothstep(0, 0.16, u) * smoothstep(0, 0.16, 1 - u);
      }
      rowSx = new Float64Array(h);
      rowSy = new Float64Array(h);
      rowDiag = new Float64Array(h);
      rowFloor = new Float64Array(h);
      rowEdge = new Float64Array(h);
      for (let y = 0; y < h; y++) {
        const v = y * invH;
        rowSx[y] = v * 0.4;
        rowSy[y] = v * 1.25;
        rowDiag[y] = v * 0.9;
        rowFloor[y] = v * 1.45;
        rowEdge[y] = smoothstep(0, 0.1, v);
      }

      draw();
    };

    const frame = (now) => {
      raf = 0;
      const elapsed = now - lastTick;
      if (elapsed < FRAME_MS - 0.5) {
        raf = requestAnimationFrame(frame);
        return;
      }
      // dt is clamped so resuming after a pause never jumps the field.
      phase += Math.min(elapsed, 100) * PHASE_RATE;
      lastTick = now;
      draw();
      raf = requestAnimationFrame(frame);
    };

    const active = () => running && !reduced && pageVisible && onScreen;
    const kick = () => {
      if (!raf && active()) {
        lastTick = performance.now();
        raf = requestAnimationFrame(frame);
      }
    };
    const halt = () => {
      if (raf) {
        cancelAnimationFrame(raf);
        raf = 0;
      }
    };

    const onVisibility = () => {
      pageVisible = !document.hidden;
      if (pageVisible) kick();
      else halt();
    };

    const onIntersect = (entries) => {
      onScreen = entries[0].isIntersecting;
      if (onScreen) kick();
      else halt();
    };

    const onMotionChange = (e) => {
      reduced = e.matches;
      if (reduced) halt();
      else kick();
    };

    const onResize = () => {
      if (resizeRaf) cancelAnimationFrame(resizeRaf);
      resizeRaf = requestAnimationFrame(() => {
        resizeRaf = 0;
        resize();
      });
    };

    // Redraws right away so the palette swaps on the same frame, including
    // the static frame under reduced motion.
    const onTheme = () => {
      const next = themePalette();
      if (next === palette) return;
      palette = next;
      draw();
    };

    const themeObserver = new MutationObserver(onTheme);
    themeObserver.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["data-theme", "data-bs-theme", "class"],
    });

    let intersectionObserver = null;
    if (typeof IntersectionObserver !== "undefined") {
      intersectionObserver = new IntersectionObserver(onIntersect);
      intersectionObserver.observe(root);
    }

    motionQuery.addEventListener("change", onMotionChange);
    window.addEventListener("resize", onResize, { passive: true });
    document.addEventListener("visibilitychange", onVisibility);

    resize();
    kick();

    return () => {
      running = false;
      halt();
      if (resizeRaf) cancelAnimationFrame(resizeRaf);
      themeObserver.disconnect();
      if (intersectionObserver) intersectionObserver.disconnect();
      motionQuery.removeEventListener("change", onMotionChange);
      window.removeEventListener("resize", onResize);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, []);

  return (
    <div ref={rootRef} className="aurora" aria-hidden="true">
      <canvas ref={canvasRef} className="aurora-canvas" />
    </div>
  );
}
