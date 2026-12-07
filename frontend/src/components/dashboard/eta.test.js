import { describe, expect, test } from "vitest";

import { ETA_WINDOW_MS, updateEta } from "./eta.js";

function feed(samples, payloads, previousEta = null) {
  let state = { samples, etaSeconds: previousEta };
  for (const payload of payloads) {
    state = updateEta(state.samples, payload, state.etaSeconds);
  }
  return state;
}

describe("updateEta", () => {
  test("holds the previous estimate when a poll reports no new attempts", () => {
    // Regression: coarse backend flushes make alternate polls report the same
    // counters. That used to null the ETA, so the label blinked off and on.
    const state = feed([], [
      { attempts: 0, elapsed_ms: 0, budget: 1000 },
      { attempts: 100, elapsed_ms: 1000, budget: 1000 },
      { attempts: 200, elapsed_ms: 2000, budget: 1000 },
    ]);
    // 100 attempts/s, 800 candidates left.
    expect(state.etaSeconds).toBe(8);

    const held = updateEta(state.samples, { attempts: 200, elapsed_ms: 2500, budget: 1000 }, state.etaSeconds);
    expect(held.etaSeconds).toBe(8);
  });

  test("measures the rate across the window instead of a single poll", () => {
    const state = feed([], [
      { attempts: 100, elapsed_ms: 1000, budget: 1100 },
      { attempts: 200, elapsed_ms: 2000, budget: 1100 },
      { attempts: 300, elapsed_ms: 3000, budget: 1100 },
    ]);
    // 100 attempts/s, 800 candidates left.
    expect(state.etaSeconds).toBe(8);
  });

  test("reports no estimate until the window is wide enough", () => {
    const first = updateEta([], { attempts: 10, elapsed_ms: 0, budget: 1000 }, null);
    expect(first.etaSeconds).toBeNull();
    const second = updateEta(first.samples, { attempts: 20, elapsed_ms: 500, budget: 1000 }, null);
    expect(second.etaSeconds).toBeNull();
  });

  test("still estimates across gaps wider than the window", () => {
    // A slow backend may flush less often than the 5 s window; the rate must
    // still come from the last two samples instead of stalling for ever.
    const state = feed([], [
      { attempts: 0, elapsed_ms: 0, budget: 1000 },
      { attempts: 100, elapsed_ms: 10_000, budget: 1000 },
    ]);
    // 100 attempts over 10 s = 10/s, 900 candidates left.
    expect(state.etaSeconds).toBe(90);
  });

  test("returns zero when the candidate budget is reached", () => {
    const state = updateEta(
      [{ attempts: 990, elapsedMs: 0 }],
      { attempts: 1000, elapsed_ms: 2000, budget: 1000 },
      12,
    );
    expect(state.etaSeconds).toBe(0);
  });

  test("drops samples older than the window", () => {
    const state = feed([], [
      { attempts: 0, elapsed_ms: 0, budget: 10_000 },
      { attempts: 100, elapsed_ms: 1000, budget: 10_000 },
      { attempts: 200, elapsed_ms: 2000, budget: 10_000 },
      { attempts: 300, elapsed_ms: 3000, budget: 10_000 },
      { attempts: 6000, elapsed_ms: ETA_WINDOW_MS + 3000, budget: 10_000 },
    ]);
    expect(state.samples.every((s) => s.elapsedMs >= 3000)).toBe(true);
    expect(state.samples.length).toBeLessThanOrEqual(5);
  });

  test("restarts the window when elapsed time goes backwards", () => {
    const state = feed([], [
      { attempts: 100, elapsed_ms: 4000, budget: 1000 },
      { attempts: 200, elapsed_ms: 5000, budget: 1000 },
    ]);
    // A resumed job reports elapsed_ms from its own timeline again.
    const resumed = updateEta(state.samples, { attempts: 50, elapsed_ms: 100, budget: 1000 }, state.etaSeconds);
    expect(resumed.samples).toEqual([{ attempts: 50, elapsedMs: 100 }]);
    expect(resumed.etaSeconds).toBe(state.etaSeconds);
  });

  test("holds the previous estimate when the payload is not numeric", () => {
    const state = updateEta(
      [{ attempts: 10, elapsedMs: 1000 }],
      { attempts: "100", elapsed_ms: 2000, budget: 1000 },
      42,
    );
    expect(state).toEqual({ samples: [], etaSeconds: 42 });
  });

  test("holds the previous estimate when the budget is unusable", () => {
    const state = updateEta([], { attempts: 10, elapsed_ms: 1000, budget: 0 }, 42);
    expect(state.etaSeconds).toBe(42);
    expect(state.samples).toHaveLength(1);
  });
});
