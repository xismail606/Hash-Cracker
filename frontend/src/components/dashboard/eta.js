// ETA estimation for the live progress card.
//
// The backend flushes attempt/elapsed counters in coarse batches, so a single
// poll-to-poll delta swings between zero (a poll that lands between flushes)
// and a burst. Measuring the rate across a multi-second window of server
// samples keeps the estimate steady instead of blinking between "no estimate"
// and a wildly different number on every 500 ms poll.

export const ETA_WINDOW_MS = 5000;

// A shorter span is too noisy to turn into a trustworthy rate.
const MIN_RATE_WINDOW_MS = 1500;

// Append the latest server sample and trim the window to the last few seconds.
// A backend that flushes less often than the window would leave a single
// sample behind; keep the newest pre-window sample as the baseline so the rate
// stays measurable across the wider gap.
function appendSample(samples, attempts, elapsedMs) {
  const last = samples[samples.length - 1];
  const usable = last && elapsedMs >= last.elapsedMs ? samples : [];
  const next = [...usable, { attempts, elapsedMs }].filter(
    (sample) => sample.elapsedMs >= elapsedMs - ETA_WINDOW_MS,
  );
  if (next.length < 2 && usable.length > 0) {
    const older = usable[usable.length - 1];
    if (!next.includes(older)) next.unshift(older);
  }
  return next;
}

// Candidates per second across the window, or null when too little has moved
// since the previous poll to trust a fresh rate.
function windowRate(windowSamples, previousAttempts) {
  const baseline = windowSamples[0];
  const latest = windowSamples[windowSamples.length - 1];
  const spanMs = latest.elapsedMs - baseline.elapsedMs;
  const advanced = latest.attempts - baseline.attempts;
  const advancedSincePrevious =
    previousAttempts === undefined || latest.attempts > previousAttempts;
  if (!advancedSincePrevious || spanMs < MIN_RATE_WINDOW_MS || advanced <= 0) {
    return null;
  }
  return advanced / (spanMs / 1000);
}

// Append the latest server sample and return the trimmed window plus the new
// ETA. The previous estimate is kept when the window has too little movement
// to trust a fresh rate, which is what stops the label flickering.
export function updateEta(samples, payload, previousEta) {
  const { attempts, budget } = payload;
  const elapsedMs = payload.elapsed_ms;
  if (!Number.isFinite(attempts) || !Number.isFinite(elapsedMs)) {
    return { samples: [], etaSeconds: previousEta };
  }

  const windowSamples = appendSample(samples, attempts, elapsedMs);
  if (!Number.isFinite(budget) || budget <= 0) {
    return { samples: windowSamples, etaSeconds: previousEta };
  }
  const remaining = budget - attempts;
  if (remaining <= 0) return { samples: windowSamples, etaSeconds: 0 };

  const previousAttempts =
    samples.length === 0 ? undefined : samples[samples.length - 1].attempts;
  const rate = windowRate(windowSamples, previousAttempts);
  const etaSeconds = rate === null ? previousEta : Math.round(remaining / rate);
  return { samples: windowSamples, etaSeconds };
}
