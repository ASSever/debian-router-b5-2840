export type Sample = { sampledAt: number; wallTime: number };

// Suspend or a wall-clock change invalidates a sample, never extends it.
export function stale(sample: Sample, now: number) {
  const age = now - sample.sampledAt;
  return age >= 6000 || Math.abs(Date.now() - sample.wallTime - age) > 1500;
}

export function remainingTime(
  sample: Sample,
  deadline: string,
  server: string,
  now: number,
) {
  const duration = Date.parse(deadline) - Date.parse(server);
  return Math.max(0, duration - Math.max(0, now - sample.sampledAt));
}
