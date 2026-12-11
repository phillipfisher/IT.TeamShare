export const HOURS = 24;

/** Read-only view used by the scheduler. Values are P(online) per UTC hour of day. */
export interface UptimePredictor {
  profile(agent: string): readonly number[];
}

/**
 * Predicts availability from historical connectivity only: an exponentially weighted moving
 * average of online observations per UTC hour of day, so Agents with complementary schedules
 * (e.g. day vs night) can be recognised. Unknown agents get a neutral prior.
 */
export class UptimeEstimator implements UptimePredictor {
  private profiles = new Map<string, number[]>();

  constructor(
    private readonly alpha = 0.2,
    private readonly prior = 0.5,
  ) {
    if (!(alpha > 0 && alpha <= 1) || !(prior >= 0 && prior <= 1))
      throw new Error("bad uptime parameters");
  }

  observe(agent: string, at: number, online: boolean): void {
    let p = this.profiles.get(agent);
    if (!p) this.profiles.set(agent, (p = new Array<number>(HOURS).fill(this.prior)));
    const h = Math.floor(at / 3600) % HOURS;
    p[h] = (1 - this.alpha) * (p[h] as number) + this.alpha * (online ? 1 : 0);
  }

  profile(agent: string): readonly number[] {
    return this.profiles.get(agent) ?? new Array<number>(HOURS).fill(this.prior);
  }

  mean(agent: string): number {
    return this.profile(agent).reduce((a, b) => a + b, 0) / HOURS;
  }
}

/** Expected fraction of the day at least one of `profiles` is online. */
export function availability(profiles: readonly (readonly number[])[]): number {
  let sum = 0;
  for (let h = 0; h < HOURS; h++) {
    let allOff = 1;
    for (const p of profiles) allOff *= 1 - (p[h] ?? 0);
    sum += 1 - allOff;
  }
  return sum / HOURS;
}

/** Availability gained by adding `self` to the existing replica `profiles`. */
export function marginalAvailability(
  self: readonly number[],
  profiles: readonly (readonly number[])[],
): number {
  return availability([...profiles, self]) - availability(profiles);
}

/** Seeded PRNG (mulberry32) so simulations and jitter are reproducible. */
export function seededRandom(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
