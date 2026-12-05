// Retry delays in milliseconds that double after each failed attempt, from
// min up to max, as poll.Backoff does on the Go side.
export class Backoff {
  private readonly min: number;
  private readonly max: number;
  private delay: number;

  constructor(min: number, max: number) {
    this.min = min;
    this.max = max;
    this.delay = min;
  }

  // Returns the delay before the next attempt.
  next(): number {
    const delay = this.delay;
    this.delay = Math.min(delay * 2, this.max);
    return delay;
  }

  // Starts the delays over from min, as after a successful attempt.
  reset(): void {
    this.delay = this.min;
  }
}
