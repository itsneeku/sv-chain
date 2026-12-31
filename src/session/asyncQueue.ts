/** A tiny unbounded async queue (no trio-style memory channel exists in Node); `close()` ends every pending and future `get()`. */
export class AsyncQueue<T> {
  private readonly items: T[] = [];
  private readonly waiters: Array<(result: IteratorResult<T>) => void> = [];
  private closed = false;

  put(value: T): void {
    if (this.closed) return;
    const waiter = this.waiters.shift();
    if (waiter) waiter({ value, done: false });
    else this.items.push(value);
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    for (const waiter of this.waiters.splice(0)) waiter({ value: undefined as never, done: true });
  }

  async *iterate(signal?: AbortSignal): AsyncIterable<T> {
    for (;;) {
      if (signal?.aborted) return;
      const item = this.items.shift();
      if (item !== undefined) {
        yield item;
        continue;
      }
      if (this.closed) return;
      const next = await new Promise<IteratorResult<T>>((resolve) => {
        const waiter = (result: IteratorResult<T>): void => resolve(result);
        this.waiters.push(waiter);
        signal?.addEventListener(
          'abort',
          () => {
            const index = this.waiters.indexOf(waiter);
            if (index >= 0) this.waiters.splice(index, 1);
            resolve({ value: undefined as never, done: true });
          },
          { once: true },
        );
      });
      if (next.done) return;
      yield next.value;
    }
  }
}
