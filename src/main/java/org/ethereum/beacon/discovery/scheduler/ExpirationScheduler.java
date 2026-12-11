/*
 * SPDX-License-Identifier: Apache-2.0
 */

package org.ethereum.beacon.discovery.scheduler;

import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

/**
 * Schedules `runnable` in delay which is set by constructor. When runnable is renewed by putting it
 * in map again, old task is cancelled and removed. Task are equalled by the {@code Key}
 */
public class ExpirationScheduler<Key> {
  private final ScheduledExecutorService scheduler;
  private final long delay;
  private final TimeUnit timeUnit;

  private final Map<Key, ScheduledFuture<?>> expirationTasks = new ConcurrentHashMap<>();

  ExpirationScheduler(long delay, TimeUnit timeUnit, final ScheduledExecutorService scheduler) {
    this.delay = delay;
    this.timeUnit = timeUnit;
    this.scheduler = scheduler;
  }

  /**
   * Puts scheduled task and renews (cancelling old) timeout for the task associated with the key
   *
   * @param key Task key
   * @param runnable Task
   */
  public void put(Key key, Runnable runnable) {
    cancel(key);
    final CompletableFuture<ScheduledFuture<?>> self = new CompletableFuture<>();
    ScheduledFuture<?> future =
        scheduler.schedule(
            () -> {
              try {
                runnable.run();
              } finally {
                // Remove only this task, even if it threw: a newer one may have been put for the
                // key in the meantime
                self.thenAccept(thisTask -> expirationTasks.remove(key, thisTask));
              }
            },
            delay,
            timeUnit);
    expirationTasks.put(key, future);
    self.complete(future);
  }

  /** Cancels task for key and removes it from storage */
  public void cancel(Key key) {
    final ScheduledFuture<?> task = expirationTasks.remove(key);
    if (task != null) {
      task.cancel(true);
    }
  }
}
