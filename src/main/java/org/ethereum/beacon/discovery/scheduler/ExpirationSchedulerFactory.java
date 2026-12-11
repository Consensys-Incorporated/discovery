/*
 * SPDX-License-Identifier: Apache-2.0
 */

package org.ethereum.beacon.discovery.scheduler;

import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

public class ExpirationSchedulerFactory {
  private final ScheduledExecutorService scheduler;

  public ExpirationSchedulerFactory(final ScheduledExecutorService scheduler) {
    this.scheduler = scheduler;
  }

  public <Key> ExpirationScheduler<Key> create(long delay, TimeUnit timeUnit) {
    return new ExpirationScheduler<>(delay, timeUnit, scheduler);
  }

  /** Runs a task every {@code period}, starting one period from now, until stopped. */
  public ScheduledFuture<?> scheduleAtFixedRate(
      final Runnable task, final long period, final TimeUnit timeUnit) {
    return scheduler.scheduleAtFixedRate(task, period, period, timeUnit);
  }

  public void stop() {
    scheduler.shutdownNow();
  }
}
