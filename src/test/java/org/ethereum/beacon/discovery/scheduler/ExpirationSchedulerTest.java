/*
 * SPDX-License-Identifier: Apache-2.0
 */

package org.ethereum.beacon.discovery.scheduler;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

class ExpirationSchedulerTest {
  private static final long DELAY_MILLIS = 1000;
  private static final String KEY = "key";

  private final TimeController timeController = new TimeControllerImpl();
  private final ExpirationScheduler<String> scheduler = createScheduler();

  @Test
  void shouldRunTaskAfterDelay() {
    final AtomicInteger runs = new AtomicInteger();
    scheduler.put(KEY, runs::incrementAndGet);

    advanceTimeByMillis(DELAY_MILLIS - 1);
    assertThat(runs).hasValue(0);
    advanceTimeByMillis(1);
    assertThat(runs).hasValue(1);
  }

  @Test
  void shouldPostponeTaskWhenPutAgain() {
    final AtomicInteger runs = new AtomicInteger();
    scheduler.put(KEY, runs::incrementAndGet);
    advanceTimeByMillis(DELAY_MILLIS - 1);
    scheduler.put(KEY, runs::incrementAndGet);

    advanceTimeByMillis(DELAY_MILLIS - 1);
    assertThat(runs).hasValue(0);
    advanceTimeByMillis(1);
    assertThat(runs).hasValue(1);
  }

  @Test
  void shouldCancelTaskPutWhileThePreviousOneForTheSameKeyRan() {
    final AtomicInteger runs = new AtomicInteger();
    // A new task for the key is put while the previous one is running, as happens when another
    // thread renews the key at that moment
    scheduler.put(KEY, () -> scheduler.put(KEY, runs::incrementAndGet));
    advanceTimeByMillis(DELAY_MILLIS);

    scheduler.cancel(KEY);
    advanceTimeByMillis(DELAY_MILLIS);

    assertThat(runs).hasValue(0);
  }

  @Test
  void shouldForgetTaskThatThrows() {
    // Run the task by hand, so that its exception reaches the test
    final ScheduledExecutorService executor = mock(ScheduledExecutorService.class);
    final ScheduledFuture<?> future = mock(ScheduledFuture.class);
    final ArgumentCaptor<Runnable> task = ArgumentCaptor.forClass(Runnable.class);
    doReturn(future).when(executor).schedule(task.capture(), anyLong(), any(TimeUnit.class));
    final ExpirationScheduler<String> scheduler =
        new ExpirationSchedulerFactory(executor).create(DELAY_MILLIS, TimeUnit.MILLISECONDS);

    scheduler.put(
        KEY,
        () -> {
          throw new IllegalStateException("Task failed");
        });
    assertThatThrownBy(() -> task.getValue().run()).isInstanceOf(IllegalStateException.class);

    // The task is done, so there is nothing left to cancel
    scheduler.cancel(KEY);
    verify(future, never()).cancel(anyBoolean());
  }

  @Test
  void shouldCancelTaskPutByAPreviousOneForTheSameKeyThatThenThrew() {
    final AtomicInteger runs = new AtomicInteger();
    scheduler.put(
        KEY,
        () -> {
          scheduler.put(KEY, runs::incrementAndGet);
          throw new IllegalStateException("Task failed");
        });
    advanceTimeByMillis(DELAY_MILLIS);

    scheduler.cancel(KEY);
    advanceTimeByMillis(DELAY_MILLIS);

    assertThat(runs).hasValue(0);
  }

  private ExpirationScheduler<String> createScheduler() {
    final ControlledExecutorService executor = new ControlledExecutorServiceImpl();
    executor.setTimeController(timeController);
    return new ExpirationSchedulerFactory(executor).create(DELAY_MILLIS, TimeUnit.MILLISECONDS);
  }

  private void advanceTimeByMillis(final long millis) {
    timeController.setTime(timeController.getTime() + millis);
  }
}
