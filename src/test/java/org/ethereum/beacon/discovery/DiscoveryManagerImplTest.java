/*
 * SPDX-License-Identifier: Apache-2.0
 */

package org.ethereum.beacon.discovery;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import io.netty.channel.socket.nio.NioDatagramChannel;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import org.apache.tuweni.crypto.SECP256K1.KeyPair;
import org.ethereum.beacon.discovery.crypto.DefaultSigner;
import org.ethereum.beacon.discovery.network.NettyDiscoveryServer;
import org.ethereum.beacon.discovery.scheduler.ControlledExecutorService;
import org.ethereum.beacon.discovery.scheduler.ControlledExecutorServiceImpl;
import org.ethereum.beacon.discovery.scheduler.ExpirationSchedulerFactory;
import org.ethereum.beacon.discovery.scheduler.TimeControllerImpl;
import org.ethereum.beacon.discovery.schema.NodeRecord;
import org.ethereum.beacon.discovery.schema.NodeRecordBuilder;
import org.ethereum.beacon.discovery.util.Functions;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Flux;

class DiscoveryManagerImplTest {
  private static final InetSocketAddress LISTEN_ADDRESS = new InetSocketAddress("127.0.0.1", 9000);

  private final NettyDiscoveryServer server = mock(NettyDiscoveryServer.class);
  // Records the periodic tasks the manager schedules: the pending session check is the only one
  private final List<ScheduledFuture<?>> periodicTasks = new ArrayList<>();
  private final ExpirationSchedulerFactory expirationSchedulerFactory = createSchedulerFactory();
  private final DiscoveryManagerImpl manager = createManager();

  @Test
  void shouldCheckPendingSessionsFromStartUntilStop() {
    final CompletableFuture<NioDatagramChannel> serverStarted = new CompletableFuture<>();
    when(server.start()).thenReturn(serverStarted);

    final CompletableFuture<Void> started = manager.start();
    // Already running while the server binds, so pending sessions time out from the first packet
    assertThat(periodicTasks).hasSize(1);
    assertThat(periodicTasks.get(0).isCancelled()).isFalse();

    serverStarted.complete(mock(NioDatagramChannel.class));
    assertThat(started).isCompleted();
    assertThat(periodicTasks).hasSize(1);
    assertThat(periodicTasks.get(0).isCancelled()).isFalse();

    manager.stop();
    assertThat(periodicTasks.get(0).isCancelled()).isTrue();
  }

  @Test
  void shouldNotLeavePendingSessionCheckRunningWhenStoppedBeforeStartCompletes() {
    final CompletableFuture<NioDatagramChannel> serverStarted = new CompletableFuture<>();
    when(server.start()).thenReturn(serverStarted);

    manager.start();
    manager.stop();
    // The server finishes binding after the manager stopped
    serverStarted.complete(mock(NioDatagramChannel.class));

    assertThat(periodicTasks).isNotEmpty().allMatch(ScheduledFuture::isCancelled);
  }

  @Test
  void shouldStopEverythingWhenStartFails() {
    final IllegalStateException bindFailure = new IllegalStateException("Bind failed");
    when(server.start()).thenReturn(CompletableFuture.failedFuture(bindFailure));

    final CompletableFuture<Void> started = manager.start();

    assertThatThrownBy(started::join).hasCauseReference(bindFailure);
    assertThat(periodicTasks).isNotEmpty().allMatch(ScheduledFuture::isCancelled);
    // A server that bound before another failed must not be left taking packets: the check of
    // sessions waiting for a handshake has stopped, so the sessions they open would never time out
    verify(server).stop();
  }

  private ExpirationSchedulerFactory createSchedulerFactory() {
    final ControlledExecutorService executor = new ControlledExecutorServiceImpl();
    executor.setTimeController(new TimeControllerImpl());
    final ExpirationSchedulerFactory factory = spy(new ExpirationSchedulerFactory(executor));
    doAnswer(
            invocation -> {
              final ScheduledFuture<?> task = (ScheduledFuture<?>) invocation.callRealMethod();
              periodicTasks.add(task);
              return task;
            })
        .when(factory)
        .scheduleAtFixedRate(any(), anyLong(), any(TimeUnit.class));
    return factory;
  }

  private DiscoveryManagerImpl createManager() {
    final KeyPair keyPair = Functions.randomKeyPair();
    final NodeRecord nodeRecord =
        new NodeRecordBuilder()
            .signer(new DefaultSigner(keyPair.secretKey()))
            .address(LISTEN_ADDRESS.getHostString(), LISTEN_ADDRESS.getPort())
            .build();
    when(server.getListenAddress()).thenReturn(LISTEN_ADDRESS);
    when(server.getIncomingPackets()).thenReturn(Flux.never());
    final DiscoverySystemBuilder builder =
        new DiscoverySystemBuilder()
            .discoveryServer(server)
            .localNodeRecord(nodeRecord)
            .signer(new DefaultSigner(keyPair.secretKey()));
    builder.expirationSchedulerFactory = expirationSchedulerFactory;
    return builder.buildDiscoveryManager();
  }
}
