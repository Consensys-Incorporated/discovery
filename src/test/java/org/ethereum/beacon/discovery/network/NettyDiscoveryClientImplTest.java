/*
 * SPDX-License-Identifier: Apache-2.0
 */

package org.ethereum.beacon.discovery.network;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import io.netty.channel.WriteBufferWaterMark;
import io.netty.channel.socket.DatagramPacket;
import io.netty.channel.socket.nio.NioDatagramChannel;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.net.StandardProtocolFamily;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Flux;

public class NettyDiscoveryClientImplTest {
  private static final InetSocketAddress DESTINATION = new InetSocketAddress("127.0.0.1", 30303);

  private final NioDatagramChannel channel = mock(NioDatagramChannel.class);
  private final NettyDiscoveryClientImpl client =
      new NettyDiscoveryClientImpl(Flux.empty(), Map.of(StandardProtocolFamily.INET, channel));

  @Test
  public void sendsWhenTheChannelIsWritable() {
    when(channel.isOpen()).thenReturn(true);
    when(channel.isWritable()).thenReturn(true);

    client.send(Bytes.of(1, 2, 3), DESTINATION);

    verify(channel).write(any(DatagramPacket.class));
    verify(channel).flush();
  }

  @Test
  public void dropsThePacketWhenTheChannelIsNotWritable() {
    when(channel.isOpen()).thenReturn(true);
    when(channel.isWritable()).thenReturn(false);

    client.send(Bytes.of(1, 2, 3), DESTINATION);

    verify(channel, never()).write(any());
    verify(channel, never()).flush();
  }

  @Test
  public void dropsThePacketWhenTheChannelIsClosed() {
    when(channel.isOpen()).thenReturn(false);

    client.send(Bytes.of(1, 2, 3), DESTINATION);

    verify(channel, never()).write(any());
    verify(channel, never()).flush();
  }

  /**
   * On a real channel: sends from another thread queue behind a blocked event loop until the
   * channel is no longer writable, further sends are dropped rather than queued, and once the loop
   * runs again the queued packets are delivered and sending resumes.
   */
  @Test
  public void dropsWhileARealChannelIsBackedUpAndSendsAgainOnceItDrains() throws Exception {
    // IPv4 explicitly: only an IPv4 channel is registered, and getLoopbackAddress() can be ::1
    // when IPv6 addresses are preferred
    try (DatagramSocket receiver =
        new DatagramSocket(0, InetAddress.getByAddress(new byte[] {127, 0, 0, 1}))) {
      receiver.setSoTimeout(5_000);
      final InetSocketAddress destination =
          new InetSocketAddress(receiver.getLocalAddress(), receiver.getLocalPort());
      final NettyDiscoveryServerImpl server =
          new NettyDiscoveryServerImpl(new InetSocketAddress("127.0.0.1", 0), 0);
      final NioDatagramChannel realChannel = server.start().get(10, TimeUnit.SECONDS);
      final CountDownLatch release = new CountDownLatch(1);
      try {
        realChannel.config().setWriteBufferWaterMark(new WriteBufferWaterMark(1024, 4096));
        final NettyDiscoveryClientImpl realClient =
            new NettyDiscoveryClientImpl(
                Flux.empty(), Map.of(StandardProtocolFamily.INET, realChannel));

        // Block the event loop: writes from this thread now wait as tasks, counted as pending
        final CountDownLatch blocked = new CountDownLatch(1);
        realChannel
            .eventLoop()
            .execute(
                () -> {
                  blocked.countDown();
                  try {
                    release.await(10, TimeUnit.SECONDS);
                  } catch (final InterruptedException e) {
                    Thread.currentThread().interrupt();
                  }
                });
        assertThat(blocked.await(5, TimeUnit.SECONDS)).isTrue();

        int queued = 0;
        while (realChannel.isWritable() && queued < 1_000) {
          realClient.send(Bytes.wrap(new byte[100]), destination);
          queued++;
        }
        assertThat(realChannel.isWritable()).isFalse();
        assertThat(queued).isLessThan(1_000);

        final long pending = pendingBytes(realChannel);
        for (int i = 0; i < 100; i++) {
          realClient.send(Bytes.wrap(new byte[100]), destination);
        }
        assertThat(pendingBytes(realChannel)).as("dropped, not queued").isEqualTo(pending);

        release.countDown();
        final long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (!realChannel.isWritable() && System.nanoTime() < deadline) {
          Thread.sleep(10);
        }
        assertThat(realChannel.isWritable()).isTrue();

        // Exactly the queued packets arrive, then one sent after the channel drained
        for (int i = 0; i < queued; i++) {
          assertThat(receive(receiver)).isEqualTo(100);
        }
        realClient.send(Bytes.wrap(new byte[1]), destination);
        assertThat(receive(receiver)).isEqualTo(1);
      } finally {
        release.countDown();
        server.stop();
      }
    }
  }

  private static long pendingBytes(final NioDatagramChannel channel) {
    return channel.unsafe().outboundBuffer().totalPendingWriteBytes();
  }

  private static int receive(final DatagramSocket receiver) throws Exception {
    final java.net.DatagramPacket packet = new java.net.DatagramPacket(new byte[1500], 1500);
    try {
      receiver.receive(packet);
    } catch (final SocketTimeoutException e) {
      return -1;
    }
    return packet.getLength();
  }
}
