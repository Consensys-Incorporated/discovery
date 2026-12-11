/*
 * SPDX-License-Identifier: Apache-2.0
 */

package org.ethereum.beacon.discovery.network;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import io.netty.channel.socket.DatagramPacket;
import io.netty.channel.socket.nio.NioDatagramChannel;
import java.net.InetSocketAddress;
import java.net.StandardProtocolFamily;
import java.util.Map;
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
    when(channel.isWritable()).thenReturn(true);

    client.send(Bytes.of(1, 2, 3), DESTINATION);

    verify(channel).write(any(DatagramPacket.class));
    verify(channel).flush();
  }

  @Test
  public void dropsThePacketWhenTheChannelIsNotWritable() {
    when(channel.isWritable()).thenReturn(false);

    client.send(Bytes.of(1, 2, 3), DESTINATION);

    verify(channel, never()).write(any());
    verify(channel, never()).flush();
  }
}
