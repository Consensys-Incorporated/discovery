/*
 * SPDX-License-Identifier: Apache-2.0
 */

package org.ethereum.beacon.discovery.network;

import io.netty.channel.socket.nio.NioDatagramChannel;
import java.util.concurrent.CompletableFuture;

/** Netty-specific extension of {@link DiscoveryServer}. Made to reuse server channel for client. */
public interface NettyDiscoveryServer extends DiscoveryServer {

  /**
   * Starts the server and returns its channel, which the discovery client also sends on.
   *
   * <p>The client drops an outgoing packet while the channel is not writable, rather than queue it.
   * A channel is not writable once the bytes waiting to be sent exceed its write buffer high water
   * mark, which Netty sets to 64 KiB by default: about 50 full-size discovery packets. An
   * implementation should set a larger mark with {@link
   * io.netty.channel.ChannelOption#WRITE_BUFFER_WATER_MARK}, as {@link NettyDiscoveryServerImpl}
   * does.
   *
   * @return a future completed with the bound channel
   */
  @Override
  CompletableFuture<NioDatagramChannel> start();
}
