/*
 * SPDX-License-Identifier: Apache-2.0
 */

package org.ethereum.beacon.discovery.network;

import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Logs when the discovery channel stops and starts being writable. While it is not writable, the
 * client drops outgoing packets; this logs that once per change, where the drops themselves are
 * logged only per packet at trace.
 */
class WritabilityLogger extends ChannelInboundHandlerAdapter {
  private static final Logger LOG = LogManager.getLogger(WritabilityLogger.class);

  @Override
  public void channelWritabilityChanged(final ChannelHandlerContext ctx) throws Exception {
    if (ctx.channel().isWritable()) {
      LOG.debug("Discovery channel {} is writable again", ctx.channel().localAddress());
    } else {
      LOG.info(
          "Discovery channel {} is not writable: outgoing packets are dropped until the socket"
              + " catches up",
          ctx.channel().localAddress());
    }
    super.channelWritabilityChanged(ctx);
  }
}
