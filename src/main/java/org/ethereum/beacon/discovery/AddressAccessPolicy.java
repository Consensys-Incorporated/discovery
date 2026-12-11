/*
 * SPDX-License-Identifier: Apache-2.0
 */

package org.ethereum.beacon.discovery;

import java.net.InetSocketAddress;
import org.ethereum.beacon.discovery.schema.NodeRecord;

@FunctionalInterface
public interface AddressAccessPolicy {
  AddressAccessPolicy ALLOW_ALL = __ -> true;

  boolean allow(InetSocketAddress address);

  default boolean allow(NodeRecord record) {
    return record.getTcpAddress().map(this::allow).orElse(true);
  }

  /**
   * Whether to accept a node record received from another node: one it supplied in a NODES
   * response, or its own record presented in a handshake. The default applies {@link
   * #allow(NodeRecord)}. An implementation can also take into account where the record came from,
   * for example to accept a record with a private address only from a node that is itself on a
   * private address.
   *
   * @param record the node record received
   * @param source the address of the node it was received from
   * @return true to accept the record
   */
  default boolean allow(NodeRecord record, InetSocketAddress source) {
    return allow(record);
  }
}
