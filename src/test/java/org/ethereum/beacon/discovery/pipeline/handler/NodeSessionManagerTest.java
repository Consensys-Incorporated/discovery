/*
 * SPDX-License-Identifier: Apache-2.0
 */

package org.ethereum.beacon.discovery.pipeline.handler;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.crypto.SECP256K1.SecretKey;
import org.apache.tuweni.units.bigints.UInt64;
import org.ethereum.beacon.discovery.SimpleIdentitySchemaInterpreter;
import org.ethereum.beacon.discovery.TestUtil;
import org.ethereum.beacon.discovery.TestUtil.NodeInfo;
import org.ethereum.beacon.discovery.crypto.DefaultSigner;
import org.ethereum.beacon.discovery.pipeline.Envelope;
import org.ethereum.beacon.discovery.pipeline.Field;
import org.ethereum.beacon.discovery.pipeline.Pipeline;
import org.ethereum.beacon.discovery.scheduler.ControlledExecutorService;
import org.ethereum.beacon.discovery.scheduler.ControlledExecutorServiceImpl;
import org.ethereum.beacon.discovery.scheduler.ExpirationScheduler;
import org.ethereum.beacon.discovery.scheduler.ExpirationSchedulerFactory;
import org.ethereum.beacon.discovery.scheduler.TimeController;
import org.ethereum.beacon.discovery.scheduler.TimeControllerImpl;
import org.ethereum.beacon.discovery.schema.EnrField;
import org.ethereum.beacon.discovery.schema.IdentitySchema;
import org.ethereum.beacon.discovery.schema.NodeRecord;
import org.ethereum.beacon.discovery.schema.NodeRecordFactory;
import org.ethereum.beacon.discovery.schema.NodeSession;
import org.ethereum.beacon.discovery.schema.NodeSession.SessionState;
import org.ethereum.beacon.discovery.storage.KBuckets;
import org.ethereum.beacon.discovery.storage.LocalNodeRecordStore;
import org.ethereum.beacon.discovery.storage.NewAddressHandler;
import org.ethereum.beacon.discovery.storage.NodeRecordListener;
import org.ethereum.beacon.discovery.util.Functions;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class NodeSessionManagerTest {

  private static final SecretKey STATIC_NODE_SECRET = Functions.randomKeyPair().secretKey();
  public static final Bytes NODE_ID = Bytes.fromHexString("0x888888");
  private final NodeInfo homeNodeInfo = TestUtil.generateNode(9000);
  private final NodeRecord homeNodeRecord = homeNodeInfo.getNodeRecord();
  private final KBuckets nodeBucketStorage = mock(KBuckets.class);
  private final TimeController timeController = new TimeControllerImpl();
  // The session expiry schedulers created by the factory, in order: the first is the handler's
  private final List<ExpirationScheduler<Object>> sessionExpirySchedulers = new ArrayList<>();
  private final ExpirationSchedulerFactory expirationSchedulerFactory = createSchedulerFactory();
  private final Pipeline outgoingPipeline = mock(Pipeline.class);

  private final NodeSessionManager handler = createHandler();

  @BeforeEach
  public void setUp() {
    handler.start();
  }

  @AfterEach
  public void tearDown() {
    handler.stop();
    expirationSchedulerFactory.stop();
  }

  @Test
  public void shouldGetSameSessionForIncomingMessagesWithSameIdAndSender() {
    final NodeSession session =
        lookupSessionForIncomingMessage(NODE_ID, new InetSocketAddress(9000));
    assertThat(lookupSessionForIncomingMessage(NODE_ID, new InetSocketAddress(9000)))
        .isSameAs(session);
  }

  @Test
  public void shouldGetSameSessionForIncomingAndOutgoingMessagesWithSameIdAndSender() {
    final NodeSession incoming =
        lookupSessionForIncomingMessage(NODE_ID, new InetSocketAddress(9000));
    assertThat(lookupSessionForOutgoingMessage(new InetSocketAddress(9000))).isSameAs(incoming);
  }

  @Test
  public void shouldGetSameSessionForOutgoingMessagesWithSameIdAndSender() {
    final NodeSession session = lookupSessionForOutgoingMessage(new InetSocketAddress(9000));
    assertThat(lookupSessionForOutgoingMessage(new InetSocketAddress(9000))).isSameAs(session);
  }

  @Test
  public void shouldGetDifferentSessionWhenRemoteSenderChanges() {
    final NodeSession session =
        lookupSessionForIncomingMessage(NODE_ID, new InetSocketAddress(9000));
    assertThat(session.getNodeId()).isEqualTo(NODE_ID);

    final NodeSession session2 =
        lookupSessionForIncomingMessage(NODE_ID, new InetSocketAddress(9001));
    assertThat(session).isNotSameAs(session2);
  }

  @Test
  public void shouldGetDifferentSessionWhenOutgoingDestinationChanges() {
    final NodeSession session = lookupSessionForOutgoingMessage(new InetSocketAddress(9000));
    assertThat(lookupSessionForOutgoingMessage(new InetSocketAddress(9001))).isNotSameAs(session);
  }

  @Test
  public void shouldGetDifferentSessionWhenIncomingAndOutgoingRemoteAddressesDiffer() {
    final NodeSession session =
        lookupSessionForIncomingMessage(NODE_ID, new InetSocketAddress(9000));
    assertThat(lookupSessionForOutgoingMessage(new InetSocketAddress(9001))).isNotSameAs(session);
  }

  @Test
  public void shouldGetDifferentSessionWhenNodeIdDiffers() {
    final InetSocketAddress remoteSender = new InetSocketAddress(9000);
    final NodeSession session1 = lookupSessionForIncomingMessage(NODE_ID, remoteSender);
    final NodeSession session2 =
        lookupSessionForIncomingMessage(Bytes.fromHexString("0x9999"), remoteSender);
    assertThat(session1).isNotSameAs(session2);
  }

  @Test
  public void shouldDialPeerOverIpv6WhenIpv6BindAvailableEvenIfHomeRecordIsIpv4Only()
      throws UnknownHostException {
    final NodeSessionManager ipv6BindAvailableHandler =
        new NodeSessionManager(
            new LocalNodeRecordStore(
                homeNodeRecord,
                new DefaultSigner(homeNodeInfo.getSecretKey()),
                NodeRecordListener.NOOP,
                NewAddressHandler.NOOP),
            new DefaultSigner(STATIC_NODE_SECRET),
            nodeBucketStorage,
            outgoingPipeline,
            expirationSchedulerFactory,
            true);

    final InetSocketAddress peerIpv4 = new InetSocketAddress("192.0.2.1", 30303);
    final InetSocketAddress peerIpv6 =
        new InetSocketAddress(Inet6Address.getByName("2001:db8::1"), 30304);
    final NodeRecord dualStackPeer = createDualStackPeerRecord(peerIpv4, peerIpv6);

    final NodeSession session =
        lookupSessionForOutgoingMessage(dualStackPeer, ipv6BindAvailableHandler);

    assertThat(session).isNotNull();
    assertThat(session.getRemoteAddress().getAddress()).isInstanceOf(Inet6Address.class);
    assertThat(session.getRemoteAddress()).isEqualTo(peerIpv6);
  }

  @Test
  public void shouldDialPeerOverIpv4WhenIpv6BindNotAvailableAndHomeRecordIsIpv4Only()
      throws UnknownHostException {
    final InetSocketAddress peerIpv4 = new InetSocketAddress("192.0.2.1", 30303);
    final InetSocketAddress peerIpv6 =
        new InetSocketAddress(Inet6Address.getByName("2001:db8::1"), 30304);
    final NodeRecord dualStackPeer = createDualStackPeerRecord(peerIpv4, peerIpv6);

    final NodeSession session = lookupSessionForOutgoingMessage(dualStackPeer, handler);

    assertThat(session).isNotNull();
    assertThat(session.getRemoteAddress()).isEqualTo(peerIpv4);
  }

  @Test
  void shouldNotGetASessionWhenNoAddressIsAvailable() {
    final NodeRecord nodeRecord =
        new NodeRecordFactory(new SimpleIdentitySchemaInterpreter())
            .createFromValues(
                UInt64.ONE,
                new EnrField(EnrField.ID, IdentitySchema.V4),
                new EnrField(EnrField.PKEY_SECP256K1, NODE_ID));
    final Envelope envelope = new Envelope();
    envelope.put(Field.SESSION_LOOKUP, new SessionLookup(NODE_ID));
    envelope.put(Field.NODE, nodeRecord);
    handler.handle(envelope);

    assertThat(envelope.contains(Field.SESSION)).isFalse();
  }

  @Test
  public void shouldDropSessionOpenedByRemoteWhenHandshakeDoesNotComplete() {
    final InetSocketAddress remote = new InetSocketAddress(9000);
    final NodeSession session = lookupSessionForIncomingMessage(NODE_ID, remote);

    // Further packets from the remote node do not extend the wait
    advanceTimeBySeconds(NodeSessionManager.PENDING_SESSION_TIMEOUT_SECONDS - 1);
    assertThat(lookupSessionForIncomingMessage(NODE_ID, remote)).isSameAs(session);
    advanceTimeBySeconds(1);

    assertThat(lookupSessionForIncomingMessage(NODE_ID, remote)).isNotSameAs(session);
    assertThat(handler.getSessionCount()).isEqualTo(1);
    assertAllSessionsExpireWhenIdle();
  }

  @Test
  public void shouldStopWaitingForTheHandshakeAsSoonAsItCompletes() {
    final InetSocketAddress remote = new InetSocketAddress(9000);
    final NodeSession session = lookupSessionForIncomingMessage(NODE_ID, remote);
    assertThat(handler.getSessionsAwaitingHandshakeCount()).isEqualTo(1);

    session.setState(SessionState.AUTHENTICATED);

    // No further packet, and no lookup for another session, is needed for this to take effect
    assertThat(handler.getSessionsAwaitingHandshakeCount()).isZero();
    advanceTimeBySeconds(NodeSessionManager.PENDING_SESSION_TIMEOUT_SECONDS + 1);
    assertThat(lookupSessionForIncomingMessage(NODE_ID, remote)).isSameAs(session);
  }

  @Test
  public void shouldKeepSessionOpenedByRemoteOnceHandshakeCompletes() {
    final InetSocketAddress remote = new InetSocketAddress(9000);
    final NodeSession session = lookupSessionForIncomingMessage(NODE_ID, remote);
    session.setState(SessionState.AUTHENTICATED);

    advanceTimeBySeconds(NodeSessionManager.PENDING_SESSION_TIMEOUT_SECONDS + 1);
    lookupSessionForIncomingMessage(Bytes.fromHexString("0x9999"), remote);

    assertThat(lookupSessionForIncomingMessage(NODE_ID, remote)).isSameAs(session);
    assertAllSessionsExpireWhenIdle();
  }

  @Test
  public void shouldKeepSessionWeOpened() {
    final InetSocketAddress remote = new InetSocketAddress(9000);
    final NodeSession session = lookupSessionForOutgoingMessage(remote);

    advanceTimeBySeconds(NodeSessionManager.PENDING_SESSION_TIMEOUT_SECONDS + 1);
    openSessionsFromRemoteNodes(NodeSessionManager.MAX_PENDING_SESSIONS + 1);

    assertThat(lookupSessionForOutgoingMessage(remote)).isSameAs(session);
    // The reply to our packet finds the session we opened
    assertThat(lookupSessionForIncomingMessage(NODE_ID, remote)).isSameAs(session);
    assertAllSessionsExpireWhenIdle();
  }

  @Test
  public void shouldKeepSessionOpenedByRemoteOnceWeUseIt() {
    final InetSocketAddress remote = new InetSocketAddress(9000);
    final NodeSession session = lookupSessionForIncomingMessage(NODE_ID, remote);
    assertThat(lookupSessionForOutgoingMessage(remote)).isSameAs(session);

    advanceTimeBySeconds(NodeSessionManager.PENDING_SESSION_TIMEOUT_SECONDS + 1);
    openSessionsFromRemoteNodes(NodeSessionManager.MAX_PENDING_SESSIONS + 1);

    assertThat(lookupSessionForIncomingMessage(NODE_ID, remote)).isSameAs(session);
    assertAllSessionsExpireWhenIdle();
  }

  @Test
  public void shouldLimitSessionsOpenedByRemoteNodesAwaitingHandshake() {
    final InetSocketAddress remote = new InetSocketAddress(9000);
    final NodeSession oldest = lookupSessionForIncomingMessage(NODE_ID, remote);
    final NodeSession authenticated =
        lookupSessionForIncomingMessage(Bytes.fromHexString("0x9999"), remote);
    authenticated.setState(SessionState.AUTHENTICATED);

    openSessionsFromRemoteNodes(NodeSessionManager.MAX_PENDING_SESSIONS + 100);

    // The newest pending sessions remain, plus the one whose handshake completed
    assertThat(handler.getSessionCount()).isEqualTo(NodeSessionManager.MAX_PENDING_SESSIONS + 1);
    assertThat(lookupSessionForIncomingMessage(Bytes.fromHexString("0x9999"), remote))
        .isSameAs(authenticated);
    assertThat(lookupSessionForIncomingMessage(NODE_ID, remote)).isNotSameAs(oldest);
    assertAllSessionsExpireWhenIdle();
  }

  @Test
  public void shouldDropPendingSessionsAfterTimeoutWithoutFurtherLookups() {
    openSessionsFromRemoteNodes(100);
    assertThat(handler.getSessionCount()).isEqualTo(100);

    // No further packets arrive: the sessions must still go
    advanceTimeBySeconds(NodeSessionManager.PENDING_SESSION_TIMEOUT_SECONDS + 1);

    assertThat(handler.getSessionCount()).isZero();
  }

  @Test
  public void shouldDropIdleSessionOpenedByRemoteAfterHandshakeCompletes() {
    final NodeSession session =
        lookupSessionForIncomingMessage(NODE_ID, new InetSocketAddress(9000));
    session.setState(SessionState.AUTHENTICATED);

    // No further packets arrive: the session moves to the normal lifecycle on its own
    advanceTimeBySeconds(NodeSessionManager.PENDING_SESSION_TIMEOUT_SECONDS + 1);
    assertThat(handler.getSessionsAwaitingHandshakeCount()).isZero();
    assertThat(handler.getSessionCount()).isEqualTo(1);

    advanceTimeBySeconds(NodeSessionManager.SESSION_CLEANUP_DELAY_SECONDS);
    assertThat(handler.getSessionCount()).isZero();
  }

  @Test
  public void shouldLimitPendingSessionsFromOneIpAddress() {
    final InetSocketAddress attacker = new InetSocketAddress("192.0.2.1", 30303);
    final InetSocketAddress honestPeer = new InetSocketAddress("192.0.2.2", 30303);
    NodeSession honestSession = null;
    int maxSessionCount = 0;
    for (int i = 0; i < 100_000; i++) {
      if (i == 50_000) {
        honestSession = lookupSessionForIncomingMessage(NODE_ID, honestPeer);
      }
      lookupSessionForIncomingMessage(Bytes.ofUnsignedInt(i), attacker);
      maxSessionCount = Math.max(maxSessionCount, handler.getSessionCount());
      if (i % 100 == 0) {
        // The flood takes about one second
        advanceTimeByMillis(1);
      }
    }

    assertThat(maxSessionCount)
        .isLessThanOrEqualTo(NodeSessionManager.MAX_PENDING_SESSIONS_PER_IP + 1);
    assertThat(handler.getSessionCount())
        .isEqualTo(NodeSessionManager.MAX_PENDING_SESSIONS_PER_IP + 1);
    // The flood from another address did not displace the honest peer's session
    assertThat(lookupSessionForIncomingMessage(NODE_ID, honestPeer)).isSameAs(honestSession);
    assertAllSessionsExpireWhenIdle();
  }

  @Test
  public void shouldKeepAuthenticatedSessionDisplacedByLimitPerIpAddress() {
    final InetSocketAddress remote = new InetSocketAddress("192.0.2.1", 30303);
    final NodeSession authenticated = lookupSessionForIncomingMessage(NODE_ID, remote);
    authenticated.setState(SessionState.AUTHENTICATED);

    for (int i = 0; i < NodeSessionManager.MAX_PENDING_SESSIONS_PER_IP * 2; i++) {
      lookupSessionForIncomingMessage(Bytes.ofUnsignedInt(i), remote);
    }

    assertThat(lookupSessionForIncomingMessage(NODE_ID, remote)).isSameAs(authenticated);
    assertThat(handler.getSessionsAwaitingHandshakeCount())
        .isEqualTo(NodeSessionManager.MAX_PENDING_SESSIONS_PER_IP);
    assertAllSessionsExpireWhenIdle();
  }

  @Test
  public void shouldDisplaceOldestPendingSessionsFromOneIpAddressAcrossPorts() {
    final int maxPerIp = NodeSessionManager.MAX_PENDING_SESSIONS_PER_IP;
    final int count = maxPerIp * 3;
    final List<NodeSession> sessions = new ArrayList<>();
    for (int i = 0; i < count; i++) {
      // One IP address with a different port each time. Each session looks like an honest first
      // contact: we sent a WHOAREYOU and are waiting for the handshake.
      final NodeSession session =
          lookupSessionForIncomingMessage(
              Bytes.ofUnsignedInt(i), new InetSocketAddress("192.0.2.1", 10000 + i));
      session.setState(SessionState.WHOAREYOU_SENT);
      sessions.add(session);
    }

    assertThat(handler.getSessionCount()).isEqualTo(maxPerIp);
    assertThat(handler.getSessionsAwaitingHandshakeCount()).isEqualTo(maxPerIp);
    // The newest sessions stay and the oldest gave way: new contacts are never refused
    for (int i = 0; i < count - maxPerIp; i++) {
      assertThat(handler.getNodeSession(Bytes.ofUnsignedInt(i))).isEmpty();
    }
    for (int i = count - maxPerIp; i < count; i++) {
      assertThat(handler.getNodeSession(Bytes.ofUnsignedInt(i))).containsSame(sessions.get(i));
    }
    assertAllSessionsExpireWhenIdle();
  }

  @Test
  public void shouldCheckPendingSessionsOnlyWhileStarted() {
    final NodeSessionManager manager = createHandler();
    final InetSocketAddress remote = new InetSocketAddress("192.0.2.1", 30303);

    lookupSessionForIncomingMessage(NODE_ID, remote, manager);
    advanceTimeBySeconds(NodeSessionManager.PENDING_SESSION_TIMEOUT_SECONDS + 1);
    assertThat(manager.getSessionsAwaitingHandshakeCount()).isEqualTo(1);

    manager.start();
    advanceTimeByMillis(NodeSessionManager.PENDING_SESSION_SWEEP_INTERVAL_MILLIS);
    assertThat(manager.getSessionsAwaitingHandshakeCount()).isZero();
    assertThat(manager.getSessionCount()).isZero();

    manager.stop();
    lookupSessionForIncomingMessage(NODE_ID, remote, manager);
    advanceTimeBySeconds(NodeSessionManager.PENDING_SESSION_TIMEOUT_SECONDS + 1);
    assertThat(manager.getSessionsAwaitingHandshakeCount()).isEqualTo(1);
  }

  @Test
  public void shouldNotExtendExpiryOfUnauthenticatedSessionWeOpenedOnPacketsFromRemote() {
    final InetSocketAddress remote = new InetSocketAddress(9000);
    final NodeSession session = lookupSessionForOutgoingMessage(remote);

    // Anyone who knows the node id and address can send these: they must not keep it alive
    final long step = NodeSessionManager.SESSION_CLEANUP_DELAY_SECONDS / 4;
    for (int i = 0; i < 3; i++) {
      advanceTimeBySeconds(step);
      assertThat(lookupSessionForIncomingMessage(NODE_ID, remote)).isSameAs(session);
    }
    advanceTimeBySeconds(NodeSessionManager.SESSION_CLEANUP_DELAY_SECONDS - 3 * step);

    assertThat(handler.getSessionCount()).isZero();
  }

  @Test
  public void shouldNotWaitForHandshakeOfSessionWeOpenedWhenRemoteReplies() {
    final InetSocketAddress remote = new InetSocketAddress(9000);
    final NodeSession session = lookupSessionForOutgoingMessage(remote);

    // Only the lookup that creates a session can make it wait for a handshake
    assertThat(lookupSessionForIncomingMessage(NODE_ID, remote)).isSameAs(session);
    assertThat(handler.getSessionsAwaitingHandshakeCount()).isZero();

    advanceTimeBySeconds(NodeSessionManager.PENDING_SESSION_TIMEOUT_SECONDS + 1);
    lookupSessionForIncomingMessage(Bytes.fromHexString("0x9999"), remote);
    assertThat(handler.getNodeSession(NODE_ID)).containsSame(session);
  }

  @Test
  public void shouldNotDropNewerSessionWhenDroppingStaleOne() {
    final InetSocketAddress remote = new InetSocketAddress(9000);
    final NodeSession stale = lookupSessionForOutgoingMessage(remote);
    handler.dropSession(stale);
    final NodeSession current = lookupSessionForOutgoingMessage(remote);
    assertThat(current).isNotSameAs(stale);

    handler.dropSession(stale);

    assertThat(lookupSessionForOutgoingMessage(remote)).isSameAs(current);
  }

  @Test
  @SuppressWarnings("unchecked") // clearInvocations takes generic varargs
  public void shouldCancelExpiryOfDroppedSession() {
    final NodeSession session = lookupSessionForOutgoingMessage(new InetSocketAddress(9000));
    final ExpirationScheduler<Object> sessionExpiry = sessionExpirySchedulers.get(0);
    clearInvocations(sessionExpiry);

    handler.dropSession(session);

    verify(sessionExpiry).cancel(any());
  }

  @Test
  public void shouldKeepWaitingWhenStaleSessionCompletesHandshake() {
    final InetSocketAddress remote = new InetSocketAddress(9000);
    final NodeSession stale = lookupSessionForIncomingMessage(NODE_ID, remote);
    handler.dropSession(stale);
    final NodeSession current = lookupSessionForIncomingMessage(NODE_ID, remote);
    assertThat(current).isNotSameAs(stale);

    stale.setState(SessionState.AUTHENTICATED);

    // The newer session under the same key is still waiting for its own handshake
    assertThat(handler.getSessionsAwaitingHandshakeCount()).isEqualTo(1);
  }

  @Test
  public void shouldDropAllPendingSessionsAfterTimeout() {
    openSessionsFromRemoteNodes(100);
    assertThat(handler.getSessionCount()).isEqualTo(100);

    advanceTimeBySeconds(NodeSessionManager.PENDING_SESSION_TIMEOUT_SECONDS);
    lookupSessionForOutgoingMessage(new InetSocketAddress(9000));

    assertThat(handler.getSessionCount()).isEqualTo(1);
  }

  @SuppressWarnings("unchecked")
  private ExpirationSchedulerFactory createSchedulerFactory() {
    final ExpirationSchedulerFactory factory =
        spy(new ExpirationSchedulerFactory(controlledExecutor(timeController)));
    doAnswer(
            invocation -> {
              final ExpirationScheduler<Object> scheduler =
                  spy((ExpirationScheduler<Object>) invocation.callRealMethod());
              if (invocation.<Long>getArgument(0)
                  == NodeSessionManager.SESSION_CLEANUP_DELAY_SECONDS) {
                sessionExpirySchedulers.add(scheduler);
              }
              return scheduler;
            })
        .when(factory)
        .create(anyLong(), any(TimeUnit.class));
    return factory;
  }

  private NodeSessionManager createHandler() {
    return new NodeSessionManager(
        new LocalNodeRecordStore(
            homeNodeRecord,
            new DefaultSigner(homeNodeInfo.getSecretKey()),
            NodeRecordListener.NOOP,
            NewAddressHandler.NOOP),
        new DefaultSigner(STATIC_NODE_SECRET),
        nodeBucketStorage,
        outgoingPipeline,
        expirationSchedulerFactory,
        false,
        () -> TimeUnit.MILLISECONDS.toNanos(timeController.getTime()));
  }

  /** Opens sessions from distinct remote nodes, each on its own IP address. */
  private void openSessionsFromRemoteNodes(final int count) {
    for (int i = 0; i < count; i++) {
      final byte[] ipAddress = {10, (byte) (i >>> 16), (byte) (i >>> 8), (byte) i};
      try {
        lookupSessionForIncomingMessage(
            Bytes.ofUnsignedInt(i),
            new InetSocketAddress(InetAddress.getByAddress(ipAddress), 30303));
      } catch (final UnknownHostException e) {
        throw new IllegalStateException(e);
      }
    }
  }

  /**
   * Checks that every session is either pending or has its expiry scheduled: with no further
   * lookups, all of them must be gone once both lifecycles have run their course.
   */
  private void assertAllSessionsExpireWhenIdle() {
    advanceTimeBySeconds(
        NodeSessionManager.PENDING_SESSION_TIMEOUT_SECONDS
            + NodeSessionManager.SESSION_CLEANUP_DELAY_SECONDS
            + 1);
    assertThat(handler.getSessionsAwaitingHandshakeCount()).isZero();
    assertThat(handler.getSessionCount()).isZero();
  }

  private void advanceTimeBySeconds(final long seconds) {
    advanceTimeByMillis(TimeUnit.SECONDS.toMillis(seconds));
  }

  private void advanceTimeByMillis(final long millis) {
    timeController.setTime(timeController.getTime() + millis);
  }

  private static ControlledExecutorService controlledExecutor(final TimeController timeController) {
    final ControlledExecutorService executor = new ControlledExecutorServiceImpl();
    executor.setTimeController(timeController);
    return executor;
  }

  private NodeSession lookupSessionForIncomingMessage(
      final Bytes nodeId, final InetSocketAddress remoteSender) {
    return lookupSessionForIncomingMessage(nodeId, remoteSender, handler);
  }

  private NodeSession lookupSessionForIncomingMessage(
      final Bytes nodeId, final InetSocketAddress remoteSender, final NodeSessionManager manager) {
    final Envelope envelope = new Envelope();
    envelope.put(Field.SESSION_LOOKUP, new SessionLookup(nodeId));
    envelope.put(Field.REMOTE_SENDER, remoteSender);
    manager.handle(envelope);

    return envelope.get(Field.SESSION);
  }

  private NodeSession lookupSessionForOutgoingMessage(final InetSocketAddress destination) {
    final Envelope envelope = new Envelope();
    envelope.put(Field.SESSION_LOOKUP, new SessionLookup(NODE_ID));
    envelope.put(
        Field.NODE, SimpleIdentitySchemaInterpreter.createNodeRecord(NODE_ID, destination));
    handler.handle(envelope);

    return envelope.get(Field.SESSION);
  }

  private NodeSession lookupSessionForOutgoingMessage(
      final NodeRecord peerRecord, final NodeSessionManager handlerToUse) {
    final Envelope envelope = new Envelope();
    envelope.put(Field.SESSION_LOOKUP, new SessionLookup(NODE_ID));
    envelope.put(Field.NODE, peerRecord);
    handlerToUse.handle(envelope);

    return envelope.get(Field.SESSION);
  }

  private NodeRecord createDualStackPeerRecord(
      final InetSocketAddress ipv4, final InetSocketAddress ipv6) {
    return SimpleIdentitySchemaInterpreter.createNodeRecord(
        NODE_ID,
        new EnrField(EnrField.IP_V4, Bytes.wrap(ipv4.getAddress().getAddress())),
        new EnrField(EnrField.UDP, ipv4.getPort()),
        new EnrField(EnrField.IP_V6, Bytes.wrap(ipv6.getAddress().getAddress())),
        new EnrField(EnrField.UDP_V6, ipv6.getPort()));
  }
}
