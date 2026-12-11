/*
 * SPDX-License-Identifier: Apache-2.0
 */

package org.ethereum.beacon.discovery.pipeline.handler;

import static com.google.common.base.Preconditions.checkNotNull;

import com.google.common.annotations.VisibleForTesting;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;
import java.util.stream.Stream;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.apache.tuweni.bytes.Bytes;
import org.ethereum.beacon.discovery.crypto.Signer;
import org.ethereum.beacon.discovery.pipeline.AbstractSkippingEnvelopeHandler;
import org.ethereum.beacon.discovery.pipeline.Envelope;
import org.ethereum.beacon.discovery.pipeline.Field;
import org.ethereum.beacon.discovery.pipeline.HandlerUtil;
import org.ethereum.beacon.discovery.pipeline.Pipeline;
import org.ethereum.beacon.discovery.scheduler.ExpirationScheduler;
import org.ethereum.beacon.discovery.scheduler.ExpirationSchedulerFactory;
import org.ethereum.beacon.discovery.schema.NodeRecord;
import org.ethereum.beacon.discovery.schema.NodeSession;
import org.ethereum.beacon.discovery.storage.KBuckets;
import org.ethereum.beacon.discovery.storage.LocalNodeRecordStore;
import org.ethereum.beacon.discovery.type.Bytes12;
import org.ethereum.beacon.discovery.util.Functions;

/**
 * Performs {@link Field#SESSION_LOOKUP} request. Looks up for Node session based on NodeId, which
 * should be in request field and stores it in {@link Field#SESSION} field.
 */
public class NodeSessionManager extends AbstractSkippingEnvelopeHandler {
  static final int SESSION_CLEANUP_DELAY_SECONDS = 180;
  private static final int REQUEST_CLEANUP_DELAY_SECONDS = 60;

  /**
   * How long a session opened by a remote node may stay without a completed handshake. A handshake
   * takes two round trips, so this is generous.
   */
  static final long PENDING_SESSION_TIMEOUT_SECONDS = 10;

  /** How many sessions opened by remote nodes may be waiting for their handshake at once. */
  static final int MAX_PENDING_SESSIONS = 4096;

  /**
   * How many sessions opened from one IP address (any port) may be waiting for their handshake at
   * once, so that a flood from one address only displaces its own sessions.
   */
  static final int MAX_PENDING_SESSIONS_PER_IP = 16;

  /** How often sessions waiting for their handshake are checked for the timeout. */
  static final long PENDING_SESSION_SWEEP_INTERVAL_MILLIS = 1000;

  private static final Logger LOG = LogManager.getLogger(NodeSessionManager.class);
  private final LocalNodeRecordStore localNodeRecordStore;
  private final Signer signer;
  private final KBuckets nodeBucketStorage;
  private final boolean ipv6BindAvailable;

  // Every session in recentSessions follows one of two lifecycles: it is waiting for its handshake
  // (in pendingSessions, bounded) or it has an expiry scheduled in sessionExpirationScheduler.
  // Deciding which, moving a session from one to the other and removing it all happen under lock,
  // so no session is ever left in neither. recentSessions is only written under lock; reads may
  // skip it. Never take a NodeSession's own monitor while holding lock: a thread holding a
  // session's monitor can push into a pipeline and so end up running this handler.
  private final Object lock = new Object();
  private final Map<SessionKey, NodeSession> recentSessions = new ConcurrentHashMap<>();
  private final Map<Bytes12, NodeSession> lastNonceToSession = new ConcurrentHashMap<>();

  // Sessions opened by a remote node that are waiting for their handshake, oldest first. They
  // follow a shorter lifecycle than the sessions in use: see markWaitingForHandshake. Guarded by
  // lock.
  private final LinkedHashMap<SessionKey, PendingSession> pendingSessions = new LinkedHashMap<>();
  // The keys of pendingSessions grouped by remote IP address, oldest first. Guarded by lock.
  private final Map<InetAddress, LinkedHashSet<SessionKey>> pendingSessionsByIp = new HashMap<>();
  private ScheduledFuture<?> pendingSessionSweep; // Guarded by lock
  private final LongSupplier nanoTime;
  private final Pipeline outgoingPipeline;
  private final ExpirationSchedulerFactory expirationSchedulerFactory;
  private final ExpirationScheduler<SessionKey> sessionExpirationScheduler;
  private final ExpirationScheduler<Bytes> requestExpirationScheduler;

  public NodeSessionManager(
      final LocalNodeRecordStore localNodeRecordStore,
      final Signer signer,
      final KBuckets nodeBucketStorage,
      final Pipeline outgoingPipeline,
      final ExpirationSchedulerFactory expirationSchedulerFactory,
      final boolean ipv6BindAvailable) {
    this(
        localNodeRecordStore,
        signer,
        nodeBucketStorage,
        outgoingPipeline,
        expirationSchedulerFactory,
        ipv6BindAvailable,
        System::nanoTime);
  }

  @VisibleForTesting
  NodeSessionManager(
      final LocalNodeRecordStore localNodeRecordStore,
      final Signer signer,
      final KBuckets nodeBucketStorage,
      final Pipeline outgoingPipeline,
      final ExpirationSchedulerFactory expirationSchedulerFactory,
      final boolean ipv6BindAvailable,
      final LongSupplier nanoTime) {
    this.nanoTime = nanoTime;
    this.localNodeRecordStore = localNodeRecordStore;
    this.signer = signer;
    this.nodeBucketStorage = nodeBucketStorage;
    this.outgoingPipeline = outgoingPipeline;
    this.ipv6BindAvailable = ipv6BindAvailable;
    this.expirationSchedulerFactory = expirationSchedulerFactory;
    this.sessionExpirationScheduler =
        expirationSchedulerFactory.create(SESSION_CLEANUP_DELAY_SECONDS, TimeUnit.SECONDS);
    this.requestExpirationScheduler =
        expirationSchedulerFactory.create(REQUEST_CLEANUP_DELAY_SECONDS, TimeUnit.SECONDS);
  }

  /** Starts the periodic check of sessions waiting for their handshake. */
  public void start() {
    synchronized (lock) {
      if (pendingSessionSweep == null) {
        pendingSessionSweep =
            expirationSchedulerFactory.scheduleAtFixedRate(
                this::sweepPendingSessions,
                PENDING_SESSION_SWEEP_INTERVAL_MILLIS,
                TimeUnit.MILLISECONDS);
      }
    }
  }

  public void stop() {
    synchronized (lock) {
      if (pendingSessionSweep != null) {
        pendingSessionSweep.cancel(false);
        pendingSessionSweep = null;
      }
    }
  }

  @Override
  protected void handlePacket(final Envelope envelope) {
    if (!HandlerUtil.requireField(Field.SESSION_LOOKUP, envelope)) {
      return;
    }
    if (envelope.contains(Field.SESSION)) {
      return;
    }
    LOG.trace(
        "Envelope {} in NodeSessionManager, requirements are satisfied!", envelope.getIdString());

    SessionLookup sessionRequest = envelope.get(Field.SESSION_LOOKUP);
    envelope.remove(Field.SESSION_LOOKUP);
    LOG.trace(
        "Envelope {}: Session lookup requested for nodeId {}",
        envelope.getIdString(),
        sessionRequest);

    getOrCreateSession(sessionRequest, envelope)
        .ifPresentOrElse(
            nodeSession -> {
              envelope.put(Field.SESSION, nodeSession);
              LOG.trace(
                  "Session resolved: {} in envelope #{}", nodeSession, envelope.getIdString());
            },
            () ->
                LOG.trace(
                    "Session could not be resolved or created for {}", sessionRequest.getNodeId()));
  }

  private Optional<NodeSession> getOrCreateSession(
      final SessionLookup sessionLookup, final Envelope envelope) {
    return getRemoteSocketAddress(envelope)
        .map(
            remoteSocketAddress -> {
              final SessionKey sessionKey =
                  new SessionKey(sessionLookup.getNodeId(), remoteSocketAddress);
              // The remote node opened the exchange if the packet came in from the network
              final boolean openedByRemote = envelope.get(Field.REMOTE_SENDER) != null;
              final List<NodeSession> removed = new ArrayList<>();
              final NodeSession session;
              synchronized (lock) {
                session = getOrCreateSession(sessionKey, sessionLookup, openedByRemote, removed);
              }
              removed.forEach(this::forgetSession);
              return session;
            });
  }

  /**
   * Finds the session for the key, or creates it, and decides which lifecycle it follows. Only the
   * lookup that creates a session can mark it as waiting for its handshake. Must hold lock.
   */
  private NodeSession getOrCreateSession(
      final SessionKey sessionKey,
      final SessionLookup sessionLookup,
      final boolean openedByRemote,
      final List<NodeSession> removed) {
    final NodeSession existing = recentSessions.get(sessionKey);
    if (existing == null) {
      // Lock order: a session's monitor (the caller may hold one), then lock, then the KBuckets
      // monitor, which createNodeSession takes to look up the node record. Safe only because
      // KBuckets never calls back into a pipeline or this manager while holding its monitor: its
      // liveness pings go out asynchronously through AsyncPinger.
      final NodeSession created = createNodeSession(sessionKey, sessionLookup.getNodeRecord());
      recentSessions.put(sessionKey, created);
      if (openedByRemote) {
        markWaitingForHandshake(sessionKey, created, removed);
      } else {
        scheduleExpiry(sessionKey, created);
      }
      return created;
    }
    if (!openedByRemote || existing.isAuthenticated()) {
      // In use by us, or handshake complete: the normal lifecycle applies, and this lookup keeps
      // the session alive
      startNormalLifecycle(sessionKey, existing);
    }
    // Otherwise a packet from the remote node extends nothing: not the wait for the handshake of a
    // session it opened, nor the expiry of a session we opened and it has not authenticated
    return existing;
  }

  /**
   * Records that a session a remote node opened is waiting for its handshake. It is kept for at
   * most {@link #PENDING_SESSION_TIMEOUT_SECONDS}, checked every {@link
   * #PENDING_SESSION_SWEEP_INTERVAL_MILLIS}. When more than {@link #MAX_PENDING_SESSIONS_PER_IP}
   * from its IP address, or more than {@link #MAX_PENDING_SESSIONS} in all, are waiting, the oldest
   * give way: new sessions are never refused, since an attacker's first contact looks the same as
   * an honest one. All limits count from when the session was opened, so further packets from the
   * remote node do not extend them. Must hold lock.
   */
  private void markWaitingForHandshake(
      final SessionKey sessionKey, final NodeSession session, final List<NodeSession> removed) {
    pendingSessions.put(sessionKey, new PendingSession(session, nanoTime.getAsLong()));
    final LinkedHashSet<SessionKey> sameIp =
        pendingSessionsByIp.computeIfAbsent(sessionKey.getIpAddress(), __ -> new LinkedHashSet<>());
    sameIp.add(sessionKey);
    if (sameIp.size() > MAX_PENDING_SESSIONS_PER_IP) {
      finishHandshakeWait(sameIp.iterator().next(), removed);
    }
    if (pendingSessions.size() > MAX_PENDING_SESSIONS) {
      finishHandshakeWait(pendingSessions.keySet().iterator().next(), removed);
    }
  }

  /**
   * Runs periodically, so that sessions waiting for their handshake time out even when no further
   * packets arrive.
   */
  private void sweepPendingSessions() {
    try {
      final List<NodeSession> removed = new ArrayList<>();
      synchronized (lock) {
        enforceHandshakeWaitTimeout(removed);
      }
      removed.forEach(this::forgetSession);
    } catch (final RuntimeException e) {
      // An exception would stop the periodic task, so log it and carry on
      LOG.error("Failed to check sessions waiting for their handshake", e);
    }
  }

  /** Finishes the wait of every session that has waited too long. Must hold lock. */
  private void enforceHandshakeWaitTimeout(final List<NodeSession> removed) {
    final long oldestAllowed =
        nanoTime.getAsLong() - TimeUnit.SECONDS.toNanos(PENDING_SESSION_TIMEOUT_SECONDS);
    final List<SessionKey> waitedTooLong = new ArrayList<>();
    for (final Map.Entry<SessionKey, PendingSession> entry : pendingSessions.entrySet()) {
      if (entry.getValue().openedAtNanos() - oldestAllowed > 0) {
        // Oldest first, so the rest are younger still
        break;
      }
      waitedTooLong.add(entry.getKey());
    }
    waitedTooLong.forEach(sessionKey -> finishHandshakeWait(sessionKey, removed));
  }

  /**
   * Deletes a session that has stopped waiting, because it waited too long or gave way to a newer
   * one. Only membership of {@link #pendingSessions} is consulted, and that is maintained under
   * lock, so a session's state is never read while another thread is changing it: a session whose
   * handshake completes leaves the wait in {@link #onSessionAuthenticated}, before it publishes
   * AUTHENTICATED. Must hold lock.
   */
  private void finishHandshakeWait(final SessionKey sessionKey, final List<NodeSession> removed) {
    deleteSession(sessionKey, pendingSessions.get(sessionKey).session(), removed);
  }

  /**
   * Called by a session as its handshake completes, and before it publishes AUTHENTICATED, so that
   * a session a remote node opened stops waiting at that moment rather than when a later packet
   * happens to arrive for it. Idempotent.
   */
  // Identity comparison is intentional: only this instance should stop waiting, not a replacement
  // that could compare equal.
  @SuppressWarnings({"ReferenceEquality", "ReferenceComparison"})
  public void onSessionAuthenticated(final NodeSession session) {
    final SessionKey sessionKey = new SessionKey(session.getNodeId(), session.getRemoteAddress());
    synchronized (lock) {
      if (recentSessions.get(sessionKey) == session) {
        startNormalLifecycle(sessionKey, session);
      }
    }
  }

  /** Moves a session to the normal lifecycle, if it was waiting. Must hold lock. */
  private void startNormalLifecycle(final SessionKey sessionKey, final NodeSession session) {
    stopWaitingForHandshake(sessionKey);
    scheduleExpiry(sessionKey, session);
  }

  /** Must hold lock. */
  private void stopWaitingForHandshake(final SessionKey sessionKey) {
    if (pendingSessions.remove(sessionKey) == null) {
      return;
    }
    final InetAddress ipAddress = sessionKey.getIpAddress();
    final LinkedHashSet<SessionKey> sameIp = pendingSessionsByIp.get(ipAddress);
    sameIp.remove(sessionKey);
    if (sameIp.isEmpty()) {
      pendingSessionsByIp.remove(ipAddress);
    }
  }

  /** Schedules, or postpones, the deletion of an idle session. Must hold lock. */
  private void scheduleExpiry(final SessionKey sessionKey, final NodeSession session) {
    sessionExpirationScheduler.put(sessionKey, () -> expireSession(sessionKey, session));
  }

  private void expireSession(final SessionKey sessionKey, final NodeSession session) {
    final boolean removed;
    synchronized (lock) {
      // This is the session's expiry task, so there is nothing to cancel, except when a lookup
      // renewed the session after this task had started. The session is then removed despite the
      // renewal, and the renewed task later finds it gone and does nothing. Known race, kept as is.
      removed = removeSession(sessionKey, session);
    }
    if (removed) {
      forgetSession(session);
    }
  }

  @VisibleForTesting
  int getSessionCount() {
    return recentSessions.size();
  }

  @VisibleForTesting
  int getSessionsAwaitingHandshakeCount() {
    synchronized (lock) {
      return pendingSessions.size();
    }
  }

  public void dropSession(final NodeSession session) {
    final SessionKey sessionKey = new SessionKey(session.getNodeId(), session.getRemoteAddress());
    final List<NodeSession> removed = new ArrayList<>(1);
    synchronized (lock) {
      deleteSession(sessionKey, session, removed);
    }
    removed.forEach(this::forgetSession);
  }

  /**
   * Deletes this session, wherever it is in its lifecycle, unless a newer session has taken its
   * key. Adds it to {@code removed} if deleted, for {@link #forgetSession} once lock is released.
   * Must hold lock.
   */
  private void deleteSession(
      final SessionKey sessionKey, final NodeSession session, final List<NodeSession> removed) {
    if (removeSession(sessionKey, session)) {
      sessionExpirationScheduler.cancel(sessionKey);
      removed.add(session);
    }
  }

  /**
   * Takes the session out of both lifecycles. Returns true if it was still stored under this key: a
   * newer session stored under the same key is a different instance, and stays. Must hold lock.
   */
  private boolean removeSession(final SessionKey sessionKey, final NodeSession session) {
    if (!recentSessions.remove(sessionKey, session)) {
      return false;
    }
    stopWaitingForHandshake(sessionKey);
    return true;
  }

  /**
   * Cleans up after a session that has been taken out of {@link #recentSessions}. It takes the
   * session's own monitor, so it must run without holding lock.
   */
  // Identity comparison on NodeSession is intentional; see the comment in the method body.
  @SuppressWarnings({"ReferenceEquality", "ReferenceComparison"})
  private void forgetSession(final NodeSession removedSession) {
    // Mark inactive to prevent registering any new nonces
    removedSession.markInactive();
    // Clean up ALL nonce mappings for this session. Multiple nonces may be registered when
    // several packets were sent before the handshake completed (see onSessionLastNonceUpdate).
    // Identity comparison is intentional: removedSession is a specific instance, and we must
    // not match a different (e.g. replaced) session that could otherwise compare equal.
    // A session that never sent an ordinary packet has registered none.
    if (removedSession.hasRecentOutboundNonces()) {
      lastNonceToSession.values().removeIf(s -> s == removedSession);
    }
  }

  @VisibleForTesting
  public Optional<NodeSession> getNodeSession(final Bytes nodeId) {
    return recentSessions.entrySet().stream()
        .filter(e -> e.getKey().nodeId.equals(nodeId))
        .map(Map.Entry::getValue)
        .findFirst();
  }

  public Optional<NodeSession> getNodeSessionByLastOutboundNonce(final Bytes12 nonce) {
    return Optional.ofNullable(lastNonceToSession.get(nonce));
  }

  /**
   * Mirrors {@link NodeSession}'s bounded recent-outbound-nonce window. The session passes the
   * nonce evicted from its window (if any) so we can drop the matching {@code lastNonceToSession}
   * entry at the same time. This keeps the map bounded at {@code num_sessions *
   * MAX_RECENT_OUTBOUND_NONCES}.
   */
  public void onSessionLastNonceUpdate(
      final NodeSession session, final Optional<Bytes12> evictedNonce, final Bytes12 newNonce) {
    // Value-conditional remove so a colliding nonce (or a delete-then-evict race with another
    // session that has since reused the nonce) cannot evict the other session's fresh mapping.
    // Mirrors removeNoncesForSession.
    evictedNonce.ifPresent(n -> lastNonceToSession.remove(n, session));
    lastNonceToSession.put(newNonce, session);
  }

  /**
   * Removes the given nonces from {@code lastNonceToSession} when they still map to {@code
   * session}. Called by {@link NodeSession}'s handshake reset so the manager's view stays
   * consistent with the session's bounded recent-nonce window even when the window is cleared en
   * bloc (rather than via single-nonce eviction in {@link #onSessionLastNonceUpdate}).
   *
   * <p>Uses value-conditional removal so a race where the session was already replaced by a new one
   * for the same nonce cannot remove the new mapping.
   */
  public void removeNoncesForSession(final NodeSession session, final Collection<Bytes12> nonces) {
    for (Bytes12 nonce : nonces) {
      lastNonceToSession.remove(nonce, session);
    }
  }

  private NodeSession createNodeSession(
      final SessionKey key, final Optional<NodeRecord> suppliedNodeRecord) {
    final Optional<NodeRecord> nodeRecord =
        suppliedNodeRecord.or(() -> nodeBucketStorage.getNode(key.nodeId));
    final SecureRandom random = Functions.getRandom();
    return new NodeSession(
        key.nodeId,
        nodeRecord,
        key.remoteSocketAddress,
        this,
        localNodeRecordStore,
        signer,
        nodeBucketStorage,
        outgoingPipeline::push,
        random,
        requestExpirationScheduler);
  }

  private Optional<InetSocketAddress> getRemoteSocketAddress(final Envelope envelope) {
    return Optional.ofNullable(envelope.get(Field.REMOTE_SENDER))
        .or(
            () -> {
              final NodeRecord nodeRecord = envelope.get(Field.NODE);
              final NodeRecord homeNodeRecord = localNodeRecordStore.getLocalNodeRecord();
              final Optional<InetSocketAddress> homeUdpAddress = homeNodeRecord.getUdpAddress();
              final Optional<InetSocketAddress> homeUdp6Address = homeNodeRecord.getUdp6Address();
              // Prefer IPv6 outbound when the home record advertises IPv6 OR when an IPv6 socket
              // is bound but the home record has not (yet) advertised IPv6 — the latter case
              // matters for IPv6 external-address auto-discovery, where we must dial IPv6 in order
              // to receive PONGs reporting our IPv6 source address.
              final boolean preferIpv6Outbound = homeUdp6Address.isPresent() || ipv6BindAvailable;
              if (homeUdpAddress.isPresent() && preferIpv6Outbound) {
                return nodeRecord.getUdp6Address().or(nodeRecord::getUdpAddress);
              } else if (preferIpv6Outbound) {
                return nodeRecord.getUdp6Address();
              } else {
                return nodeRecord.getUdpAddress();
              }
            });
  }

  public Stream<NodeRecord> streamActiveSessions() {
    return recentSessions.values().stream()
        .filter(NodeSession::isAuthenticated)
        .flatMap(session -> session.getNodeRecord().stream());
  }

  private record PendingSession(NodeSession session, long openedAtNanos) {}

  private static class SessionKey {
    private final Bytes nodeId;
    private final InetSocketAddress remoteSocketAddress;

    private SessionKey(final Bytes nodeId, final InetSocketAddress remoteSocketAddress) {
      checkNotNull(remoteSocketAddress);
      this.nodeId = nodeId;
      this.remoteSocketAddress = remoteSocketAddress;
    }

    private InetAddress getIpAddress() {
      return remoteSocketAddress.getAddress();
    }

    @Override
    public boolean equals(final Object o) {
      if (this == o) {
        return true;
      }
      if (o == null || getClass() != o.getClass()) {
        return false;
      }
      final SessionKey that = (SessionKey) o;
      return Objects.equals(nodeId, that.nodeId)
          && Objects.equals(remoteSocketAddress, that.remoteSocketAddress);
    }

    @Override
    public int hashCode() {
      return Objects.hash(nodeId, remoteSocketAddress);
    }
  }
}
