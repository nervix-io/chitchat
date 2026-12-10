#![allow(clippy::type_complexity)]
#![allow(clippy::derive_partial_eq_without_eq)]

mod configuration;
mod delta;
mod digest;
mod failure_detector;
mod listener;
mod message;
mod randomness;
pub(crate) mod serialize;
mod server;
mod state;
pub mod transport;
mod types;

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::iter::once;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, Ordering};

use delta::Delta;
use failure_detector::FailureDetector;
pub use failure_detector::FailureDetectorConfig;
pub use listener::ListenerHandle;
use rand::seq::SliceRandom;
pub use serialize::{Deserializable, Serializable};
use tokio::sync::watch;
use tokio_stream::wrappers::WatchStream;
use tracing::{error, info, warn};

pub use self::configuration::{CatchupCallback, ChitchatConfig};
pub use self::digest::digest_entry_len;
pub use self::state::{ClusterStateSnapshot, NodeState};
use crate::digest::{DIGEST_COUNT_LEN, Digest, NodeDigest};
pub use crate::message::ChitchatMessage;
use crate::randomness::MessageRandomness;
use crate::server::MemberOrder;
#[cfg(feature = "seeded-gossip")]
pub use crate::server::spawn_chitchat_with_seed;
pub use crate::server::{ChitchatHandle, spawn_chitchat};
use crate::state::{ClusterState, DeltaScope};
pub use crate::types::{ChitchatId, DeletionStatus, Heartbeat, Version, VersionedValue};

/// Maximum UDP datagram payload size (in bytes).
///
/// Note that 65KB typically won't fit in a single IP packet,
/// so long messages will be sent over several IP fragments of MTU size.
///
/// We pick a large payload size because at the moment because
/// we send the self digest "in full", unless it exceeds [`MAX_DIGEST_LEN`].
/// An Ethernet frame size of 1400B would limit us to 20 nodes
/// or so.
pub const MAX_UDP_DATAGRAM_PAYLOAD_SIZE: usize = 65_507;

/// Bytes the type of a message takes.
const MESSAGE_TYPE_LEN: usize = 1;

/// Bytes of a SynAck kept for its delta, however many nodes its digest describes. Without them, a
/// node whose digest filled the message could not answer a peer with any state, and building its
/// answer panicked.
pub const DELTA_RESERVE_LEN: usize = 8 * 1024;

/// The largest digest a message carries: what the message type and the reserve for a delta leave
/// of the largest payload. A Syn's cluster id fits in the same reserve.
///
/// [`digest_entry_len`] gives the bytes one entry takes, after the two bytes the number of entries
/// takes.
pub const MAX_DIGEST_LEN: usize =
    MAX_UDP_DATAGRAM_PAYLOAD_SIZE - MESSAGE_TYPE_LEN - DELTA_RESERVE_LEN;

/// Returns how many nodes one digest describes when each of their ids takes `node_id_len` bytes and
/// each of their gossip addresses is IPv6 (`ipv6`) or IPv4. A digest that describes more of them
/// would not fit a message.
pub const fn max_digest_entries(node_id_len: usize, ipv6: bool) -> usize {
    (MAX_DIGEST_LEN - DIGEST_COUNT_LEN) / digest_entry_len(node_id_len, ipv6)
}

/// To prevent dead nodes from being recorded again after deletion,
/// we keep a local memory of the last nodes that were garbage collected.
pub(crate) const GARBAGE_COLLECTED_NODE_HISTORY_SIZE: NonZeroUsize =
    NonZeroUsize::new(500).unwrap();

pub struct Chitchat {
    config: ChitchatConfig,
    cluster_state: ClusterState,
    failure_detector: FailureDetector,
    /// Notifies listeners when a change has occurred in the set of live nodes.
    previous_live_nodes: HashMap<ChitchatId, Version>,
    live_nodes_watcher_tx: watch::Sender<BTreeMap<ChitchatId, NodeState>>,
    live_nodes_watcher_rx: watch::Receiver<BTreeMap<ChitchatId, NodeState>>,
    /// Whether the live nodes did not all fit in the last digest, so that it is logged once.
    digest_leaves_live_nodes_out: AtomicBool,
}

/// A node's digest, with whether nodes it would otherwise share are missing from it.
struct OwnDigest {
    digest: Digest,
    leaves_nodes_out: bool,
}

impl OwnDigest {
    /// Returns the digest if it leaves nodes out.
    fn leaving_nodes_out(&self) -> Option<&Digest> {
        self.leaves_nodes_out.then_some(&self.digest)
    }
}

/// The nodes a digest of a limited length describes.
struct DigestSelection<'a> {
    remaining_len: usize,
    chitchat_ids: Vec<&'a ChitchatId>,
}

impl<'a> DigestSelection<'a> {
    fn new(max_len: usize) -> Self {
        Self {
            remaining_len: max_len.saturating_sub(DIGEST_COUNT_LEN),
            chitchat_ids: Vec::new(),
        }
    }

    fn entry_len(chitchat_id: &ChitchatId) -> usize {
        chitchat_id.serialized_len() + NodeDigest::SERIALIZED_LEN
    }

    /// Adds a node whether or not it fits.
    fn add(&mut self, chitchat_id: &'a ChitchatId) {
        self.remaining_len = self
            .remaining_len
            .saturating_sub(Self::entry_len(chitchat_id));
        self.chitchat_ids.push(chitchat_id);
    }

    /// Adds a node if it fits, and returns whether it did.
    fn try_add(&mut self, chitchat_id: &'a ChitchatId) -> bool {
        if Self::entry_len(chitchat_id) > self.remaining_len {
            return false;
        }
        self.add(chitchat_id);
        true
    }
}

impl Chitchat {
    pub fn with_chitchat_id_and_seeds(
        config: ChitchatConfig,
        seed_addrs: watch::Receiver<HashSet<SocketAddr>>,
        initial_key_values: Vec<(String, String)>,
    ) -> Self {
        let failure_detector = FailureDetector::new(config.failure_detector_config.clone());
        let previous_live_nodes = HashMap::new();
        let (live_nodes_watcher_tx, live_nodes_watcher_rx) = watch::channel(BTreeMap::new());
        let mut chitchat = Chitchat {
            config,
            cluster_state: ClusterState::with_seed_addrs(seed_addrs),
            failure_detector,
            previous_live_nodes,
            live_nodes_watcher_tx,
            live_nodes_watcher_rx,
            digest_leaves_live_nodes_out: AtomicBool::new(false),
        };

        let self_node_state = chitchat.self_node_state();

        // Immediately mark the node as alive to ensure it responds to SYN messages.
        self_node_state.inc_heartbeat();

        // Set initial key/value pairs.
        for (key, value) in initial_key_values {
            self_node_state.set(key, value);
        }
        chitchat
    }

    #[cfg(test)]
    pub(crate) fn create_syn_message(&self) -> ChitchatMessage {
        self.syn_message(&mut MessageRandomness::default())
    }

    pub(crate) fn syn_message(&self, randomness: &mut MessageRandomness) -> ChitchatMessage {
        let scheduled_for_deletion: HashSet<_> = self.scheduled_for_deletion_nodes().collect();
        // A Syn carries the cluster id instead of a delta.
        let max_digest_len = MAX_UDP_DATAGRAM_PAYLOAD_SIZE
            .saturating_sub(MESSAGE_TYPE_LEN + self.config.cluster_id.serialized_len())
            .min(MAX_DIGEST_LEN);
        let digest = self
            .compute_digest(&scheduled_for_deletion, max_digest_len, randomness)
            .digest;
        ChitchatMessage::Syn {
            cluster_id: self.config.cluster_id.clone(),
            digest,
        }
    }

    /// Digest contains important information about the list of members in
    /// the cluster.
    fn report_heartbeats_in_digest(&mut self, digest: &Digest) {
        for (chitchat_id, node_digest) in &digest.node_digests {
            self.report_heartbeat(chitchat_id, node_digest.heartbeat);
        }
    }

    fn process_delta(&mut self, delta: Delta) {
        let was_reset_triggered = self.cluster_state.apply_delta(delta);
        if was_reset_triggered {
            if let Some(catchup_callback) = &self.config.catchup_callback {
                info!("executing catch-up callback");
                catchup_callback();
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn process_message(&mut self, msg: ChitchatMessage) -> Option<ChitchatMessage> {
        self.reply_to_message(msg, &mut MessageRandomness::default())
    }

    pub(crate) fn reply_to_message(
        &mut self,
        msg: ChitchatMessage,
        randomness: &mut MessageRandomness,
    ) -> Option<ChitchatMessage> {
        self.update_self_heartbeat();

        match msg {
            ChitchatMessage::Syn { cluster_id, digest } => {
                if cluster_id != self.cluster_id() {
                    warn!(
                        our_cluster_id=%self.cluster_id(),
                        their_cluster_id=%cluster_id,
                        "received SYN message addressed to a different cluster"
                    );
                    return Some(ChitchatMessage::BadCluster);
                }
                self.report_heartbeats_in_digest(&digest);
                let scheduled_for_deletion: HashSet<_> =
                    self.scheduled_for_deletion_nodes().collect();
                let self_digest =
                    self.compute_digest(&scheduled_for_deletion, MAX_DIGEST_LEN, randomness);
                let delta_mtu = MAX_UDP_DATAGRAM_PAYLOAD_SIZE
                    .saturating_sub(MESSAGE_TYPE_LEN + self_digest.digest.serialized_len());
                let delta = self.cluster_state.compute_partial_delta(
                    &digest,
                    delta_mtu,
                    &DeltaScope {
                        scheduled_for_deletion: &scheduled_for_deletion,
                        is_live: &|chitchat_id| self.is_live(chitchat_id),
                        own_digest: self_digest.leaving_nodes_out(),
                    },
                    randomness,
                );
                Some(ChitchatMessage::SynAck {
                    digest: self_digest.digest,
                    delta,
                })
            }
            ChitchatMessage::SynAck { digest, delta } => {
                self.report_heartbeats_in_digest(&digest);
                self.process_delta(delta);
                let scheduled_for_deletion =
                    self.scheduled_for_deletion_nodes().collect::<HashSet<_>>();
                // The peer knows the nodes the Syn that started this exchange described.
                let self_digest =
                    self.compute_digest(&scheduled_for_deletion, MAX_DIGEST_LEN, randomness);
                let delta = self.cluster_state.compute_partial_delta(
                    &digest,
                    MAX_UDP_DATAGRAM_PAYLOAD_SIZE - MESSAGE_TYPE_LEN,
                    &DeltaScope {
                        scheduled_for_deletion: &scheduled_for_deletion,
                        is_live: &|chitchat_id| self.is_live(chitchat_id),
                        own_digest: self_digest.leaving_nodes_out(),
                    },
                    randomness,
                );
                Some(ChitchatMessage::Ack { delta })
            }
            ChitchatMessage::Ack { delta } => {
                self.process_delta(delta);
                None
            }
            ChitchatMessage::BadCluster => {
                warn!("message rejected by peer: wrong cluster");
                None
            }
            #[cfg(test)]
            ChitchatMessage::PanicForTest => {
                panic!("panic message received");
            }
        }
    }

    fn gc_keys_marked_for_deletion(&mut self) {
        self.cluster_state
            .gc_keys_marked_for_deletion(self.config.marked_for_deletion_grace_period);
    }

    /// Reports heartbeats to the failure detector for nodes in the delta for which we received an
    /// update.
    fn report_heartbeat(&mut self, chitchat_id: &ChitchatId, heartbeat: Heartbeat) {
        if chitchat_id == self.self_chitchat_id() {
            return;
        }

        let should_init_if_absent = self
            .cluster_state
            .last_heartbeat_if_deleted(chitchat_id)
            .map(|last_heartbeat| last_heartbeat < heartbeat)
            .unwrap_or(true);

        let node_state = if should_init_if_absent {
            self.cluster_state.node_state_mut_or_init(chitchat_id)
        } else if let Some(node_state) = self.cluster_state.node_state_mut(chitchat_id) {
            node_state
        } else {
            return;
        };

        if node_state.try_set_heartbeat(heartbeat) {
            self.failure_detector.report_heartbeat(chitchat_id);
        }
    }

    #[cfg(test)]
    pub(crate) fn update_nodes_liveness(&mut self) {
        self.update_membership(MemberOrder::Unspecified);
    }

    /// Marks the node as dead or alive depending on the new phi values and updates the live nodes
    /// watcher accordingly.
    pub(crate) fn update_membership(&mut self, member_order: MemberOrder) {
        for chitchat_id in self.cluster_state.nodes() {
            if chitchat_id != self.self_chitchat_id() {
                self.failure_detector.update_node_liveness(chitchat_id);
            }
        }
        let current_live_nodes = self
            .live_nodes()
            .flat_map(|chitchat_id| {
                if let Some(node_state) = self.node_state(chitchat_id) {
                    return Some((chitchat_id.clone(), node_state.max_version()));
                }
                warn!("node state for {chitchat_id:?} is absent");
                None
            })
            .collect::<HashMap<_, _>>();

        if self.previous_live_nodes != current_live_nodes {
            let live_nodes = current_live_nodes
                .keys()
                .cloned()
                .flat_map(|chitchat_id| {
                    let node_state = self.node_state(&chitchat_id)?;
                    if let Some(liveness_extra_predicate) = &self.config.extra_liveness_predicate {
                        if !liveness_extra_predicate(node_state) {
                            return None;
                        }
                    }
                    Some((chitchat_id, node_state.clone()))
                })
                .collect::<BTreeMap<_, _>>();
            self.previous_live_nodes = current_live_nodes;

            if self.live_nodes_watcher_tx.send(live_nodes).is_err() {
                error!(current_node = ?self.self_chitchat_id(), "error while reporting membership change event.")
            }
        }
        // Perform garbage collection.
        // Removal order determines which members fit in the bounded history of collected nodes.
        let garbage_collected_nodes =
            member_order.collected_nodes(self.failure_detector.garbage_collect());
        for chitchat_id in &garbage_collected_nodes {
            if chitchat_id != self.self_chitchat_id() {
                self.cluster_state.remove_node(chitchat_id);
            } else {
                error!("self node was marked dead, please report");
            }
        }
    }

    pub fn node_states(&self) -> &BTreeMap<ChitchatId, NodeState> {
        self.cluster_state.node_states()
    }

    pub fn node_state(&self, chitchat_id: &ChitchatId) -> Option<&NodeState> {
        self.cluster_state.node_state(chitchat_id)
    }

    pub fn self_node_state(&mut self) -> &mut NodeState {
        self.cluster_state
            .node_state_mut_or_init(&self.config.chitchat_id)
    }

    /// Returns the set of nodes considered alive by the failure detector. It includes the
    /// current node (also called "self node"), which is always considered alive.
    pub fn live_nodes(&self) -> impl Iterator<Item = &ChitchatId> {
        once(self.self_chitchat_id()).chain(self.failure_detector.live_nodes())
    }

    /// Returns a watch stream for monitoring changes in the cluster.
    ///
    /// The stream will emit a new value whenever a node:
    /// - joins the cluster
    /// - leaves the cluster
    /// - updates its max version
    ///
    /// Heartbeats are not notified.
    pub fn live_nodes_watch_stream(&self) -> WatchStream<BTreeMap<ChitchatId, NodeState>> {
        WatchStream::new(self.live_nodes_watcher_rx.clone())
    }

    pub fn live_nodes_watcher(&self) -> watch::Receiver<BTreeMap<ChitchatId, NodeState>> {
        self.live_nodes_watcher_rx.clone()
    }

    /// Returns the set of nodes considered dead by the failure detector.
    pub fn dead_nodes(&self) -> impl Iterator<Item = &ChitchatId> {
        self.failure_detector.dead_nodes()
    }

    /// Returns the set of nodes considered dead by the failure detector.
    pub fn scheduled_for_deletion_nodes(&self) -> impl Iterator<Item = &ChitchatId> {
        self.failure_detector.scheduled_for_deletion_nodes()
    }

    /// Returns the set of seed nodes.
    pub fn seed_nodes(&self) -> HashSet<SocketAddr> {
        self.cluster_state.seed_addrs()
    }

    pub fn cluster_id(&self) -> &str {
        &self.config.cluster_id
    }

    /// Returns the current node's Chitchat ID.
    pub fn self_chitchat_id(&self) -> &ChitchatId {
        &self.config.chitchat_id
    }

    /// Returns whether this node considers the node live. It always considers itself live.
    fn is_live(&self, chitchat_id: &ChitchatId) -> bool {
        chitchat_id == self.self_chitchat_id() || self.failure_detector.is_live(chitchat_id)
    }

    /// Returns a serializable snapshot of the cluster state.
    pub fn state_snapshot(&self) -> ClusterStateSnapshot {
        ClusterStateSnapshot::from(&self.cluster_state)
    }

    /// Fast forward the entire node state.
    ///
    /// This method is meant to be called as a follow up to a
    /// [`ChitchatConfig::catchup_callback`], to communicate back the caught up
    /// state to Chitchat.
    ///
    /// Updated key-values will see their listeners called. The order of calls
    /// is arbitrary.
    ///
    /// Existing key-values that are not present in `key_values` will be deleted
    /// (not marked with a tombstone).
    ///
    /// A node state that doesn't exist will be created, except if it was
    /// recently deleted and garbage collected. We leave the responsibility of
    /// forcing the garbage collected node's recreation to the regular chitchat
    /// heartbeat protocol.
    pub fn reset_node_state_if_update(
        &mut self,
        chitchat_id: &ChitchatId,
        key_values: impl Iterator<Item = (String, VersionedValue)>,
        max_version: Version,
        last_gc_version: Version,
    ) {
        let should_init_if_absent = self
            .cluster_state
            .last_heartbeat_if_deleted(chitchat_id)
            .is_none();

        let node_state = if should_init_if_absent {
            self.cluster_state.node_state_mut_or_init(chitchat_id)
        } else if let Some(node_state) = self.cluster_state.node_state_mut(chitchat_id) {
            node_state
        } else {
            info!("skip reset_node_state because the node was recently garbage collected");
            return;
        };

        if node_state.max_version() >= max_version {
            info!("attempted to reset node, but node is already up to date");
            return;
        }

        if max_version < node_state.last_gc_version() {
            // It is possible to have gc_version > max_version when we are catching up.
            // If we reach this point, we probably went through a reset via chitchat gossip.
            //
            // Now we are trying to reset our state via grpc gossip, but the new state is already
            // be out of date.
            warn!(
                node_max_version = node_state.max_version(),
                node_last_gc_version = node_state.last_gc_version(),
                delta_max_version = max_version,
                delta_last_gc_version = last_gc_version,
                "attempted to reset node with an obsolete state"
            );
            return;
        }

        let monotonic_property_before = node_state.monotonic_property();

        // We make sure that the node is listed in the failure detector,
        // so that we won't forget to GC the state.
        //
        // We don't report the heartbeat however, to make sure that we
        // avoid identifying resetted node as alive.
        self.failure_detector
            .get_or_create_sampling_window(chitchat_id);

        // We don't want to call listeners for keys that are already up to date so we must do this
        // dance instead of clearing the node state and then setting the new values.
        let mut previous_keys: HashSet<String> = node_state
            .key_values_including_deleted()
            .map(|(key, _)| key.to_string())
            .collect();
        for (key, value) in key_values {
            previous_keys.remove(&key);
            node_state.set_versioned_value(key, value)
        }
        for key in previous_keys {
            node_state.remove_key_value_internal(&key);
        }
        node_state.set_last_gc_version(last_gc_version);

        let monotonic_property_after = node_state.monotonic_property();

        assert!(monotonic_property_after > monotonic_property_before);
    }

    pub(crate) fn update_self_heartbeat(&mut self) {
        self.self_node_state().inc_heartbeat();
    }

    pub(crate) fn cluster_state(&self) -> &ClusterState {
        &self.cluster_state
    }

    /// Computes this node's digest, which is at most `max_len` bytes long.
    ///
    /// It describes every node this node shares if they fit. Otherwise it describes this node and
    /// then as many others as fit, most important first: the nodes this node considers live, the
    /// nodes it has not assessed yet, and the nodes it considers dead, from the latest death to the
    /// earliest. Nodes scheduled for deletion are never described.
    ///
    /// When the live nodes do not all fit, each digest describes a random part of them, so that
    /// all of them are described over several messages.
    fn compute_digest(
        &self,
        scheduled_for_deletion: &HashSet<&ChitchatId>,
        max_len: usize,
        randomness: &mut MessageRandomness,
    ) -> OwnDigest {
        let is_shared = |chitchat_id: &&ChitchatId| !scheduled_for_deletion.contains(chitchat_id);
        let shared_len: usize = self
            .cluster_state
            .nodes()
            .filter(is_shared)
            .map(DigestSelection::entry_len)
            .sum();
        if DIGEST_COUNT_LEN + shared_len <= max_len {
            self.report_live_nodes_left_out(0);
            return OwnDigest {
                digest: self
                    .cluster_state
                    .digest_of(self.cluster_state.nodes().filter(is_shared)),
                leaves_nodes_out: false,
            };
        }

        let self_chitchat_id = self.self_chitchat_id();
        let times_of_death = self.failure_detector.times_of_death();
        let mut live_chitchat_ids = Vec::new();
        let mut other_chitchat_ids = Vec::new();
        for chitchat_id in self.cluster_state.nodes().filter(is_shared) {
            if chitchat_id == self_chitchat_id {
                continue;
            }
            if self.failure_detector.is_live(chitchat_id) {
                live_chitchat_ids.push(chitchat_id);
            } else {
                let time_of_death = times_of_death.get(chitchat_id).copied();
                other_chitchat_ids.push((chitchat_id, time_of_death));
            }
        }

        let mut selection = DigestSelection::new(max_len);
        // The peers learn this node's heartbeat from its own entry.
        selection.add(self_chitchat_id);

        let live_len: usize = live_chitchat_ids
            .iter()
            .copied()
            .map(DigestSelection::entry_len)
            .sum();
        if live_len > selection.remaining_len {
            live_chitchat_ids.shuffle(&mut randomness.rng());
        }
        let mut num_live_nodes_left_out = 0;
        for chitchat_id in live_chitchat_ids {
            if !selection.try_add(chitchat_id) {
                num_live_nodes_left_out += 1;
            }
        }
        self.report_live_nodes_left_out(num_live_nodes_left_out);

        // Nodes that were never assessed come first, then the most recently dead ones.
        other_chitchat_ids.sort_unstable_by_key(|&(chitchat_id, time_of_death)| {
            (time_of_death.is_some(), Reverse(time_of_death), chitchat_id)
        });
        for (chitchat_id, _) in other_chitchat_ids {
            selection.try_add(chitchat_id);
        }
        OwnDigest {
            digest: self.cluster_state.digest_of(selection.chitchat_ids),
            leaves_nodes_out: true,
        }
    }

    /// Logs when the live nodes stop, or start again, to all fit in a digest.
    fn report_live_nodes_left_out(&self, num_live_nodes_left_out: usize) {
        let leaves_out = num_live_nodes_left_out > 0;
        if self
            .digest_leaves_live_nodes_out
            .swap(leaves_out, Ordering::Relaxed)
            == leaves_out
        {
            return;
        }
        if leaves_out {
            warn!(
                num_live_nodes_left_out,
                "the live nodes do not all fit in a gossip digest, so each digest describes a \
                 part of them"
            );
        } else {
            info!("the live nodes all fit in a gossip digest again");
        }
    }

    /// Subscribes a callback that will be called every time a key matching the supplied prefix
    /// is inserted or updated.
    ///
    /// Disclaimer:
    /// The callback is required to be as light as possible.
    /// In particular,
    /// - it should not access the cluster state (as it is locked at the moment of the execution of
    ///   the callback.
    /// - it should be fast: the callback is executed in an async context.
    ///
    /// The callback is called with a [`KeyChangeEvent`] that contains the key stripped of the
    /// prefix, the new value and the node that owns this key/value.
    ///
    /// Deleted keys are not notified.
    #[must_use]
    pub fn subscribe_event(
        &self,
        key_prefix: impl ToString,
        callback: impl Fn(KeyChangeEvent) + 'static + Send + Sync,
    ) -> ListenerHandle {
        self.cluster_state()
            .listeners
            .subscribe_event(key_prefix, callback)
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct KeyChangeEvent<'a> {
    /// The matching key without the prefix used to subscribe to the event.
    pub key: &'a str,
    /// The new value.
    pub value: &'a str,
    /// The node for which the event was triggered.
    pub node: &'a ChitchatId,
}

impl KeyChangeEvent<'_> {
    fn strip_key_prefix(&self, prefix: &str) -> Option<KeyChangeEvent> {
        let key_without_prefix = self.key.strip_prefix(prefix)?;
        Some(KeyChangeEvent {
            key: key_without_prefix,
            value: self.value,
            node: self.node,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::ops::{Add, RangeInclusive};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use rand::RngExt;
    use rand::distr::Alphanumeric;
    use tokio::sync::Mutex;
    use tokio::time;
    use tokio_stream::StreamExt;

    use super::*;
    use crate::server::{ChitchatHandle, spawn_chitchat};
    use crate::transport::{ChannelTransport, Transport};

    const DEAD_NODE_GRACE_PERIOD: Duration = Duration::from_secs(20);

    fn run_chitchat_handshake(initiating_node: &mut Chitchat, peer_node: &mut Chitchat) {
        let syn_message = initiating_node.create_syn_message();
        let syn_ack_message = peer_node.process_message(syn_message).unwrap();
        let ack_message = initiating_node.process_message(syn_ack_message).unwrap();
        assert!(peer_node.process_message(ack_message).is_none());
    }

    /// Checks that all of the non-deleted key-values pairs are the same in
    /// lhs and rhs.
    ///
    /// This does NOT check for deleted KVs.
    #[track_caller]
    fn assert_cluster_state_eq(lhs: &NodeState, rhs: &NodeState) {
        assert_eq!(lhs.num_key_values(), rhs.num_key_values());
        for (key, value) in lhs.key_values() {
            assert_eq!(rhs.get(key), Some(value));
        }
    }

    #[track_caller]
    fn assert_nodes_sync(nodes: &[&Chitchat]) {
        let first_node_states = nodes[0].cluster_state.node_states();
        for other_node in nodes.iter().skip(1) {
            let node_states = other_node.cluster_state.node_states();
            assert_eq!(first_node_states.len(), node_states.len());
            for (key, value) in first_node_states {
                assert_cluster_state_eq(value, node_states.get(key).unwrap());
            }
        }
    }

    async fn start_node_with_config(
        transport: &dyn Transport,
        config: ChitchatConfig,
    ) -> ChitchatHandle {
        let initial_kvs: Vec<(String, String)> = Vec::new();
        spawn_chitchat(config, initial_kvs, transport)
            .await
            .unwrap()
    }

    async fn start_node(
        chitchat_id: ChitchatId,
        seeds: &[String],
        transport: &dyn Transport,
    ) -> ChitchatHandle {
        let config = ChitchatConfig {
            chitchat_id: chitchat_id.clone(),
            cluster_id: "default-cluster".to_string(),
            gossip_interval: Duration::from_millis(100),
            listen_addr: chitchat_id.gossip_advertise_addr,
            seed_nodes: seeds.to_vec(),
            failure_detector_config: FailureDetectorConfig {
                dead_node_grace_period: DEAD_NODE_GRACE_PERIOD,
                phi_threshold: 5.0,
                initial_interval: Duration::from_millis(100),
                ..Default::default()
            },
            marked_for_deletion_grace_period: Duration::from_secs(3_600),
            catchup_callback: None,
            extra_liveness_predicate: None,
        };
        start_node_with_config(transport, config).await
    }

    async fn setup_nodes(
        port_range: RangeInclusive<u16>,
        transport: &dyn Transport,
    ) -> Vec<ChitchatHandle> {
        let chitchat_ids: Vec<ChitchatId> = port_range.map(ChitchatId::for_local_test).collect();
        let node_without_seed = start_node(chitchat_ids[0].clone(), &[], transport).await;
        let mut chitchat_handlers: Vec<ChitchatHandle> = vec![node_without_seed];
        for chitchat_id in &chitchat_ids[1..] {
            let seeds = chitchat_ids
                .iter()
                .filter(|&peer_id| peer_id != chitchat_id)
                .map(|peer_id| peer_id.gossip_advertise_addr.to_string())
                .collect::<Vec<_>>();
            chitchat_handlers.push(start_node(chitchat_id.clone(), &seeds, transport).await);
        }
        chitchat_handlers
    }

    async fn shutdown_nodes(nodes: Vec<ChitchatHandle>) -> anyhow::Result<()> {
        for node in nodes {
            node.shutdown().await?;
        }
        Ok(())
    }

    async fn wait_for_chitchat_state(
        chitchat: Arc<Mutex<Chitchat>>,
        expected_nodes: &[ChitchatId],
    ) {
        let expected_nodes = expected_nodes.iter().collect::<HashSet<_>>();
        let mut live_nodes_watcher =
            chitchat
                .lock()
                .await
                .live_nodes_watch_stream()
                .skip_while(|live_nodes| {
                    if live_nodes.len() != expected_nodes.len() {
                        return true;
                    }
                    let live_nodes = live_nodes.keys().collect::<HashSet<_>>();
                    live_nodes != expected_nodes
                });
        tokio::time::timeout(Duration::from_secs(60), async move {
            live_nodes_watcher.next().await.unwrap();
        })
        .await
        .unwrap();
    }

    /// Returns the widest node identity there is: a 128-byte name and an IPv6 address.
    fn widest_chitchat_id(index: usize) -> ChitchatId {
        let node_id = format!("{index:0>128}");
        assert_eq!(node_id.len(), 128);
        let gossip_advertise_addr: SocketAddr = (std::net::Ipv6Addr::LOCALHOST, 1_000).into();
        ChitchatId::new(node_id, index as u64, gossip_advertise_addr)
    }

    fn new_chitchat(port: u16) -> Chitchat {
        Chitchat::with_chitchat_id_and_seeds(
            ChitchatConfig::for_test(port),
            watch::channel(Default::default()).1,
            Vec::new(),
        )
    }

    /// Adds nodes this node never heard a heartbeat from.
    fn add_nodes(chitchat: &mut Chitchat, chitchat_ids: impl IntoIterator<Item = ChitchatId>) {
        for chitchat_id in chitchat_ids {
            chitchat.cluster_state.node_state_mut_or_init(&chitchat_id);
        }
    }

    /// Adds nodes the failure detector declares dead now.
    fn add_dead_nodes(chitchat: &mut Chitchat, chitchat_ids: impl IntoIterator<Item = ChitchatId>) {
        add_nodes(chitchat, chitchat_ids);
        chitchat.update_nodes_liveness();
    }

    /// Adds nodes the failure detector considers live. The clock has to be paused.
    async fn add_live_nodes(
        chitchat: &mut Chitchat,
        chitchat_ids: impl IntoIterator<Item = ChitchatId> + Clone,
    ) {
        // The first heartbeat only sets the value, and the detector needs an interval.
        for heartbeat in 1..=3 {
            for chitchat_id in chitchat_ids.clone() {
                chitchat.report_heartbeat(&chitchat_id, Heartbeat(heartbeat));
            }
            tokio::time::advance(Duration::from_secs(1)).await;
        }
        chitchat.update_nodes_liveness();
    }

    fn digest_chitchat_ids(digest: &Digest) -> Vec<&ChitchatId> {
        digest.node_digests.keys().collect()
    }

    fn compute_digest(chitchat: &Chitchat, max_len: usize) -> Digest {
        let scheduled_for_deletion: HashSet<_> = chitchat.scheduled_for_deletion_nodes().collect();
        chitchat
            .compute_digest(
                &scheduled_for_deletion,
                max_len,
                &mut MessageRandomness::default(),
            )
            .digest
    }

    /// The length of a digest with `num_entries` entries of nodes named like the test nodes, which
    /// all have a 10-byte name and an IPv4 address.
    fn digest_len(num_entries: usize) -> usize {
        DIGEST_COUNT_LEN + num_entries * digest_entry_len(10, false)
    }

    #[cfg(feature = "seeded-gossip")]
    #[tokio::test(start_paused = true)]
    async fn seeded_digest_repeats_which_live_nodes_fit() {
        use rand::SeedableRng;
        use rand::rngs::SmallRng;

        let mut chitchat = new_chitchat(10_000);
        add_live_nodes(
            &mut chitchat,
            (10_001..=10_016).map(ChitchatId::for_local_test),
        )
        .await;
        let scheduled = HashSet::new();
        let digest = |seed| {
            let mut randomness = MessageRandomness::seeded(SmallRng::seed_from_u64(seed));
            chitchat
                .compute_digest(&scheduled, digest_len(6), &mut randomness)
                .digest
        };
        let first = digest(71);
        assert_eq!(first.node_digests.len(), 6);
        assert_eq!(first, digest(71));
        assert_ne!(first, digest(72));
    }

    #[test]
    fn test_max_digest_entries() {
        // 128-byte names and IPv6 addresses, the widest entry.
        assert_eq!(max_digest_entries(128, true), 316);
        assert_eq!(max_digest_entries(10, false), 1_123);
        for (node_id_len, ipv6) in [(128, true), (128, false), (10, true), (10, false)] {
            let max_entries = max_digest_entries(node_id_len, ipv6);
            let digest_len =
                |num_entries| DIGEST_COUNT_LEN + num_entries * digest_entry_len(node_id_len, ipv6);
            assert!(digest_len(max_entries) <= MAX_DIGEST_LEN);
            assert!(digest_len(max_entries + 1) > MAX_DIGEST_LEN);
        }
    }

    #[test]
    fn test_digest_entry_len() {
        let digest = Digest::default();
        assert_eq!(digest.serialized_len(), DIGEST_COUNT_LEN);
        for (chitchat_id, node_id_len, ipv6) in [
            (ChitchatId::for_local_test(10_001), 10, false),
            (widest_chitchat_id(1), 128, true),
        ] {
            let mut digest = Digest::default();
            digest.add_node(chitchat_id, Heartbeat(1), 2, 3);
            assert_eq!(
                digest.serialized_len(),
                DIGEST_COUNT_LEN + digest_entry_len(node_id_len, ipv6)
            );
        }
    }

    #[tokio::test]
    async fn test_digest_describes_the_most_important_nodes_that_fit() {
        tokio::time::pause();
        let mut chitchat = new_chitchat(10_000);
        let self_id = ChitchatId::for_local_test(10_000);
        let old_dead_id = ChitchatId::for_local_test(10_001);
        let new_dead_id = ChitchatId::for_local_test(10_002);
        let live_id = ChitchatId::for_local_test(10_003);
        let unassessed_id = ChitchatId::for_local_test(10_004);
        add_dead_nodes(&mut chitchat, [old_dead_id.clone()]);
        tokio::time::advance(Duration::from_secs(60)).await;
        add_dead_nodes(&mut chitchat, [new_dead_id.clone()]);
        add_live_nodes(&mut chitchat, [live_id.clone()]).await;
        add_nodes(&mut chitchat, [unassessed_id.clone()]);

        let by_importance = [
            &self_id,
            &live_id,
            &unassessed_id,
            &new_dead_id,
            &old_dead_id,
        ];
        for num_nodes in 1..=by_importance.len() {
            let digest = compute_digest(&chitchat, digest_len(num_nodes));
            let mut expected_nodes = by_importance[..num_nodes].to_vec();
            expected_nodes.sort_unstable();
            assert_eq!(digest_chitchat_ids(&digest), expected_nodes);
        }

        // One byte less and the last node does not fit.
        let digest = compute_digest(&chitchat, digest_len(5) - 1);
        assert!(!digest.describes(&old_dead_id));
        // This node is described whatever the length.
        let digest = compute_digest(&chitchat, 0);
        assert_eq!(digest_chitchat_ids(&digest), [&self_id]);
    }

    #[tokio::test]
    async fn test_digest_leaves_out_nodes_scheduled_for_deletion() {
        tokio::time::pause();
        let mut chitchat = new_chitchat(10_000);
        let dead_id = ChitchatId::for_local_test(10_001);
        add_dead_nodes(&mut chitchat, [dead_id.clone()]);
        assert!(compute_digest(&chitchat, MAX_DIGEST_LEN).describes(&dead_id));
        tokio::time::advance(Duration::from_secs(13 * 60 * 60)).await;
        assert!(!compute_digest(&chitchat, MAX_DIGEST_LEN).describes(&dead_id));
    }

    #[tokio::test]
    async fn test_digest_length_with_more_nodes_than_fit() {
        tokio::time::pause();
        let mut chitchat = new_chitchat(10_000);
        let self_id = ChitchatId::for_local_test(10_000);
        add_dead_nodes(&mut chitchat, (0..2_000).map(widest_chitchat_id));
        let digest = compute_digest(&chitchat, MAX_DIGEST_LEN);
        let digest_len = digest.serialized_len();
        assert!(digest.describes(&self_id));
        assert!(digest_len <= MAX_DIGEST_LEN);
        // Not a single more node fits.
        assert!(digest_len + digest_entry_len(128, true) > MAX_DIGEST_LEN);
    }

    #[tokio::test]
    async fn test_digest_describes_a_part_of_the_live_nodes_when_not_all_fit() {
        tokio::time::pause();
        let mut chitchat = new_chitchat(10_000);
        let self_id = ChitchatId::for_local_test(10_000);
        let live_ids: Vec<ChitchatId> = (0..400).map(widest_chitchat_id).collect();
        add_live_nodes(&mut chitchat, live_ids.clone()).await;
        let dead_id = widest_chitchat_id(400);
        add_dead_nodes(&mut chitchat, [dead_id.clone()]);

        let digest = compute_digest(&chitchat, MAX_DIGEST_LEN);
        assert!(digest.describes(&self_id));
        let num_live_ids = live_ids
            .iter()
            .filter(|live_id| digest.describes(live_id))
            .count();
        let num_live_ids_that_fit =
            (MAX_DIGEST_LEN - DIGEST_COUNT_LEN - digest_entry_len(10, false))
                / digest_entry_len(128, true);
        assert_eq!(num_live_ids, num_live_ids_that_fit);
        assert!(num_live_ids < live_ids.len());
        // Live nodes leave no room for dead ones.
        assert!(!digest.describes(&dead_id));

        // Once the live nodes all fit, they are all described, and the dead one is too when one
        // more entry fits.
        let mut chitchat = new_chitchat(10_000);
        let live_ids: Vec<ChitchatId> = live_ids
            .into_iter()
            .take(num_live_ids_that_fit - 1)
            .collect();
        add_live_nodes(&mut chitchat, live_ids.clone()).await;
        add_dead_nodes(&mut chitchat, [dead_id.clone()]);
        let digest = compute_digest(&chitchat, MAX_DIGEST_LEN);
        assert!(live_ids.iter().all(|live_id| digest.describes(live_id)));
        assert!(digest.describes(&dead_id));
    }

    /// Asserts that a message fits the payload the peers accept, after its 3-byte header.
    #[track_caller]
    fn assert_fits_a_message(message: &ChitchatMessage) {
        assert!(message.serialized_len() <= 3 + MAX_UDP_DATAGRAM_PAYLOAD_SIZE);
    }

    #[test]
    fn test_messages_fit_a_datagram_however_many_nodes_there_are() {
        // Far more runs than any digest describes: 1,000 nodes, or 10 restarts of 100 nodes.
        let mut initiator = new_chitchat(10_001);
        add_dead_nodes(&mut initiator, (0..1_000).map(widest_chitchat_id));
        let mut responder = new_chitchat(10_002);
        add_dead_nodes(&mut responder, (1_000..2_000).map(widest_chitchat_id));
        responder.self_node_state().set("key", "value");

        let syn = initiator.create_syn_message();
        assert_fits_a_message(&syn);
        let syn_ack = responder.process_message(syn).unwrap();
        assert_fits_a_message(&syn_ack);
        let ack = initiator.process_message(syn_ack).unwrap();
        assert_fits_a_message(&ack);
        responder.process_message(ack);
        // The responder's own state still gets through.
        assert_eq!(
            initiator
                .node_state(responder.self_chitchat_id())
                .unwrap()
                .get("key"),
            Some("value")
        );
    }

    #[tokio::test]
    async fn test_servers_gossip_with_more_dead_nodes_than_a_digest_describes() {
        // The largest message, after its 3-byte header.
        let transport = ChannelTransport::with_mtu(3 + MAX_UDP_DATAGRAM_PAYLOAD_SIZE);
        let chitchat_ids: Vec<ChitchatId> =
            (50_001..=50_002).map(ChitchatId::for_local_test).collect();
        let mut nodes = Vec::new();
        for chitchat_id in &chitchat_ids {
            let seed_nodes = chitchat_ids
                .iter()
                .filter(|peer_id| *peer_id != chitchat_id)
                .map(|peer_id| peer_id.gossip_advertise_addr.to_string())
                .collect();
            let mut config = ChitchatConfig::for_test(chitchat_id.gossip_advertise_addr.port());
            config.gossip_interval = Duration::from_millis(50);
            config.seed_nodes = seed_nodes;
            config.failure_detector_config.phi_threshold = 5.0;
            config.failure_detector_config.initial_interval = Duration::from_millis(100);
            let node = start_node_with_config(&transport, config).await;
            let key = format!("key-of-{}", chitchat_id.node_id);
            node.with_chitchat(|chitchat| {
                // Far more runs than a digest describes.
                add_dead_nodes(chitchat, (0..1_000).map(widest_chitchat_id));
                chitchat.self_node_state().set(&key, "value");
            })
            .await;
            nodes.push(node);
        }
        wait_for_chitchat_state(nodes[0].chitchat(), &chitchat_ids).await;
        wait_for_chitchat_state(nodes[1].chitchat(), &chitchat_ids).await;

        // Each node's state reaches the other.
        let key = format!("key-of-{}", chitchat_ids[0].node_id);
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                let value = nodes[1]
                    .with_chitchat(|chitchat| {
                        let node_state = chitchat.node_state(&chitchat_ids[0])?;
                        node_state.get(&key).map(str::to_string)
                    })
                    .await;
                if value.as_deref() == Some("value") {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        // Both servers still run.
        for node in &nodes {
            assert!(
                tokio::time::timeout(Duration::from_millis(100), node.termination_watcher())
                    .await
                    .is_err()
            );
        }
        shutdown_nodes(nodes).await.unwrap();
    }

    #[test]
    fn test_chitchat_handshake() {
        let node_config1 = ChitchatConfig::for_test(10_001);
        let empty_seeds = watch::channel(Default::default()).1;
        let mut node1 = Chitchat::with_chitchat_id_and_seeds(
            node_config1,
            empty_seeds.clone(),
            vec![
                ("key1a".to_string(), "1".to_string()),
                ("key2a".to_string(), "2".to_string()),
            ],
        );
        let node_config2 = ChitchatConfig::for_test(10_002);
        let mut node2 = Chitchat::with_chitchat_id_and_seeds(
            node_config2,
            empty_seeds,
            vec![
                ("key1b".to_string(), "1".to_string()),
                ("key2b".to_string(), "2".to_string()),
            ],
        );
        run_chitchat_handshake(&mut node1, &mut node2);
        assert_nodes_sync(&[&node1, &node2]);
        // useless handshake
        run_chitchat_handshake(&mut node1, &mut node2);
        assert_nodes_sync(&[&node1, &node2]);
        {
            let state1 = node1.self_node_state();
            state1.set("key1a", "3");
            state1.set("key1c", "4");
        }
        run_chitchat_handshake(&mut node1, &mut node2);
        assert_nodes_sync(&[&node1, &node2]);
    }

    #[test]
    fn test_chitchat_dead_node_liveness() {
        let node_config1 = ChitchatConfig::for_test(10_001);
        let empty_seeds = watch::channel(Default::default()).1;
        let mut node1 =
            Chitchat::with_chitchat_id_and_seeds(node_config1, empty_seeds.clone(), Vec::new());
        let chitchat_id = ChitchatId::for_local_test(10u16);
        node1.reset_node_state_if_update(&chitchat_id, std::iter::empty(), 10_000, 10u64);
        node1.report_heartbeat(&chitchat_id, Heartbeat(10_000u64));
        node1.report_heartbeat(&chitchat_id, Heartbeat(10_000u64));
        node1.update_nodes_liveness();
        let live_nodes: HashSet<&ChitchatId> = node1.live_nodes().collect();
        assert_eq!(live_nodes.len(), 1);
    }

    #[tokio::test]
    async fn test_chitchat_no_need_to_reset_if_last_gc_version_is_higher() {
        // This test checks what happens if a node is trailing behind too much,
        // needs a reset, and a single delta would:
        // - not increase its max version after reset.
        // - not even bring the state to a max_version >= last_gc_version
        let _ = tracing_subscriber::fmt::try_init();
        tokio::time::pause();
        let node_config1 = ChitchatConfig::for_test(10_001);
        let empty_seeds = watch::channel(Default::default()).1;
        let mut node1 =
            Chitchat::with_chitchat_id_and_seeds(node_config1, empty_seeds.clone(), vec![]);
        let node_config2 = ChitchatConfig::for_test(10_002);
        let mut node2 = Chitchat::with_chitchat_id_and_seeds(node_config2, empty_seeds, vec![]);
        // Because of compression, we need a lot of keys to reach the MTU.
        for i in 0..20_000 {
            let key = format!("k{}", i);
            node1.self_node_state().set(&key, "first_value");
        }
        for _ in 0..2 {
            run_chitchat_handshake(&mut node1, &mut node2);
        }

        assert_nodes_sync(&[&node1, &node2]);

        node1.self_node_state().delete("k1");

        // Advance time before triggering the GC of that deleted key
        tokio::time::advance(Duration::from_secs(3_600 * 3)).await;
        node1.gc_keys_marked_for_deletion();

        for _ in 0..2 {
            run_chitchat_handshake(&mut node1, &mut node2);
        }

        assert_nodes_sync(&[&node1, &node2]);
    }

    #[tokio::test]
    async fn test_live_node_channel() {
        let transport = ChannelTransport::with_mtu(MAX_UDP_DATAGRAM_PAYLOAD_SIZE);
        let nodes = setup_nodes(20001..=20005, &transport).await;
        let node2 = nodes.get(1).unwrap();
        let mut live_nodes_stream = node2.chitchat().lock().await.live_nodes_watch_stream();
        let live_members = loop {
            let live_nodes = live_nodes_stream.next().await.unwrap();
            if live_nodes.len() == 5 {
                break live_nodes;
            }
        };
        for node in &nodes {
            assert!(live_members.contains_key(node.chitchat_id()));
        }
        shutdown_nodes(nodes).await.unwrap();
    }

    #[tokio::test]
    async fn test_live_node_channel_with_extra_predicate() {
        let transport = ChannelTransport::with_mtu(MAX_UDP_DATAGRAM_PAYLOAD_SIZE);
        let chitchat_ids: Vec<ChitchatId> = (1..=3).map(ChitchatId::for_local_test).collect();
        let make_config = |chitchat_id: &ChitchatId| ChitchatConfig {
            chitchat_id: chitchat_id.clone(),
            cluster_id: "default-cluster".to_string(),
            gossip_interval: Duration::from_millis(100),
            listen_addr: chitchat_id.gossip_advertise_addr,
            seed_nodes: vec![chitchat_ids[0].gossip_advertise_addr.to_string()],
            failure_detector_config: FailureDetectorConfig {
                dead_node_grace_period: DEAD_NODE_GRACE_PERIOD,
                phi_threshold: 5.0,
                initial_interval: Duration::from_millis(100),
                ..Default::default()
            },
            marked_for_deletion_grace_period: Duration::from_secs(3_600),
            catchup_callback: None,
            extra_liveness_predicate: Some(Box::new(|node_state| {
                node_state.get("READY") == Some("true")
            })),
        };
        let mut nodes = Vec::new();
        for chitchat_id in &chitchat_ids {
            let config = make_config(chitchat_id);
            let chitchat_handle = start_node_with_config(&transport, config).await;
            nodes.push(chitchat_handle);
        }

        let mut num_live_nodes = 0;
        assert!(
            tokio::time::timeout(Duration::from_secs(1), async {
                let mut live_nodes_stream =
                    nodes[2].chitchat().lock().await.live_nodes_watch_stream();
                loop {
                    let live_nodes = live_nodes_stream.next().await.unwrap();
                    num_live_nodes = live_nodes.len();
                    if live_nodes.len() == 3 {
                        break live_nodes;
                    }
                }
            })
            .await
            .is_err()
        );
        assert_eq!(num_live_nodes, 0);

        nodes[0]
            .chitchat()
            .lock()
            .await
            .self_node_state()
            .set("READY", "true");
        nodes[1]
            .chitchat()
            .lock()
            .await
            .self_node_state()
            .set("READY", "true");
        nodes[2]
            .chitchat()
            .lock()
            .await
            .self_node_state()
            .set("READY", "true");

        let mut live_nodes_stream = nodes[2].chitchat().lock().await.live_nodes_watch_stream();
        let live_members = loop {
            let live_nodes = live_nodes_stream.next().await.unwrap();
            if live_nodes.len() == 3 {
                break live_nodes;
            }
        };
        for node in &nodes {
            assert!(live_members.contains_key(node.chitchat_id()));
        }

        nodes[0]
            .chitchat()
            .lock()
            .await
            .self_node_state()
            .delete("READY");

        let live_members = loop {
            let live_nodes = live_nodes_stream.next().await.unwrap();
            if live_nodes.len() == 2 {
                break live_nodes;
            }
        };
        assert!(live_members.contains_key(&chitchat_ids[1]));
        assert!(live_members.contains_key(&chitchat_ids[2]));

        nodes[1]
            .chitchat()
            .lock()
            .await
            .self_node_state()
            .set("READY", "false");

        let live_members = loop {
            let live_nodes = live_nodes_stream.next().await.unwrap();
            if live_nodes.len() == 1 {
                break live_nodes;
            }
        };

        assert!(live_members.contains_key(&chitchat_ids[2]));

        shutdown_nodes(nodes).await.unwrap();
    }

    #[tokio::test]
    async fn test_multiple_nodes() -> anyhow::Result<()> {
        let transport = ChannelTransport::with_mtu(MAX_UDP_DATAGRAM_PAYLOAD_SIZE);
        let nodes = setup_nodes(20001..=20005, &transport).await;

        let node2 = nodes.get(1).unwrap();
        assert_eq!(node2.chitchat_id().advertise_port(), 20002);
        wait_for_chitchat_state(
            node2.chitchat(),
            &[
                ChitchatId::for_local_test(20001),
                ChitchatId::for_local_test(20002),
                ChitchatId::for_local_test(20003),
                ChitchatId::for_local_test(20004),
                ChitchatId::for_local_test(20005),
            ],
        )
        .await;

        shutdown_nodes(nodes).await?;
        Ok(())
    }

    #[tokio::test]
    async fn test_node_goes_from_live_to_down_to_live() -> anyhow::Result<()> {
        let transport = ChannelTransport::with_mtu(MAX_UDP_DATAGRAM_PAYLOAD_SIZE);
        let mut nodes = setup_nodes(30001..=30006, &transport).await;
        wait_for_chitchat_state(
            nodes[0].chitchat(),
            &[
                ChitchatId::for_local_test(30001),
                ChitchatId::for_local_test(30002),
                ChitchatId::for_local_test(30003),
                ChitchatId::for_local_test(30004),
                ChitchatId::for_local_test(30005),
                ChitchatId::for_local_test(30006),
            ],
        )
        .await;

        // Take node 3 down.
        let node3 = nodes.remove(2);
        assert_eq!(node3.chitchat_id().advertise_port(), 30003);
        node3.shutdown().await.unwrap();

        let node2 = nodes.get(1).unwrap();
        assert_eq!(node2.chitchat_id().advertise_port(), 30002);
        wait_for_chitchat_state(
            node2.chitchat(),
            &[
                ChitchatId::for_local_test(30001),
                ChitchatId::for_local_test(30002),
                ChitchatId::for_local_test(30004),
                ChitchatId::for_local_test(30005),
                ChitchatId::for_local_test(30006),
            ],
        )
        .await;

        // Restart node 3.
        let node_3 = ChitchatId::for_local_test(30003);
        nodes.push(
            start_node(
                node_3,
                &[ChitchatId::for_local_test(30_001)
                    .gossip_advertise_addr
                    .to_string()],
                &transport,
            )
            .await,
        );
        wait_for_chitchat_state(
            nodes[0].chitchat(),
            &[
                ChitchatId::for_local_test(30001),
                ChitchatId::for_local_test(30002),
                ChitchatId::for_local_test(30003),
                ChitchatId::for_local_test(30004),
                ChitchatId::for_local_test(30005),
                ChitchatId::for_local_test(30006),
            ],
        )
        .await;

        shutdown_nodes(nodes).await?;
        Ok(())
    }

    #[tokio::test]
    async fn test_dead_node_kvs_are_gossiped_too_when_node_joins() -> anyhow::Result<()> {
        let transport = ChannelTransport::with_mtu(MAX_UDP_DATAGRAM_PAYLOAD_SIZE);
        // starting 2 nodes.
        let mut nodes = setup_nodes(40001..=40002, &transport).await;

        // Let's add a key to node1.
        let node1_id = {
            let node1 = nodes.first().unwrap();
            let node1_chitchat = node1.chitchat();
            node1_chitchat
                .lock()
                .await
                .self_node_state()
                .set("test_key", "test_val");
            node1.chitchat_id().clone()
        };

        {
            let node2 = nodes.get(1).unwrap();
            assert_eq!(node2.chitchat_id().advertise_port(), 40002);
            wait_for_chitchat_state(
                node2.chitchat(),
                &[
                    ChitchatId::for_local_test(40001),
                    ChitchatId::for_local_test(40002),
                ],
            )
            .await;
            let node2_chitchat = node2.chitchat();
            // We have received node1's key
            let value = node2_chitchat
                .lock()
                .await
                .node_state(&node1_id)
                .unwrap()
                .get("test_key")
                .unwrap()
                .to_string();
            assert_eq!(&value, "test_val");
        }

        // Take node 1 down.
        let node1 = nodes.remove(0);
        assert_eq!(node1.chitchat_id().advertise_port(), 40_001);
        node1.shutdown().await.unwrap();

        // Node 2 has detected that node 1 is missing.
        let node_id2 = {
            let node2 = nodes.first().unwrap();
            assert_eq!(node2.chitchat_id().advertise_port(), 40_002);
            wait_for_chitchat_state(node2.chitchat(), &[ChitchatId::for_local_test(40_002)]).await;
            node2.chitchat_id().clone()
        };

        // Restart node at localhost:40001 with new name
        let mut new_config = ChitchatConfig::for_test(40_001);
        new_config.chitchat_id.node_id = "new_node".to_string();
        let new_chitchat_id = new_config.chitchat_id.clone();
        let seed_addr = ChitchatId::for_local_test(40_002).gossip_advertise_addr;
        new_config.seed_nodes = vec![seed_addr.to_string()];
        let new_node_chitchat_handle = spawn_chitchat(new_config, Vec::new(), &transport)
            .await
            .unwrap();
        let new_node_chitchat = new_node_chitchat_handle.chitchat();
        wait_for_chitchat_state(
            new_node_chitchat.clone(),
            &[new_chitchat_id.clone(), node_id2.clone()],
        )
        .await;

        {
            let new_node_chitchat_guard = new_node_chitchat.lock().await;
            let test_val = new_node_chitchat_guard
                .node_state(&node1_id)
                .unwrap()
                .get("test_key")
                .unwrap();
            assert_eq!(test_val, "test_val");

            // Let's check that node1 is seen as dead.
            let dead_nodes: HashSet<&ChitchatId> = new_node_chitchat_guard.dead_nodes().collect();
            assert_eq!(dead_nodes.len(), 1);
            assert!(dead_nodes.contains(&node1_id));
        }

        nodes.push(new_node_chitchat_handle);
        shutdown_nodes(nodes).await?;
        Ok(())
    }

    #[tokio::test]
    async fn test_network_partition_nodes() -> anyhow::Result<()> {
        let transport = ChannelTransport::with_mtu(MAX_UDP_DATAGRAM_PAYLOAD_SIZE);
        let port_range = 11_001u16..=11_006;
        let nodes = setup_nodes(port_range.clone(), &transport).await;

        // Check nodes know each other.
        for node in &nodes {
            let expected_peers: Vec<ChitchatId> = port_range
                .clone()
                .map(ChitchatId::for_local_test)
                .collect::<Vec<_>>();
            wait_for_chitchat_state(node.chitchat(), &expected_peers).await;
        }
        shutdown_nodes(nodes).await?;
        Ok(())
    }

    #[tokio::test]
    async fn test_dead_node_garbage_collection() -> anyhow::Result<()> {
        let transport = ChannelTransport::with_mtu(MAX_UDP_DATAGRAM_PAYLOAD_SIZE);
        let mut nodes = setup_nodes(60001..=60006, &transport).await;
        let node2 = nodes.get(1).unwrap();
        assert_eq!(node2.chitchat_id().advertise_port(), 60002);
        wait_for_chitchat_state(
            node2.chitchat(),
            &[
                ChitchatId::for_local_test(60_001),
                ChitchatId::for_local_test(60_002),
                ChitchatId::for_local_test(60_003),
                ChitchatId::for_local_test(60_004),
                ChitchatId::for_local_test(60_005),
                ChitchatId::for_local_test(60_006),
            ],
        )
        .await;

        // Take node 3 down.
        let node3 = nodes.remove(2);
        assert_eq!(node3.chitchat_id().advertise_port(), 60003);
        node3.shutdown().await.unwrap();

        let node2 = nodes.get(1).unwrap();
        assert_eq!(node2.chitchat_id().advertise_port(), 60002);
        wait_for_chitchat_state(
            node2.chitchat(),
            &[
                ChitchatId::for_local_test(60_001),
                ChitchatId::for_local_test(60_002),
                ChitchatId::for_local_test(60_004),
                ChitchatId::for_local_test(60_005),
                ChitchatId::for_local_test(60_006),
            ],
        )
        .await;

        // Dead node should still be known to the cluster.
        let dead_chitchat_id = ChitchatId::for_local_test(60003);
        for node in &nodes {
            assert!(
                node.chitchat()
                    .lock()
                    .await
                    .node_state(&dead_chitchat_id)
                    .is_some()
            );
        }

        // Wait a bit more than `dead_node_grace_period` since all nodes will not
        // notice cluster change at the same time.
        let wait_for = DEAD_NODE_GRACE_PERIOD.add(Duration::from_secs(5));
        time::sleep(wait_for).await;

        // Dead node should no longer be known to the cluster.
        for node in &nodes {
            assert!(
                node.chitchat()
                    .lock()
                    .await
                    .node_state(&dead_chitchat_id)
                    .is_none()
            );
        }

        shutdown_nodes(nodes).await?;
        Ok(())
    }

    #[test]
    fn test_chitchat_listener() {
        let node_config1 = ChitchatConfig::for_test(10_001);
        let empty_seeds = watch::channel(Default::default()).1;
        let mut node1 = Chitchat::with_chitchat_id_and_seeds(
            node_config1,
            empty_seeds.clone(),
            vec![("self1:suffix1".to_string(), "hello1".to_string())],
        );
        let counter_self_key: Arc<AtomicUsize> = Default::default();
        let counter_other_key: Arc<AtomicUsize> = Default::default();

        let counter_self_key_clone = counter_self_key.clone();
        node1
            .subscribe_event("self1:", move |evt| {
                assert_eq!(evt.key, "suffix1");
                assert_eq!(evt.value, "updated");
                counter_self_key_clone.fetch_add(1, Ordering::SeqCst);
            })
            .forever();
        let counter_other_key_clone = counter_other_key.clone();
        node1
            .subscribe_event("other:", move |evt| {
                assert_eq!(evt.key, "suffix");
                assert_eq!(evt.value, "hello");
                counter_other_key_clone.fetch_add(1, Ordering::SeqCst);
            })
            .forever();

        let counter_self_key_clone = counter_self_key.clone();
        node1
            .subscribe_event("self2:", move |evt| {
                assert_eq!(evt.key, "suffix2");
                assert_eq!(evt.value, "hello2");
                counter_self_key_clone.fetch_add(1, Ordering::SeqCst);
            })
            .forever();

        let node_config2 = ChitchatConfig::for_test(10_002);
        let mut node2 = Chitchat::with_chitchat_id_and_seeds(
            node_config2,
            empty_seeds,
            vec![("other:suffix".to_string(), "hello".to_string())],
        );

        assert_eq!(counter_self_key.load(Ordering::SeqCst), 0);
        assert_eq!(counter_other_key.load(Ordering::SeqCst), 0);

        run_chitchat_handshake(&mut node1, &mut node2);
        assert_nodes_sync(&[&node1, &node2]);

        assert_eq!(counter_self_key.load(Ordering::SeqCst), 0);
        assert_eq!(counter_other_key.load(Ordering::SeqCst), 1);

        // useless handshake
        run_chitchat_handshake(&mut node1, &mut node2);

        assert_eq!(counter_self_key.load(Ordering::SeqCst), 0);
        assert_eq!(counter_other_key.load(Ordering::SeqCst), 1);

        node1.self_node_state().set("self2:suffix2", "hello2");
        assert_eq!(counter_self_key.load(Ordering::SeqCst), 1);
        assert_eq!(counter_other_key.load(Ordering::SeqCst), 1);

        run_chitchat_handshake(&mut node1, &mut node2);

        assert_eq!(counter_self_key.load(Ordering::SeqCst), 1);
        assert_eq!(counter_other_key.load(Ordering::SeqCst), 1);

        node1.self_node_state().set("self1:suffix1", "updated");
        assert_eq!(counter_self_key.load(Ordering::SeqCst), 2);

        node1.self_node_state().delete("self1:suffix1");
        node2.self_node_state().delete("other:suffix");

        run_chitchat_handshake(&mut node1, &mut node2);

        assert_eq!(counter_self_key.load(Ordering::SeqCst), 2);
        assert_eq!(counter_other_key.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn test_maybe_trigger_catchup_callback() {
        let catchup_callback_counter = Arc::new(AtomicUsize::new(0));
        let catchup_callback_counter_clone = catchup_callback_counter.clone();

        let mut config = ChitchatConfig::for_test(10_001);
        config.catchup_callback = Some(Box::new(move || {
            catchup_callback_counter_clone.fetch_add(1, Ordering::Release);
        }));
        let (_seed_addrs_rx, seed_addrs_tx) = watch::channel(Default::default());

        let cluster_id = config.cluster_id.clone();
        let mut node: Chitchat =
            Chitchat::with_chitchat_id_and_seeds(config, seed_addrs_tx, Vec::new());

        // We dismiss delta about nodes we don't know about yet.
        // Let's add our peer to be able to run this test.
        let mut digest = Digest::default();
        let peer_id = ChitchatId::for_local_test(10_002);
        digest.add_node(peer_id, Heartbeat::default(), 10, 30);
        let _ = node.process_message(ChitchatMessage::Syn { cluster_id, digest });

        let delta = Delta::default();
        node.process_delta(delta);

        let mut delta = Delta::default();
        let chitchat_id = ChitchatId::for_local_test(10_002);
        delta.add_node(
            chitchat_id.clone(),
            1000u64, // last gc version
            0u64,
        );
        delta.add_kv(&chitchat_id, "key", "value", 1, false);
        node.process_delta(delta);

        assert_eq!(catchup_callback_counter.load(Ordering::Acquire), 1);
    }

    #[tokio::test]
    async fn test_reset_node_state() {
        let config = ChitchatConfig::for_test(10_001);
        let (_seed_addrs_rx, seed_addrs_tx) = watch::channel(Default::default());
        let mut node = Chitchat::with_chitchat_id_and_seeds(config, seed_addrs_tx, Vec::new());

        let chitchat_id = ChitchatId::for_local_test(10_002);
        node.reset_node_state_if_update(
            &chitchat_id,
            [(
                "foo".to_string(),
                VersionedValue::new("bar".to_string(), 1, false),
            )]
            .into_iter(),
            1,
            1337,
        );
        node.failure_detector.contains_node(&chitchat_id);

        let node_state = node.cluster_state.node_state(&chitchat_id).unwrap();
        assert_eq!(node_state.num_key_values(), 1);
        assert_eq!(node_state.get("foo"), Some("bar"));
        assert_eq!(node_state.max_version(), 1);
        assert_eq!(node_state.last_gc_version(), 1337);

        let chitchat_id = ChitchatId::for_local_test(10_003);
        let node_state = node.cluster_state.node_state_mut_or_init(&chitchat_id);
        node_state.set("foo", "bar");
        node_state.set("qux", "baz");
        node_state.set("toto", "titi");

        node.reset_node_state_if_update(
            &chitchat_id,
            [
                (
                    "qux".to_string(),
                    VersionedValue::new("baz".to_string(), 2, false),
                ),
                (
                    "toto".to_string(),
                    VersionedValue::new("tutu".to_string(), 4, false),
                ),
            ]
            .into_iter(),
            4,
            1337,
        );
        let node_state = node.cluster_state.node_state(&chitchat_id).unwrap();
        assert_eq!(node_state.num_key_values(), 2);
        assert_eq!(node_state.get("qux"), Some("baz"));
        assert_eq!(node_state.get("toto"), Some("tutu"));
        assert_eq!(node_state.max_version(), 4);
        assert_eq!(node_state.last_gc_version(), 1337);

        let chitchat_id = ChitchatId::for_local_test(10_004);
        let node_state = node.cluster_state.node_state_mut_or_init(&chitchat_id);
        node_state.set("foo", "bar");
        node_state.set("qux", "baz");
        node_state.set("toto", "titi");

        node.reset_node_state_if_update(
            &chitchat_id,
            [
                (
                    "foo".to_string(),
                    VersionedValue::new("bar".to_string(), 1, false),
                ),
                (
                    "qux".to_string(),
                    VersionedValue::new("baz".to_string(), 2, false),
                ),
            ]
            .into_iter(),
            2,
            1337,
        );
        let node_state = node.cluster_state.node_state(&chitchat_id).unwrap();
        assert_eq!(node_state.num_key_values(), 3);
        assert_eq!(node_state.get("foo"), Some("bar"));
        assert_eq!(node_state.get("qux"), Some("baz"));
        assert_eq!(node_state.get("toto"), Some("titi"));
        assert_eq!(node_state.max_version(), 3);
    }

    #[tokio::test]
    async fn test_reset_garbage_collected_node_state() {
        tokio::time::pause();
        let mut config = ChitchatConfig::for_test(10_006);
        config.failure_detector_config.dead_node_grace_period = Duration::from_secs(4);
        let (_seed_addrs_rx, seed_addrs_tx) = watch::channel(Default::default());
        let mut node = Chitchat::with_chitchat_id_and_seeds(config, seed_addrs_tx, Vec::new());

        let chitchat_id = ChitchatId::for_local_test(10_007);
        let node_state = node.cluster_state.node_state_mut_or_init(&chitchat_id);
        node_state.set("foo", "bar");
        node_state.set("qux", "baz");
        node_state.set("toto", "titi");

        node.report_heartbeat(&chitchat_id, Heartbeat(1));
        tokio::time::advance(Duration::from_millis(50)).await;
        node.report_heartbeat(&chitchat_id, Heartbeat(2));
        tokio::time::advance(Duration::from_millis(50)).await;
        node.report_heartbeat(&chitchat_id, Heartbeat(3));
        node.update_nodes_liveness();
        assert!(
            node.live_nodes()
                .collect::<Vec<_>>()
                .contains(&&chitchat_id)
        );
        assert!(node.cluster_state.node_state(&chitchat_id).is_some());

        tokio::time::advance(Duration::from_secs(60)).await;
        node.update_nodes_liveness();
        assert!(
            node.dead_nodes()
                .collect::<Vec<_>>()
                .contains(&&chitchat_id)
        );
        assert!(node.cluster_state.node_state(&chitchat_id).is_some());

        tokio::time::advance(Duration::from_secs(5)).await;
        node.update_nodes_liveness();
        assert!(node.cluster_state.node_state(&chitchat_id).is_none());

        // resetting GCed node should not bring it back
        node.reset_node_state_if_update(
            &chitchat_id,
            [(
                "foo".to_string(),
                VersionedValue::new("bar".to_string(), 1, false),
            )]
            .into_iter(),
            2,
            1337,
        );
        assert!(node.cluster_state.node_state(&chitchat_id).is_none());
    }

    // There was a bug in process_message:
    // When node_states is large and the node receives a SYN with an empty digest,
    // the MTU delta was incorrectly computed based on the received empty digest,
    // whereas it should have used self_digest instead.
    //
    #[tokio::test]
    async fn test_process_syn() {
        // Prepare node
        let config = ChitchatConfig::for_test(10_006);

        fn id(i: usize) -> ChitchatId {
            ChitchatId {
                node_id: "a".to_string().repeat(1000),
                generation_id: i as u64,
                gossip_advertise_addr: SocketAddr::from(([127, 0, 0, 1], 10000u16 + i as u16)),
            }
        }

        fn random_string(len: usize) -> String {
            rand::rng()
                .sample_iter(&Alphanumeric)
                .take(len)
                .map(char::from)
                .collect()
        }

        let (_seed_addrs_rx, seed_addrs_tx) = watch::channel(Default::default());

        let mut node = Chitchat::with_chitchat_id_and_seeds(config, seed_addrs_tx, Vec::new());

        // Add node states that form the digest with a serialized size close to the maximum MTU.

        let mut digest = Digest::default();
        let mut delta = Delta::default();
        for i in 0..55 {
            digest.add_node(id(i), Heartbeat(1), 0, 0);
            delta.add_node(id(i), 0, 0);
            delta.add_kv(&id(i), "key", &random_string(1000), 1, false);
        }
        node.report_heartbeats_in_digest(&digest);
        node.process_delta(delta);

        // Process a SYN message with an empty foreign digest

        let ack = node
            .process_message(ChitchatMessage::Syn {
                cluster_id: node.config.cluster_id.clone(),
                digest: Digest::default(),
            })
            .unwrap();

        // Verify that the serialized reply fits within the max MTU.

        let mut buf = Vec::new();
        ack.serialize(&mut buf);
        assert!(buf.len() < MAX_UDP_DATAGRAM_PAYLOAD_SIZE);
        let ChitchatMessage::SynAck { delta, .. } = ack else {
            panic!("Expected SynAck, got {:?}", ack);
        };
        assert_eq!(delta.node_deltas.len(), 4);
    }
}
