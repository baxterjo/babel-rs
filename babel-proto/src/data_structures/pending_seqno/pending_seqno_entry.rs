use crate::data_structures::interface::InterfaceHandle;
use crate::data_structures::neighbour::NeighbourIndex;
use crate::data_types::RouterId;
use crate::data_types::address::Address;
use crate::data_types::destination::RouteDestination;
use crate::data_types::seqno::SeqNo;
use crate::extension::address::AddressExt;
use crate::utils::storage::InternallyKeyed;
use crate::utils::{Duration, Instant, Timer};

/// How long a forwarded request is remembered: long enough to relay the reply to it and to
/// recognise the requests it makes redundant. babeld's `REQUEST_TIMEOUT`.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(65);

/// 3.2.7-1: [...] This table is indexed by triples of the form (prefix, plen, router-id) [...]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct SeqnoRequestIndex<A: AddressExt> {
    prefix: Address<A>,
    prefix_len: u8,
    router_id: RouterId,
}

impl<A: AddressExt> SeqnoRequestIndex<A> {
    pub(crate) fn new(destination: &RouteDestination<A>, router_id: RouterId) -> Self {
        Self {
            prefix: *destination.prefix(),
            prefix_len: *destination.prefix_len(),
            router_id,
        }
    }
}

/// 3.2.7-1: The table of pending seqno requests contains a list of seqno requests that the local
/// node has sent (either because they have been originated locally, or because they were forwarded)
/// and to which no reply has been received yet. This table is indexed by triples of the form
/// (prefix, plen, router-id) (see [`SeqnoRequestIndex`]), and every entry in this table contains
/// the following data:
///
/// Only forwarded requests are recorded, and they are kept the way babeld keeps them (its
/// `struct resend`): a forwarded request is sent once and never resent — the requester resends
/// its own — so in place of 3.2.7's retry counter an entry only remembers when it was last
/// recorded, and is dropped [`REQUEST_TIMEOUT`] after that.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct SeqnoRequest<A: AddressExt> {
    /// 3.2.7-2.1: the prefix [...] being requested
    prefix: Address<A>,
    /// 3.2.7-2.1: the [...] plen [...] being requested
    prefix_len: u8,
    /// 3.2.7-2.1: the [...] router-id [...] being requested
    router_id: RouterId,
    /// 3.2.7-2.1: the [...] seqno being requested
    seqno: SeqNo,
    /// 3.2.7-2.2: the neighbour, if any, on behalf of which we are forwarding this request
    ///
    /// Kept the way babeld keeps it: as the interface the request arrived on rather than the
    /// neighbour that sent it. `None` once requests for the same entry have arrived on different
    /// interfaces, which widens the reply to every interface.
    reply_on: Option<InterfaceHandle>,
    /// 3.2.7-3: There is one timer associated with each pending seqno request; it governs both the
    /// resending of requests and their expiry
    ///
    /// Restarted every time the request is recorded, and the entry expires when it runs out.
    expiry: Timer,
    /// When the request was last recorded, and so forwarded.
    ///
    /// The redundancy check only holds for a short window after this; see
    /// [`Self::makes_redundant`].
    recorded_at: Instant,
    /// The neighbour the request is still to be forwarded to, `None` once it has been sent.
    send_to: Option<NeighbourIndex<A>>,
    /// The Hop Count the forwarded request goes out with.
    ///
    /// 3.8.1.2: a forwarded request is sent "with the hop count decreased by one", so this is
    /// already one less than the Hop Count it arrived with.
    hop_count: u8,
}

impl<A: AddressExt> SeqnoRequest<A> {
    /// A request that arrived from `requester` and is forwarded to `next_hop` on the next poll.
    pub(crate) fn forwarded(
        now: Instant,
        destination: RouteDestination<A>,
        router_id: RouterId,
        seqno: SeqNo,
        requester: NeighbourIndex<A>,
        next_hop: NeighbourIndex<A>,
        hop_count: u8,
    ) -> Self {
        Self {
            prefix: *destination.prefix(),
            prefix_len: *destination.prefix_len(),
            router_id,
            seqno,
            reply_on: Some(requester.iface),
            expiry: Timer::from_duration(now, REQUEST_TIMEOUT),
            recorded_at: now,
            send_to: Some(next_hop),
            hop_count,
        }
    }

    pub(crate) fn prefix(&self) -> &Address<A> {
        &self.prefix
    }

    pub(crate) fn prefix_len(&self) -> &u8 {
        &self.prefix_len
    }

    pub(crate) fn router_id(&self) -> &RouterId {
        &self.router_id
    }

    pub(crate) fn seqno(&self) -> &SeqNo {
        &self.seqno
    }

    /// The interface the reply goes out on, or `None` for every interface.
    pub(crate) fn reply_on(&self) -> &Option<InterfaceHandle> {
        &self.reply_on
    }

    /// The neighbour the request is still to be forwarded to, `None` once it has been sent.
    pub(crate) fn send_to(&self) -> &Option<NeighbourIndex<A>> {
        &self.send_to
    }

    pub(crate) fn hop_count(&self) -> &u8 {
        &self.hop_count
    }

    pub(crate) fn expiry(&self) -> &Timer {
        &self.expiry
    }

    pub(crate) fn is_expired(&self, now: Instant) -> bool {
        self.expiry.is_finished(now)
    }

    /// Records the request again, as babeld's `record_resend` does for one it already holds.
    ///
    /// The incoming request is forwarded afresh, so its next hop and Hop Count replace the old
    /// ones, and the expiry restarts. The seqno is the newer of the two. A request that arrived on
    /// another interface widens the reply to every interface.
    pub(crate) fn refresh(&mut self, incoming: Self) {
        if self.seqno < incoming.seqno {
            self.seqno = incoming.seqno;
        }
        if self.reply_on != incoming.reply_on {
            self.reply_on = None;
        }
        self.expiry = incoming.expiry;
        self.recorded_at = incoming.recorded_at;
        self.send_to = incoming.send_to;
        self.hop_count = incoming.hop_count;
    }

    /// Whether a request for `seqno` that arrived on `iface` adds nothing to this one.
    ///
    /// 3.8.1.2: redundant "if the node has *recently* sent a request with the same prefix,
    /// router-id, and a seqno that is not smaller modulo 2^16". As in babeld's
    /// `request_redundant`, a request from an interface this entry does not reply on is not
    /// redundant: it is forwarded again so that its requester hears the reply.
    ///
    /// "Recently" is `window` after the request was forwarded: babeld's "fairly recent" window of
    /// `min(hello interval, 1 s)`. It suppresses duplicates arriving together, such as several
    /// neighbours asking at once. It is deliberately much shorter than the entry's lifetime: a
    /// forwarded request is sent once and never resent, so if it is lost, the requester's own
    /// resends, seconds later, are the only way the request gets through again (3.8.1.2:
    /// "subsequent copies may be forwarded to a different neighbour"). babeld suppresses those for
    /// the entry's whole lifetime, because its `max > 0` branch assumes the entry will be resent,
    /// which a forwarded one never is.
    pub(crate) fn makes_redundant(
        &self,
        now: Instant,
        seqno: SeqNo,
        iface: InterfaceHandle,
        window: Duration,
    ) -> bool {
        !self.is_expired(now)
            && now - self.recorded_at < window
            // Two seqnos 2^15 apart do not compare, and neither is then smaller than the other.
            && self.seqno.partial_cmp(&seqno) != Some(core::cmp::Ordering::Less)
            && self.reply_on.is_none_or(|reply_on| reply_on == iface)
    }

    /// Whether an update from `router_id` at `seqno` answers this request.
    ///
    /// As in babeld's `satisfy_request`: a route from a different originator answers it as well
    /// as one from the requested originator at a seqno no smaller (modulo 2^16) than requested.
    pub(crate) fn is_satisfied_by(&self, router_id: RouterId, seqno: SeqNo) -> bool {
        // Two seqnos 2^15 apart do not compare, and neither is then smaller than the other.
        router_id != self.router_id
            || seqno.partial_cmp(&self.seqno) != Some(core::cmp::Ordering::Less)
    }

    /// Records that the request was forwarded.
    pub(crate) fn mark_sent(&mut self) {
        self.send_to = None;
    }
}

impl<A: AddressExt> InternallyKeyed for SeqnoRequest<A> {
    type Key = SeqnoRequestIndex<A>;
    fn key(&self) -> Self::Key {
        SeqnoRequestIndex {
            prefix: self.prefix,
            prefix_len: self.prefix_len,
            router_id: self.router_id,
        }
    }
}
