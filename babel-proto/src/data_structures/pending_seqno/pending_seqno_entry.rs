use crate::data_structures::interface::InterfaceHandle;
use crate::data_structures::neighbour::NeighbourIndex;
use crate::data_types::RouterId;
use crate::data_types::address::Address;
use crate::data_types::destination::RouteDestination;
use crate::data_types::seqno::SeqNo;
use crate::extension::address::AddressExt;
use crate::utils::storage::InternallyKeyed;
use crate::utils::{Duration, Instant, Timer};

/// How long a request is remembered: long enough to relay the reply to a forwarded one, to resend
/// an originated one, and to recognise the requests either makes redundant. babeld's
/// `REQUEST_TIMEOUT`.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(65);

/// How many times an originated request is resent while it stays unsatisfied.
///
/// 3.2.7 only asks for "a small integer"; Appendix B suggests "up to a maximum of three times".
/// babeld's `RESEND_MAX`.
pub const RESEND_MAX: u8 = 3;

/// The longest an originated request waits before its first resend.
///
/// Appendix B, "Request timeout": "initially 2 seconds, doubled every time a request is resent".
pub const INITIAL_RESEND_DELAY: Duration = Duration::from_secs(2);

/// The shortest an originated request waits before its first resend, however short the Hello
/// interval. babeld's floor on `resend_delay`.
pub const MIN_RESEND_DELAY: Duration = Duration::from_millis(20);

/// The longest the wait between two resends grows to. babeld keeps the delay in a 16-bit count of
/// milliseconds.
pub const MAX_RESEND_DELAY: Duration = Duration::from_millis(0xFFFF);

/// How long an originated request sent on an interface with Hello interval `hello_interval` waits
/// before its first resend.
///
/// [`INITIAL_RESEND_DELAY`], shortened to half the Hello interval on a fast link and never below
/// [`MIN_RESEND_DELAY`], as babeld derives `resend_delay`. babeld takes the Hello interval from
/// its defaults; here it is the interface's own.
pub(crate) fn resend_delay(hello_interval: Duration) -> Duration {
    INITIAL_RESEND_DELAY
        .min(hello_interval / 2)
        .max(MIN_RESEND_DELAY)
}

/// The resend state of a request this router originated.
///
/// 3.2.7: "a small integer indicating the number of times that this request will be resent if it
/// remains unsatisfied", and the timer that "governs [...] the resending of requests".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(crate) struct Resend {
    /// How many more times the request is resent.
    remaining: u8,
    /// How long after the last send the next resend goes out. Doubles after each resend.
    delay: Duration,
    /// When the next resend goes out.
    next_at: Instant,
    /// The interface resends go out on, `None` for every interface.
    ///
    /// As in babeld's `do_resend`, a resend is multicast on the interface the request was first
    /// sent on (one unicast copy per neighbour if it prefers unicast), so it is no longer tied to
    /// the one neighbour that may have lost it. Requests recorded on different interfaces widen
    /// this to every interface.
    on: Option<InterfaceHandle>,
    /// The Hop Count resends go out with.
    hop_count: u8,
}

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
/// Entries are kept the way babeld keeps them (its `struct resend`), and are dropped
/// [`REQUEST_TIMEOUT`] after they were last recorded:
///
/// * A forwarded request is sent once and never resent — the requester resends its own — so it has
///   no resend state, and only remembers when it was last recorded.
/// * An originated request (3.8.2.1) carries 3.2.7's retry counter in its [`Resend`] state. Its
///   sends, the first and every resend, go through the
///   [`RequestQueue`](crate::data_structures::requests::RequestQueue): the entry only decides when
///   a resend is due.
///
/// The seqno requests sent for unfeasible updates (3.8.2.2) are not recorded at all, as in babeld:
/// the next unfeasible update from the same neighbour asks again, so there is nothing to resend.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct SeqnoRequest<A: AddressExt> {
    /// 3.2.7-2.1: the prefix and plen being requested
    destination: RouteDestination<A>,
    /// 3.2.7-2.1: the [...] router-id [...] being requested
    router_id: RouterId,
    /// 3.2.7-2.1: the [...] seqno being requested
    seqno: SeqNo,
    /// 3.2.7-2.2: the neighbour, if any, on behalf of which we are forwarding this request
    ///
    /// Kept the way babeld keeps it: as the interface the request arrived on rather than the
    /// neighbour that sent it. `None` once requests for the same entry have arrived on different
    /// interfaces, which widens the reply to every interface.
    ///
    /// An originated request has no requester, and is `None` too: the update that satisfies it is
    /// sent on every interface (see `BabelRouter::satisfy_pending_seqno`), and only an update sent
    /// on every interface clears it.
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
    /// How an originated request is resent, `None` for a forwarded one.
    resend: Option<Resend>,
}

impl<A: AddressExt> SeqnoRequest<A> {
    /// A request this router originated, already queued to go out, and resent on `resend_on`
    /// every `delay` (doubling) until it is satisfied or out of resends.
    pub(crate) fn originated(
        now: Instant,
        destination: RouteDestination<A>,
        router_id: RouterId,
        seqno: SeqNo,
        resend_on: InterfaceHandle,
        hop_count: u8,
        delay: Duration,
    ) -> Self {
        Self {
            destination,
            router_id,
            seqno,
            reply_on: None,
            expiry: Timer::from_duration(now, REQUEST_TIMEOUT),
            recorded_at: now,
            send_to: None,
            hop_count,
            resend: Some(Resend {
                remaining: RESEND_MAX,
                delay,
                next_at: now + delay,
                on: Some(resend_on),
                hop_count,
            }),
        }
    }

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
            destination,
            router_id,
            seqno,
            reply_on: Some(requester.iface),
            expiry: Timer::from_duration(now, REQUEST_TIMEOUT),
            recorded_at: now,
            send_to: Some(next_hop),
            hop_count,
            resend: None,
        }
    }

    pub(crate) fn destination(&self) -> &RouteDestination<A> {
        &self.destination
    }

    pub(crate) fn prefix(&self) -> &Address<A> {
        self.destination.prefix()
    }

    pub(crate) fn prefix_len(&self) -> &u8 {
        self.destination.prefix_len()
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
    /// The expiry restarts, and the seqno is the newer of the two. A request that arrived on
    /// another interface widens the reply to every interface. A forwarded request is forwarded
    /// afresh, so its next hop and Hop Count replace the old ones; an originated one leaves a
    /// forward still waiting to go out alone.
    ///
    /// Resend state follows `record_resend`: every record restores the full [`RESEND_MAX`]
    /// resends and restarts the wait for the next one. When both requests resend, the shorter
    /// delay is kept, and resends recorded on different interfaces widen to every interface.
    ///
    /// babeld keeps the old interface and router-id when the request it already holds asks for a
    /// newer seqno. Here the reply is widened all the same, so that the requester on the new
    /// interface still hears it.
    pub(crate) fn refresh(&mut self, incoming: Self) {
        let now = incoming.recorded_at;
        if self.seqno < incoming.seqno {
            self.seqno = incoming.seqno;
        }
        if self.reply_on != incoming.reply_on {
            self.reply_on = None;
        }
        self.expiry = incoming.expiry;
        self.recorded_at = now;
        if incoming.send_to.is_some() {
            self.send_to = incoming.send_to;
            self.hop_count = incoming.hop_count;
        }
        self.resend = match (self.resend, incoming.resend) {
            (Some(mut current), new) => {
                if let Some(new) = new {
                    current.delay = current.delay.min(new.delay);
                    if current.on != new.on {
                        current.on = None;
                    }
                }
                current.remaining = RESEND_MAX;
                current.next_at = now + current.delay;
                Some(current)
            }
            (None, new) => new,
        };
    }

    /// Whether this request will be sent again: it is an originated request with resends left.
    pub(crate) fn will_resend(&self) -> bool {
        self.resend.is_some_and(|resend| resend.remaining > 0)
    }

    /// How long until the next resend, if one is still to come.
    pub(crate) fn next_resend_in(&self, now: Instant) -> Option<Duration> {
        self.resend
            .filter(|resend| resend.remaining > 0)
            .map(|resend| {
                if resend.next_at > now {
                    resend.next_at - now
                } else {
                    Duration::ZERO
                }
            })
    }

    /// Takes the resend due at `now`, if there is one, and returns the interface it goes out on
    /// (`None` for every interface) and its Hop Count.
    ///
    /// A resend is counted as soon as it is taken, whether or not it then fits the request queue,
    /// as babeld counts one it fails to send. The delay before the next one doubles (Appendix B).
    /// babeld measures every resend from when the request was recorded, so its resends come 2, 4
    /// and 8 seconds after it; here each one is measured from the last, so they come 2, 6 and 14
    /// seconds after it, which is Appendix B's timeout doubling between attempts.
    pub(crate) fn take_due_resend(
        &mut self,
        now: Instant,
    ) -> Option<(Option<InterfaceHandle>, u8)> {
        if self.is_expired(now) {
            return None;
        }
        let resend = self.resend.as_mut()?;
        if resend.remaining == 0 || resend.next_at > now {
            return None;
        }
        resend.remaining -= 1;
        resend.delay = (resend.delay * 2).min(MAX_RESEND_DELAY);
        resend.next_at = now + resend.delay;
        Some((resend.on, resend.hop_count))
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
    /// "subsequent copies may be forwarded to a different neighbour").
    ///
    /// A request that [will be resent](Self::will_resend) is redundant whatever its age, as in
    /// babeld's `max > 0` branch: its own resends carry it. babeld takes every forwarded entry
    /// down that branch too, though it never resends one; here only an originated request with
    /// resends left does.
    pub(crate) fn makes_redundant(
        &self,
        now: Instant,
        seqno: SeqNo,
        iface: InterfaceHandle,
        window: Duration,
    ) -> bool {
        !self.is_expired(now)
            && (self.will_resend() || now - self.recorded_at < window)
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
        SeqnoRequestIndex::new(&self.destination, self.router_id)
    }
}

#[cfg(all(test, any(feature = "std", feature = "alloc")))]
mod test {
    use core::net::Ipv6Addr;

    use super::*;
    use crate::extension::NoExtension;

    const HOPS: u8 = 64;
    const DELAY: Duration = INITIAL_RESEND_DELAY;

    type Request = SeqnoRequest<NoExtension>;

    fn at(millis: u64) -> Instant {
        Instant::from_secs(0) + Duration::from_millis(millis)
    }

    fn iface(name: &str) -> InterfaceHandle {
        InterfaceHandle::try_from(name).expect("bad interface handle")
    }

    fn destination() -> RouteDestination<NoExtension> {
        RouteDestination::new(Ipv6Addr::new(0xfd0a, 0, 0, 0, 0, 0, 0, 0).into(), 64)
            .expect("bad destination")
    }

    fn router_id() -> RouterId {
        RouterId::try_from("origin").expect("bad router id")
    }

    fn neighbour(name: &str, last: u16) -> NeighbourIndex<NoExtension> {
        NeighbourIndex {
            iface: iface(name),
            addr: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, last).into(),
        }
    }

    fn originated(now: Instant, seqno: u16, on: &str, delay: Duration) -> Request {
        SeqnoRequest::originated(
            now,
            destination(),
            router_id(),
            SeqNo(seqno),
            iface(on),
            HOPS,
            delay,
        )
    }

    /// A request that arrived on `eth1` and is forwarded to a neighbour on `eth0` with 2 hops
    /// left.
    fn forwarded(now: Instant, seqno: u16) -> Request {
        SeqnoRequest::forwarded(
            now,
            destination(),
            router_id(),
            SeqNo(seqno),
            neighbour("eth1", 2),
            neighbour("eth0", 1),
            2,
        )
    }

    /// The times, in milliseconds, at which `request` resends over `0..until`, stepping 100 ms.
    fn resend_times(request: &mut Request, until: u64) -> alloc::vec::Vec<u64> {
        (0..until)
            .step_by(100)
            .filter(|&millis| request.take_due_resend(at(millis)).is_some())
            .collect()
    }

    #[test]
    fn the_first_resend_waits_two_seconds_or_half_the_hello_interval() {
        assert_eq!(resend_delay(Duration::from_secs(600)), INITIAL_RESEND_DELAY);
        assert_eq!(
            resend_delay(Duration::from_secs(1)),
            Duration::from_millis(500)
        );
        assert_eq!(resend_delay(Duration::from_millis(10)), MIN_RESEND_DELAY);
    }

    /// Appendix B: "initially 2 seconds, doubled every time a request is resent, up to a maximum
    /// of three times".
    #[test]
    fn an_originated_request_resends_with_a_doubling_delay_up_to_resend_max_times() {
        let mut request = originated(at(0), 10, "eth0", DELAY);
        assert!(request.will_resend());
        assert_eq!(request.next_resend_in(at(0)), Some(DELAY));

        assert_eq!(resend_times(&mut request, 60_000), [2_000, 6_000, 14_000]);
        assert!(!request.will_resend());
        assert_eq!(request.next_resend_in(at(14_000)), None);
    }

    #[test]
    fn a_resend_goes_out_on_the_recorded_interface_with_the_recorded_hop_count() {
        let mut request = originated(at(0), 10, "eth0", DELAY);
        assert_eq!(
            request.take_due_resend(at(2_000)),
            Some((Some(iface("eth0")), HOPS))
        );
    }

    #[test]
    fn a_forwarded_request_is_never_resent() {
        let mut request = forwarded(at(0), 10);
        assert!(!request.will_resend());
        assert_eq!(request.next_resend_in(at(0)), None);
        assert_eq!(resend_times(&mut request, 60_000), []);
    }

    #[test]
    fn an_expired_request_is_not_resent() {
        let mut request = originated(at(0), 10, "eth0", REQUEST_TIMEOUT);
        let after_expiry = at(0) + REQUEST_TIMEOUT;
        assert_eq!(request.take_due_resend(after_expiry), None);
    }

    /// babeld's `record_resend`: the shorter delay is kept, the resends are restored to
    /// `RESEND_MAX`, and the wait restarts from the new record.
    #[test]
    fn recording_again_keeps_the_shorter_delay_and_restores_the_resends() {
        let mut request = originated(at(0), 10, "eth0", DELAY);
        assert!(request.take_due_resend(at(2_000)).is_some());
        // Now 2 resends left, 4 s apart.

        request.refresh(originated(at(3_000), 10, "eth0", DELAY));

        assert_eq!(
            request
                .resend
                .map(|resend| (resend.remaining, resend.delay)),
            Some((RESEND_MAX, DELAY))
        );
        assert_eq!(
            resend_times(&mut request, 60_000)
                .into_iter()
                .filter(|&millis| millis >= 3_000)
                .collect::<alloc::vec::Vec<_>>(),
            [5_000, 9_000, 17_000]
        );
    }

    #[test]
    fn recording_again_keeps_the_newer_seqno() {
        let mut request = originated(at(0), 11, "eth0", DELAY);
        request.refresh(originated(at(1_000), 10, "eth0", DELAY));
        assert_eq!(request.seqno, SeqNo(11));
        request.refresh(originated(at(1_000), 12, "eth0", DELAY));
        assert_eq!(request.seqno, SeqNo(12));
    }

    #[test]
    fn resends_recorded_on_different_interfaces_widen_to_every_interface() {
        let mut request = originated(at(0), 10, "eth0", DELAY);
        request.refresh(originated(at(0), 10, "eth1", DELAY));
        assert_eq!(request.take_due_resend(at(2_000)), Some((None, HOPS)));
    }

    /// A forwarded copy restores the resends too, as `record_resend` does for any record, and
    /// still has to be forwarded.
    #[test]
    fn a_forwarded_request_recorded_over_an_originated_one_keeps_its_resends() {
        let mut request = originated(at(0), 10, "eth0", DELAY);
        assert!(request.take_due_resend(at(2_000)).is_some());

        request.refresh(forwarded(at(3_000), 10));

        assert_eq!(request.send_to, Some(neighbour("eth0", 1)));
        assert_eq!(request.hop_count, 2);
        assert_eq!(
            request
                .resend
                .map(|resend| (resend.remaining, resend.on, resend.hop_count)),
            Some((RESEND_MAX, Some(iface("eth0")), HOPS))
        );
    }

    /// The originated copy is sent through the request queue, so it must not cancel a forward
    /// still waiting to go out, nor change the Hop Count that forward carries.
    #[test]
    fn an_originated_request_recorded_over_a_forwarded_one_leaves_the_forward_alone() {
        let mut request = forwarded(at(0), 10);

        request.refresh(originated(at(500), 10, "eth0", DELAY));

        assert_eq!(request.send_to, Some(neighbour("eth0", 1)));
        assert_eq!(request.hop_count, 2);
        assert!(request.will_resend());
        assert_eq!(request.reply_on, None, "the reply now goes everywhere");
    }

    /// babeld's `request_redundant`: an entry that will be resent makes later requests redundant
    /// whatever its age. A forwarded one only does within the window.
    #[test]
    fn only_a_request_that_will_be_resent_stays_redundant_past_the_window() {
        let window = Duration::from_secs(1);
        let later = at(1_500);

        let originated = originated(at(0), 10, "eth0", DELAY);
        assert!(originated.makes_redundant(later, SeqNo(9), iface("eth1"), window));
        assert!(
            !originated.makes_redundant(later, SeqNo(11), iface("eth1"), window),
            "a newer seqno is not redundant"
        );

        let forwarded = forwarded(at(0), 10);
        assert!(!forwarded.makes_redundant(later, SeqNo(9), iface("eth1"), window));
    }

    /// Once its resends are spent, an originated entry falls back to the window like any other.
    #[test]
    fn a_request_out_of_resends_is_only_redundant_within_the_window() {
        let window = Duration::from_secs(1);
        let mut request = originated(at(0), 10, "eth0", DELAY);
        let _ = resend_times(&mut request, 60_000);

        assert!(!request.makes_redundant(at(20_000), SeqNo(9), iface("eth0"), window));
    }
}
