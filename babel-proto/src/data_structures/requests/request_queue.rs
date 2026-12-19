use crate::data_structures::interface::{Interface, InterfaceTable};
use crate::data_structures::neighbour::NeighbourTable;
use crate::data_structures::requests::{OutgoingRequest, RequestKind};
use crate::data_types::RouterId;
use crate::data_types::address_encoding::AddressEncoding;
use crate::data_types::destination::RouteDestination;
use crate::data_types::seqno::SeqNo;
use crate::extension::address::AddressExt;
use crate::output::TransmitDestination;
use crate::packet::writer::ready::Ready;
use crate::packet::writer::{PacketWriterError, PacketWriterStep};
use crate::utils::destination::DestAddr;
use crate::utils::storage::{InsertError, Table};
use crate::utils::{InternallyKeyed, ManagedSlice};

/// The requests this router owes its neighbours, keyed by (target, kind).
///
/// This is the sending half of [Section 3.8.2](https://datatracker.ietf.org/doc/html/rfc8966#name-sending-requests).
/// Requests are urgent: nothing here waits on a timer. Every entry is written at the next poll of
/// its interface and then dropped, and while any entry is waiting the router asks to be polled
/// again straight away ([`Self::has_pending`]), so a poll scoped to another interface does not
/// leave it sitting until an unrelated timer fires.
#[derive(Debug)]
pub(crate) struct RequestQueue<'storage, A: AddressExt> {
    pub(crate) inner: Table<'storage, Option<OutgoingRequest<A>>>,
}

impl<'storage, A: AddressExt> RequestQueue<'storage, A> {
    pub(crate) fn new_with_storage<T>(storage: T) -> Self
    where
        T: Into<ManagedSlice<'storage, Option<OutgoingRequest<A>>>>,
    {
        Self {
            inner: Table::new(storage),
        }
    }

    /// Queues `kind` to `target`, and reports whether it is now owed.
    ///
    /// A multicast request on an interface that prefers unicast is queued as one unicast copy per
    /// neighbour on that interface instead — babeld's `IF_UNICAST` branch of `send_request`. With
    /// no neighbours there, that is nothing at all, which counts as owed. A multicast request for
    /// an interface that is not registered is dropped.
    ///
    /// A request already queued for the same target is not queued twice, and counts as owed. A
    /// request that does not fit is dropped, and `false` is returned: a caller that has to make
    /// sure the request goes out keeps its own state and asks again on a later poll.
    #[must_use = "a request that does not fit the queue is dropped"]
    pub(crate) fn queue(
        &mut self,
        interfaces: &InterfaceTable<A>,
        neighbours: &NeighbourTable<A>,
        target: TransmitDestination<A>,
        kind: RequestKind<A>,
    ) -> bool {
        match target {
            TransmitDestination::Multicast(handle) => {
                let Some(interface) = interfaces.inner.get_by_key(&handle) else {
                    b_debug!("Request for unknown interface dropped - {:?}", handle);
                    return false;
                };
                self.queue_multicast(interface, neighbours, kind)
            }
            TransmitDestination::Unicast(_) => self.insert(OutgoingRequest { target, kind }),
        }
    }

    /// Queues `kind` as a multicast request on every interface, best effort: a copy that does not
    /// fit is dropped.
    pub(crate) fn queue_on_all_interfaces(
        &mut self,
        interfaces: &InterfaceTable<A>,
        neighbours: &NeighbourTable<A>,
        kind: RequestKind<A>,
    ) {
        for interface in interfaces.iter() {
            // Best effort: nothing retries these, see the method docs.
            let _ = self.queue_multicast(interface, neighbours, kind);
        }
    }

    /// [`Self::queue`] for a multicast request on an interface the caller already holds.
    fn queue_multicast(
        &mut self,
        interface: &Interface<A>,
        neighbours: &NeighbourTable<A>,
        kind: RequestKind<A>,
    ) -> bool {
        if !interface.prefer_ucast {
            return self.insert(OutgoingRequest {
                target: TransmitDestination::Multicast(interface.key()),
                kind,
            });
        }

        let mut owed = true;
        for neighbour in neighbours.neighbours_for_iface(interface.handle()) {
            owed &= self.insert(OutgoingRequest {
                target: TransmitDestination::Unicast(neighbour.key()),
                kind,
            });
        }
        owed
    }

    /// Drops every seqno request for `destination` still waiting to go out that a route from
    /// `router_id` at `seqno` answers.
    ///
    /// Called wherever the pending seqno table is satisfied, so a request answered before it was
    /// written, forwarded or originated, is never sent. Answered means what it does there (see
    /// [`SeqnoRequest::is_satisfied_by`]): a different router-id, or a seqno no smaller than asked
    /// for. Which interface the answer went out on does not matter: this router now holds a route
    /// that answers the request, so there is nothing left to ask anyone for.
    ///
    /// [`SeqnoRequest::is_satisfied_by`]:
    ///     crate::data_structures::pending_seqno::pending_seqno_entry::SeqnoRequest::is_satisfied_by
    pub(crate) fn drop_answered_seqno_requests(
        &mut self,
        destination: &RouteDestination<A>,
        router_id: RouterId,
        seqno: SeqNo,
    ) {
        self.inner.retain(|request| {
            let RequestKind::Seqno {
                destination: requested,
                router_id: requested_id,
                seqno: requested_seqno,
                ..
            } = request.kind
            else {
                return true;
            };
            // Two seqnos 2^15 apart do not compare, and neither is then smaller than the other.
            let answered = requested == *destination
                && (requested_id != router_id
                    || seqno.partial_cmp(&requested_seqno) != Some(core::cmp::Ordering::Less));
            !answered
        });
    }

    /// Whether any request is waiting to be written.
    pub(crate) fn has_pending(&self) -> bool {
        self.inner.iter().next().is_some()
    }

    fn insert(&mut self, request: OutgoingRequest<A>) -> bool {
        match self.inner.insert(request) {
            Ok(()) => true,
            // The same request is already waiting to go out, and one copy answers both. The newer
            // copy is the one sent: a seqno request may now ask for a newer seqno. The key is
            // unchanged, so the table stays sorted.
            Err(InsertError::Duplicate(request)) => {
                if let Some(existing) = self.inner.get_mut_by_key(&request.key()) {
                    *existing = request;
                }
                true
            }
            Err(InsertError::Full(request)) => {
                b_debug!("Request queue is full, dropping {:?}", request.key());
                false
            }
        }
    }

    /// Writes every request owed on `interface` that fits the packet's destination.
    ///
    /// A request is addressed either to one neighbour or to the whole link, and a packet goes to
    /// one destination, so a request that wants a different one than the packet already claimed
    /// waits for the next poll. Each request is dropped as soon as its TLV is written.
    pub(crate) fn poll_for_requests<'output>(
        &mut self,
        interface: &Interface<A>,
        active_dest: &mut DestAddr<A>,
        writer: PacketWriterStep<'output, Ready>,
    ) -> Result<
        PacketWriterStep<'output, Ready>,
        (PacketWriterError, PacketWriterStep<'output, Ready>),
    > {
        let result = self.write_requests(interface, active_dest, writer);
        // Written requests were freed in place, so the table has to be re-sorted whether or not
        // the pass ran out of room.
        self.inner.flush();
        result
    }

    fn write_requests<'output>(
        &mut self,
        interface: &Interface<A>,
        active_dest: &mut DestAddr<A>,
        mut writer: PacketWriterStep<'output, Ready>,
    ) -> Result<
        PacketWriterStep<'output, Ready>,
        (PacketWriterError, PacketWriterStep<'output, Ready>),
    > {
        for slot in self.inner.iter_mut_slots() {
            let Some(request) = slot else {
                continue;
            };
            if request.target.iface() != interface.handle() {
                continue;
            }

            if let Err(err) = active_dest.claim(request.target.dest_addr()) {
                b_trace!("Err: {}", err);
                continue;
            }

            match request.kind {
                RequestKind::Route(destination) => {
                    let (ae, plen, prefix) = match &destination {
                        Some(destination) => {
                            let (ae, prefix) = destination.request_prefix();
                            (ae, *destination.prefix_len(), prefix)
                        }
                        None => (AddressEncoding::WildCard, 0, &[][..]),
                    };

                    b_debug!(
                        "[SEND] RouteRequest - iface: {:?}, dest: {:?} - destination: {:?}",
                        interface.key(),
                        active_dest,
                        destination
                    );

                    writer = writer
                        .write_route_request(ae.into(), plen, prefix)?
                        .finish_tlv()?;
                }
                RequestKind::Seqno {
                    destination,
                    router_id,
                    seqno,
                    hop_count,
                } => {
                    let (ae, prefix) = destination.request_prefix();

                    b_debug!(
                        "[SEND] SeqnoRequest - iface: {:?}, dest: {:?} - destination: {:?}, \
                         seqno: {:?}, hop_count: {}, router_id: {:?}",
                        interface.key(),
                        active_dest,
                        destination,
                        seqno,
                        hop_count,
                        router_id
                    );

                    writer = writer
                        .write_seqno_request(
                            ae.into(),
                            *destination.prefix_len(),
                            seqno,
                            hop_count,
                            router_id,
                            prefix,
                        )?
                        .finish_tlv()?;
                }
            }

            *slot = None;
        }

        Ok(writer)
    }
}

#[cfg(all(test, any(feature = "std", feature = "alloc")))]
mod test {
    use alloc::vec::Vec;
    use core::net::{Ipv4Addr, Ipv6Addr};

    use super::*;
    use crate::data_structures::interface::{InterfaceConfig, InterfaceHandle};
    use crate::data_structures::neighbour::{NeighbourConfig, NeighbourIndex};
    use crate::data_types::Address;
    use crate::data_types::destination::RouteDestination;
    use crate::extension::NoExtension;
    use crate::output::DatagramSend;
    use crate::packet::packet_header::PacketHeader;
    use crate::packet::packet_slice::PacketSlice;
    use crate::packet::tlv::Tlv;
    use crate::packet::writer::PacketWriter;
    use crate::utils::Instant;

    const IFACE_1: &str = "eth0";
    const IFACE_2: &str = "eth1";
    const IFACE_ADDR: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    const NEIGHBOUR_1: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x11);
    const NEIGHBOUR_2: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x12);

    type Interfaces = InterfaceTable<'static, NoExtension>;
    type Neighbours = NeighbourTable<'static, NoExtension>;
    type Queue = RequestQueue<'static, NoExtension>;

    fn t0() -> Instant {
        Instant::from_secs(0)
    }

    fn handle(name: &str) -> InterfaceHandle {
        InterfaceHandle::try_from(name).expect("bad interface handle")
    }

    fn nbr(iface: &str, addr: Ipv6Addr) -> NeighbourIndex<NoExtension> {
        NeighbourIndex {
            iface: handle(iface),
            addr: addr.into(),
        }
    }

    fn dest(prefix: impl Into<Address<NoExtension>>, plen: u8) -> RouteDestination<NoExtension> {
        RouteDestination::new(prefix.into(), plen).expect("bad destination")
    }

    /// Two interfaces, the first of which prefers unicast when `prefer_ucast` is set, with two
    /// neighbours on the first.
    fn tables(prefer_ucast: bool) -> (Interfaces, Neighbours) {
        let mut interfaces = InterfaceTable::new_with_storage(Vec::new());
        let mut config = InterfaceConfig::new_wired(handle(IFACE_1), IFACE_ADDR.into());
        config.set_prefer_ucast(prefer_ucast);
        interfaces
            .register_interface(t0(), config)
            .expect("owned storage grows");
        interfaces
            .register_interface(
                t0(),
                InterfaceConfig::new_wired(handle(IFACE_2), IFACE_ADDR.into()),
            )
            .expect("owned storage grows");

        let mut neighbours = NeighbourTable::new_with_storage(Vec::new());
        let iface = *interfaces
            .inner
            .get_by_key(&handle(IFACE_1))
            .expect("registered");
        for addr in [NEIGHBOUR_1, NEIGHBOUR_2] {
            neighbours
                .add_neighbour(
                    t0(),
                    NeighbourConfig::interface_default(addr.into(), &iface),
                )
                .expect("owned storage grows");
        }
        (interfaces, neighbours)
    }

    struct Polled {
        packet: Vec<u8>,
        dest: DestAddr<NoExtension>,
    }

    impl Polled {
        /// `(ae, plen, prefix)` of every Route Request written, in order.
        fn requests(&self) -> Vec<(u8, u8, Vec<u8>)> {
            if self.packet.is_empty() {
                return Vec::new();
            }
            PacketSlice::from_slice(&self.packet)
                .expect("packet should parse")
                .body_reader()
                .map(|tlv| match tlv {
                    Tlv::RouteRequest(req) => {
                        let implied = match req.ae() {
                            3 => 8,
                            _ => 0,
                        };
                        (
                            req.ae(),
                            req.plen(),
                            req.prefix(implied).expect("prefix fits").to_vec(),
                        )
                    }
                    other => panic!("expected a Route Request, got {:?}", other),
                })
                .collect()
        }
    }

    fn poll_seeded(
        queue: &mut Queue,
        iface: &Interface<NoExtension>,
        mut dest: DestAddr<NoExtension>,
    ) -> Polled {
        let writer = PacketWriter::new_packet(
            PacketHeader::MAGIC_NUMBER,
            PacketHeader::VERSION_NUMBER,
            Vec::new(),
        )
        .expect("an owned buffer always holds a header");

        let writer = queue
            .poll_for_requests(iface, &mut dest, writer)
            .map_err(|(err, _)| err)
            .expect("an owned buffer never fills");

        let packet = if writer.has_tlvs() {
            DatagramSend::from(writer.finish_packet().expect("body is not empty")).to_vec()
        } else {
            Vec::new()
        };
        Polled { packet, dest }
    }

    fn poll(queue: &mut Queue, interfaces: &Interfaces, name: &str) -> Polled {
        let iface = *interfaces
            .inner
            .get_by_key(&handle(name))
            .expect("registered");
        poll_seeded(queue, &iface, DestAddr::default())
    }

    /// Queues `kind` to `target`, which every test here expects to fit.
    fn queue_ok(
        queue: &mut Queue,
        interfaces: &Interfaces,
        neighbours: &Neighbours,
        target: TransmitDestination<NoExtension>,
        kind: RequestKind<NoExtension>,
    ) {
        assert!(queue.queue(interfaces, neighbours, target, kind), "queued");
    }

    #[test]
    fn a_wildcard_request_is_ae_0_plen_0() {
        let (interfaces, neighbours) = tables(false);
        let mut queue = Queue::new_with_storage(Vec::new());
        queue_ok(
            &mut queue,
            &interfaces,
            &neighbours,
            TransmitDestination::Multicast(handle(IFACE_1)),
            RequestKind::Route(None),
        );

        let polled = poll(&mut queue, &interfaces, IFACE_1);
        assert_eq!(polled.requests(), [(0, 0, Vec::new())]);
        assert_eq!(polled.dest, DestAddr::Multicast);
        assert!(
            queue.inner.iter().next().is_none(),
            "sent request is dropped"
        );
    }

    #[test]
    fn a_specific_request_carries_its_prefix() {
        let cases: [(RouteDestination<NoExtension>, u8, Vec<u8>); 3] = [
            (
                dest(Ipv6Addr::new(0x2001, 0xdb8, 0x1200, 0, 0, 0, 0, 0), 39),
                2,
                [0x20, 0x01, 0x0d, 0xb8, 0x12].to_vec(),
            ),
            (
                dest(Ipv4Addr::new(10, 1, 128, 0), 17),
                1,
                [10, 1, 128].to_vec(),
            ),
            (
                dest(Ipv6Addr::new(0xfe80, 0, 0, 0, 0xabcd, 0xef00, 0, 0), 76),
                3,
                [0xab, 0xcd].to_vec(),
            ),
        ];

        for (destination, ae, prefix) in cases {
            let (interfaces, neighbours) = tables(false);
            let mut queue = Queue::new_with_storage(Vec::new());
            queue_ok(
                &mut queue,
                &interfaces,
                &neighbours,
                TransmitDestination::Multicast(handle(IFACE_1)),
                RequestKind::Route(Some(destination)),
            );

            let polled = poll(&mut queue, &interfaces, IFACE_1);
            assert_eq!(
                polled.requests(),
                [(ae, *destination.prefix_len(), prefix)],
                "{:?}",
                destination
            );
        }
    }

    #[test]
    fn the_same_request_queued_twice_is_written_once() {
        let (interfaces, neighbours) = tables(false);
        let mut queue = Queue::new_with_storage(Vec::new());
        for _ in 0..2 {
            queue_ok(
                &mut queue,
                &interfaces,
                &neighbours,
                TransmitDestination::Multicast(handle(IFACE_1)),
                RequestKind::Route(None),
            );
        }

        let polled = poll(&mut queue, &interfaces, IFACE_1);
        assert_eq!(polled.requests().len(), 1);
    }

    #[test]
    fn prefer_ucast_expands_a_multicast_request_per_neighbour() {
        let (interfaces, neighbours) = tables(true);
        let mut queue = Queue::new_with_storage(Vec::new());
        queue_ok(
            &mut queue,
            &interfaces,
            &neighbours,
            TransmitDestination::Multicast(handle(IFACE_1)),
            RequestKind::Route(None),
        );

        let targets: Vec<_> = queue.inner.iter().map(|r| r.target).collect();
        assert_eq!(
            targets,
            [
                TransmitDestination::Unicast(nbr(IFACE_1, NEIGHBOUR_1)),
                TransmitDestination::Unicast(nbr(IFACE_1, NEIGHBOUR_2)),
            ]
        );
    }

    #[test]
    fn requests_to_different_neighbours_go_out_on_separate_polls() {
        let (interfaces, neighbours) = tables(false);
        let mut queue = Queue::new_with_storage(Vec::new());
        for addr in [NEIGHBOUR_1, NEIGHBOUR_2] {
            queue_ok(
                &mut queue,
                &interfaces,
                &neighbours,
                TransmitDestination::Unicast(nbr(IFACE_1, addr)),
                RequestKind::Route(None),
            );
        }

        let first = poll(&mut queue, &interfaces, IFACE_1);
        assert_eq!(first.requests().len(), 1);
        assert_eq!(first.dest, DestAddr::Unicast(NEIGHBOUR_1.into()));

        let second = poll(&mut queue, &interfaces, IFACE_1);
        assert_eq!(second.requests().len(), 1);
        assert_eq!(second.dest, DestAddr::Unicast(NEIGHBOUR_2.into()));

        assert!(poll(&mut queue, &interfaces, IFACE_1).requests().is_empty());
    }

    #[test]
    fn a_request_does_not_join_a_packet_claimed_elsewhere() {
        let (interfaces, neighbours) = tables(false);
        let mut queue = Queue::new_with_storage(Vec::new());
        queue_ok(
            &mut queue,
            &interfaces,
            &neighbours,
            TransmitDestination::Unicast(nbr(IFACE_1, NEIGHBOUR_1)),
            RequestKind::Route(None),
        );

        let iface = *interfaces
            .inner
            .get_by_key(&handle(IFACE_1))
            .expect("registered");
        let polled = poll_seeded(&mut queue, &iface, DestAddr::Multicast);
        assert!(polled.requests().is_empty());
        assert_eq!(queue.inner.iter().count(), 1, "the request is still owed");
    }

    #[test]
    fn a_poll_for_another_interface_leaves_the_request_queued() {
        let (interfaces, neighbours) = tables(false);
        let mut queue = Queue::new_with_storage(Vec::new());
        queue_ok(
            &mut queue,
            &interfaces,
            &neighbours,
            TransmitDestination::Multicast(handle(IFACE_1)),
            RequestKind::Route(None),
        );

        assert!(poll(&mut queue, &interfaces, IFACE_2).requests().is_empty());
        assert_eq!(queue.inner.iter().count(), 1);
        assert_eq!(poll(&mut queue, &interfaces, IFACE_1).requests().len(), 1);
    }

    #[test]
    fn queue_on_all_interfaces_multicasts_on_each() {
        let (interfaces, neighbours) = tables(false);
        let mut queue = Queue::new_with_storage(Vec::new());
        queue.queue_on_all_interfaces(&interfaces, &neighbours, RequestKind::Route(None));

        let targets: Vec<_> = queue.inner.iter().map(|r| r.target).collect();
        assert_eq!(
            targets,
            [
                TransmitDestination::Multicast(handle(IFACE_1)),
                TransmitDestination::Multicast(handle(IFACE_2)),
            ]
        );
    }

    #[test]
    fn a_full_queue_drops_the_request() {
        let (interfaces, neighbours) = tables(false);
        let mut storage: [Option<OutgoingRequest<NoExtension>>; 1] = [None];
        let mut queue = RequestQueue::new_with_storage(&mut storage[..]);
        queue.queue_on_all_interfaces(&interfaces, &neighbours, RequestKind::Route(None));
        assert_eq!(queue.inner.iter().count(), 1);
    }

    /// A caller that has to make sure its request goes out, like the refresh of a route about to
    /// expire, needs to know the request was dropped so it can ask again.
    #[test]
    fn queue_reports_whether_the_request_is_owed() {
        let (interfaces, neighbours) = tables(false);
        let mut storage: [Option<OutgoingRequest<NoExtension>>; 1] = [None];
        let mut queue = RequestQueue::new_with_storage(&mut storage[..]);
        let refresh = TransmitDestination::Unicast(nbr(IFACE_1, NEIGHBOUR_1));
        let kind = RequestKind::Route(None);

        assert!(queue.queue(&interfaces, &neighbours, refresh, kind));
        assert!(
            queue.queue(&interfaces, &neighbours, refresh, kind),
            "a duplicate is already owed"
        );
        assert!(
            !queue.queue(
                &interfaces,
                &neighbours,
                TransmitDestination::Unicast(nbr(IFACE_1, NEIGHBOUR_2)),
                kind,
            ),
            "a full queue drops the request"
        );
        assert!(
            !queue.queue(
                &interfaces,
                &neighbours,
                TransmitDestination::Multicast(handle("eth9")),
                kind,
            ),
            "an unknown interface drops the request"
        );
    }

    /// A seqno request answered before it was written is never sent: a different router-id or a
    /// seqno no smaller than asked for answers it, an older seqno from the same router-id does
    /// not, and requests for other destinations and route requests are left alone.
    #[test]
    fn an_answered_seqno_request_is_dropped_before_it_is_sent() {
        let (interfaces, neighbours) = tables(false);
        let destination = dest(Ipv6Addr::new(0xfd0a, 0, 0, 0, 0, 0, 0, 0), 64);
        let other = dest(Ipv6Addr::new(0xfd0b, 0, 0, 0, 0, 0, 0, 0), 64);
        let origin = RouterId::try_from("origin").expect("router id");
        let seqno_request = |destination| RequestKind::Seqno {
            destination,
            router_id: origin,
            seqno: SeqNo(20),
            hop_count: 2,
        };
        let queued = |queue: &Queue| queue.inner.iter().map(|r| r.kind).collect::<Vec<_>>();

        let mut queue = Queue::new_with_storage(Vec::new());
        for kind in [
            seqno_request(destination),
            seqno_request(other),
            RequestKind::Route(Some(destination)),
        ] {
            queue_ok(
                &mut queue,
                &interfaces,
                &neighbours,
                TransmitDestination::Unicast(nbr(IFACE_1, NEIGHBOUR_1)),
                kind,
            );
        }

        queue.drop_answered_seqno_requests(&destination, origin, SeqNo(19));
        assert_eq!(queued(&queue).len(), 3, "an older seqno answers nothing");

        queue.drop_answered_seqno_requests(&destination, origin, SeqNo(20));
        assert_eq!(
            queued(&queue),
            [RequestKind::Route(Some(destination)), seqno_request(other)]
        );

        let mut queue = Queue::new_with_storage(Vec::new());
        queue_ok(
            &mut queue,
            &interfaces,
            &neighbours,
            TransmitDestination::Multicast(handle(IFACE_1)),
            seqno_request(destination),
        );
        queue.drop_answered_seqno_requests(
            &destination,
            RouterId::try_from("another").expect("router id"),
            SeqNo(1),
        );
        assert!(!queue.has_pending(), "another router-id answers it");
    }

    #[test]
    fn has_pending_tracks_the_queue() {
        let (interfaces, neighbours) = tables(false);
        let mut queue = Queue::new_with_storage(Vec::new());
        assert!(!queue.has_pending());

        queue_ok(
            &mut queue,
            &interfaces,
            &neighbours,
            TransmitDestination::Multicast(handle(IFACE_1)),
            RequestKind::Route(None),
        );
        assert!(queue.has_pending());

        poll(&mut queue, &interfaces, IFACE_1);
        assert!(!queue.has_pending());
    }
}
