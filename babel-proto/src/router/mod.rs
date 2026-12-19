use core::marker::PhantomData;

use crate::BorrowedMemoryPool;
use crate::data_structures::interface::{
    Interface, InterfaceConfig, InterfaceHandle, InterfaceTable,
};
use crate::data_structures::neighbour::{
    Neighbour, NeighbourConfig, NeighbourIndex, NeighbourTable,
};
use crate::data_structures::originated_route::originated_route_entry::{
    OriginatedRoute, OriginatedRouteIndex,
};
use crate::data_structures::originated_route::originated_route_table::OriginatedRouteTable;
use crate::data_structures::pending_seqno::pending_seqno_entry::SeqnoRequest;
use crate::data_structures::pending_seqno::pending_seqno_table::PendingSeqnoRequestTable;
use crate::data_structures::requests::{OutgoingRequest, RequestKind, RequestQueue};
use crate::data_structures::route::{Route, RouteTable};
use crate::data_structures::source::{Source, SourceTable};
use crate::data_structures::updates::{Update, UpdateQueue};
use crate::data_types::seqno::SeqNo;
use crate::data_types::{Address, RouterId};
use crate::data_views::all_routes::AnyRouteIndex;
use crate::data_views::{AllRoutesMut, AnyRoute, Selection};
use crate::error::BabelError;
use crate::extension::address::AddressExt;
use crate::extension::parser_state::ParserStateExt;
use crate::extension::{NoExtension, NoStateExtension};
use crate::metric::Metric;
use crate::output::TransmitDestination;
use crate::router::config::BabelRouterConfig;
use crate::router::seqno_requests::{LostRoute, SeqnoOrigin, best_remaining};
use crate::utils::{Instant, InternallyKeyed, ManagedSlice};

pub mod config;
pub mod handle_input;
pub mod poll_output;
pub mod seqno_requests;

pub struct BabelRouter<'storage, P = NoStateExtension, A = NoExtension>
where
    P: ParserStateExt,
    A: AddressExt,
{
    /// Router ID of this Babel router. This must be globally unique within your routing domain.
    pub(crate) id: RouterId,

    pub(crate) magic_number: u8,

    pub(crate) version_number: u8,

    pub(crate) route_seqno: SeqNo,

    /// The Hop Count of the seqno requests this router originates.
    pub(crate) seqno_request_hop_count: u8,

    // Tables
    pub(crate) iface_table: InterfaceTable<'storage, A>,

    pub(crate) neighbor_table: NeighbourTable<'storage, A>,

    pub(crate) pending_seqno: PendingSeqnoRequestTable<'storage, A>,

    pub(crate) route_table: RouteTable<'storage, A>,

    pub(crate) source_table: SourceTable<'storage, A>,

    pub(crate) update_queue: UpdateQueue<'storage, A>,

    pub(crate) originated_routes: OriginatedRouteTable<'storage, A>,

    pub(crate) request_queue: RequestQueue<'storage, A>,

    // Router state
    pub(crate) route_selection_due: bool,

    // Extension markers
    _state_ext_marker: PhantomData<P>,
    _addr_ext_marker: PhantomData<A>,
}

impl<'storage, A, P> BabelRouter<'storage, P, A>
where
    A: AddressExt,
    P: ParserStateExt,
{
    /// Create a new Babel Router from config.
    #[cfg(any(feature = "std", feature = "alloc"))]
    pub fn new(config: BabelRouterConfig) -> Self {
        use alloc::vec::Vec;
        Self::new_with_storage_inner(
            config,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
    }

    /// Create a new Babel Router with user provided, statically sized storage.
    pub fn new_with_storage(
        config: BabelRouterConfig,
        storage: BorrowedMemoryPool<'storage, A>,
    ) -> Self {
        Self::new_with_storage_inner(
            config,
            storage.interface_table,
            storage.neighbour_table,
            storage.pending_seqno_table,
            storage.route_table,
            storage.source_table,
            storage.update_queue,
            storage.originated_routes,
            storage.request_queue,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "one argument per table the router owns"
    )]
    fn new_with_storage_inner<IF, N, PS, R, S, U, OR, RQ>(
        config: BabelRouterConfig,
        interface_table: IF,
        neighbour_table: N,
        pending_seqno_table: PS,
        route_table: R,
        source_table: S,
        update_queue: U,
        originated_routes: OR,
        request_queue: RQ,
    ) -> Self
    where
        IF: Into<ManagedSlice<'storage, Option<Interface<A>>>>,
        N: Into<ManagedSlice<'storage, Option<Neighbour<A>>>>,
        PS: Into<ManagedSlice<'storage, Option<SeqnoRequest<A>>>>,
        R: Into<ManagedSlice<'storage, Option<Route<A>>>>,
        S: Into<ManagedSlice<'storage, Option<Source<A>>>>,
        U: Into<ManagedSlice<'storage, Option<Update<A>>>>,
        OR: Into<ManagedSlice<'storage, Option<OriginatedRoute<A>>>>,
        RQ: Into<ManagedSlice<'storage, Option<OutgoingRequest<A>>>>,
    {
        Self {
            id: config.id,
            magic_number: config.magic_number,
            version_number: config.version,
            route_seqno: config.starting_seqno,
            seqno_request_hop_count: config.seqno_request_hop_count,
            iface_table: InterfaceTable::new_with_storage(interface_table),
            neighbor_table: NeighbourTable::new_with_storage(neighbour_table),
            pending_seqno: PendingSeqnoRequestTable::new_with_storage(pending_seqno_table),
            route_table: RouteTable::new_with_storage(
                route_table,
                config.route_expiry_multiplier,
                config.route_refresh_point,
            ),
            source_table: SourceTable::new_with_storage(source_table),
            update_queue: UpdateQueue::new_with_storage(update_queue),
            originated_routes: OriginatedRouteTable::new_with_storage(originated_routes),
            request_queue: RequestQueue::new_with_storage(request_queue),
            route_selection_due: false,
            _state_ext_marker: PhantomData,
            _addr_ext_marker: PhantomData,
        }
    }

    /// The seqno this router announces every route it originates with.
    ///
    /// Seqnos wrap, so compare them as [`SeqNo`]s, which order modulo 2^16 as Section 3.2.1
    /// requires, rather than as the raw `u16` inside.
    pub fn route_seqno(&self) -> SeqNo {
        self.route_seqno
    }

    /// Register a new interface with the router.
    ///
    /// The returned handle will be used to refer to the real interface that packets will be sent
    /// and receieved on.
    ///
    /// The next poll of the new interface carries a wildcard Route Request, so its neighbours send
    /// their full routing tables rather than this router waiting out their update interval
    /// ([Section 3.8.2](https://datatracker.ietf.org/doc/html/rfc8966#name-sending-requests)
    /// allows a request at any time; babeld sends this one too). An interface that prefers
    /// unicast has no neighbours yet to address it to, so it sends none. The request is only a
    /// shortcut, so if the request queue is full it is not retried: the neighbours' periodic
    /// updates fill the table in anyway.
    pub fn register_interface(
        &mut self,
        now: Instant,
        config: InterfaceConfig<A>,
    ) -> Result<InterfaceHandle, BabelError<A>>
    where
        A: AddressExt,
    {
        let handle = self.iface_table.register_interface(now, config)?;

        let _ = self.request_queue.queue(
            &self.iface_table,
            &self.neighbor_table,
            TransmitDestination::Multicast(handle),
            RequestKind::Route(None),
        );

        Ok(handle)
    }

    /// Inserts a self originated route into the protocol, or changes the metric of one already
    /// originated.
    ///
    /// This route has no expiration, the metric must be maintained by the user. It is advertised
    /// on every interface. `route.interface` names the interface the prefix is attached to, and
    /// must be registered with this router.
    pub fn originate_route(
        &mut self,
        now: Instant,
        route: OriginatedRouteIndex<A>,
        metric: Metric,
    ) -> Result<(), BabelError<A>> {
        if self
            .iface_table
            .inner
            .get_by_key(&route.interface)
            .is_none()
        {
            return Err(BabelError::InterfaceDoesntExist(route.interface));
        }

        if metric.is_infinite() {
            self.remove_originated_route(now, route);
            return Ok(());
        }

        if let Some(old_route) = self.originated_routes.inner.get_mut_by_key(&route) {
            if old_route.metric == metric {
                return Ok(());
            }
            old_route.metric = metric;

            // A new metric on the selected route changes what this router advertises even if the
            // route keeps the destination, and route selection only reacts to a change of route.
            if old_route.selected {
                self.update_queue.queue_triggered_update(
                    now,
                    &route.destination,
                    &self.iface_table,
                    &self.neighbor_table,
                );
            }
        } else {
            self.originated_routes.insert_route(route, metric)?;
        }

        // A new metric can win or lose the destination either way, so selection must re-run.
        self.route_selection_due = true;

        Ok(())
    }

    /// Removes a self originated route from the protocol.
    ///
    /// The route is retracted rather than freed: its metric becomes infinite, so route selection
    /// sees that it was the selected route and sends the retraction, or the replacement route,
    /// only when it was. Route selection then frees it.
    pub fn remove_originated_route(&mut self, _now: Instant, route: OriginatedRouteIndex<A>) {
        let Some(originated) = self.originated_routes.inner.get_mut_by_key(&route) else {
            b_trace!("Tried to remove non-existant route.");
            return;
        };

        originated.metric = Metric::INFINITY;

        self.route_selection_due = true;
    }

    /// Add a new neighbour to the router.
    ///
    /// Babel is designed to discover neighbours through multicast hello TLVs. But it allows for
    /// neighbours to be discovered through methods outside of the routing protocol. If there is
    /// some out of band method for neighbour discovery in your application, this is where you will
    /// tell the router about the existance of the neighbour.
    ///
    /// Once the neighbour has been added through this method, it must still conform to the spec to
    /// stay in the neighbour table. If it does not receive any hellos, it will eventually be
    /// removed from the neighbour table.
    pub fn add_neighbour(
        &mut self,
        now: Instant,
        interface: InterfaceHandle,
        address: Address<A>,
    ) -> Result<(), BabelError<A>> {
        // If the interface doesn't exist then the neighbour can't be created.
        let Some(iface) = self.iface_table.inner.get_by_key(&interface) else {
            return Err(BabelError::InterfaceDoesntExist(interface));
        };

        let config = NeighbourConfig::interface_default(address, iface);

        Ok(self.neighbor_table.add_neighbour(now, config)?)
    }

    /// Runs metric updates for all of the routes advertised by this neighbour.
    ///
    /// The work is [`RouteTable::update_metrics_for_neighbour`]. This resolves the index its
    /// callers hold to the entry it names, and hands the route table the two tables a triggered
    /// update needs to reach every neighbour on every interface.
    pub(crate) fn update_metrics_for_neighbour(
        &mut self,
        now: Instant,
        interface: &Interface<A>,
        neighbour_idx: NeighbourIndex<A>,
    ) {
        let Some(neighbour) = self.neighbor_table.inner.get_by_key(&neighbour_idx) else {
            b_debug!("Cannot update metrics for non-existant neighbour.");
            return;
        };

        self.route_table.update_metrics_for_neighbour(
            now,
            interface,
            neighbour,
            &self.iface_table,
            &self.neighbor_table,
            &mut self.update_queue,
            &mut self.request_queue,
            &self.pending_seqno,
        )
    }

    /// The tables originating a seqno request touches, borrowed from this router.
    pub(crate) fn seqno_origin(&mut self) -> SeqnoOrigin<'_, 'storage, A> {
        SeqnoOrigin {
            sources: &self.source_table,
            pending: &mut self.pending_seqno,
            requests: &mut self.request_queue,
            interfaces: &self.iface_table,
            neighbours: &self.neighbor_table,
            hop_count: self.seqno_request_hop_count,
        }
    }

    /// The recommended route selection procedure as defined in
    /// [Section 3.6](https://datatracker.ietf.org/doc/html/rfc8966#name-route-selection)
    /// and [Appendix A.3](https://datatracker.ietf.org/doc/html/rfc8966#name-route-selection)
    ///
    /// Which route wins a destination is decided by [`DestinationGroup::choose`], over originated
    /// and learned routes alike. This method applies each decision and owns its consequences:
    /// publishing the updates triggered as a result of route selection, and asking for a new
    /// seqno when a learned route is lost with nothing feasible to replace it (3.8.2.1).
    ///
    /// Retractions (single and blanket), expiry, and a lost neighbour all reach the starvation
    /// check here: each leaves the selected route at an infinite metric and makes selection due.
    /// A route that goes unfeasible because its router-id changed is unselected by
    /// `handle_update` before selection runs, so `handle_update` makes the check for it.
    ///
    /// [`DestinationGroup::choose`]: crate::data_views::all_routes::DestinationGroup::choose
    fn select_routes(&mut self, now: Instant) {
        b_debug!("Route selection...");

        let mut all_routes = AllRoutesMut::new(&mut self.originated_routes, &mut self.route_table);

        for mut group in all_routes.destination_groups_mut() {
            let dest = group.destination();
            b_trace!("{:?} options for {:?}", group.len(), dest);

            let Selection { previous, winner } = group.choose(&self.source_table);

            b_debug!("{:?} -> {:?}", dest, winner);

            // Deselects everything, then switches the winner back on, so a destination that no
            // longer has an eligible route ends up with nothing selected.
            group.select(winner);

            let changed = match (previous, winner) {
                // A new winner has been selected OR a winner has been selected for the first time.
                (previous, Some(winner)) => previous.is_none_or(|(prev, _)| prev != winner),
                // The route that WAS selected has been retracted, and there are now no eligible
                // routes to replace it.
                (Some((_, prev_metric)), None) => prev_metric == Metric::INFINITY,
                // No winner before and no winner now.
                (None, None) => false,
            };

            // 3.8.2.1: "A node that has lost all feasible routes to a given destination but still
            // has unexpired unfeasible routes to that destination MUST send a seqno request". A
            // destination this router originated needs nobody's seqno.
            if let (Some((AnyRouteIndex::Learned(lost), _)), None) = (previous, winner) {
                let learned = || {
                    group.iter().filter_map(|route| match route {
                        AnyRoute::Learned(route) => Some(route),
                        AnyRoute::Originated(_) => None,
                    })
                };
                let lost_route = learned()
                    .find(|route| route.key() == lost)
                    .map(LostRoute::of);
                let best = best_remaining(learned());
                if let Some(lost_route) = lost_route {
                    SeqnoOrigin {
                        sources: &self.source_table,
                        pending: &mut self.pending_seqno,
                        requests: &mut self.request_queue,
                        interfaces: &self.iface_table,
                        neighbours: &self.neighbor_table,
                        hop_count: self.seqno_request_hop_count,
                    }
                    .after_loss(now, lost_route, best);
                }
            }

            if changed {
                self.update_queue.queue_triggered_update(
                    now,
                    &dest,
                    &self.iface_table,
                    &self.neighbor_table,
                );

                // The triggered update goes to every interface, so a learned winner answers any
                // forwarded seqno request it satisfies, wherever its reply is owed — babeld's
                // `send_update(NULL, ...)` path, which calls `satisfy_request(..., NULL)`.
                if let Some(AnyRoute::Learned(route)) =
                    winner.and_then(|winner| group.iter().find(|route| route.key() == winner))
                    && route.computed_metric().is_finite()
                {
                    self.pending_seqno
                        .satisfy(&dest, route.source().router_id, route.seqno, None);
                    self.request_queue.drop_answered_seqno_requests(
                        &dest,
                        route.source().router_id,
                        route.seqno,
                    );
                }
            }
        }

        // Originated routes are removed by retracting them, and the selection above has now seen
        // each retraction. An infinite metric is never eligible, so none of them is selected any
        // more and they can be freed.
        self.originated_routes
            .inner
            .retain(|route| route.metric.is_finite());
    }
}
