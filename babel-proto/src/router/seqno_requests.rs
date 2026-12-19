//! Originating seqno requests: [Section 3.8.2.1](https://datatracker.ietf.org/doc/html/rfc8966#name-avoiding-starvation)
//! (starvation) and
//! [Section 3.8.2.2](https://datatracker.ietf.org/doc/html/rfc8966#name-dealing-with-unfeasible-updates)
//! (unfeasible updates).
//!
//! Every request originated here goes out through the router's request queue. A starvation request
//! sent to a neighbour is also recorded in the pending seqno table, which resends it until it is
//! satisfied (3.2.7).

use crate::data_structures::interface::InterfaceTable;
use crate::data_structures::neighbour::{NeighbourIndex, NeighbourTable};
use crate::data_structures::pending_seqno::pending_seqno_entry::{SeqnoRequest, resend_delay};
use crate::data_structures::pending_seqno::pending_seqno_table::PendingSeqnoRequestTable;
use crate::data_structures::requests::{RequestKind, RequestQueue};
use crate::data_structures::route::Route;
use crate::data_structures::source::{SourceIndex, SourceTable};
use crate::data_types::seqno::SeqNo;
use crate::extension::address::AddressExt;
use crate::metric::Metric;
use crate::output::TransmitDestination;
use crate::utils::Instant;

/// The worst metric a lost route may have had for its loss to be worth a seqno request.
///
/// babeld's `route_lost` only asks when the old metric was at most `INFINITY / 2`: "If the route
/// was usable enough, try to get an alternate one. If it was not, we could be dealing with
/// oscillations around the value of INFINITY."
pub const STARVATION_REQUEST_METRIC_LIMIT: Metric = Metric::from_raw(Metric::INFINITY.raw() / 2);

/// How far behind the source table an unfeasible update's seqno may be before it is put down to a
/// source that lost its seqno, and no request is sent for it. babeld's `send_unfeasible_request`:
/// "Probably a source that lost its seqno. Let it time-out."
pub const UNFEASIBLE_REQUEST_SEQNO_LAG_LIMIT: u16 = 100;

/// How much better than the selected route an unfeasible update from another neighbour has to be
/// before this router asks that neighbour for a new seqno (3.8.2.2's "preferable" update). babeld's
/// `send_unfeasible_request`.
pub const UNFEASIBLE_REQUEST_METRIC_IMPROVEMENT: u16 = 512;

/// A selected route that was just lost, as it was before it was lost.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LostRoute<A: AddressExt> {
    /// The route's source: its destination and the router-id the request asks for.
    pub(crate) source: SourceIndex<A>,
    /// The seqno the route was last heard with.
    pub(crate) seqno: SeqNo,
    /// The route's metric before it was lost.
    pub(crate) metric: Metric,
}

impl<A: AddressExt> LostRoute<A> {
    /// `route` as it stood before it was lost, whether by an infinite metric (retraction, expiry,
    /// lost neighbour) or by going unfeasible.
    pub(crate) fn of(route: &Route<A>) -> Self {
        Self {
            source: *route.source(),
            seqno: route.seqno,
            metric: *route.last_finite_metric(),
        }
    }
}

/// Whether an unfeasible update giving its route `metric` is preferable enough to the selected
/// route, `selected` (`None` if there is none), to ask for a new seqno.
pub(crate) fn unfeasible_update_preferable(selected: Option<Metric>, metric: Metric) -> bool {
    selected.is_none_or(|selected| {
        u32::from(selected.raw())
            >= u32::from(metric.raw()) + u32::from(UNFEASIBLE_REQUEST_METRIC_IMPROVEMENT)
    })
}

/// The neighbour advertising the best of `routes` that is still usable, feasible or not.
///
/// As babeld's `find_best_route` with `feasible` unset, minus routes already retracted or expired:
/// 3.8.2.1 only counts "unexpired unfeasible routes".
pub(crate) fn best_remaining<'r, A: AddressExt + 'r>(
    routes: impl Iterator<Item = &'r Route<A>>,
) -> Option<NeighbourIndex<A>> {
    routes
        .filter(|route| route.computed_metric().is_finite())
        .min_by_key(|route| *route.computed_metric())
        .map(|route| *route.neighbour())
}

/// The tables originating a seqno request touches.
///
/// Built from the router's fields one by one, so that route selection can originate a request
/// while it still holds the route tables.
pub(crate) struct SeqnoOrigin<'a, 'storage, A: AddressExt> {
    pub(crate) sources: &'a SourceTable<'storage, A>,
    pub(crate) pending: &'a mut PendingSeqnoRequestTable<'storage, A>,
    pub(crate) requests: &'a mut RequestQueue<'storage, A>,
    pub(crate) interfaces: &'a InterfaceTable<'storage, A>,
    pub(crate) neighbours: &'a NeighbourTable<'storage, A>,
    pub(crate) hop_count: u8,
}

impl<A: AddressExt> SeqnoOrigin<'_, '_, A> {
    /// Asks for a new seqno for a destination whose selected route was just lost with no feasible
    /// route to replace it (3.8.2.1). The caller has checked that there is none.
    ///
    /// As babeld's `route_lost`, nothing is asked for unless the lost route's metric was finite,
    /// and at most [`STARVATION_REQUEST_METRIC_LIMIT`]. The request asks for the lost route's
    /// router-id, at the seqno in the source table plus 1 (see [`SourceTable::requested_seqno`]).
    ///
    /// Where it goes follows babeld's `send_request_resend`:
    ///
    /// * With unfeasible routes left (`best_remaining`, see [`best_remaining`]), it is unicast to
    ///   the neighbour advertising the best of them, which 3.8.2.1 requires ("MUST send the request
    ///   to at least one of the next-hop neighbours that advertised these routes"), and recorded to
    ///   be resent on that neighbour's interface until it is satisfied.
    /// * With none, it is multicast on every interface, once (3.8.2.1: "it MAY still send a seqno
    ///   request").
    ///
    /// A request the queue has no room for is not recorded, so nothing waits on a request that was
    /// never sent. A request the pending table has no room for still goes out, once, unrecorded.
    pub(crate) fn after_loss(
        &mut self,
        now: Instant,
        lost: LostRoute<A>,
        best_remaining: Option<NeighbourIndex<A>>,
    ) {
        if !lost.metric.is_finite() {
            return;
        }
        if lost.metric > STARVATION_REQUEST_METRIC_LIMIT {
            b_debug!(
                "Lost {:?} at metric {:?} - too close to infinity to ask for a new seqno",
                lost.source,
                lost.metric
            );
            return;
        }

        let destination = lost.source.destination;
        let router_id = lost.source.router_id;
        let seqno = self.sources.requested_seqno(&lost.source, lost.seqno);
        let kind = RequestKind::Seqno {
            destination,
            router_id,
            seqno,
            hop_count: self.hop_count,
        };

        let Some(neighbour) = best_remaining else {
            b_debug!("Starved for {:?} - asking every interface", lost.source);
            self.requests
                .queue_on_all_interfaces(self.interfaces, self.neighbours, kind);
            return;
        };

        b_debug!("Starved for {:?} - asking {:?}", lost.source, neighbour);
        if !self.requests.queue(
            self.interfaces,
            self.neighbours,
            TransmitDestination::Unicast(neighbour),
            kind,
        ) {
            b_debug!("Starvation seqno request not sent - request queue full");
            return;
        }

        let Some(interface) = self.interfaces.inner.get_by_key(&neighbour.iface) else {
            return;
        };
        let request = SeqnoRequest::originated(
            now,
            destination,
            router_id,
            seqno,
            neighbour.iface,
            self.hop_count,
            resend_delay(interface.hello_timer.duration()),
        );
        if let Err(err) = self.pending.record(now, request) {
            b_debug!("Starvation seqno request sent once, not resent: {:?}", err);
        }
    }

    /// Asks `neighbour` for a new seqno after it sent an unfeasible update for `source` at
    /// `seqno` (3.8.2.2). The caller has decided the update is worth asking about.
    ///
    /// The request is unicast, and asks for the seqno in the source table plus 1. As in babeld's
    /// `send_unfeasible_request`, nothing is asked when the update is more than
    /// [`UNFEASIBLE_REQUEST_SEQNO_LAG_LIMIT`] behind the source table, and the request is not
    /// recorded: the neighbour's next unfeasible update asks again, so there is nothing to resend.
    /// For the same reason, a request the queue has no room for is dropped.
    pub(crate) fn for_unfeasible_update(
        &mut self,
        neighbour: NeighbourIndex<A>,
        source: &SourceIndex<A>,
        seqno: SeqNo,
    ) {
        // An update for a source this router has no entry for is feasible, so this is always
        // `Some`.
        let Some(feasibility) = self.sources.feasibility(source) else {
            return;
        };
        if (feasibility.seqno - seqno).0 > UNFEASIBLE_REQUEST_SEQNO_LAG_LIMIT {
            b_debug!(
                "Unfeasible update for {:?} far behind the source table - no seqno request",
                source
            );
            return;
        }

        b_debug!(
            "Unfeasible update for {:?} - asking {:?} for a new seqno",
            source,
            neighbour
        );
        let _ = self.requests.queue(
            self.interfaces,
            self.neighbours,
            TransmitDestination::Unicast(neighbour),
            RequestKind::Seqno {
                destination: source.destination,
                router_id: source.router_id,
                seqno: feasibility.seqno + 1,
                hop_count: self.hop_count,
            },
        );
    }
}
