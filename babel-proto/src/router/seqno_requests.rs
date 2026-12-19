//! Originating seqno requests: starvation (3.8.2.1) and unfeasible updates (3.8.2.2).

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

/// A lost route above this metric requests nothing (babeld: avoids oscillating around infinity).
pub const STARVATION_REQUEST_METRIC_LIMIT: Metric = Metric::from_raw(Metric::INFINITY.raw() / 2);

/// An unfeasible update further than this behind the source table requests nothing (babeld:
/// "Probably a source that lost its seqno").
pub const UNFEASIBLE_REQUEST_SEQNO_LAG_LIMIT: u16 = 100;

/// How much better than the selected route an unfeasible update must be to request. babeld's.
pub const UNFEASIBLE_REQUEST_METRIC_IMPROVEMENT: u16 = 512;

/// A selected route as it was before it was lost.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LostRoute<A: AddressExt> {
    pub(crate) source: SourceIndex<A>,
    pub(crate) seqno: SeqNo,
    pub(crate) metric: Metric,
}

impl<A: AddressExt> LostRoute<A> {
    pub(crate) fn of(route: &Route<A>) -> Self {
        Self {
            source: *route.source(),
            seqno: route.seqno,
            metric: *route.last_finite_metric(),
        }
    }
}

/// Whether an unfeasible route at `metric` beats the selected route by enough to request.
pub(crate) fn unfeasible_update_preferable(selected: Option<Metric>, metric: Metric) -> bool {
    selected.is_none_or(|selected| {
        u32::from(selected.raw())
            >= u32::from(metric.raw()) + u32::from(UNFEASIBLE_REQUEST_METRIC_IMPROVEMENT)
    })
}

/// The neighbour advertising the best finite route in `routes`, feasible or not.
pub(crate) fn best_remaining<'r, A: AddressExt + 'r>(
    routes: impl Iterator<Item = &'r Route<A>>,
) -> Option<NeighbourIndex<A>> {
    routes
        .filter(|route| route.computed_metric().is_finite())
        .min_by_key(|route| *route.computed_metric())
        .map(|route| *route.neighbour())
}

/// The router tables a seqno request origination needs, borrowed separately from the route tables.
pub(crate) struct SeqnoOrigin<'a, 'storage, A: AddressExt> {
    pub(crate) sources: &'a SourceTable<'storage, A>,
    pub(crate) pending: &'a mut PendingSeqnoRequestTable<'storage, A>,
    pub(crate) requests: &'a mut RequestQueue<'storage, A>,
    pub(crate) interfaces: &'a InterfaceTable<'storage, A>,
    pub(crate) neighbours: &'a NeighbourTable<'storage, A>,
    pub(crate) hop_count: u8,
}

impl<A: AddressExt> SeqnoOrigin<'_, '_, A> {
    /// Requests a new seqno for a lost route with no feasible replacement (3.8.2.1), as babeld's
    /// `route_lost`: unicast to `best_remaining` and recorded for resending, or multicast once on
    /// every interface if there is none.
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

    /// Unicasts a seqno request to `neighbour` for its unfeasible update (3.8.2.2). Not recorded,
    /// as in babeld: the next unfeasible update asks again.
    pub(crate) fn for_unfeasible_update(
        &mut self,
        neighbour: NeighbourIndex<A>,
        source: &SourceIndex<A>,
        seqno: SeqNo,
    ) {
        // Always `Some`: an update for an unknown source is feasible.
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
