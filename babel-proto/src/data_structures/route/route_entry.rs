use crate::data_structures::interface::Interface;
use crate::data_structures::neighbour::{Neighbour, NeighbourIndex};
use crate::data_structures::source::SourceIndex;
use crate::data_types::address::Address;
use crate::data_types::destination::RouteDestination;
use crate::data_types::seqno::SeqNo;
use crate::data_types::{Interval, RouterId};
use crate::extension::address::AddressExt;
use crate::metric::Metric;
use crate::utils::storage::InternallyKeyed;
use crate::utils::{Duration, DurationMultiplier, Instant, Timer};

/// Route index as defined in
/// [Section 3.2.6](https://datatracker.ietf.org/doc/html/rfc8966#name-the-route-table)
///
/// The route table contains the routes known to this node. It is indexed by triples of the
/// form (prefix, plen, neighbour)
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct RouteIndex<A: AddressExt> {
    pub(crate) destination: RouteDestination<A>,
    /// Neighbour that advertised the route.
    pub(crate) neighbour: NeighbourIndex<A>,
}

/// Route entry as defined in
/// [Section 3.2.6](https://datatracker.ietf.org/doc/html/rfc8966#name-the-route-table)
///
/// The route table contains the routes known to this node. It is indexed by triples of the
/// form (prefix, plen, neighbour) (See [`RouteIndex`]), and every route table entry contains the
/// following data:
#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Route<A: AddressExt> {
    // Spec Info
    /// the source (prefix, plen, router-id) that originated this route
    ///
    /// Should not be made public as its prefix & prefix_len cannot change
    source: SourceIndex<A>,

    /// the neighbour (an entry in the neighbour table) that advertised this route
    ///
    /// Should not be made public as it should never change
    neighbour: NeighbourIndex<A>,

    /// the sequence number with which this route was advertised
    pub(crate) seqno: SeqNo,

    /// the metric with which this route was advertised by the neighbour, or FFFF
    /// hexadecimal (infinity) for a recently retracted route
    advertised_metric: Metric,

    /// The computed metric of this route.
    computed_metric: Metric,

    /// The smoothed metric for hysteresis
    smoothed_metric: Metric,

    /// The computed metric as it last stood while finite, or infinity if it never was.
    ///
    /// A retraction, expiry, or lost neighbour drives the computed metric to infinity before route
    /// selection sees the route was lost, and what to do about losing it (3.8.2.1) depends on how
    /// good the route was before that: babeld's `oldmetric` in `route_lost`.
    last_finite_metric: Metric,

    /// The instant the last smoothed metric was calculated.
    pub(crate) smoothed_metric_time: Instant,

    /// the next-hop address of this route
    pub(crate) next_hop: Address<A>,

    /// a boolean flag indicating whether this route is selected, i.e., whether it is
    /// currently being used for forwarding and is being advertised
    pub(crate) selected: bool,

    /// There is one timer associated with each route table entry -- the route expiry
    /// timer. It is initialised and reset as specified in Section
    /// [3.5.3](https://datatracker.ietf.org/doc/html/rfc8966#route-acquisition)
    pub(crate) expiry: Timer,

    /// Whether this router has asked the advertising neighbour to refresh this route since its
    /// expiry timer was last reset.
    ///
    /// [Section 3.8.2.3](https://datatracker.ietf.org/doc/html/rfc8966#name-preventing-routes-from-expiring)
    /// asks for one unicast Route Request shortly before a selected route expires. This keeps it
    /// to one per expiry cycle; an update that resets the timer clears it. It is only set once the
    /// request is actually queued, so a request the queue had no room for is asked for again.
    ///
    /// The request is not retried within the cycle. The RFC asks for a single request, and
    /// babeld's `expire_routes` does not retry either: its `route_old` request branch is preceded
    /// by a flush of every `route_old` route, so it is never reached.
    pub(crate) refresh_requested: bool,
}

impl<A: AddressExt> InternallyKeyed for Route<A> {
    type Key = RouteIndex<A>;
    fn key(&self) -> Self::Key {
        RouteIndex {
            destination: self.source().destination,
            neighbour: self.neighbour,
        }
    }
}

impl<A: AddressExt> Route<A> {
    pub(crate) fn new(
        now: Instant,
        source: SourceIndex<A>,
        neighbour: NeighbourIndex<A>,
        seqno: SeqNo,
        advertised_metric: Metric,
        computed_metric: Metric,
        next_hop: Address<A>,
        selected: bool,
        interval: Interval,
        hold_time: DurationMultiplier,
    ) -> Self {
        let expiry = Timer::from_duration(now, Duration::from(interval) * hold_time);
        Self {
            source,
            neighbour,
            seqno,
            advertised_metric,
            computed_metric,
            smoothed_metric: computed_metric,
            last_finite_metric: computed_metric,
            smoothed_metric_time: now,
            next_hop,
            selected,
            expiry,
            refresh_requested: false,
        }
    }

    /// How long before expiry a selected route asks its neighbour for a refresh, given the
    /// fraction of the hold time after which it asks.
    ///
    /// A `refresh_point` of 1 or more leaves no time before expiry, so no request is ever sent.
    pub(crate) fn refresh_threshold(&self, refresh_point: DurationMultiplier) -> Duration {
        let hold = self.expiry.duration();
        hold - (hold * refresh_point).min(hold)
    }

    pub(crate) fn destination(&self) -> &RouteDestination<A> {
        &self.source().destination
    }

    pub(crate) fn source(&self) -> &SourceIndex<A> {
        &self.source
    }

    pub(crate) fn neighbour(&self) -> &NeighbourIndex<A> {
        &self.neighbour
    }

    pub(crate) fn set_router_id(&mut self, router_id: RouterId) {
        self.source.router_id = router_id;
    }

    pub(crate) fn computed_metric(&self) -> &Metric {
        &self.computed_metric
    }

    pub(crate) fn advertised_metric(&self) -> &Metric {
        &self.advertised_metric
    }
    pub(crate) fn smoothed_metric(&self) -> &Metric {
        &self.smoothed_metric
    }

    /// The computed metric as it last stood while finite, or infinity if it never was. It survives
    /// a retraction, an expiry, or the loss of the neighbour, so it is what the route was worth
    /// before it was lost.
    pub(crate) fn last_finite_metric(&self) -> &Metric {
        &self.last_finite_metric
    }

    /// Sets the advertised metric for this route.
    ///
    /// It is expected that compute metric will be called AFTER all metric mutations are complete
    /// for a given [`Instant`]. Doing otherwise could incorrectly bias the smoothing algorithm to
    /// "think" there were multiple datapoints entered at a given [`Instant`].
    pub(crate) fn set_advertised_metric(&mut self, value: Metric) {
        // Update the advertised_metric
        self.advertised_metric = value;
    }

    /// When a route has expired set all of its metrics to infinity.
    pub(crate) fn retract(&mut self) {
        self.advertised_metric = Metric::INFINITY;
        self.computed_metric = Metric::INFINITY;
        // Theoretically, a smoothed version of an infinite metric is infinite. This is not
        // technically true for our "simulated infinity", but we can make it true by just setting
        // it instead of running it through the smoothing procedure.
        self.smoothed_metric = Metric::INFINITY;
    }

    pub(crate) fn compute_metric(
        &mut self,
        now: Instant,
        interface: &Interface<A>,
        neighbour: &Neighbour<A>,
        smoothing_multiple: &DurationMultiplier,
    ) {
        // Update computed metric from the advertised metric
        let link_cost = interface.cost_calc.link_cost(
            interface.cost_calc.rx_cost(
                neighbour.mcast_hello_info.history,
                neighbour.ucast_hello_info.history,
            ),
            neighbour.tx_cost,
        );
        let computed_metric = interface
            .cost_calc
            .metric(self.advertised_metric, link_cost);
        self.computed_metric = computed_metric;
        if computed_metric.is_finite() {
            self.last_finite_metric = computed_metric;
        }

        // Update smoothed metric
        let step_dur = now - self.smoothed_metric_time;
        let interval = neighbour
            .pending
            .ucast_hello
            .map(|u| u.timer.duration().min(interface.hello_timer.duration()))
            .unwrap_or(interface.hello_timer.duration());
        let time_constant = interval * *smoothing_multiple;
        self.smoothed_metric
            .apply_smoothing(computed_metric, step_dur, time_constant);
        // Update smoothed metric time
        self.smoothed_metric_time = now;
    }
}
