use crate::data_structures::interface::DEFAULT_MULTICAST_HELLO_INTERVAL_SECS;
use crate::data_types::seqno::SeqNo;
use crate::data_types::{Interval, RouterId};
use crate::packet::packet_header::PacketHeader;
use crate::utils::{Duration, DurationMultiplier};

/// Recommended update interval as defined in [Appendix B.](https://datatracker.ietf.org/doc/html/rfc8966#section-appendix.b-4.10)
pub const DEFAULT_UPDATE_INTERVAL: Interval = Interval::from_duration(Duration::from_secs(
    DEFAULT_MULTICAST_HELLO_INTERVAL_SECS * 4,
));

/// Recommended route expiry time as defined [Appendix B.](https://datatracker.ietf.org/doc/html/rfc8966#section-appendix.b-4.10)
pub const DEFAULT_ROUTE_EXPIRY_TIME: DurationMultiplier = DurationMultiplier::new(7, 2);

/// The fraction of a selected route's hold time after which it asks the neighbour that advertised
/// it for a refresh
/// ([Section 3.8.2.3](https://datatracker.ietf.org/doc/html/rfc8966#name-preventing-routes-from-expiring)).
///
/// The RFC only says "shortly before" the route expires. 7/8 is babeld's `route_old`.
pub const DEFAULT_ROUTE_REFRESH_POINT: DurationMultiplier = DurationMultiplier::new(7, 8);

/// The Hop Count a seqno request this router originates carries.
///
/// [Section 3.8.2.1](https://datatracker.ietf.org/doc/html/rfc8966#name-avoiding-starvation): it
/// "MAY be set to any value that is larger than the diameter of the network (64 is a suitable
/// default value)". The RFC's suggestion is used; babeld uses 127.
pub const DEFAULT_SEQNO_REQUEST_HOP_COUNT: u8 = 64;

/// Config for the router.
pub struct BabelRouterConfig {
    pub(crate) id: RouterId,
    pub(crate) magic_number: u8,
    pub(crate) version: u8,
    pub(crate) update_interval: Interval,
    pub(crate) starting_seqno: SeqNo,
    pub(crate) route_expiry_multiplier: DurationMultiplier,
    pub(crate) route_refresh_point: DurationMultiplier,
    pub(crate) seqno_request_hop_count: u8,
}

impl BabelRouterConfig {
    pub fn new<I>(id: I) -> Self
    where
        I: Into<RouterId>,
    {
        let id = id.into();
        Self {
            id,
            magic_number: PacketHeader::MAGIC_NUMBER,
            version: PacketHeader::VERSION_NUMBER,
            starting_seqno: SeqNo(0),
            update_interval: DEFAULT_UPDATE_INTERVAL,
            route_expiry_multiplier: DEFAULT_ROUTE_EXPIRY_TIME,
            route_refresh_point: DEFAULT_ROUTE_REFRESH_POINT,
            seqno_request_hop_count: DEFAULT_SEQNO_REQUEST_HOP_COUNT,
        }
    }

    /// Sets the magic number that identifies Babel packets as defined in
    /// [Section 4.2](https://datatracker.ietf.org/doc/html/rfc8966#name-packet-format)
    ///
    /// Setting this to anything outside the default is out of spec.
    pub fn set_magic_number(&mut self, magic: u8) {
        self.magic_number = magic;
    }

    /// Sets the version number for Babel packets as defined in
    /// [Section 4.2](https://datatracker.ietf.org/doc/html/rfc8966#name-packet-format)
    ///
    /// Setting this to anything outside the default is out of spec.
    pub fn set_version(&mut self, version: u8) {
        self.version = version;
    }

    /// Sets the interval at which route updates are sent to all neighbours on all interfaces.
    pub fn set_update_interval(&mut self, interval: Interval) {
        self.update_interval = interval;
    }

    /// Sets the value for which to multiply incoming update intervals against to determine route
    /// expiry.
    pub fn set_route_expiry(&mut self, multiplier: DurationMultiplier) {
        self.route_expiry_multiplier = multiplier;
    }

    /// Sets the fraction of a selected route's hold time after which this router asks the
    /// neighbour that advertised it for a refresh. Default is [`DEFAULT_ROUTE_REFRESH_POINT`]
    /// (7/8).
    ///
    /// The request is a unicast Route Request, sent once per expiry cycle, so a route whose updates
    /// are being lost gets a chance to be refreshed before it expires
    /// ([Section 3.8.2.3](https://datatracker.ietf.org/doc/html/rfc8966#name-preventing-routes-from-expiring)).
    /// A point of 1 or more never comes before expiry, which turns these requests off.
    pub fn set_route_refresh_point(&mut self, point: DurationMultiplier) {
        self.route_refresh_point = point;
    }

    /// Sets the Hop Count of the seqno requests this router originates. Default is
    /// [`DEFAULT_SEQNO_REQUEST_HOP_COUNT`] (64).
    ///
    /// It only has to be larger than the diameter of the network: it is a last resort that makes
    /// sure a request eventually vanishes. A Hop Count of 0 is not allowed on the wire (4.6.11),
    /// so 0 is raised to 1.
    pub fn set_seqno_request_hop_count(&mut self, hop_count: u8) {
        self.seqno_request_hop_count = hop_count.max(1);
    }

    /// Sets the starting seqno of the router. Default is 0.
    ///
    /// This seqno is what the router broadcasts for self originated routes. It is global to all
    /// self originated routes.
    pub fn set_starting_seqno(&mut self, value: SeqNo) {
        self.starting_seqno = value;
    }
}
