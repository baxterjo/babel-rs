use crate::data_structures::interface::InterfaceHandle;
use crate::data_structures::neighbour::NeighbourIndex;
use crate::data_types::destination::RouteDestination;
use crate::extension::address::AddressExt;
use crate::utils::InternallyKeyed;
use crate::utils::destination::DestAddr;

/// Who an outgoing request is addressed to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(crate) enum RequestTarget<A: AddressExt> {
    /// One neighbour, in a unicast packet.
    Unicast(NeighbourIndex<A>),
    /// Every neighbour on an interface, in a multicast packet.
    Multicast(InterfaceHandle),
}

impl<A: AddressExt> RequestTarget<A> {
    /// The interface the request goes out on.
    pub(crate) fn iface(&self) -> &InterfaceHandle {
        match self {
            Self::Unicast(neighbour) => &neighbour.iface,
            Self::Multicast(iface) => iface,
        }
    }

    /// The packet destination a request to this target has to be written into.
    pub(crate) fn dest_addr(&self) -> DestAddr<A> {
        match self {
            Self::Unicast(neighbour) => DestAddr::Unicast(neighbour.addr),
            Self::Multicast(_) => DestAddr::Multicast,
        }
    }
}

/// What an outgoing request asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(crate) enum RequestKind<A: AddressExt> {
    /// A Route Request ([4.6.10](https://datatracker.ietf.org/doc/html/rfc8966#name-route-request)).
    ///
    /// `None` is a wildcard request (AE 0, Plen 0), which asks for a full routing table dump.
    Route(Option<RouteDestination<A>>),
}

/// A request this router owes a neighbour or an interface.
///
/// Requests are urgent and carry no send state of their own: an entry is written once, at the
/// next poll of its interface, and then dropped. A lost request is recovered by whatever queued
/// it asking again.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(crate) struct OutgoingRequest<A: AddressExt> {
    pub(crate) target: RequestTarget<A>,
    pub(crate) kind: RequestKind<A>,
}

impl<A: AddressExt> InternallyKeyed for OutgoingRequest<A> {
    type Key = (RequestTarget<A>, RequestKind<A>);
    fn key(&self) -> Self::Key {
        (self.target, self.kind)
    }
}
