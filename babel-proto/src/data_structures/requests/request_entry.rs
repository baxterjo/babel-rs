use crate::data_types::RouterId;
use crate::data_types::destination::RouteDestination;
use crate::data_types::seqno::SeqNo;
use crate::extension::address::AddressExt;
use crate::output::TransmitDestination;
use crate::utils::InternallyKeyed;

/// What an outgoing request asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(crate) enum RequestKind<A: AddressExt> {
    /// A Route Request ([4.6.10](https://datatracker.ietf.org/doc/html/rfc8966#name-route-request)).
    ///
    /// `None` is a wildcard request (AE 0, Plen 0), which asks for a full routing table dump.
    Route(Option<RouteDestination<A>>),
    /// A Seqno Request ([4.6.11](https://datatracker.ietf.org/doc/html/rfc8966#name-seqno-request)),
    /// forwarded or originated.
    Seqno {
        destination: RouteDestination<A>,
        router_id: RouterId,
        seqno: SeqNo,
        hop_count: u8,
    },
}

/// Queue key: a [`RequestKind`] without the fields a newer copy replaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(crate) enum RequestKey<A: AddressExt> {
    Route(Option<RouteDestination<A>>),
    Seqno {
        destination: RouteDestination<A>,
        router_id: RouterId,
    },
}

impl<A: AddressExt> RequestKind<A> {
    /// One seqno request per (prefix, plen, router-id), whatever its seqno and Hop Count.
    pub(crate) fn key(&self) -> RequestKey<A> {
        match *self {
            Self::Route(destination) => RequestKey::Route(destination),
            Self::Seqno {
                destination,
                router_id,
                ..
            } => RequestKey::Seqno {
                destination,
                router_id,
            },
        }
    }
}

/// A request this router owes a neighbour or an interface.
///
/// Requests are urgent and carry no send state of their own: an entry is written once, at the
/// next poll of its interface, and then dropped. A lost request is recovered by whatever queued
/// it asking again.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(crate) struct OutgoingRequest<A: AddressExt> {
    pub(crate) target: TransmitDestination<A>,
    pub(crate) kind: RequestKind<A>,
}

impl<A: AddressExt> InternallyKeyed for OutgoingRequest<A> {
    type Key = (TransmitDestination<A>, RequestKey<A>);
    fn key(&self) -> Self::Key {
        (self.target, self.kind.key())
    }
}
