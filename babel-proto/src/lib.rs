#![cfg_attr(not(any(feature = "std")), no_std)]
//#![cfg_attr(not(any(test, feature = "std")), no_std)]

use crate::data_structures::interface::Interface;
use crate::data_structures::neighbour::Neighbour;
use crate::data_structures::originated_route::originated_route_entry::OriginatedRoute;
use crate::data_structures::pending_seqno::pending_seqno_entry::SeqnoRequest;
use crate::data_structures::requests::OutgoingRequest;
use crate::data_structures::route::Route;
use crate::data_structures::source::Source;
use crate::data_structures::updates::Update;
use crate::extension::address::AddressExt;

//#[cfg(not(any(test, feature = "alloc")))]
#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(all(feature = "defmt", feature = "log"))]
compile_error!("You must enable at most one of the following features: defmt, log");

#[macro_use]
mod macros;

pub mod data_structures;
pub mod data_types;
pub mod data_views;
pub mod error;
pub mod extension;
pub mod input;
pub mod metric;
pub mod output;
pub mod packet;
pub mod router;
pub mod utils;

#[cfg(test)]
/// Collection of white box tests that need access to `pub(crate)` visibility.
mod tests;

/// Conditional format trait for when defmt is active.
///
/// This is a blanket implemented bound used throughout the public extension traits, so it is
/// exported to keep those traits nameable by downstream users. It is not meant to be implemented
/// manually.
#[cfg(feature = "defmt")]
pub trait MaybeDefmt: defmt::Format {}
#[cfg(feature = "defmt")]
impl<T: defmt::Format> MaybeDefmt for T {}

/// Conditional format trait for when defmt is active.
///
/// This is a blanket implemented bound used throughout the public extension traits, so it is
/// exported to keep those traits nameable by downstream users. It is not meant to be implemented
/// manually.
#[cfg(not(feature = "defmt"))]
pub trait MaybeDefmt {}
#[cfg(not(feature = "defmt"))]
impl<T> MaybeDefmt for T {}

/// A memory pool for the different storage strucutres in Babel.
///
/// Consts:
/// * `I`: Maximum number of interfaces
/// * `N`: Maximum number of neighbours
/// * `R`: Maximum number of routes
/// * `S`: Maximum number of sources
/// * `PS`: Maximum number of pending seqno requests. An entry is one (prefix, plen, router-id),
///   held for 65 seconds after it was last recorded. Forwarded requests are recorded here, and so
///   are the requests this router originates when it loses a destination with only unfeasible
///   routes left (one per destination lost, resent until satisfied). A neighbour failing can lose
///   every destination routed through it at once, so allow for about `R` of those on top of the
///   forwarding load. A forwarded request that does not fit is not forwarded; an originated one
///   that does not fit is still sent, once, and not resent.
/// * `OR`: Maximum number of routes that will be advertised by this router.
/// * `RQ`: Maximum number of outgoing requests waiting to be sent: route requests, and every seqno
///   request, forwarded or originated (a forwarded request goes to one neighbour; a lost
///   destination asks once per interface, or one neighbour, and each resend of that goes out on one
///   interface; an unfeasible update asks the one neighbour that sent it). A seqno request that
///   does not fit is dropped: a forwarded one is carried by its requester's own resends, a resend
///   by the ones still to come, and an unfeasible update's by the next unfeasible update. A
///   starvation request that does not fit is not recorded either, so nothing resends it. For the
///   route requests, each interface asks for a full table dump when it is registered (`I`), and
///   each selected route asks its neighbour for a refresh shortly before it expires (up to `R`). A
///   selected route whose metric rises sharply also asks on every interface: one entry per
///   interface, or one per neighbour on an interface that prefers unicast, so up to `I + N` per
///   route, and a link cost jump on one neighbour does this for every route through it at once. The
///   worst case is therefore about `I + R * (1 + I + N)`. Requests leave the queue at the next
///   poll, so a smaller queue only loses requests in a burst: a rise request that does not fit is
///   dropped, and a refresh that does not fit is asked for again on a later poll.
pub struct BabelMemoryPool<
    A: AddressExt,
    const I: usize,
    const N: usize,
    const R: usize,
    const S: usize,
    const PS: usize,
    const OR: usize,
    const RQ: usize,
> {
    interface_table: [Option<Interface<A>>; I],
    neighbour_table: [Option<Neighbour<A>>; N],
    route_table: [Option<Route<A>>; R],
    source_table: [Option<Source<A>>; S],
    pending_seqno_table: [Option<SeqnoRequest<A>>; PS],
    /// The maximum possible number of updates is the maximum routes * maximum neighbours.
    update_queue: [[Option<Update<A>>; N]; R],
    originated_routes: [Option<OriginatedRoute<A>>; OR],
    request_queue: [Option<OutgoingRequest<A>>; RQ],
}

pub struct BorrowedMemoryPool<'storage, A: AddressExt> {
    pub(crate) interface_table: &'storage mut [Option<Interface<A>>],
    pub(crate) neighbour_table: &'storage mut [Option<Neighbour<A>>],
    pub(crate) route_table: &'storage mut [Option<Route<A>>],
    pub(crate) source_table: &'storage mut [Option<Source<A>>],
    pub(crate) pending_seqno_table: &'storage mut [Option<SeqnoRequest<A>>],
    pub(crate) update_queue: &'storage mut [Option<Update<A>>],
    pub(crate) originated_routes: &'storage mut [Option<OriginatedRoute<A>>],
    pub(crate) request_queue: &'storage mut [Option<OutgoingRequest<A>>],
}

impl<
    A: AddressExt,
    const I: usize,
    const N: usize,
    const R: usize,
    const S: usize,
    const PS: usize,
    const OR: usize,
    const RQ: usize,
> Default for BabelMemoryPool<A, I, N, R, S, PS, OR, RQ>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<
    A: AddressExt,
    const I: usize,
    const N: usize,
    const R: usize,
    const S: usize,
    const PS: usize,
    const OR: usize,
    const RQ: usize,
> BabelMemoryPool<A, I, N, R, S, PS, OR, RQ>
{
    pub const fn new() -> Self {
        Self {
            interface_table: [const { None }; I],
            neighbour_table: [const { None }; N],
            route_table: [const { None }; R],
            source_table: [const { None }; S],
            pending_seqno_table: [const { None }; PS],
            update_queue: [[const { None }; N]; R],
            originated_routes: [const { None }; OR],
            request_queue: [const { None }; RQ],
        }
    }

    pub fn borrowed(&mut self) -> BorrowedMemoryPool<'_, A> {
        BorrowedMemoryPool {
            interface_table: &mut self.interface_table,
            neighbour_table: &mut self.neighbour_table,
            route_table: &mut self.route_table,
            source_table: &mut self.source_table,
            pending_seqno_table: &mut self.pending_seqno_table,
            update_queue: self.update_queue.as_flattened_mut(),
            originated_routes: &mut self.originated_routes,
            request_queue: &mut self.request_queue,
        }
    }
}
