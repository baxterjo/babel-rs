use core::fmt::Debug;
use core::ops::Deref;

use crate::data_structures::interface::InterfaceHandle;
use crate::data_structures::neighbour::NeighbourIndex;
use crate::extension::address::AddressExt;
use crate::utils::Duration;
use crate::utils::destination::DestAddr;
use crate::utils::managed_slice::ManagedSlice;

#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Output<'a, A: AddressExt> {
    /// Nothing is ready to send. Poll again after the given duration.
    SetTimer(Duration),
    Transmit(Transmit<'a, A>),
}

/// Transmit payload.
#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Transmit<'a, A: AddressExt> {
    /// Where to send the datagram, including the interface to transmit on (see
    /// [`TransmitDestination::iface`]).
    pub destination: TransmitDestination<A>,
    pub contents: DatagramSend<'a>,
}

/// Who a datagram is addressed to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum TransmitDestination<A: AddressExt> {
    /// One neighbour, in a unicast packet, on the well known Babel port for your routing domain.
    Unicast(NeighbourIndex<A>),
    /// Every neighbour on an interface, in a packet to its well known multicast address.
    ///
    /// If the interface this is to be sent on does not have multicast, the user **MUST** send this
    /// message to each neighbour on the interface via unicast. Since the
    /// [`BabelRouter`](crate::router::BabelRouter) internals do not have a method for neighbour
    /// discovery outside of multicast, it is assumed that the user knows the addresses of these
    /// neighbours through some out of band discovery method.
    Multicast(InterfaceHandle),
}

impl<A: AddressExt> TransmitDestination<A> {
    /// The interface the datagram goes out on.
    pub fn iface(&self) -> &InterfaceHandle {
        match self {
            Self::Unicast(neighbour) => &neighbour.iface,
            Self::Multicast(iface) => iface,
        }
    }

    /// The packet destination a TLV for this target has to be written into.
    pub(crate) fn dest_addr(&self) -> DestAddr<A> {
        match self {
            Self::Unicast(neighbour) => DestAddr::Unicast(neighbour.addr),
            Self::Multicast(_) => DestAddr::Multicast,
        }
    }
}

// Attribution: str0m version 0.23.0 with modification to use managed slice instead of Vec
/// A wrapper for some payload that is to be sent.
///
/// The term datagram is used here as a generic term for "payloade to be sent over unreliable (or
/// reliable if you want) transport" and does not necessarily mean UDP.
///
/// The payload is trimmed to the bytes that were actually written, so it never carries trailing
/// slack from the buffer it was built in.
pub struct DatagramSend<'a>(ManagedSlice<'a, u8>);

impl<'a> Debug for DatagramSend<'a> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DatagramSend")
            .field("len", &self.len())
            .finish()
    }
}

#[cfg(feature = "defmt")]
impl defmt::Format for DatagramSend<'_> {
    fn format(&self, f: defmt::Formatter) {
        defmt::write!(f, "DatagramSend{{ len: {}}}", self.len())
    }
}

impl<'a> From<ManagedSlice<'a, u8>> for DatagramSend<'a> {
    fn from(value: ManagedSlice<'a, u8>) -> Self {
        Self(value)
    }
}

#[cfg(any(feature = "std", feature = "alloc"))]
impl From<DatagramSend<'_>> for alloc::vec::Vec<u8> {
    fn from(value: DatagramSend) -> Self {
        value.0.to_vec()
    }
}

impl Deref for DatagramSend<'_> {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
