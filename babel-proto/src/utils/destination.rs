use core::fmt::Display;

use thiserror::Error;

use crate::data_structures::interface::InterfaceHandle;
use crate::data_structures::neighbour::NeighbourIndex;
use crate::data_types::Address;
use crate::extension::address::AddressExt;
use crate::output::TransmitDestination;

#[derive(Debug, PartialEq, Eq, Default, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(crate) enum DestAddr<A: AddressExt> {
    #[default]
    None,
    Unicast(Address<A>),
    Multicast,
}

impl<A: AddressExt> Display for DestAddr<A> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::None => write!(f, "None"),
            Self::Multicast => write!(f, "Multicast"),
            Self::Unicast(addr) => write!(f, "{}", addr),
        }
    }
}

impl<A: AddressExt> DestAddr<A> {
    pub(crate) fn is_free(&self) -> bool {
        *self == Self::None
    }

    /// Claims the destination with a new one.
    ///
    /// Returns Ok(()) if the new destination is the same.
    pub(crate) fn claim(&mut self, new: Self) -> Result<(), DestinationError<A>> {
        if *self != Self::None && *self != new {
            return Err(DestinationError::AlreadyClaimed { cur: *self, new });
        }
        if *self != new {
            b_trace!("Active destination is now: {:?}", new);
        }
        *self = new;
        Ok(())
    }

    pub(crate) fn is_multicast(&self) -> bool {
        *self == Self::Multicast
    }

    /// Returns the inner unicast addr if it exists.
    pub(crate) fn unicast_addr(&self) -> Option<&Address<A>> {
        match self {
            Self::Unicast(addr) => Some(addr),
            _ => None,
        }
    }

    /// The [`TransmitDestination`] of a packet with this destination going out on `iface`.
    pub(crate) fn transmit_destination(
        self,
        iface: InterfaceHandle,
    ) -> Result<TransmitDestination<A>, DestinationError<A>> {
        let out = match self {
            Self::Unicast(addr) => TransmitDestination::Unicast(NeighbourIndex { iface, addr }),
            Self::Multicast => TransmitDestination::Multicast(iface),
            Self::None => {
                return Err(DestinationError::NoDestinationSet);
            }
        };
        Ok(out)
    }
}

#[derive(Debug, Error)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(crate) enum DestinationError<A: AddressExt> {
    #[error(
        "Destination has already been claimed - current: {:?}, new: {:?}",
        cur,
        new
    )]
    AlreadyClaimed { cur: DestAddr<A>, new: DestAddr<A> },
    #[error("Cannot create a transmit destination from nothing")]
    NoDestinationSet,
}
