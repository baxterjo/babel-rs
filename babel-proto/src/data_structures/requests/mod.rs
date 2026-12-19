#[doc(hidden)]
pub mod request_entry;
#[doc(hidden)]
pub mod request_queue;

#[doc(inline)]
pub(crate) use request_entry::{OutgoingRequest, RequestKind};
#[doc(inline)]
pub(crate) use request_queue::RequestQueue;
