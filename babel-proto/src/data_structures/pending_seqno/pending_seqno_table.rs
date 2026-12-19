use crate::data_structures::interface::{InterfaceHandle, InterfaceTable};
use crate::data_structures::neighbour::NeighbourTable;
use crate::data_structures::pending_seqno::pending_seqno_entry::{SeqnoRequest, SeqnoRequestIndex};
use crate::data_structures::requests::{RequestKind, RequestQueue};
use crate::data_types::RouterId;
use crate::data_types::destination::RouteDestination;
use crate::data_types::seqno::SeqNo;
use crate::extension::address::AddressExt;
use crate::output::TransmitDestination;
use crate::utils::storage::{InsertError, Table};
use crate::utils::{Duration, Instant, InternallyKeyed, ManagedSlice};

pub struct PendingSeqnoRequestTable<'storage, A: AddressExt> {
    pub(crate) inner: Table<'storage, Option<SeqnoRequest<A>>>,
}

impl<'storage, A> PendingSeqnoRequestTable<'storage, A>
where
    A: AddressExt,
{
    /// Create a new [`PendingSeqnoRequestTable`] with user provided storage.
    ///
    /// While interfaces are generally well known at compile time, the number of [`SeqnoRequest`]s
    /// this Babel speaker might see is specific to its deployment. So it is important to right size
    /// this number for your specfic deployment.
    pub(crate) fn new_with_storage<T>(table: T) -> Self
    where
        T: Into<ManagedSlice<'storage, Option<SeqnoRequest<A>>>>,
    {
        Self {
            inner: Table::new(table),
        }
    }

    /// Whether a request for `seqno` from `router_id` that arrived on `iface` is redundant with
    /// one already forwarded, and should not be forwarded again.
    pub(crate) fn is_redundant(
        &self,
        now: Instant,
        destination: &RouteDestination<A>,
        router_id: RouterId,
        seqno: SeqNo,
        iface: InterfaceHandle,
        window: Duration,
    ) -> bool {
        self.inner
            .get_by_key(&SeqnoRequestIndex::new(destination, router_id))
            .is_some_and(|request| request.makes_redundant(now, seqno, iface, window))
    }

    /// Records a request, merging it into any entry already held for it.
    pub(crate) fn record(
        &mut self,
        now: Instant,
        request: SeqnoRequest<A>,
    ) -> Result<(), InsertError<SeqnoRequest<A>>> {
        match self.inner.get_mut_by_key(&request.key()) {
            // An expired entry is only waiting for the next tick to drop it.
            Some(existing) if existing.is_expired(now) => *existing = request,
            // The key is unchanged by a refresh, so the table stays sorted.
            Some(existing) => existing.refresh(request),
            None => self.inner.insert(request)?,
        }
        Ok(())
    }

    /// Whether an update from `router_id` at `seqno` answers a live request for `destination`.
    ///
    /// babeld's `unsatisfied_request`: there is a request waiting that this update would satisfy.
    pub(crate) fn would_satisfy(
        &self,
        now: Instant,
        destination: &RouteDestination<A>,
        router_id: RouterId,
        seqno: SeqNo,
    ) -> bool {
        self.for_destination(destination)
            .any(|request| !request.is_expired(now) && request.is_satisfied_by(router_id, seqno))
    }

    /// Drops every request for `destination` that an update from `router_id` at `seqno` answers.
    ///
    /// babeld's `satisfy_request`. With `sent_on` set, the update went out on that interface only,
    /// and only answers the requests whose reply is owed there. With `None`, it went out on every
    /// interface and answers them all.
    pub(crate) fn satisfy(
        &mut self,
        destination: &RouteDestination<A>,
        router_id: RouterId,
        seqno: SeqNo,
        sent_on: Option<InterfaceHandle>,
    ) {
        if !self
            .for_destination(destination)
            .any(|request| request.is_satisfied_by(router_id, seqno))
        {
            return;
        }
        self.inner.retain(|request| {
            let answered = request.prefix() == destination.prefix()
                && request.prefix_len() == destination.prefix_len()
                && request.is_satisfied_by(router_id, seqno)
                && sent_on.is_none_or(|iface| request.reply_on() == &Some(iface));
            !answered
        });
    }

    /// Every entry for `destination`, whatever router-id it asks for.
    fn for_destination<'a>(
        &'a self,
        destination: &'a RouteDestination<A>,
    ) -> impl Iterator<Item = &'a SeqnoRequest<A>> + 'a {
        self.inner.iter_run(move |request| {
            (request.prefix(), request.prefix_len())
                .cmp(&(destination.prefix(), destination.prefix_len()))
        })
    }

    /// Drops expired requests, queues due resends as multicasts, and returns the time until the
    /// next expiry or resend.
    pub(crate) fn poll_tick(
        &mut self,
        now: Instant,
        request_queue: &mut RequestQueue<A>,
        interfaces: &InterfaceTable<A>,
        neighbours: &NeighbourTable<A>,
    ) -> Option<Duration> {
        let mut next_poll: Option<Duration> = None;
        self.inner.retain_mut(|request| {
            let Some(remaining) = request.expiry().time_remaining(now) else {
                b_debug!("Seqno request expired - {:?}", request.key());
                return false;
            };

            if let Some((on, hop_count)) = request.take_due_resend(now) {
                b_debug!("Resending seqno request - {:?}", request.key());
                let kind = RequestKind::Seqno {
                    destination: *request.destination(),
                    router_id: *request.router_id(),
                    seqno: *request.seqno(),
                    hop_count,
                };
                // Best effort, like babeld.
                match on {
                    Some(iface) => {
                        let _ = request_queue.queue(
                            interfaces,
                            neighbours,
                            TransmitDestination::Multicast(iface),
                            kind,
                        );
                    }
                    None => request_queue.queue_on_all_interfaces(interfaces, neighbours, kind),
                }
            }

            let next = request
                .next_resend_in(now)
                .map_or(remaining, |resend| resend.min(remaining));
            next_poll = Some(next_poll.map_or(next, |cur| cur.min(next)));
            true
        });
        next_poll
    }
}
