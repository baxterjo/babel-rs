use core::net::Ipv6Addr;

use crate::data_structures::interface::{InterfaceConfig, InterfaceHandle};
use crate::data_structures::neighbour::NeighbourIndex;
use crate::data_structures::originated_route::originated_route_entry::OriginatedRouteIndex;
use crate::data_types::RouterId;
use crate::data_types::destination::RouteDestination;
use crate::input::{Receive, ReceiveDestination};
use crate::metric::Metric;
use crate::output::Output;
use crate::packet::packet_slice::PacketSlice;
use crate::packet::tlv::Tlv;
use crate::router::BabelRouter;
use crate::router::config::BabelRouterConfig;
use crate::utils::Instant;

#[test]
fn two_nodes_say_hello_and_ihu() {
    let _ = env_logger::try_init();

    let t0 = Instant::now();

    // The two nodes must be distinguishable, otherwise the neighbour-table assertions below hold
    // trivially and would keep passing even if the addressing were wrong.
    // Create node 1
    let mut node_1: BabelRouter<'_> = BabelRouter::new(BabelRouterConfig::new(
        RouterId::try_from("node_1").expect("bad router ID"),
    ));
    let node_1_iface = InterfaceHandle::try_from("iface_1").expect("Bad interface");
    let node_1_addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
    node_1
        .register_interface(
            t0,
            InterfaceConfig::new_wired(node_1_iface, node_1_addr.into()),
        )
        .expect("Could not register interface.");

    // Create node 2
    let mut node_2: BabelRouter<'_> = BabelRouter::new(BabelRouterConfig::new(
        RouterId::try_from("node_2").expect("bad router ID"),
    ));
    let node_2_iface = InterfaceHandle::try_from("iface_2").expect("Bad interface");
    let node_2_addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
    node_2
        .register_interface(
            t0,
            InterfaceConfig::new_wired(node_2_iface, node_2_addr.into()),
        )
        .expect("Could not register interface.");

    // Poll node 1 for output
    let output = node_1.poll_output(t0).expect("Output should succeed.");
    let Output::Transmit(transmit) = output else {
        panic!("Expected a transmit on first poll of node 1");
    };

    // Feed output into node_2
    node_2
        .handle_input(
            t0,
            Receive {
                iface: node_2_iface,
                source_addr: node_1_addr.into(),
                destination: ReceiveDestination::Multicast,
                contents: &transmit.contents,
            },
        )
        .expect("node_1 failed to handle input.");
    node_2
        .neighbor_table
        .inner
        .get_by_key(&NeighbourIndex {
            iface: node_2_iface,
            addr: node_1_addr.into(),
        })
        .expect("Node 1 should be in node 2's neighbour table");

    // Poll output for node 2
    let output = node_2.poll_output(t0).expect("Output should succeed.");
    let Output::Transmit(transmit) = output else {
        panic!("Expected a transmit on first poll of node 2");
    };

    let packet_slice = PacketSlice::from_slice(&transmit.contents).expect("failed to slice packet");
    // The reader stops iterating on a malformed TLV, so a short count is also a parse failure.
    let counter = packet_slice.body_reader().count();

    // A wildcard Route Request for the new interface, a Hello and an IHU for node 1.
    assert_eq!(counter, 3, "Should have got 3 TLVs from node 2");

    node_1
        .handle_input(
            t0,
            Receive {
                iface: node_1_iface,
                source_addr: node_2_addr.into(),
                destination: ReceiveDestination::Multicast,
                contents: &transmit.contents,
            },
        )
        .expect("Failed to process node 1 input");

    node_1
        .neighbor_table
        .inner
        .get_by_key(&NeighbourIndex {
            iface: node_1_iface,
            addr: node_2_addr.into(),
        })
        .expect("Node 2 should be in node 1's neighbour table");

    let output = node_1
        .poll_output(t0)
        .expect("Node 1 failed to poll second output.");

    let Output::Transmit(_) = output else {
        panic!("Node 1 should have transmit on second output poll");
    };

    let Output::SetTimer(_) = node_1
        .poll_output(t0)
        .expect("Failed to poll output for node 1")
    else {
        panic!("Node 1 should have no output on final poll");
    };
    let Output::SetTimer(_) = node_2
        .poll_output(t0)
        .expect("Failed to poll output for node 2")
    else {
        panic!("Node 2 should have no output on final poll");
    };
}

/// A node that comes up next to one already advertising a prefix learns it straight away, through
/// the wildcard Route Request its new interface sends, rather than after a periodic update.
#[test]
fn a_new_interface_learns_routes_through_a_wildcard_request() {
    let _ = env_logger::try_init();

    let t0 = Instant::from_secs(0);
    let prefix = Ipv6Addr::new(0xfd0a, 0, 0, 0, 0, 0, 0, 0);
    let destination = RouteDestination::new(prefix.into(), 64).expect("bad destination");

    // Node 1 is up and originating the prefix.
    let mut node_1: BabelRouter<'_> = BabelRouter::new(BabelRouterConfig::new(
        RouterId::try_from("node_1").expect("bad router ID"),
    ));
    let node_1_iface = InterfaceHandle::try_from("iface_1").expect("Bad interface");
    let node_1_addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    node_1
        .register_interface(
            t0,
            InterfaceConfig::new_wired(node_1_iface, node_1_addr.into()),
        )
        .expect("Could not register interface.");
    node_1
        .originate_route(
            t0,
            OriginatedRouteIndex {
                destination,
                interface: node_1_iface,
            },
            Metric::from_raw(0),
        )
        .expect("Could not originate route.");
    let Output::Transmit(node_1_hello) = node_1.poll_output(t0).expect("Output should succeed.")
    else {
        panic!("Expected node 1's first Hello");
    };

    // Node 2 comes up and hears node 1's Hello, so it knows who node 1 is.
    let mut node_2: BabelRouter<'_> = BabelRouter::new(BabelRouterConfig::new(
        RouterId::try_from("node_2").expect("bad router ID"),
    ));
    let node_2_iface = InterfaceHandle::try_from("iface_2").expect("Bad interface");
    let node_2_addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);
    node_2
        .register_interface(
            t0,
            InterfaceConfig::new_wired(node_2_iface, node_2_addr.into()),
        )
        .expect("Could not register interface.");
    node_2
        .handle_input(
            t0,
            Receive {
                iface: node_2_iface,
                source_addr: node_1_addr.into(),
                destination: ReceiveDestination::Multicast,
                contents: &node_1_hello.contents,
            },
        )
        .expect("node 2 failed to handle input.");

    // Node 2's first output carries a wildcard request.
    let Output::Transmit(node_2_first) = node_2.poll_output(t0).expect("Output should succeed.")
    else {
        panic!("Expected a transmit on first poll of node 2");
    };
    let packet = PacketSlice::from_slice(&node_2_first.contents).expect("failed to slice packet");
    let wildcards = packet
        .body_reader()
        .filter(|tlv| matches!(tlv, Tlv::RouteRequest(req) if req.ae() == 0 && req.plen() == 0))
        .count();
    assert_eq!(wildcards, 1, "node 2 should ask for a full table dump");

    // Node 1 owes node 2 nothing until it hears the request.
    assert_eq!(node_1.update_queue.inner.iter().count(), 0);
    node_1
        .handle_input(
            t0,
            Receive {
                iface: node_1_iface,
                source_addr: node_2_addr.into(),
                destination: ReceiveDestination::Multicast,
                contents: &node_2_first.contents,
            },
        )
        .expect("node 1 failed to handle input.");
    assert_eq!(
        node_1.update_queue.inner.iter().count(),
        1,
        "the request should be answered with an update for the prefix"
    );

    // Node 1's answer reaches node 2, still at t0: long before node 1's periodic update would.
    let Output::Transmit(node_1_reply) = node_1.poll_output(t0).expect("Output should succeed.")
    else {
        panic!("Expected node 1 to answer the request");
    };
    node_2
        .handle_input(
            t0,
            Receive {
                iface: node_2_iface,
                source_addr: node_1_addr.into(),
                destination: ReceiveDestination::Multicast,
                contents: &node_1_reply.contents,
            },
        )
        .expect("node 2 failed to handle input.");

    assert!(
        node_2
            .route_table
            .inner
            .iter()
            .any(|route| route.destination() == &destination),
        "node 2 should have learned the prefix"
    );
}
