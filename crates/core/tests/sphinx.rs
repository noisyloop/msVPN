//! Phase 1 acceptance tests.
//!
//! Proves:
//! 1. a 5-layer packet decrypts correctly hop-by-hop;
//! 2. any single-bit tamper is caught by a hop MAC (or AEAD);
//! 3. ciphertext size is identical for a 1-byte and a max-size payload;
//! 4. a replayed tag is rejected.

use mixnet_core::crypto::NodeKeypair;
use mixnet_core::header::FLAG_EXIT;
use mixnet_core::replay::ReplayCache;
use mixnet_core::route::{Hop, Route};
use mixnet_core::{Packet, Processed, MAX_HOPS, PAYLOAD_BODY_LEN};

use rand::rngs::OsRng;

/// Build a fresh 5-node route and return the keypairs + route.
fn five_node_route() -> (Vec<NodeKeypair>, Route) {
    let mut rng = OsRng;
    let kps: Vec<NodeKeypair> = (0..MAX_HOPS)
        .map(|_| NodeKeypair::generate(&mut rng))
        .collect();
    let hops: Vec<Hop> = kps.iter().map(|k| Hop::new(k.public_bytes())).collect();
    let route = Route::new(hops).expect("valid route");
    (kps, route)
}

/// Drive a packet through every hop, returning the delivered body.
fn route_packet(mut packet: Packet, kps: &[NodeKeypair]) -> Vec<u8> {
    let mut caches: Vec<ReplayCache> = (0..kps.len()).map(|_| ReplayCache::new()).collect();
    for (i, kp) in kps.iter().enumerate() {
        match packet.process(kp, &mut caches[i]).expect("process ok") {
            Processed::Forward { packet: next, .. } => {
                assert!(i < kps.len() - 1, "forwarded past the exit");
                packet = *next;
            }
            Processed::Deliver { body } => {
                assert_eq!(i, kps.len() - 1, "delivered before the exit");
                return body;
            }
            Processed::DeliverReply { .. } => unreachable!("forward path never yields a reply"),
        }
    }
    panic!("route ended without delivery");
}

#[test]
fn five_layer_roundtrip() {
    let (kps, route) = five_node_route();
    let mut rng = OsRng;
    let body = b"GET / HTTP/1.1\r\nHost: example.invalid\r\n\r\n";
    let packet = Packet::wrap(&route, body, &mut rng).expect("wrap");
    let delivered = route_packet(packet, &kps);
    assert_eq!(delivered, body);
}

#[test]
fn each_hop_learns_only_its_neighbor() {
    // The exit hop must see FLAG_EXIT; every earlier hop forwards to exactly the
    // next node's address and nothing else about the path.
    let (kps, route) = five_node_route();
    let mut rng = OsRng;
    let mut packet = Packet::wrap(&route, b"hi", &mut rng).expect("wrap");
    let addresses: Vec<_> = route.hops().iter().map(|h| h.address).collect();

    let mut caches: Vec<ReplayCache> = (0..kps.len()).map(|_| ReplayCache::new()).collect();
    for (i, kp) in kps.iter().enumerate() {
        // Inspect what this hop learns (on a clone, so we can still process it).
        let peeled = mixnet_core::header::peel_header(&packet.header, kp).expect("peel");
        if i < kps.len() - 1 {
            assert_eq!(peeled.flags, mixnet_core::header::FLAG_FORWARD);
            // A hop only learns the *next* address, matching the route.
            assert_eq!(peeled.next_address, addresses[i + 1]);
        } else {
            assert_eq!(peeled.flags, FLAG_EXIT);
        }
        match packet.process(kp, &mut caches[i]).expect("process") {
            Processed::Forward { packet: next, .. } => packet = *next,
            Processed::Deliver { .. } => {
                assert_eq!(i, kps.len() - 1);
                break;
            }
            Processed::DeliverReply { .. } => unreachable!("forward path never yields a reply"),
        }
    }
}

#[test]
fn single_bit_header_tamper_is_caught() {
    let (kps, route) = five_node_route();
    let mut rng = OsRng;
    let mut packet = Packet::wrap(&route, b"tamper me", &mut rng).expect("wrap");
    // Flip one bit in beta.
    packet.header.beta[10] ^= 0x01;
    let mut cache = ReplayCache::new();
    let result = packet.process(&kps[0], &mut cache);
    assert!(matches!(result, Err(mixnet_core::CoreError::MacMismatch)));
}

#[test]
fn single_bit_payload_tamper_is_caught() {
    let (kps, route) = five_node_route();
    let mut rng = OsRng;
    let mut packet = Packet::wrap(&route, b"tamper the payload", &mut rng).expect("wrap");
    let last = packet.payload.len() - 1;
    packet.payload[last] ^= 0x01;
    let mut cache = ReplayCache::new();
    let result = packet.process(&kps[0], &mut cache);
    assert!(matches!(
        result,
        Err(mixnet_core::CoreError::PayloadAuthFailed)
    ));
}

#[test]
fn ciphertext_size_independent_of_payload() {
    let (_kps, route) = five_node_route();
    let mut rng = OsRng;
    let one_byte = Packet::wrap(&route, b"x", &mut rng).expect("wrap small");
    let max_body = vec![0xabu8; PAYLOAD_BODY_LEN - 2];
    let big = Packet::wrap(&route, &max_body, &mut rng).expect("wrap big");
    assert_eq!(one_byte.payload.len(), big.payload.len());
    assert_eq!(one_byte.to_bytes().len(), big.to_bytes().len());
}

#[test]
fn replayed_packet_is_rejected() {
    let (kps, route) = five_node_route();
    let mut rng = OsRng;
    let packet = Packet::wrap(&route, b"replay", &mut rng).expect("wrap");
    let mut cache = ReplayCache::new();
    // First pass at the entry node succeeds.
    let _ = packet
        .clone()
        .process(&kps[0], &mut cache)
        .expect("first ok");
    // Second identical packet at the same node is a replay.
    let result = packet.process(&kps[0], &mut cache);
    assert!(matches!(result, Err(mixnet_core::CoreError::Replay)));
}

#[test]
fn surb_reply_roundtrips_through_return_mixes() {
    // Client builds a SURB for a 4-hop return route ending at its own listener.
    let mut rng = OsRng;
    let return_kps: Vec<NodeKeypair> = (0..4).map(|_| NodeKeypair::generate(&mut rng)).collect();
    let return_hops: Vec<Hop> = return_kps
        .iter()
        .map(|k| Hop::new(k.public_bytes()))
        .collect();
    let return_route = Route::new(return_hops).expect("return route");
    let (surb, return_shared) =
        mixnet_core::build_surb(&return_route, &mut rng).expect("build surb");

    // Exit produces a reply packet.
    let response = b"HTTP/1.1 200 OK\r\n\r\nhello from the exit";
    let mut packet = Packet::wrap_reply(&surb, response).expect("wrap reply");

    // Route it through the return mixes; the last hop delivers to the client.
    let mut caches: Vec<ReplayCache> = (0..return_kps.len()).map(|_| ReplayCache::new()).collect();
    let mut blob = None;
    for (i, kp) in return_kps.iter().enumerate() {
        match packet.process(kp, &mut caches[i]).expect("process reply") {
            Processed::Forward { packet: next, .. } => packet = *next,
            Processed::DeliverReply { blob: b } => {
                blob = Some(b);
                break;
            }
            Processed::Deliver { .. } => panic!("reply took the forward exit path"),
        }
    }
    let blob = blob.expect("reply delivered");

    // Client decodes with the return shared secrets it kept.
    let decoded =
        mixnet_core::decode_reply(&blob, &return_shared, &surb.reply_key).expect("decode reply");
    assert_eq!(decoded, response);
}

#[test]
fn wire_codec_roundtrips() {
    let (_kps, route) = five_node_route();
    let mut rng = OsRng;
    let packet = Packet::wrap(&route, b"codec", &mut rng).expect("wrap");
    let bytes = packet.to_bytes();
    let parsed = Packet::from_bytes(&bytes).expect("parse");
    assert_eq!(parsed.header.alpha, packet.header.alpha);
    assert_eq!(parsed.header.beta, packet.header.beta);
    assert_eq!(parsed.header.gamma, packet.header.gamma);
    assert_eq!(parsed.payload, packet.payload);
}
