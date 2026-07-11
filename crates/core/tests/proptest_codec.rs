//! Property tests: wrap → route → unwrap round-trips for random payloads and
//! random routes of length 1..=MAX_HOPS.

use mixnet_core::crypto::NodeKeypair;
use mixnet_core::replay::ReplayCache;
use mixnet_core::route::{Hop, Route};
use mixnet_core::{Packet, Processed, MAX_HOPS, PAYLOAD_BODY_LEN};

use proptest::prelude::*;
use rand::rngs::StdRng;
use rand::SeedableRng;

/// Route a packet through all hops and return the delivered body.
fn drive(mut packet: Packet, kps: &[NodeKeypair]) -> Vec<u8> {
    let mut caches: Vec<ReplayCache> = (0..kps.len()).map(|_| ReplayCache::new()).collect();
    for (i, kp) in kps.iter().enumerate() {
        match packet.process(kp, &mut caches[i]).expect("process") {
            Processed::Forward { packet: next, .. } => packet = *next,
            Processed::Deliver { body } => return body,
            Processed::DeliverReply { .. } => unreachable!("forward path never yields a reply"),
        }
    }
    unreachable!("route ended without delivery")
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn wrap_route_unwrap_roundtrip(
        seed in any::<u64>(),
        n in 1usize..=MAX_HOPS,
        body in proptest::collection::vec(any::<u8>(), 0..(PAYLOAD_BODY_LEN - 2)),
    ) {
        // Deterministic RNG so failures reproduce from the seed.
        let mut rng = StdRng::seed_from_u64(seed);
        let kps: Vec<NodeKeypair> = (0..n).map(|_| NodeKeypair::generate(&mut rng)).collect();
        let hops: Vec<Hop> = kps.iter().map(|k| Hop::new(k.public_bytes())).collect();
        let route = Route::new(hops).expect("route");

        let packet = Packet::wrap(&route, &body, &mut rng).expect("wrap");

        // Also exercise the wire codec on the way in.
        let bytes = packet.to_bytes();
        let packet = Packet::from_bytes(&bytes).expect("parse");

        let delivered = drive(packet, &kps);
        prop_assert_eq!(delivered, body);
    }
}
