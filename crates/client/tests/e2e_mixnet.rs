//! In-process Phase 2 acceptance test: spin up a destination + a 5-node mixnet
//! entirely inside the test, send a real request through all 5 hops, and assert
//! the reply comes back through the SURB return path.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use mixnet_client::mixnet::{MixnetClient, MixnetRequestOptions};
use mixnet_node::mixstrategy::MixConfig;
use mixnet_node::runtime::NodeRuntime;
use mixnet_node::topology::{hex_encode, NodeDescriptor, Personality, Topology};

/// Grab a currently-free UDP port on loopback.
fn free_udp_port() -> u16 {
    let s = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind probe");
    s.local_addr().expect("local addr").port()
}

fn descriptor(id: &str, role: Personality, port: u16) -> NodeDescriptor {
    let kp = mixnet_node::keypair_for_id(id);
    NodeDescriptor {
        id: id.to_string(),
        role,
        public_key: hex_encode(&kp.public_bytes()),
        udp: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)),
    }
}

/// A trivial destination that greets any request.
async fn spawn_destination() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind dest");
    let addr = listener.local_addr().expect("dest addr");
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => break,
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let body = "Hello from the in-process destination!\n";
                let resp = format!(
                    "HTTP/1.0 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mixnet_roundtrip_through_five_hops() {
    let dest = spawn_destination().await;

    let nodes = vec![
        descriptor("entry-1", Personality::Entry, free_udp_port()),
        descriptor("mix-1", Personality::Mix, free_udp_port()),
        descriptor("mix-2", Personality::Mix, free_udp_port()),
        descriptor("mix-3", Personality::Mix, free_udp_port()),
        descriptor("exit-1", Personality::Exit, free_udp_port()),
    ];
    let topology = Topology {
        nodes: nodes.clone(),
    };
    let resolver = Arc::new(topology.resolver().expect("resolver"));

    for desc in &nodes {
        let kp = mixnet_node::keypair_for_id(&desc.id);
        let rt = NodeRuntime::bind(
            desc.clone(),
            kp,
            Arc::clone(&resolver),
            MixConfig::immediate(),
        )
        .await
        .expect("bind node");
        tokio::spawn(Arc::new(rt).run());
    }

    // Let the nodes start listening.
    tokio::time::sleep(Duration::from_millis(200)).await;

    let client = MixnetClient::bind(topology).await.expect("client bind");
    let opts = MixnetRequestOptions {
        dest: dest.to_string(),
        request: format!("GET / HTTP/1.0\r\nHost: {dest}\r\n\r\n").into_bytes(),
        timeout: Duration::from_secs(10),
    };
    let response = client.request(&opts).await.expect("mixnet request");
    let text = String::from_utf8_lossy(&response);
    assert!(
        text.contains("Hello from the in-process destination"),
        "unexpected reply: {text}"
    );
}
