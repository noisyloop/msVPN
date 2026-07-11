//! Generate a testbed topology JSON: 1 entry + N mixes + 1 exit, on consecutive
//! UDP ports starting from `--base-port`. Public keys are derived deterministically
//! from node ids (testbed only), so nodes and the client agree without secrets.

use clap::Parser;

use mixnet_node::topology::{hex_encode, NodeDescriptor, Personality, Topology};

#[derive(Parser, Debug)]
#[command(about = "Generate a local mixnet testbed topology.")]
struct Args {
    /// Number of middle mix nodes.
    #[arg(long, default_value_t = 3)]
    mixes: usize,
    /// First UDP port; nodes take consecutive ports.
    #[arg(long, default_value_t = 8100)]
    base_port: u16,
    /// Host/IP the nodes bind to.
    #[arg(long, default_value = "127.0.0.1")]
    host: String,
    /// Output path for the topology JSON.
    #[arg(long, default_value = "testbed/run/topology.json")]
    out: String,
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let mut nodes = Vec::new();
    let mut port = args.base_port;

    let mut push = |id: String, role: Personality, port: u16| -> anyhow::Result<()> {
        let kp = mixnet_node::keypair_for_id(&id);
        nodes.push(NodeDescriptor {
            id,
            role,
            public_key: hex_encode(&kp.public_bytes()),
            udp: format!("{}:{}", args.host, port).parse()?,
        });
        Ok(())
    };

    push("entry-1".to_string(), Personality::Entry, port)?;
    port += 1;
    for i in 1..=args.mixes {
        push(format!("mix-{i}"), Personality::Mix, port)?;
        port += 1;
    }
    push("exit-1".to_string(), Personality::Exit, port)?;

    let topo = Topology { nodes };
    if let Some(parent) = std::path::Path::new(&args.out).parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&args.out, topo.to_json()?)?;
    eprintln!(
        "wrote {} nodes to {} (ports {}..={})",
        topo.nodes.len(),
        args.out,
        args.base_port,
        port
    );
    Ok(())
}
