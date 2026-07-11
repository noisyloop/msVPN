//! A trivial destination HTTP/1.0 server for the testbed. The exit node connects
//! here on behalf of the client; it answers any request with a small fixed page,
//! echoing back the request line so the round-trip is visibly end-to-end.

use clap::Parser;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Parser, Debug)]
#[command(about = "Testbed destination server (answers HTTP GETs).")]
struct Args {
    /// Address to listen on.
    #[arg(long, default_value = "127.0.0.1:9000")]
    listen: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let listener = TcpListener::bind(&args.listen).await?;
    eprintln!("destination server listening on {}", args.listen);
    loop {
        let (stream, peer) = listener.accept().await?;
        tokio::spawn(async move {
            if let Err(e) = handle(stream).await {
                eprintln!("connection from {peer} failed: {e}");
            }
        });
    }
}

async fn handle(mut stream: TcpStream) -> anyhow::Result<()> {
    // Read the request (best-effort; we only need the first line).
    let mut buf = [0u8; 1024];
    let n = stream.read(&mut buf).await?;
    let req = String::from_utf8_lossy(&buf[..n]);
    let first_line = req.lines().next().unwrap_or("(no request line)");

    let body = format!("Hello from the testbed destination!\nYou asked: {first_line}\n");
    let response = format!(
        "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}
