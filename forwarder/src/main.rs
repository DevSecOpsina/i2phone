use axum::serve::ListenerExt;
use clap::Parser;
use i2phone_forwarder::{Policy, router};
use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::net::TcpListener;

/// Serve /stream behind a TLS reverse proxy preserving Host, Origin and WebSocket subprotocol.
#[derive(Parser)]
struct Args {
    #[arg(long, default_value = "127.0.0.1:18767")]
    listen: SocketAddr,
    #[arg(long, required = true)]
    host: Vec<String>,
    #[arg(long, required = true)]
    origin: Vec<String>,
    #[arg(long)]
    capability_file: PathBuf,
    /// One trusted NTCP2 IP:port per line.
    #[arg(long)]
    targets_file: PathBuf,
    #[arg(long, default_value_t = 128)]
    max_connections: usize,
}

fn read_targets(path: &Path) -> anyhow::Result<Vec<SocketAddr>> {
    Ok(fs::read_to_string(path)?
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::parse)
        .collect::<Result<Vec<_>, _>>()?)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    anyhow::ensure!(
        args.listen.ip().is_loopback(),
        "use loopback behind a TLS terminator"
    );
    let targets = read_targets(&args.targets_file)?;
    let token = fs::read_to_string(args.capability_file)?.trim().to_owned();
    let policy = Policy::new(args.host, args.origin, token, targets, args.max_connections)?;
    // Reload the bounded configuration file for future handshakes; established
    // NTCP2 connections keep their sockets when the public snapshot rotates.
    let updates = policy.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            if let Err(err) =
                read_targets(&args.targets_file).and_then(|peers| updates.set_targets(peers))
            {
                eprintln!("NTCP2 peer list refresh failed: {err}");
            }
        }
    });
    // Voice frames are small and periodic: never let Nagle hold them for an ACK.
    let listener = TcpListener::bind(args.listen)
        .await?
        .tap_io(|tcp| drop(tcp.set_nodelay(true)));
    axum::serve(listener, router(policy)).await?;
    Ok(())
}
