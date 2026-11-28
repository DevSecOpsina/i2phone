use axum::serve::ListenerExt;
use clap::Parser;
use i2phone_forwarder::{Policy, router};
use std::{fs, net::SocketAddr, path::PathBuf};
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
    targets_file: Option<PathBuf>,
    /// I2PHONE/1 server tunnel TCP endpoint used when /stream has no target query.
    #[arg(long, default_value = "127.0.0.1:15060")]
    gateway: SocketAddr,
    #[arg(long, default_value_t = 128)]
    max_connections: usize,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    anyhow::ensure!(
        args.listen.ip().is_loopback(),
        "use loopback behind a TLS terminator"
    );
    let targets = if let Some(file) = args.targets_file {
        fs::read_to_string(file)?
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(str::parse)
            .collect::<Result<Vec<_>, _>>()?
    } else {
        vec![]
    };
    let token = fs::read_to_string(args.capability_file)?.trim().to_owned();
    let policy = Policy::new(
        args.host,
        args.origin,
        token,
        targets,
        args.gateway,
        args.max_connections,
    )?;
    // Voice frames are small and periodic: never let Nagle hold them for an ACK.
    let listener = TcpListener::bind(args.listen)
        .await?
        .tap_io(|tcp| drop(tcp.set_nodelay(true)));
    axum::serve(listener, router(policy)).await?;
    Ok(())
}
