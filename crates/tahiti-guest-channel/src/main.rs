//! Unprivileged guest helper serving the authenticated manager channel.

use std::{
    ffi::OsString, fmt, io::Write as _, net::SocketAddr, path::PathBuf, process::ExitCode,
    time::Duration,
};

use tahiti_guest_channel::{GuestBundle, GuestChannelError, GuestServer, StartupEnvironment};
use tahiti_manager::SystemClock;
use tokio::net::TcpListener;

/// How often the bundle file is re-read so rotated credentials take effect.
const RELOAD_INTERVAL: Duration = Duration::from_secs(30);

enum Failure {
    Usage,
    Runtime,
    Listener,
    Channel(GuestChannelError),
}

impl fmt::Display for Failure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage => formatter.write_str(
                "usage: tahiti-guest --bundle <path> --workspace <dir> --listen <address>",
            ),
            Self::Runtime => formatter.write_str("async runtime is unavailable"),
            Self::Listener => formatter.write_str("listener is unavailable"),
            Self::Channel(error) => fmt::Display::fmt(error, formatter),
        }
    }
}

impl From<GuestChannelError> for Failure {
    fn from(error: GuestChannelError) -> Self {
        Self::Channel(error)
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            let _ignored = writeln!(std::io::stderr(), "tahiti-guest: {failure}");
            match failure {
                Failure::Usage => ExitCode::from(2),
                _ => ExitCode::FAILURE,
            }
        }
    }
}

fn run() -> Result<(), Failure> {
    let (bundle_path, workspace, listen) = parse_args(std::env::args_os().skip(1))?;
    StartupEnvironment::current().verify_unprivileged()?;
    let bundle = GuestBundle::load(&bundle_path)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_error| Failure::Runtime)?;
    runtime.block_on(async move {
        let server = GuestServer::with_workspace(&bundle, &workspace, SystemClock)?;
        let listener = TcpListener::bind(listen)
            .await
            .map_err(|_error| Failure::Listener)?;
        let reloader = server.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(RELOAD_INTERVAL);
            interval.tick().await;
            loop {
                interval.tick().await;
                // An unreadable or invalid replacement keeps the current bundle,
                // which still fails closed at its own expiry.
                if let Ok(next) = GuestBundle::load(&bundle_path) {
                    let _rejected = reloader.rotate(&next);
                }
            }
        });
        server.serve(listener).await.map_err(Failure::from)
    })
}

fn parse_args(
    args: impl Iterator<Item = OsString>,
) -> Result<(PathBuf, PathBuf, SocketAddr), Failure> {
    let args: Vec<OsString> = args.take(7).collect();
    let [
        bundle_flag,
        bundle,
        workspace_flag,
        workspace,
        listen_flag,
        listen,
    ] = args.as_slice()
    else {
        return Err(Failure::Usage);
    };
    if bundle_flag != "--bundle" || workspace_flag != "--workspace" || listen_flag != "--listen" {
        return Err(Failure::Usage);
    }
    let listen = listen
        .to_str()
        .and_then(|value| value.parse().ok())
        .ok_or(Failure::Usage)?;
    Ok((PathBuf::from(bundle), PathBuf::from(workspace), listen))
}
