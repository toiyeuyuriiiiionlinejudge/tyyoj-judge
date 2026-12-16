//! Shutdown signals for the Linux judge and IDE daemons.

use tokio::signal::unix::{SignalKind, signal};

/// Register handlers before accepting work, including when running as PID 1.
pub fn requested() -> std::io::Result<impl Future<Output = ()>> {
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    Ok(async move {
        tokio::select! {
            _ = terminate.recv() => {},
            _ = interrupt.recv() => {},
        }
    })
}
