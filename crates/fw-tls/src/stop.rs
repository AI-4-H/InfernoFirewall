//! Being asked to stop, by a person or by whatever runs the process.

/// How a process was asked to stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// Ctrl-C: somebody is waiting for it.
    Now,
    /// SIGTERM, from Docker, systemd or Kubernetes: with time to do it well.
    Orderly,
}

/// Both signals, from the moment this is made.
pub struct Signals {
    #[cfg(unix)]
    terminate: Option<tokio::signal::unix::Signal>,
}

impl Signals {
    pub fn listen() -> Self {
        Self {
            #[cfg(unix)]
            terminate: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .map_err(|e| tracing::warn!(error = %e, "cannot listen for SIGTERM"))
                .ok(),
        }
    }

    /// Wait for the next one.
    pub async fn next(&mut self) -> Stop {
        #[cfg(unix)]
        let terminate = async {
            match &mut self.terminate {
                Some(s) => s.recv().await,
                None => std::future::pending().await,
            }
        };
        #[cfg(not(unix))]
        let terminate = std::future::pending::<Option<()>>();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => Stop::Now,
            _ = terminate => Stop::Orderly,
        }
    }
}
