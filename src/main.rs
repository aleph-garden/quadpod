use quadpod::{
    auth::{GuardedClient, HttpJwksResolver, HttpWebIdIssuers, InMemoryJtiReplayStore},
    config::{Invocation, OwnerCommand},
    http::{router, AccountState, AppState},
    space::GraphName,
};
use std::sync::Arc;

#[tokio::main]
async fn main() {
    // INFO unless `RUST_LOG` says otherwise. The setup URL and the listening
    // address are logged at WARN and INFO, and a pod started without the
    // variable must still show them.
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::builder()
                .with_default_directive(tracing_subscriber::filter::LevelFilter::INFO.into())
                .from_env_lossy(),
        )
        .init();
    // Both the base URI and the owner WebID are checked by the parser that
    // produced them, so there is nothing left to validate here, and an error
    // in either still names the config file when that is where it came from,
    // which a check at this point could not do.
    let cfg = match Invocation::load().unwrap_or_else(|e| e.exit()) {
        Invocation::Serve(cfg) => cfg,
        Invocation::Owner(command) => std::process::exit(owner(command).await),
    };
    let space = cfg.base_uri.clone();
    let (fetch_policy, rejected_insecure_hosts) = cfg.try_fetch_policy();
    if !rejected_insecure_hosts.is_empty() {
        // An entry that reaches here is a non-blank string the operator
        // typed (config.rs trims and drops empty/whitespace entries before
        // parsing) that this process could not understand unambiguously,
        // the same class of mistake as an invalid --base-uri or
        // --owner-webid above. Refuse to start rather than silently grant
        // fewer hosts than configured: a pod that starts clean here is
        // indistinguishable from one started without the flag at all, and
        // would fail every fetch to that host with a 401 the operator has
        // nothing to grep for.
        for entry in &rejected_insecure_hosts {
            eprintln!(
                "invalid --allow-insecure-host entry: {}",
                quadpod::auth::safe_fetch::insecure_host_rejection_hint(entry)
            );
        }
        std::process::exit(2);
    }
    let understood_insecure_hosts = fetch_policy.insecure_host_entries();
    if !understood_insecure_hosts.is_empty() {
        // Loud on purpose: this is the operator relaxing an SSRF control.
        // For these hosts the pod will talk plain http and reach private
        // addresses on pre-authentication fetches. Logs what was
        // understood after trimming/parsing, not the raw flag value.
        tracing::warn!(
            hosts = %understood_insecure_hosts.join(", "),
            "--allow-insecure-host: private-IP and https-only checks are waived for these hosts"
        );
    }
    let guarded_client = GuardedClient::new(&fetch_policy);
    let blobs = match cfg.blobs() {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    let store = match cfg.rdf_store() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    let op_keys = match cfg.op_keys() {
        Ok(k) => k.map(Arc::new),
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    let setup = match quadpod::account::Setup::at_start(
        store.as_ref(),
        space.root().graph_iri(),
        std::time::SystemTime::now(),
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    let state = AppState {
        store,
        events: Arc::new(quadpod::notify::Bus::new()),
        blobs,
        space,
        // One client for every outbound auth fetch in the process: cloning it
        // shares the connection pool, so discovery, JWKS and WebID profile
        // lookups to the same origin reuse connections and TLS sessions.
        resolver: Arc::new(HttpJwksResolver::new(
            guarded_client.clone(),
            fetch_policy.clone(),
        )),
        webid_verifier: Arc::new(HttpWebIdIssuers::new(
            guarded_client.clone(),
            fetch_policy.clone(),
        )),
        auth_config: Arc::new(cfg.auth_config()),
        replay: Arc::new(InMemoryJtiReplayStore::new()),
        max_body_bytes: cfg.max_body_bytes,
        op_keys,
        account: Arc::new(
            AccountState::new(
                cfg.owner_webid.clone(),
                setup,
                cfg.base_uri.root().graph_iri(),
            )
            .with_fetcher(Arc::new(quadpod::op::client::GuardedFetcher::new(
                guarded_client,
                fetch_policy,
            ))),
        ),
    };
    quadpod::container::provision_root(state.store.as_ref(), &state.space.root())
        .await
        .expect("provision root container");
    quadpod::wac::provision::provision_root_acl(
        state.store.as_ref(),
        &state.space,
        &cfg.owner_webid,
        cfg.reset_root_acl,
    )
    .await
    .expect("provision root ACL");
    // A lookup refuses an expired session, registration or refresh token on
    // its own; the sweep deletes the records nobody presents again.
    let sweep_store = state.store.clone();
    tokio::spawn(async move {
        let mut hourly = tokio::time::interval(std::time::Duration::from_secs(60 * 60));
        loop {
            hourly.tick().await;
            let now = std::time::SystemTime::now();
            if let Err(e) = quadpod::account::sweep_sessions(sweep_store.as_ref(), now).await {
                tracing::error!(error = %e, "session sweep failed");
            }
            if let Err(e) = quadpod::account::sweep_registrations(sweep_store.as_ref(), now).await {
                tracing::error!(error = %e, "registration sweep failed");
            }
            if let Err(e) = quadpod::account::sweep_refresh_tokens(sweep_store.as_ref(), now).await
            {
                tracing::error!(error = %e, "refresh token sweep failed");
            }
        }
    });
    let listener = tokio::net::TcpListener::bind(cfg.listen).await.unwrap();
    tracing::info!("quadpod listening on {}", cfg.listen);
    // The connection info carries the client IP the sign-in throttle keys on.
    let app = router(state).into_make_service_with_connect_info::<std::net::SocketAddr>();
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .unwrap();
    tracing::info!("quadpod stopped");
}

/// Runs `quadpod owner …` and returns the process exit code.
async fn owner(command: OwnerCommand) -> i32 {
    match command {
        OwnerCommand::Reset(args) => match quadpod::account::reset_store(&args.rdf_store).await {
            Ok(r) => {
                println!(
                    "deleted {} password(s), {} passkey(s) and {} session(s); \
                     the next start logs a setup URL",
                    r.passwords, r.passkeys, r.sessions,
                );
                0
            }
            Err(e) => {
                eprintln!("{e}");
                1
            }
        },
    }
}

/// Resolves on `SIGTERM` or `SIGINT`, so `axum::serve` can stop
/// accepting connections and then wait for the requests already in flight.
///
/// It matters more here than it would elsewhere. ADR-7 gives a `rocksdb:`
/// directory to exactly one process, so every deployment is a stop and a
/// start with no second replica to absorb the gap, and without this the
/// supervisor's `SIGTERM` kills in-flight requests at whatever `.await` they
/// were parked on. Nothing is corrupted by that (ADR-2 makes each update
/// sequence atomic, so a killed write either took effect whole or not at
/// all), but a caller learns the outcome of its own `PUT` by having the
/// connection dropped, which for a non-idempotent `POST` it cannot safely
/// retry. Draining turns that into an ordinary response.
///
/// `SIGTERM` is what a supervisor sends (systemd, Kubernetes, `docker
/// stop`); `SIGINT` is Ctrl-C in a terminal. A second signal is not handled,
/// and deliberately: the runtime's default disposition is restored for
/// neither, so an operator who wants to stop waiting can send `SIGKILL`,
/// which no process can trap anyway.
async fn shutdown_signal() {
    use tokio::signal::unix::{signal, SignalKind};

    let mut term = signal(SignalKind::terminate()).expect("install SIGTERM handler");
    let mut int = signal(SignalKind::interrupt()).expect("install SIGINT handler");

    let received = tokio::select! {
        _ = term.recv() => "SIGTERM",
        _ = int.recv() => "SIGINT",
    };
    tracing::info!("{received} received, draining in-flight requests");
}
