use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use tokio::sync::watch;
use warden_core::{AppConfig, EscapeState, SYSTEM_SETTINGS_KEY, apply_system_settings};
use warden_store::Store;

#[derive(Debug, Parser)]
#[command(
    name = "warden",
    version,
    about = "Warden — high-performance HTTP(S) audit gateway"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Start every enabled subsystem.
    All,
    /// Start only the proxy data plane.
    Proxy,
    /// Start only the DNS service.
    Dns,
    /// Start only the admin API.
    Api,
    /// Apply database migrations and exit.
    Migrate,
    /// Request an escape mode (direct or relay) and exit.
    Panic {
        #[arg(long, conflicts_with = "relay")]
        direct: bool,
        #[arg(long)]
        relay: bool,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let config = Arc::new(AppConfig::load()?);

    warden_telemetry::init(&config.logging.level, &config.logging.format)?;
    config.log_startup_warnings();
    warden_tls::init_crypto_provider();
    let escape = Arc::new(EscapeState::load(&config.storage.data_dir)?);
    spawn_escape_poller(escape.clone());

    let db_target = config
        .database
        .url
        .split('@')
        .nth(1)
        .unwrap_or("<no-host>")
        .split('/')
        .next()
        .unwrap_or("<no-host>");

    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        mode = config.deployment.mode.as_str(),
        db_target,
        "starting warden"
    );

    match cli.command.unwrap_or(Command::All) {
        Command::Migrate => {
            let store = connect_store(&config).await?;
            store.migrate().await?;
            store.ensure_partitions(2).await?;
            tracing::info!("database migrations and partitions applied");
        }
        Command::Panic { direct, relay } => {
            write_escape(&config, direct, relay)?;
        }
        Command::Proxy => {
            let store = prepare_store(&config).await?;
            let config = effective_config(&config, &store).await;
            let ca = Arc::new(warden_tls::CaService::new(store.clone(), &config.ca).await?);
            let resolver =
                Arc::new(warden_dns::DnsResolver::new(config.clone(), store.clone()).await?);
            spawn_dns_settings_reloader(resolver.clone(), config.dns.policy_reload_secs);
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            spawn_signal_task(shutdown_tx);
            let live = warden_live::LiveHub::new();
            warden_proxy::Proxy::new(config, store, ca, escape, resolver, live)
                .await?
                .serve(shutdown_rx)
                .await?;
        }
        Command::Dns => {
            let store = prepare_store(&config).await?;
            let config = effective_config(&config, &store).await;
            let dns = warden_dns::DnsService::new(config.clone(), store, escape).await?;
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            spawn_signal_task(shutdown_tx);
            dns.serve(shutdown_rx).await?;
        }
        Command::Api => {
            let store = prepare_store(&config).await?;
            let config = effective_config(&config, &store).await;
            let metrics = warden_telemetry::install_metrics()?;
            let ca = Arc::new(warden_tls::CaService::new(store.clone(), &config.ca).await?);
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            spawn_signal_task(shutdown_tx);
            let live = warden_live::LiveHub::new();
            warden_api::serve(config, store, metrics, ca, escape, live, shutdown_rx).await?;
        }
        Command::All => {
            let store = prepare_store(&config).await?;
            let config = effective_config(&config, &store).await;
            let metrics = warden_telemetry::install_metrics()?;
            let ca = Arc::new(warden_tls::CaService::new(store.clone(), &config.ca).await?);
            let resolver =
                Arc::new(warden_dns::DnsResolver::new(config.clone(), store.clone()).await?);
            let live = warden_live::LiveHub::new();
            let proxy = warden_proxy::Proxy::new(
                config.clone(),
                store.clone(),
                ca.clone(),
                escape.clone(),
                resolver.clone(),
                live.clone(),
            )
            .await?;
            let dns = warden_dns::DnsService::with_resolver(
                config.clone(),
                store.clone(),
                escape.clone(),
                resolver,
            )
            .await?;

            let (shutdown_tx, api_shutdown_rx) = watch::channel(false);
            let proxy_shutdown_rx = shutdown_tx.subscribe();
            let dns_shutdown_rx = shutdown_tx.subscribe();
            spawn_signal_task(shutdown_tx.clone());

            let dns_stop = shutdown_tx.clone();
            let dns_task = tokio::spawn(async move {
                let result = dns.serve(dns_shutdown_rx).await;
                let _ = dns_stop.send(true);
                result
            });

            let api_shutdown = shutdown_tx.clone();
            let api_task = tokio::spawn(async move {
                let result =
                    warden_api::serve(config, store, metrics, ca, escape, live, api_shutdown_rx)
                        .await;
                let _ = api_shutdown.send(true);
                result
            });

            let proxy_result = proxy.serve(proxy_shutdown_rx).await;
            let _ = shutdown_tx.send(true);
            let api_result = match tokio::time::timeout(Duration::from_secs(8), api_task).await {
                Ok(result) => result?,
                Err(_) => anyhow::bail!("admin API did not shut down within 8 seconds"),
            };
            let dns_result = match tokio::time::timeout(Duration::from_secs(8), dns_task).await {
                Ok(result) => result?,
                Err(_) => anyhow::bail!("DNS service did not shut down within 8 seconds"),
            };

            proxy_result?;
            api_result?;
            dns_result?;
        }
    }

    Ok(())
}

fn spawn_dns_settings_reloader(resolver: Arc<warden_dns::DnsResolver>, interval_secs: u64) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(interval_secs.max(1)));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        interval.tick().await;
        loop {
            interval.tick().await;
            resolver.reload_settings().await;
        }
    });
}

fn spawn_escape_poller(escape: Arc<EscapeState>) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(2));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        interval.tick().await;
        loop {
            interval.tick().await;
            escape.reload_from_disk();
        }
    });
}

fn spawn_signal_task(sender: watch::Sender<bool>) {
    tokio::spawn(async move {
        wait_for_signal().await;
        let _ = sender.send(true);
    });
}

async fn connect_store(config: &AppConfig) -> anyhow::Result<Store> {
    tracing::info!("connecting to database");
    let store = Store::connect(
        &config.database.url,
        config.database.max_connections,
        config.database.migrations_dir.clone(),
    )
    .await?;
    tracing::info!("database connected");
    Ok(store)
}

async fn prepare_store(config: &AppConfig) -> anyhow::Result<Store> {
    let store = connect_store(config).await?;
    if config.database.auto_migrate {
        store.migrate().await?;
        tracing::info!("database migrations applied");
    }
    store.ensure_partitions(2).await?;
    tracing::info!("capture partitions ready");
    spawn_partition_maintenance(store.clone());
    spawn_orphan_body_cleanup(store.clone(), config.storage.data_dir.clone());
    // The worker reads the effective (database-backed) retention settings on
    // every tick. Starting it unconditionally lets the Web UI enable retention
    // without requiring a process restart.
    spawn_retention_worker(Arc::new(config.clone()), store.clone());
    Ok(store)
}

async fn effective_config(config: &Arc<AppConfig>, store: &Store) -> Arc<AppConfig> {
    match store.get_setting(SYSTEM_SETTINGS_KEY).await {
        Ok(Some(value)) => {
            let mut effective = (**config).clone();
            match apply_system_settings(&mut effective, &value).and_then(|()| effective.validate())
            {
                Ok(()) => {
                    tracing::info!("applied persisted system settings");
                    Arc::new(effective)
                }
                Err(error) => {
                    tracing::warn!(%error, "invalid persisted system settings; using file configuration");
                    config.clone()
                }
            }
        }
        Ok(None) => config.clone(),
        Err(error) => {
            tracing::warn!(%error, "failed to read persisted system settings");
            config.clone()
        }
    }
}

fn spawn_retention_worker(config: Arc<AppConfig>, store: Store) {
    tokio::spawn(async move {
        let mut last_run: Option<tokio::time::Instant> = None;
        let mut ticker = tokio::time::interval(Duration::from_secs(30));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await;
        loop {
            ticker.tick().await;
            let settings = retention_settings(&store, &config).await;
            if !settings.enabled {
                continue;
            }
            let due = last_run
                .map(|last| last.elapsed() >= Duration::from_secs(settings.interval_secs.max(60)))
                .unwrap_or(true);
            if !due {
                continue;
            }
            last_run = Some(tokio::time::Instant::now());
            let Ok(Some(lock)) = store.try_maintenance_lock().await else {
                tracing::debug!("retention skipped; another instance holds the maintenance lock");
                continue;
            };
            run_retention(&store, &config.storage.data_dir, &settings).await;
            if let Err(error) = lock.commit().await {
                tracing::warn!(%error, "failed to release maintenance lock");
            }
        }
    });
}

#[derive(Debug, Clone)]
struct RetentionSettings {
    metadata_days: u32,
    body_days: u32,
    dns_days: u32,
    audit_days: u32,
    interval_secs: u64,
    enabled: bool,
}

async fn retention_settings(store: &Store, config: &AppConfig) -> RetentionSettings {
    let value = store.get_setting("retention").await.ok().flatten();
    let get_u32 = |key: &str, fallback: u32| {
        value
            .as_ref()
            .and_then(|value| value.get(key))
            .and_then(|value| value.as_u64())
            .map(|value| value.clamp(1, 3650) as u32)
            .unwrap_or(fallback)
    };
    RetentionSettings {
        metadata_days: get_u32("metadata_days", config.retention.metadata_days),
        body_days: get_u32("body_days", config.retention.body_days),
        dns_days: get_u32("dns_days", config.retention.dns_days),
        audit_days: get_u32("audit_days", config.retention.audit_days),
        interval_secs: value
            .as_ref()
            .and_then(|value| value.get("interval_secs"))
            .and_then(|value| value.as_u64())
            .unwrap_or(config.retention.interval_secs)
            .max(60),
        enabled: value
            .as_ref()
            .and_then(|value| value.get("enabled"))
            .and_then(|value| value.as_bool())
            .unwrap_or(config.retention.enabled),
    }
}

async fn run_retention(store: &Store, data_dir: &std::path::Path, settings: &RetentionSettings) {
    let now = chrono::Utc::now();
    let metadata_cutoff = now - chrono::Duration::days(i64::from(settings.metadata_days.max(1)));
    let body_cutoff = now - chrono::Duration::days(i64::from(settings.body_days.max(1)));
    let dns_cutoff = now - chrono::Duration::days(i64::from(settings.dns_days.max(1)));
    let audit_cutoff = now - chrono::Duration::days(i64::from(settings.audit_days.max(1)));

    match store.prune_metadata_before(metadata_cutoff).await {
        Ok((connections, transactions, details)) => {
            if connections + transactions + details > 0 {
                tracing::info!(
                    connections,
                    transactions,
                    details,
                    "metadata retention applied"
                );
            }
        }
        Err(error) => tracing::warn!(%error, "metadata retention failed"),
    }
    match store.prune_streams_before(body_cutoff).await {
        Ok(rows) if rows > 0 => tracing::info!(rows, "stream retention applied"),
        Ok(_) => {}
        Err(error) => tracing::warn!(%error, "stream retention failed"),
    }
    match store.prune_dns_before(dns_cutoff).await {
        Ok(rows) if rows > 0 => tracing::info!(rows, "DNS audit retention applied"),
        Ok(_) => {}
        Err(error) => tracing::warn!(%error, "DNS audit retention failed"),
    }
    match store.prune_audit_before(audit_cutoff).await {
        Ok(rows) if rows > 0 => tracing::info!(rows, "admin audit retention applied"),
        Ok(_) => {}
        Err(error) => tracing::warn!(%error, "admin audit retention failed"),
    }
    {
        // Synchronise with the body writer so a shared content-addressed file
        // cannot be deleted while a new row is being inserted for it.
        let _gc_guard = warden_store::BODY_FILE_LOCK.write().await;
        match store.delete_bodies_before(body_cutoff).await {
            Ok(keys) => {
                let mut removed = 0usize;
                for key in keys {
                    let Some(path) = safe_body_path(data_dir, &key) else {
                        continue;
                    };
                    if tokio::fs::remove_file(&path).await.is_ok() {
                        removed += 1;
                    }
                }
                if removed > 0 {
                    tracing::info!(removed, "body retention applied");
                }
            }
            Err(error) => tracing::warn!(%error, "body retention failed"),
        }
    }
}

fn safe_body_path(data_dir: &std::path::Path, object_key: &str) -> Option<std::path::PathBuf> {
    let valid = object_key.len() <= 128
        && object_key.split('/').count() == 3
        && object_key
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || byte == b'/');
    valid.then(|| data_dir.join("bodies").join(object_key))
}

fn audit_wal_pending(data_dir: &std::path::Path) -> bool {
    for spool in ["capture", "body"] {
        let dir = data_dir.join("audit-wal").join(spool);
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if name.starts_with("segment-")
                && name.ends_with(".wal")
                && entry.metadata().map(|meta| meta.len() > 0).unwrap_or(false)
            {
                return true;
            }
        }
    }
    false
}

fn spawn_orphan_body_cleanup(store: Store, data_dir: std::path::PathBuf) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(6 * 60 * 60));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            // Spooled body rows reference object files that are not in the
            // database yet. Deleting "unreferenced" files while a WAL is
            // pending would make those replayed rows unreadable.
            if audit_wal_pending(&data_dir) {
                tracing::info!("skipping orphan body cleanup while audit WAL is pending");
                continue;
            }
            let keys = match store.body_object_keys().await {
                Ok(keys) => keys.into_iter().collect::<HashSet<_>>(),
                Err(error) => {
                    tracing::warn!(%error, "failed to list body object keys");
                    continue;
                }
            };
            let scan_dir = data_dir.clone();
            let root = scan_dir.join("bodies");
            let removed = tokio::task::spawn_blocking(move || {
                let mut removed = 0usize;
                let mut stack = vec![root];
                while let Some(dir) = stack.pop() {
                    let Ok(entries) = std::fs::read_dir(&dir) else {
                        continue;
                    };
                    for entry in entries.flatten() {
                        let path = entry.path();
                        if path.is_dir() {
                            stack.push(path);
                            continue;
                        }
                        let Ok(relative) = path.strip_prefix(scan_dir.join("bodies")) else {
                            continue;
                        };
                        let key = relative.to_string_lossy().replace('\\', "/");
                        if keys.contains(&key) {
                            continue;
                        }
                        // Give just-written objects a grace period so a row insert
                        // in flight is not racing the cleanup.
                        let old = entry
                            .metadata()
                            .and_then(|meta| meta.modified())
                            .ok()
                            .and_then(|modified| modified.elapsed().ok())
                            .is_some_and(|age| age > std::time::Duration::from_secs(3600));
                        if old && std::fs::remove_file(&path).is_ok() {
                            removed += 1;
                        }
                    }
                }
                removed
            })
            .await
            .unwrap_or(0);
            if removed > 0 {
                tracing::info!(removed, "removed orphan body objects");
            }
        }
    });
}

fn spawn_partition_maintenance(store: Store) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(6 * 60 * 60));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        interval.tick().await;
        loop {
            interval.tick().await;
            if let Err(error) = store.ensure_partitions(2).await {
                tracing::warn!(%error, "failed to ensure capture partitions");
            }
        }
    });
}

fn write_escape(config: &AppConfig, direct: bool, relay: bool) -> anyhow::Result<()> {
    if !direct && !relay {
        anyhow::bail!("specify --direct or --relay");
    }

    let mode = if direct { "direct" } else { "relay" };
    std::fs::create_dir_all(&config.storage.data_dir)?;

    let path = config.storage.data_dir.join("escape.json");
    let payload = serde_json::json!({
        "mode": mode,
        "requested_at": chrono::Utc::now().to_rfc3339(),
    });

    std::fs::write(&path, serde_json::to_vec_pretty(&payload)?)?;
    tracing::warn!(
        mode,
        path = %path.display(),
        "escape mode written; proxy/DNS will apply it"
    );

    Ok(())
}

async fn wait_for_signal() {
    let ctrl_c = async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            tracing::error!(%error, "failed to install Ctrl+C handler");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(error) => {
                tracing::error!(%error, "failed to install SIGTERM handler");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }

    tracing::info!("shutdown signal received");
}
