use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use tracing_subscriber::EnvFilter;

pub fn init(level: &str, format: &str) -> anyhow::Result<()> {
    let make_filter =
        || EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level));

    if format.eq_ignore_ascii_case("json") {
        tracing_subscriber::fmt()
            .with_env_filter(make_filter())
            .json()
            .try_init()
            .map_err(|error| anyhow::anyhow!("failed to initialize tracing: {error}"))?;
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(make_filter())
            .try_init()
            .map_err(|error| anyhow::anyhow!("failed to initialize tracing: {error}"))?;
    }

    Ok(())
}

pub fn install_metrics() -> anyhow::Result<PrometheusHandle> {
    let handle = PrometheusBuilder::new().install_recorder()?;
    Ok(handle)
}
