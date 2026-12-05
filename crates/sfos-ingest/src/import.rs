//! `sfos-ingest import-logs`: load saved syslog files (plain or .gz) into the report history.
use crate::pipeline::{Outcome, Pipeline};
use anyhow::{Context, Result};
use sfos_core::{parse_with_options, Event};
use sfos_store::Store;
use std::cell::Cell;
use std::io::{BufRead, BufReader, Read};
use std::rc::Rc;
use uuid::Uuid;

const BATCH: usize = 5000;

fn open(path: &str) -> Result<Box<dyn BufRead>> {
    let file = std::fs::File::open(path).with_context(|| path.to_string())?;
    let reader: Box<dyn Read> = if path.ends_with(".gz") {
        Box::new(flate2::read::MultiGzDecoder::new(file))
    } else {
        Box::new(file)
    };
    Ok(Box::new(BufReader::new(reader)))
}

pub async fn run(
    store: &Store,
    tenant: Uuid,
    files: &[String],
    mut pipeline: Pipeline,
    tz_offset_minutes: i32,
) -> Result<()> {
    let readers = files.iter().map(|f| open(f)).collect::<Result<Vec<_>>>()?;
    let rejected = Rc::new(Cell::new(0u64));
    let bad = rejected.clone();
    // Split on bytes: one badly encoded line must not abort the import.
    let mut events = readers.into_iter().flat_map(|r| r.split(b'\n')).filter_map(
        move |line| -> Option<Result<Event>> {
            let line = match line {
                Ok(l) => l,
                Err(err) => return Some(Err(err.into())),
            };
            let text = String::from_utf8_lossy(&line);
            let text = text.trim_matches(|c: char| c.is_whitespace() || c == '\0');
            if text.is_empty() {
                return None;
            }
            match parse_with_options(text, tz_offset_minutes, false) {
                Ok(mut event) => {
                    (!matches!(pipeline.process(tenant, &mut event), Outcome::Filtered))
                        .then_some(Ok(event))
                }
                Err(_) => {
                    bad.set(bad.get() + 1);
                    None
                }
            }
        },
    );
    let batches = std::iter::from_fn(move || {
        let batch: Result<Vec<Event>> = events.by_ref().take(BATCH).collect();
        match batch {
            Ok(b) if b.is_empty() => None,
            other => Some(other),
        }
    });
    let stats = store.import_history(tenant, batches).await?;
    tracing::info!(
        imported = stats.imported,
        hours = stats.hours,
        skipped_hours_with_data = stats.already_present,
        skipped_out_of_range = stats.out_of_range,
        unreadable_lines = rejected.get(),
        "import finished"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, Utc};
    use std::io::Write;

    #[tokio::test]
    async fn old_logs_are_imported_once() {
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let store = Store::connect(&url, 2).expect("connect");
        store.migrate().await.expect("migrate");
        let slug = format!("import-{}", Uuid::new_v4().simple());
        let tenant = store.ensure_tenant(&slug, &slug).await.expect("tenant").id;

        let when = Utc::now() - Duration::days(30);
        let line = |user: &str| {
            format!(
                "<30>device_name=\"fw\" timestamp=\"{}\" device_id=C1 log_type=\"Content Filtering\" log_component=\"HTTP\" log_subtype=\"Allowed\" user_name=\"{user}\" src_ip=10.0.0.5 dst_ip=93.184.216.34 domain=\"chatgpt.com\" url=\"https://chatgpt.com/?q=hello\" category=\"AI\" bytes_sent=100 bytes_received=200",
                when.format("%Y-%m-%dT%H:%M:%S+0000")
            )
        };
        let path = std::env::temp_dir().join(format!("{slug}.log.gz"));
        let mut gz = flate2::write::GzEncoder::new(
            std::fs::File::create(&path).expect("file"),
            flate2::Compression::fast(),
        );
        writeln!(gz, "{}\nnot a log line\n\n{}", line("amy"), line("bob")).expect("write");
        gz.finish().expect("gzip");
        let files = [path.to_string_lossy().into_owned()];

        let client = store.pool().get().await.expect("client");
        let totals = || async {
            let row = client
                .query_one(
                    "SELECT (SELECT coalesce(sum(events), 0)::bigint FROM hourly_activity WHERE tenant_id = $1 AND dimension = 'overview'),
                            (SELECT coalesce(sum(events), 0)::bigint FROM ai_activity WHERE tenant_id = $1),
                            (SELECT count(*) FROM search_keys WHERE tenant_id = $1 AND dimension = 'users')",
                    &[&tenant],
                )
                .await
                .expect("totals");
            (
                row.get::<_, i64>(0),
                row.get::<_, i64>(1),
                row.get::<_, i64>(2),
            )
        };
        for _ in 0..2 {
            let pipeline = Pipeline::new(crate::pipeline::PipelineConfig {
                drop_noise: Vec::new(),
                resolve_users: true,
                ip_user_ttl_secs: 3600,
                classify_traffic: false,
            });
            run(&store, tenant, &files, pipeline, 0)
                .await
                .expect("import");
            assert_eq!(totals().await, (2, 2, 2));
        }
        std::fs::remove_file(path).ok();
        client
            .execute("DELETE FROM tenants WHERE id = $1", &[&tenant])
            .await
            .expect("clean");
    }
}
