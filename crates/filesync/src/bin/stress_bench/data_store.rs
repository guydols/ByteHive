use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use super::types::{Event, IntegrityResult, LogLine, ProcessSample};

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DataRecord {
    Meta {
        run_id: String,
        command: String,
    },
    Event {
        event: Event,
    },
    Integrity {
        phase: String,
        result: IntegrityResult,
    },
    ServerSample {
        sample: ProcessSample,
    },
    ClientSample {
        sample: ProcessSample,
    },
    /// One server log line (from stderr **or** stdout of the server subprocess).
    ServerLog {
        line: LogLine,
    },
    /// One client log line (from stderr **or** stdout of the client subprocess).
    ClientLog {
        line: LogLine,
    },
    /// Written once on a clean shutdown; signals that the run finished normally.
    Complete {
        total_duration_secs: f64,
    },
}

pub struct DataStore {
    file: Mutex<File>,
}

impl DataStore {
    pub fn create(path: &Path) -> io::Result<Arc<Self>> {
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)?;
        Ok(Arc::new(Self {
            file: Mutex::new(file),
        }))
    }

    /// Errors are silently swallowed — the benchmark must not abort because it
    /// cannot write to the data store.
    pub fn append(&self, record: &DataRecord) {
        let Ok(json) = serde_json::to_string(record) else {
            return;
        };
        if let Ok(mut guard) = self.file.lock() {
            let _ = writeln!(guard, "{json}");
            let _ = guard.flush();
        }
    }
}

pub struct LoadedData {
    /// Total benchmark duration.  Estimated from the last timestamp when the
    /// `Complete` record is absent (i.e. the run crashed).
    pub total_duration: std::time::Duration,
    pub events: Vec<Event>,
    pub integrity_results: Vec<(String, IntegrityResult)>,
    pub server_samples: Vec<ProcessSample>,
    pub client_samples: Vec<ProcessSample>,
    pub server_logs: Vec<LogLine>,
    pub client_logs: Vec<LogLine>,
    /// `true` only when a `Complete` record was present (clean shutdown).
    pub completed: bool,
}

pub fn load(path: &Path) -> io::Result<LoadedData> {
    let file = File::open(path)?;
    let reader = BufReader::new(file);

    let mut total_duration = std::time::Duration::ZERO;
    let mut completed = false;
    let mut events: Vec<Event> = Vec::new();
    let mut integrity_results: Vec<(String, IntegrityResult)> = Vec::new();
    let mut server_samples: Vec<ProcessSample> = Vec::new();
    let mut client_samples: Vec<ProcessSample> = Vec::new();
    let mut server_logs: Vec<LogLine> = Vec::new();
    let mut client_logs: Vec<LogLine> = Vec::new();
    let mut last_elapsed: f64 = 0.0;

    for line in reader.lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let record: DataRecord = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(_) => continue, // skip malformed / truncated lines
        };
        match record {
            DataRecord::Meta { .. } => {}
            DataRecord::Event { event } => {
                last_elapsed = last_elapsed.max(event.elapsed_secs);
                events.push(event);
            }
            DataRecord::Integrity { phase, result } => {
                integrity_results.push((phase, result));
            }
            DataRecord::ServerSample { sample } => {
                last_elapsed = last_elapsed.max(sample.elapsed_secs);
                server_samples.push(sample);
            }
            DataRecord::ClientSample { sample } => {
                last_elapsed = last_elapsed.max(sample.elapsed_secs);
                client_samples.push(sample);
            }
            DataRecord::ServerLog { line } => {
                last_elapsed = last_elapsed.max(line.elapsed_secs);
                server_logs.push(line);
            }
            DataRecord::ClientLog { line } => {
                last_elapsed = last_elapsed.max(line.elapsed_secs);
                client_logs.push(line);
            }
            DataRecord::Complete {
                total_duration_secs,
            } => {
                total_duration = std::time::Duration::from_secs_f64(total_duration_secs);
                completed = true;
            }
        }
    }

    // If the run crashed, estimate duration from the latest timestamp seen.
    if !completed && last_elapsed > 0.0 {
        total_duration = std::time::Duration::from_secs_f64(last_elapsed);
    }

    Ok(LoadedData {
        total_duration,
        events,
        integrity_results,
        server_samples,
        client_samples,
        server_logs,
        client_logs,
        completed,
    })
}

#[cfg(test)]
#[path = "../../../tests/unit/unit_test_stress_bench_data_store.rs"]
mod tests;
