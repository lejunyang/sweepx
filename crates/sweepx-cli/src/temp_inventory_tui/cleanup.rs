//! Streaming selection execution; the caller supplies the existing identity-checked native action.
use super::*;

pub(super) struct Context<'a> {
    pub index: &'a Results,
    pub observations: &'a InventoryObservations,
    pub preview: &'a Preview,
    pub cancel: &'a CancellationToken,
    pub progress: &'a crate::trash_command::progress::Shared,
    pub failures: &'a AtomicUsize,
}
pub(super) struct Summary {
    pub completed: u64,
    pub failed: usize,
    pub stopped: Option<String>,
}
pub(super) fn run(
    context: Context<'_>,
    mut execute: impl FnMut(u64) -> Result<(), String>,
) -> Summary {
    let mut completed = 0;
    let mut consecutive_failures = 0;
    let result = context.index.selected(&context.preview.query, &context.preview.selection, context.cancel, |id| {
        if context.observations.get(id)?.removed { return Ok(()); }
        let result = execute(id);
        if result.is_ok() { completed += 1; consecutive_failures = 0; }
        else { context.failures.fetch_add(1, Ordering::AcqRel); consecutive_failures += 1; }
        if let Ok(mut state) = context.progress.lock() { state.completed += 1; }
        // Count a confirmed action even if its subsequent presentation write fails. Never
        // continue making mutations when remaining results cannot be recorded.
        context.observations.cleaned(id, &result)?;
        if consecutive_failures >= 32 {
            return Err("stopped after 32 consecutive failures; remaining directories were not processed".into());
        }
        Ok(())
    });
    Summary {
        completed,
        failed: context.failures.load(Ordering::Acquire),
        stopped: result.err(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::fs;

    #[test]
    fn repeated_refusals_and_cancellation_stop_before_remaining_targets() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().join("root");
        fs::create_dir(&root).unwrap();
        for n in 0..40 {
            fs::create_dir(root.join(format!("child-{n:02}"))).unwrap();
        }
        let cancel = CancellationToken::new();
        let index =
            TempDirectoryIndex::build(root.clone(), Some(fixture.path()), &cancel, |_| {}).unwrap();
        let index = Results::new(index, Vec::new());
        let observations = index.observations().unwrap();
        let preview = Preview {
            operation: 1,
            query: String::new(),
            selection: InventorySelection::all(),
            count: 40,
            permanent: false,
        };
        let progress = Arc::new(Mutex::new(crate::trash_command::progress::Snapshot {
            path: String::new(),
            phase: "testing",
            completed: 0,
            total: 40,
            system_work: None,
            started: Instant::now(),
        }));
        let failures = AtomicUsize::new(0);
        let mut attempted = 0;
        let summary = run(
            Context {
                index: &index,
                observations: &observations,
                preview: &preview,
                cancel: &cancel,
                progress: &progress,
                failures: &failures,
            },
            |_| {
                attempted += 1;
                Err("fixture native refusal".into())
            },
        );
        assert_eq!(attempted, 32);
        assert_eq!(summary.completed, 0);
        assert_eq!(summary.failed, 32);
        assert!(
            summary
                .stopped
                .unwrap()
                .contains("remaining directories were not processed")
        );

        failures.store(0, Ordering::Release);
        attempted = 0;
        let summary = run(
            Context {
                index: &index,
                observations: &observations,
                preview: &preview,
                cancel: &cancel,
                progress: &progress,
                failures: &failures,
            },
            |_| {
                attempted += 1;
                if attempted == 3 {
                    cancel.cancel();
                }
                Ok(()) // The independent fixture remains untouched by this execution seam.
            },
        );
        assert_eq!(attempted, 3);
        assert_eq!(summary.completed, 3);
        assert_eq!(summary.failed, 0);
        assert_eq!(summary.stopped.as_deref(), Some("cancelled"));
        assert_eq!(fs::read_dir(root).unwrap().count(), 40);
    }

    #[test]
    fn cleanup_streams_beyond_the_old_queue_bound_and_records_each_native_result() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().join("root");
        fs::create_dir(&root).unwrap();
        for n in 0..4_113 {
            fs::create_dir(root.join(format!("tiny-{n:05}"))).unwrap();
        }
        let expected = fs::read_dir(&root)
            .unwrap()
            .map(|e| e.unwrap().path().display().to_string())
            .collect::<BTreeSet<_>>();
        let cancel = CancellationToken::new();
        let index =
            TempDirectoryIndex::build(root.clone(), Some(fixture.path()), &cancel, |_| {}).unwrap();
        let index = Results::new(index, Vec::new());
        let observations = index.observations().unwrap();
        let preview = Preview {
            operation: 1,
            query: "tiny-".into(),
            selection: InventorySelection::all(),
            count: 4_113,
            permanent: true,
        };
        let progress = Arc::new(Mutex::new(crate::trash_command::progress::Snapshot {
            path: String::new(),
            phase: "testing",
            completed: 0,
            total: 4_113,
            system_work: None,
            started: Instant::now(),
        }));
        let failures = AtomicUsize::new(0);
        let mut visited = BTreeSet::new();
        let mut refused = None;
        let summary = run(
            Context {
                index: &index,
                observations: &observations,
                preview: &preview,
                cancel: &cancel,
                progress: &progress,
                failures: &failures,
            },
            |id| {
                let entry = index.entry(id)?;
                visited.insert(entry.display_path.clone());
                if entry.display_path.ends_with("tiny-00001") {
                    refused = Some(id);
                    Err("fixture refusal".into())
                } else {
                    Ok(())
                } // No actual mutation: test the dispatch/result contract independently.
            },
        );
        assert_eq!(visited, expected);
        assert_eq!(summary.completed, 4_112);
        assert_eq!(summary.failed, 1);
        assert!(summary.stopped.is_none());
        assert_eq!(progress.lock().unwrap().completed, 4_113);
        assert!(!observations.get(refused.unwrap()).unwrap().removed);
        assert_eq!(
            fs::read_dir(root).unwrap().count(),
            4_113,
            "the fake execution seam must not delete fixtures"
        );
    }
}
