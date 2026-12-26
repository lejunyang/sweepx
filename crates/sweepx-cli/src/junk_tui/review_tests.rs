//! The OS adapter is replaced only by a recoverable move inside an isolated fixture.

use super::*;
use sweepx_core::junk::candidate::JunkExecutionPolicy;

fn fixture() -> (tempfile::TempDir, Provider, Arc<Row>, tempfile::TempDir) {
    let owner = tempfile::tempdir().unwrap();
    let bin = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    let root = owner.path().canonicalize().unwrap();
    #[cfg(windows)]
    let root = owner.path().to_path_buf();
    fs::write(root.join("Cargo.toml"), b"[workspace]\nmembers=[]\n").unwrap();
    fs::create_dir_all(root.join("target")).unwrap();
    fs::write(root.join("target/payload"), b"reviewed payload").unwrap();
    let mut provider =
        Provider::new(JunkSession::start(JunkSessionRequest::new(vec![root])).unwrap());
    complete(&mut provider);
    let row = provider.rows.values().next().unwrap().clone();
    (owner, provider, row, bin)
}

#[test]
fn row_context_reports_data_and_coverage_without_repeating_keyboard_shortcuts() {
    let _gate = SESSION_FIXTURE_GATE.lock().unwrap();
    let (_owner, mut provider, row, _bin) = fixture();
    for (rule, policy, complete) in [
        (
            "windows.user-temp",
            JunkExecutionPolicy::RequireUserDataSelection,
            false,
        ),
        (
            "windows.user-temp",
            JunkExecutionPolicy::RequireUserDataSelection,
            true,
        ),
        (
            "windows.nvidia-shader-cache",
            JunkExecutionPolicy::NativeRevalidationRequired,
            true,
        ),
        ("rust.target", JunkExecutionPolicy::ReportOnly, true),
        ("tool.npm-npx", JunkExecutionPolicy::ReportOnly, true),
        ("tool.npm-other-data", JunkExecutionPolicy::ReportOnly, true),
        ("tool.unknown-cache", JunkExecutionPolicy::ReportOnly, true),
    ] {
        let mut observed = (*row.row).clone();
        observed.candidate.rule_id = rule.into();
        observed.candidate.execution_policy = policy;
        match &mut observed.facts {
            sweepx_core::junk::session::JunkSessionFacts::Directory(aggregate) => {
                aggregate.coverage.complete = complete
            }
            #[cfg(target_os = "linux")]
            sweepx_core::junk::session::JunkSessionFacts::LinuxTemporary { .. } => {
                panic!("directory fixture required")
            }
        }
        let visible = Row {
            key: row.key.clone(),
            native_key: row.native_key,
            revision: row.revision,
            current: true,
            preview: false,
            row: Arc::new(observed),
        };
        for locale in [Locale::ZhCn, Locale::EnUs] {
            let context = visible.user_context(locale);
            assert!(!context.is_empty());
            for shortcut in ["Space", "Enter", "按 e", "按 d", "按 i", "press "] {
                assert!(!context.contains(shortcut), "{rule}: {context}");
            }
            assert!(!context.contains('\n'));
        }
    }
    close(&mut provider);
}

fn wait_move(provider: &mut Provider) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut result = None;
    while provider.trash.is_some()
        || !provider.cleanup_queue.is_empty()
        || !provider.pending.is_empty()
    {
        assert!(Instant::now() < deadline, "Trash worker did not finish");
        if let Some(JunkEvent::TrashResult { error, .. }) = provider.poll() {
            result = Some(error.map_or(Ok(()), Err));
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    result.expect("missing explicit result")
}

fn close(provider: &mut Provider) {
    provider.close();
    assert!(
        provider
            .session
            .wait_for_worker_exit(Duration::from_secs(3))
            .unwrap()
    );
}

fn batch_fixture() -> (
    tempfile::TempDir,
    Provider,
    Vec<Arc<Row>>,
    tempfile::TempDir,
) {
    let owner = tempfile::tempdir().unwrap();
    let bin = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    let root = owner.path().canonicalize().unwrap();
    #[cfg(windows)]
    let root = owner.path().to_path_buf();
    for name in ["omem-a", "omy-b", "keep-c"] {
        let project = root.join(name);
        fs::create_dir_all(project.join("target")).unwrap();
        fs::write(project.join("Cargo.toml"), b"[workspace]\nmembers=[]\n").unwrap();
        fs::write(project.join("target/payload"), name.as_bytes()).unwrap();
    }
    let mut provider =
        Provider::new(JunkSession::start(JunkSessionRequest::new(vec![root])).unwrap());
    complete(&mut provider);
    // This lower-layer fixture tests explicit native execution, not Temp classification.
    // Bind controlled observed directories to the user-data policy without touching host Temp.
    let rows = provider.rows.values().cloned().collect::<Vec<_>>();
    assert_eq!(rows.len(), 3);
    for row in rows {
        let mut current = (*row.row).clone();
        current.candidate.rule_id = "windows.user-temp".into();
        current.candidate.execution_policy = JunkExecutionPolicy::RequireUserDataSelection;
        current.candidate.project_context = None;
        current.candidate.project_format = None;
        provider.translate_event(
            provider.revision,
            JunkSessionEventKind::Candidate {
                key: row.native_key,
                state: JunkSessionCandidateState::Current,
                rules_digest: [0; 32],
                row: Arc::new(current),
            },
        );
    }
    let mut rows = provider.rows.values().cloned().collect::<Vec<_>>();
    rows.sort_by_key(|row| row.row.observed_native_path().unwrap());
    (owner, provider, rows, bin)
}

#[test]
fn batch_confirmation_moves_only_selected_native_directories_and_keeps_other_payloads() {
    let _gate = SESSION_FIXTURE_GATE.lock().unwrap();
    let (_owner, mut provider, rows, bin) = batch_fixture();
    let selected = rows
        .iter()
        .filter(|row| !row.path().contains("keep-c"))
        .cloned()
        .collect::<Vec<_>>();
    let keys = selected
        .iter()
        .map(|row| row.key.clone())
        .collect::<Vec<_>>();
    assert!(
        provider
            .prepare_reviews(&[keys[0].clone(), keys[0].clone()])
            .is_err()
    );
    let preview = provider.prepare_reviews(&keys).unwrap();
    assert_eq!(preview.additional_paths.len(), 1);
    assert!(!preview.incomplete);
    let expected = selected
        .iter()
        .map(|row| {
            fs::symlink_metadata(row.row.observed_native_path().unwrap().join("payload"))
                .unwrap()
                .len() as u128
        })
        .sum::<u128>();
    assert_eq!(preview.bytes, sweepx_platform::known_u128(expected));
    let destination = bin.path().to_path_buf();
    provider
        .confirm_reviews_with(preview.operation, move |row, cancel| {
            let source = row.observed_native_path().unwrap();
            let project = source.parent().unwrap().file_name().unwrap();
            crate::trash_command::reviewed::trash_to_fixture(row, cancel, destination.join(project))
        })
        .unwrap();
    assert!(provider.confirm_reviewed_trash(preview.operation).is_err());
    wait_move(&mut provider).unwrap();
    assert_eq!(
        fs::read(bin.path().join("omem-a/payload")).unwrap(),
        b"omem-a"
    );
    assert_eq!(
        fs::read(bin.path().join("omy-b/payload")).unwrap(),
        b"omy-b"
    );
    let retained = provider
        .rows
        .values()
        .next()
        .unwrap()
        .row
        .observed_native_path()
        .unwrap();
    assert_eq!(provider.rows.len(), 1);
    assert_eq!(fs::read(retained.join("payload")).unwrap(), b"keep-c");
    close(&mut provider);
}

#[test]
fn blocked_cleanup_allows_unrelated_inspection_review_and_a_serial_second_job() {
    let _gate = SESSION_FIXTURE_GATE.lock().unwrap();
    let (_owner, mut provider, rows, bin) = batch_fixture();
    let (started_tx, started_rx) = std::sync::mpsc::sync_channel(1);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
    let first = provider.preview_reviewed_trash(&rows[0].key).unwrap();
    let first_destination = bin.path().join("first");
    provider
        .confirm_review_with(first.operation, move |row, cancel| {
            started_tx.send(()).unwrap();
            release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            crate::trash_command::reviewed::trash_to_fixture(row, cancel, first_destination)
        })
        .unwrap();
    started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(matches!(
        provider.poll_cleanup_progress(),
        Some(JunkEvent::TrashProgress {
            completed: 0,
            total: 1,
            phase: "validating",
            ..
        })
    ));
    drop(
        provider
            .inspect(&rows[1].key)
            .expect("other directories remain browsable"),
    );
    assert!(
        provider.inspect(&rows[0].key).is_err(),
        "active target cannot be inspected"
    );
    let second = provider.preview_reviewed_trash(&rows[1].key).unwrap();
    let second_destination = bin.path().join("second");
    provider
        .confirm_review_with(second.operation, move |row, cancel| {
            crate::trash_command::reviewed::trash_to_fixture(row, cancel, second_destination)
        })
        .unwrap();
    assert_eq!(provider.cleanup_queue.len(), 1);
    assert!(rows[1].row.observed_native_path().unwrap().exists());
    assert!(
        provider.preview_reviewed_trash(&rows[1].key).is_err(),
        "queued duplicate must be refused"
    );
    release_tx.send(()).unwrap();
    wait_move(&mut provider).unwrap();
    assert!(
        bin.path().join("first/payload").exists() && bin.path().join("second/payload").exists()
    );
    assert!(provider.cleanup_targets.is_empty());
    close(&mut provider);
}

#[test]
fn confirmed_batches_execute_fifo_without_overlapping_or_restarting_the_scan() {
    let _gate = SESSION_FIXTURE_GATE.lock().unwrap();
    let (_owner, mut provider, rows, bin) = batch_fixture();
    let revision = provider.revision;
    let first_path = rows[0].row.observed_native_path().unwrap();
    let expected = rows
        .iter()
        .map(|row| row.row.observed_native_path().unwrap())
        .collect::<Vec<_>>();
    let order = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (started_tx, started_rx) = sync_channel(1);
    let (release_tx, release_rx) = sync_channel(1);
    let release = std::sync::Mutex::new(release_rx);
    let first_order = Arc::clone(&order);
    let destination = bin.path().to_path_buf();
    let preview = provider
        .prepare_reviews(&[rows[0].key.clone(), rows[1].key.clone()])
        .unwrap();
    provider
        .confirm_reviews_with(preview.operation, move |row, cancel| {
            let source = row.observed_native_path().unwrap();
            first_order.lock().unwrap().push(source.clone());
            if source == first_path {
                started_tx.send(()).unwrap();
                release
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap();
            }
            let name = source.parent().unwrap().file_name().unwrap();
            crate::trash_command::reviewed::trash_to_fixture(row, cancel, destination.join(name))
        })
        .unwrap();
    started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    let second_order = Arc::clone(&order);
    let destination = bin.path().join("last");
    let preview = provider.prepare_review(&rows[2].key).unwrap();
    provider
        .confirm_review_with(preview.operation, move |row, cancel| {
            second_order
                .lock()
                .unwrap()
                .push(row.observed_native_path().unwrap());
            crate::trash_command::reviewed::trash_to_fixture(row, cancel, destination)
        })
        .unwrap();
    assert_eq!(order.lock().unwrap().as_slice(), &expected[..1]);
    assert_eq!(provider.cleanup_queue.len(), 1);
    release_tx.send(()).unwrap();
    wait_move(&mut provider).unwrap();
    assert_eq!(*order.lock().unwrap(), expected);
    assert_eq!(provider.revision, revision);
    assert!(provider.cleanup_targets.is_empty());
    assert!(
        rows.iter()
            .all(|row| !row.row.observed_native_path().unwrap().exists())
    );
    close(&mut provider);
}

#[test]
fn cleanup_cancellation_preserves_not_submitted_targets_without_starting_a_scan() {
    let _gate = SESSION_FIXTURE_GATE.lock().unwrap();
    let (_owner, mut provider, rows, _bin) = batch_fixture();
    let revision = provider.revision;
    let (started_tx, started_rx) = std::sync::mpsc::sync_channel(1);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
    let preview = provider.preview_reviewed_trash(&rows[0].key).unwrap();
    provider
        .confirm_review_with(preview.operation, move |_, cancel| {
            started_tx.send(()).unwrap();
            release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(cancel.is_cancelled());
            Err("cancelled before OS submission".into())
        })
        .unwrap();
    started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    let second = provider.preview_reviewed_trash(&rows[1].key).unwrap();
    provider
        .confirm_review_with(second.operation, |_, _| {
            panic!("cancelled queued job reached execution")
        })
        .unwrap();
    provider.cancel();
    assert!(
        provider.review_ready,
        "cancelling cleanup must not discard unrelated scan results"
    );
    release_tx.send(()).unwrap();
    assert!(wait_move(&mut provider).is_err());
    for row in rows {
        assert!(
            row.row
                .observed_native_path()
                .unwrap()
                .join("payload")
                .exists()
        );
    }
    assert_eq!(provider.revision, revision);
    close(&mut provider);
}

#[test]
fn retained_project_data_is_never_selectable_or_permanently_removable() {
    use crate::trash_command::reviewed::{can_delete_permanently, can_review};
    let _gate = SESSION_FIXTURE_GATE.lock().unwrap();
    let (_owner, mut provider, row, _bin) = fixture();
    let mut target = row.row.candidate.clone();
    target.blockers.clear();
    assert!(can_review(&target) && can_delete_permanently(&target));
    for blocker in ["tracked_descendant", "nested_repository"] {
        target.blockers = vec![blocker.into()];
        assert!(!can_review(&target) && !can_delete_permanently(&target));
    }
    // A manifest-backed target stays usable when Git cannot answer; a generic name does not.
    target.blockers = vec!["git_query_failed".into()];
    assert!(can_review(&target));
    let mut output = target.clone();
    output.rule_id = "project.build-output".into();
    assert!(!can_review(&output));
    output.blockers.clear();
    output.git = None;
    assert!(can_review(&output) && !can_delete_permanently(&output));
    let mut packaged = target;
    packaged.rule_id = "windows.packaged-app-local-cache".into();
    packaged.execution_policy = JunkExecutionPolicy::ReportOnly;
    packaged.project_context = None;
    packaged.project_format = None;
    packaged.blockers.clear();
    assert!(!can_review(&packaged) && !can_delete_permanently(&packaged));
    assert!(packaged.project_execution_blocker().is_some());
    close(&mut provider);
}

#[test]
fn git_tracked_build_output_is_kept_by_select_all_and_review() {
    let _gate = SESSION_FIXTURE_GATE.lock().unwrap();
    let owner = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    let root = owner.path().canonicalize().unwrap();
    #[cfg(windows)]
    let root = owner.path().to_path_buf();
    fs::write(root.join("package.json"), b"{}").unwrap();
    fs::create_dir(root.join("build")).unwrap();
    fs::write(root.join("build/webpack.config.js"), b"source").unwrap();
    for args in [&["init", "-q", "."][..], &["add", "-A"][..]] {
        let status = std::process::Command::new("git")
            .args(args)
            .current_dir(&root)
            .status()
            .unwrap();
        assert!(status.success());
    }
    let mut provider =
        Provider::new(JunkSession::start(JunkSessionRequest::new(vec![root.clone()])).unwrap());
    complete(&mut provider);
    let row = provider
        .rows
        .values()
        .find(|row| row.row.candidate.rule_id == "project.build-output")
        .unwrap()
        .clone();
    assert!(!row.allows_reviewed_trash() && !row.allows_batch_review());
    assert!(!row.allows_permanent_delete());
    assert!(provider.preview_reviewed_trash(&row.key).is_err());
    assert_eq!(
        fs::read(root.join("build/webpack.config.js")).unwrap(),
        b"source"
    );
    close(&mut provider);
}

#[test]
fn reviewed_trash_moves_only_the_confirmed_native_directory_and_is_one_shot() {
    let _gate = SESSION_FIXTURE_GATE.lock().unwrap();
    let (_owner, mut provider, row, bin) = fixture();
    assert!(!row.report_allows_trash());
    assert!(row.allows_reviewed_trash());
    assert!(provider.trash(std::slice::from_ref(&row.key)).is_err());
    let path = row.row.observed_native_path().unwrap();
    let first = provider.preview_reviewed_trash(&row.key).unwrap();
    assert_eq!(first.path, path.to_str().unwrap());
    assert!(
        provider
            .confirm_reviewed_trash(first.operation + 1)
            .is_err()
    );
    provider.dismiss_reviewed_trash(first.operation);
    assert!(provider.review_preview.is_none() && provider.trash.is_none());
    assert_eq!(fs::read(path.join("payload")).unwrap(), b"reviewed payload");
    let preview = provider.preview_reviewed_trash(&row.key).unwrap();
    let destination = bin.path().join("recoverable-directory");
    let moved = destination.clone();
    provider
        .confirm_review_with(preview.operation, move |row, cancel| {
            assert_eq!(std::thread::current().name(), Some("sweepx-reviewed-trash"));
            crate::trash_command::reviewed::trash_to_fixture(row, cancel, moved)
        })
        .unwrap();
    assert!(provider.confirm_reviewed_trash(preview.operation).is_err());
    wait_move(&mut provider).unwrap();
    assert!(!path.exists());
    assert_eq!(
        fs::read(destination.join("payload")).unwrap(),
        b"reviewed payload"
    );
    assert!(provider.rows.is_empty());
    close(&mut provider);
}

#[test]
fn reviewed_trash_rejects_replacement_and_preserves_both_original_and_replacement() {
    let _gate = SESSION_FIXTURE_GATE.lock().unwrap();
    let (owner, mut provider, row, bin) = fixture();
    let preview = provider.preview_reviewed_trash(&row.key).unwrap();
    let path = row.row.observed_native_path().unwrap();
    let old = owner.path().join("retained-original");
    fs::rename(&path, &old).unwrap();
    fs::create_dir(&path).unwrap();
    fs::write(path.join("payload"), b"replacement payload").unwrap();
    let destination = bin.path().join("must-not-move");
    let moved = destination.clone();
    provider
        .confirm_review_with(preview.operation, move |row, cancel| {
            crate::trash_command::reviewed::trash_to_fixture(row, cancel, moved)
        })
        .unwrap();
    assert!(wait_move(&mut provider).is_err());
    assert!(!destination.exists());
    assert_eq!(fs::read(old.join("payload")).unwrap(), b"reviewed payload");
    assert_eq!(
        fs::read(path.join("payload")).unwrap(),
        b"replacement payload"
    );
    close(&mut provider);
}

#[test]
fn review_rejects_stale_refined_cancelled_and_specialized_candidates() {
    let _gate = SESSION_FIXTURE_GATE.lock().unwrap();
    let (_owner, mut provider, row, _bin) = fixture();
    let preview = provider.preview_reviewed_trash(&row.key).unwrap();
    provider.translate_event(
        provider.revision,
        candidate_event(&row, JunkSessionCandidateState::Current),
    );
    assert!(provider.confirm_reviewed_trash(preview.operation).is_err());
    assert!(provider.trash.is_none());
    let preview = provider.preview_reviewed_trash(&row.key).unwrap();
    provider.cancel();
    assert!(provider.confirm_reviewed_trash(preview.operation).is_err());
    assert!(provider.preview_reviewed_trash(&row.key).is_err());
    let mut candidate = row.row.candidate.clone();
    candidate.execution_policy = JunkExecutionPolicy::RequireUserDataSelection;
    for id in [
        "tool.npm-npx",
        "tool.pnpm-store",
        "tool.osdk-data",
        "macos.browser-state-diagnostics",
    ] {
        candidate.rule_id = id.into();
        assert!(!crate::trash_command::reviewed::can_review(&candidate));
    }
    let cancel = CancellationToken::new();
    cancel.cancel();
    assert!(
        crate::trash_command::reviewed::trash_reviewed_with(&row.row, &cancel, |_| panic!(
            "cancelled target reached OS adapter"
        ))
        .is_err()
    );
    assert_eq!(
        fs::read(row.row.observed_native_path().unwrap().join("payload")).unwrap(),
        b"reviewed payload"
    );
    close(&mut provider);
}

#[test]
fn review_from_partial_scope_keeps_unknown_descendants_and_ignores_forged_display_paths() {
    let _gate = SESSION_FIXTURE_GATE.lock().unwrap();
    for (rule, policy, incomplete) in [
        (
            "windows.user-temp",
            JunkExecutionPolicy::RequireUserDataSelection,
            true,
        ),
        (
            "windows.user-temp",
            JunkExecutionPolicy::RequireUserDataSelection,
            false,
        ),
        (
            "windows.huggingface-cache",
            JunkExecutionPolicy::RequireUserDataSelection,
            true,
        ),
        (
            "windows.nvidia-shader-cache",
            JunkExecutionPolicy::NativeRevalidationRequired,
            false,
        ),
    ] {
        let (_owner, mut provider, row, bin) = fixture();
        let path = row.row.observed_native_path().unwrap();
        let mut current = (*row.row).clone();
        current.candidate.rule_id = rule.into();
        current.candidate.execution_policy = policy;
        current.candidate.project_context = None;
        current.candidate.project_format = None;
        current.candidate.path = "/forged/display/path".into();
        current
            .candidate
            .source_entry
            .as_mut()
            .unwrap()
            .display_path = "/also/forged".into();
        let mut aggregate = current.directory_aggregate().unwrap().clone();
        if incomplete {
            aggregate.coverage.complete = false;
            aggregate.apparent_logical_bytes = sweepx_model::ByteValue::LowerBound {
                value: sweepx_model::DecimalU128::new(16),
                reason: sweepx_model::ReasonCode::IncompleteStreamCoverage,
            };
        }
        current.facts =
            sweepx_core::junk::session::JunkSessionFacts::Directory(Box::new(aggregate));
        provider.translate_event(
            provider.revision,
            JunkSessionEventKind::Candidate {
                key: row.native_key,
                state: JunkSessionCandidateState::Current,
                rules_digest: [0; 32],
                row: Arc::new(current),
            },
        );
        provider.translate_event(
            provider.revision,
            terminal_event(JunkSessionOutcome::Partial, false),
        );
        assert!(!provider.complete && provider.review_ready);
        let preview = provider.preview_reviewed_trash(&row.key).unwrap();
        assert_eq!(preview.path, path.to_str().unwrap());
        assert_eq!(preview.incomplete, incomplete);
        if incomplete {
            assert!(matches!(
                preview.bytes,
                sweepx_model::ByteValue::LowerBound { .. }
            ));
        }
        let destination = bin.path().join("explicit-whole-directory");
        let moved = destination.clone();
        provider
            .confirm_review_with(preview.operation, move |row, cancel| {
                crate::trash_command::reviewed::trash_to_fixture(row, cancel, moved)
            })
            .unwrap();
        wait_move(&mut provider).unwrap();
        assert_eq!(
            fs::read(destination.join("payload")).unwrap(),
            b"reviewed payload"
        );
        close(&mut provider);
    }
}

#[cfg(unix)]
#[test]
fn reviewed_directory_move_preserves_descendant_links_without_touching_external_targets() {
    let _gate = SESSION_FIXTURE_GATE.lock().unwrap();
    let (_owner, mut provider, row, bin) = fixture();
    let path = row.row.observed_native_path().unwrap();
    let outside = bin.path().canonicalize().unwrap().join("outside-source");
    fs::write(&outside, b"preserve linked target").unwrap();
    std::os::unix::fs::symlink(&outside, path.join("linked-snapshot")).unwrap();
    provider.refresh(&[]).unwrap();
    complete(&mut provider);
    let row = provider
        .rows
        .values()
        .find(|r| r.row.observed_native_path().as_ref() == Some(&path))
        .unwrap();
    let key = row.key.clone();
    // POSIX links are recorded whole without being followed, so they do not hide any contents.
    assert!(row.complete());
    let preview = provider.preview_reviewed_trash(&key).unwrap();
    assert!(!preview.incomplete);
    assert!(
        matches!(preview.bytes, sweepx_model::ByteValue::Known { value } if value.0 == 16),
        "{:?}",
        preview.bytes
    );
    let destination = bin.path().join("recoverable-directory");
    let moved = destination.clone();
    provider
        .confirm_review_with(preview.operation, move |row, cancel| {
            crate::trash_command::reviewed::trash_to_fixture(row, cancel, moved)
        })
        .unwrap();
    wait_move(&mut provider).unwrap();
    assert_eq!(
        fs::read_link(destination.join("linked-snapshot")).unwrap(),
        outside
    );
    assert_eq!(fs::read(&outside).unwrap(), b"preserve linked target");
    close(&mut provider);
}

#[cfg(windows)]
#[test]
fn explicit_permanent_mode_issues_a_new_binding_and_can_be_cancelled_without_removal() {
    let _gate = SESSION_FIXTURE_GATE.lock().unwrap();
    let (_owner, mut provider, row, _bin) = fixture();
    let recycle = provider.preview_reviewed_trash(&row.key).unwrap();
    assert_eq!(recycle.mode, JunkReviewMode::Trash);
    let permanent = provider
        .preview_removal(std::slice::from_ref(&row.key), JunkReviewMode::RemoveAll)
        .unwrap();
    assert_eq!(permanent.mode, JunkReviewMode::RemoveAll);
    assert_ne!(permanent.operation, recycle.operation);
    assert!(provider.confirm_reviewed_trash(recycle.operation).is_err());
    provider.dismiss_reviewed_trash(permanent.operation);
    let source = row.row.observed_native_path().unwrap();
    assert_eq!(
        fs::read(source.join("payload")).unwrap(),
        b"reviewed payload"
    );
    assert!(provider.cleanup_targets.is_empty());
    close(&mut provider);
}

#[cfg(windows)]
#[test]
fn confirmed_permanent_review_executes_native_removal_and_reconciles_the_view() {
    let _gate = SESSION_FIXTURE_GATE.lock().unwrap();
    let (_owner, mut provider, row, _bin) = fixture();
    let source = row.row.observed_native_path().unwrap();
    provider.preview_reviewed_trash(&row.key).unwrap();
    let preview = provider
        .preview_removal(std::slice::from_ref(&row.key), JunkReviewMode::RemoveAll)
        .unwrap();
    provider.confirm_reviewed_trash(preview.operation).unwrap();
    wait_move(&mut provider).unwrap();
    assert!(!source.exists());
    assert!(!provider.rows.contains_key(&row.key));
    assert!(provider.confirm_reviewed_trash(preview.operation).is_err());
    close(&mut provider);
}

#[cfg(windows)]
fn ordinary_native_object_count(path: &std::path::Path) -> u64 {
    use std::os::windows::fs::MetadataExt;
    let metadata = fs::symlink_metadata(path).unwrap();
    if metadata.file_attributes() & 0x400 != 0 || !metadata.is_dir() {
        return 1;
    }
    1 + fs::read_dir(path)
        .unwrap()
        .map(|entry| ordinary_native_object_count(&entry.unwrap().path()))
        .sum::<u64>()
}

#[cfg(windows)]
#[test]
fn native_readonly_binding_agrees_with_streaming_and_refuses_replacement_without_removal() {
    let _gate = SESSION_FIXTURE_GATE.lock().unwrap();
    let (owner, mut provider, row, _bin) = fixture();
    let entry = row.row.candidate.source_entry.as_ref().unwrap();
    let cancel = CancellationToken::new();
    row.row
        .revalidate_native_binding(&cancel, sweepx_core::junk::scan_limits())
        .unwrap();
    sweepx_platform::windows::permanent::validate_selected_directory(entry, &cancel).unwrap();
    let source = row.row.observed_native_path().unwrap();
    assert_eq!(
        fs::read(source.join("payload")).unwrap(),
        b"reviewed payload"
    );
    let original = owner.path().join("original");
    fs::rename(&source, &original).unwrap();
    fs::create_dir(&source).unwrap();
    fs::write(source.join("replacement"), b"preserve").unwrap();
    assert!(crate::trash_command::revalidate_directory_binding(&row.row, &cancel).is_err());
    assert!(
        row.row
            .revalidate_native_binding(&cancel, sweepx_core::junk::scan_limits())
            .is_err()
    );
    assert_eq!(
        fs::read(original.join("payload")).unwrap(),
        b"reviewed payload"
    );
    assert_eq!(fs::read(source.join("replacement")).unwrap(), b"preserve");
    cancel.cancel();
    assert!(
        sweepx_platform::windows::permanent::validate_selected_directory(entry, &cancel).is_err()
    );
    close(&mut provider);
}

#[cfg(windows)]
#[test]
fn native_readonly_binding_refuses_a_linked_scan_root_and_preserves_its_target() {
    use std::os::windows::process::CommandExt;
    let _gate = SESSION_FIXTURE_GATE.lock().unwrap();
    let (owner, mut provider, row, bin) = fixture();
    let retained = bin.path().join("retained-scan-root");
    fs::rename(owner.path(), &retained).unwrap();
    let output = std::process::Command::new("cmd.exe")
        .args(["/c", "mklink", "/J"])
        .arg(owner.path())
        .arg(&retained)
        .creation_flags(0x08000000)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        crate::trash_command::revalidate_directory_binding(&row.row, &CancellationToken::new())
            .is_err()
    );
    assert!(
        row.row
            .revalidate_native_binding(&CancellationToken::new(), sweepx_core::junk::scan_limits())
            .is_err()
    );
    assert_eq!(
        fs::read(retained.join("target/payload")).unwrap(),
        b"reviewed payload"
    );
    // Remove only the controlled junction itself; the independently retained target survives.
    fs::remove_dir(owner.path()).unwrap();
    assert_eq!(
        fs::read(retained.join("target/payload")).unwrap(),
        b"reviewed payload"
    );
    close(&mut provider);
}

#[cfg(windows)]
#[test]
#[ignore = "isolated native preflight timing diagnostic; run in release with --nocapture"]
fn native_preflight_wide_parent_timing_diagnostic() {
    let _gate = SESSION_FIXTURE_GATE.lock().unwrap();
    let (owner, mut provider, row, _bin) = fixture();
    for index in 0..8000 {
        fs::write(owner.path().join(format!("sibling-{index:05}")), []).unwrap();
    }
    let entry = row.row.candidate.source_entry.as_ref().unwrap();
    let cancel = CancellationToken::new();
    let before = ordinary_native_object_count(owner.path());
    for repetition in 0..3 {
        let started = Instant::now();
        row.row
            .revalidate_native_binding(&cancel, sweepx_core::junk::scan_limits())
            .unwrap();
        let streaming = started.elapsed();
        let started = Instant::now();
        sweepx_platform::windows::permanent::validate_selected_directory(entry, &cancel).unwrap();
        let native = started.elapsed();
        assert_eq!(ordinary_native_object_count(owner.path()), before);
        assert_eq!(
            fs::read(row.row.observed_native_path().unwrap().join("payload")).unwrap(),
            b"reviewed payload"
        );
        eprintln!(
            "preflight repetition={repetition} siblings=8000 streaming_us={} native_us={}",
            streaming.as_micros(),
            native.as_micros()
        );
    }
    let source = row.row.observed_native_path().unwrap();
    for index in 0..3000 {
        fs::write(source.join(format!("small-file-{index:05}")), []).unwrap();
    }
    let expected = ordinary_native_object_count(&source);
    let started = Instant::now();
    let removed =
        sweepx_platform::windows::permanent::remove_selected_directory(entry, &cancel, |_| {})
            .unwrap();
    let elapsed = started.elapsed();
    assert_eq!(removed, expected);
    assert!(!source.exists());
    eprintln!(
        "direct_delete objects={removed} elapsed_us={} objects_per_second={:.0}",
        elapsed.as_micros(),
        removed as f64 / elapsed.as_secs_f64()
    );
    close(&mut provider);
}

#[cfg(windows)]
#[test]
fn native_direct_delete_preserves_external_junction_targets_and_readonly_hardlink_metadata() {
    use std::os::windows::process::CommandExt;
    let _gate = SESSION_FIXTURE_GATE.lock().unwrap();
    let (_owner, mut provider, row, bin) = fixture();
    let source = row.row.observed_native_path().unwrap();
    let outside = bin.path().join("external");
    fs::create_dir(&outside).unwrap();
    let shared = outside.join("shared");
    fs::write(&shared, b"keep external data").unwrap();
    fs::hard_link(&shared, source.join("hardlink")).unwrap();
    let original_permission = fs::metadata(&shared).unwrap().permissions();
    let mut permission = original_permission.clone();
    permission.set_readonly(true);
    fs::set_permissions(&shared, permission).unwrap();
    fs::create_dir_all(source.join("nested/empty")).unwrap();
    fs::write(source.join("nested/file"), b"remove only selected data").unwrap();
    let link = source.join("junction");
    // A directory junction needs no symlink privilege. Only controlled fixture paths are
    // passed as separate arguments; no deletion or moving is delegated to a shell.
    let output = std::process::Command::new("cmd.exe")
        .args(["/c", "mklink", "/J"])
        .arg(&link)
        .arg(&outside)
        .creation_flags(0x08000000)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "junction setup failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let expected = ordinary_native_object_count(&source);
    let count = std::cell::Cell::new(0);
    sweepx_platform::windows::permanent::remove_selected_directory(
        row.row.candidate.source_entry.as_ref().unwrap(),
        &CancellationToken::new(),
        |value| count.set(value),
    )
    .unwrap();
    assert_eq!(count.get(), expected);
    assert!(!source.exists());
    assert_eq!(fs::read(&shared).unwrap(), b"keep external data");
    assert!(
        fs::metadata(&shared).unwrap().permissions().readonly(),
        "unlinking the selected hardlink must not mutate external attributes"
    );
    fs::set_permissions(&shared, original_permission).unwrap();
    close(&mut provider);
}

#[cfg(windows)]
#[test]
fn native_direct_delete_rejects_same_path_replacement_and_cancellation_before_io() {
    let _gate = SESSION_FIXTURE_GATE.lock().unwrap();
    let (owner, mut provider, row, _bin) = fixture();
    let source = row.row.observed_native_path().unwrap();
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    assert!(
        crate::trash_command::reviewed::delete_reviewed_candidate(&row.row, &cancelled).is_err()
    );
    let original = owner.path().join("preserved-original");
    fs::rename(&source, &original).unwrap();
    fs::create_dir(&source).unwrap();
    fs::write(source.join("payload"), b"replacement must survive").unwrap();
    assert!(
        crate::trash_command::reviewed::delete_reviewed_candidate(
            &row.row,
            &CancellationToken::new()
        )
        .is_err()
    );
    assert_eq!(
        fs::read(source.join("payload")).unwrap(),
        b"replacement must survive"
    );
    assert!(
        sweepx_platform::windows::permanent::remove_selected_directory(
            row.row.candidate.source_entry.as_ref().unwrap(),
            &CancellationToken::new(),
            |_| panic!("replacement was removed")
        )
        .is_err()
    );
    assert_eq!(
        fs::read(original.join("payload")).unwrap(),
        b"reviewed payload"
    );
    close(&mut provider);
}

#[cfg(windows)]
#[test]
fn native_direct_delete_streams_multiple_batches_and_reports_exact_removed_objects() {
    let _gate = SESSION_FIXTURE_GATE.lock().unwrap();
    let (_owner, mut provider, row, _bin) = fixture();
    let source = row.row.observed_native_path().unwrap();
    for index in 0..3001 {
        fs::write(
            source.join(format!(
                "long-directory-entry-for-multiple-native-batches-{index:05}"
            )),
            b"x",
        )
        .unwrap();
    }
    let expected = ordinary_native_object_count(&source);
    let result = sweepx_platform::windows::permanent::remove_selected_directory(
        row.row.candidate.source_entry.as_ref().unwrap(),
        &CancellationToken::new(),
        |_| {},
    )
    .unwrap();
    assert_eq!(result, expected);
    assert!(!source.exists());
    close(&mut provider);
}

#[cfg(windows)]
#[test]
fn native_direct_delete_cancellation_reports_partial_changes_without_removing_the_rest() {
    let _gate = SESSION_FIXTURE_GATE.lock().unwrap();
    let (_owner, mut provider, row, _bin) = fixture();
    let source = row.row.observed_native_path().unwrap();
    for index in 0..20 {
        fs::write(source.join(format!("fixture-{index}")), b"x").unwrap();
    }
    let before = ordinary_native_object_count(&source);
    let cancel = CancellationToken::new();
    let renamed = source.with_file_name("source-rename-must-be-refused");
    assert!(!renamed.exists());
    let result = sweepx_platform::windows::permanent::remove_selected_directory(
        row.row.candidate.source_entry.as_ref().unwrap(),
        &cancel,
        |_| {
            assert!(
                fs::rename(&source, &renamed).is_err(),
                "held native source must deny rename/replacement during deletion"
            );
            cancel.cancel();
        },
    );
    assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::Interrupted);
    assert_eq!(ordinary_native_object_count(&source), before - 1);
    close(&mut provider);
}

#[test]
fn only_known_caches_rebuild_themselves() {
    use crate::trash_command::reviewed::rebuilds_itself;
    let _gate = SESSION_FIXTURE_GATE.lock().unwrap();
    let (_owner, mut provider, row, _bin) = fixture();
    let mut candidate = row.row.candidate.clone();
    candidate.project_context = None;
    let mut check = |rule: &str, path: &str, policy| {
        candidate.rule_id = rule.into();
        candidate.path = path.into();
        candidate.execution_policy = policy;
        rebuilds_itself(&candidate)
    };
    use JunkExecutionPolicy::{NativeRevalidationRequired as Checked, ReportOnly};
    assert!(check("tool.npm-cache", "/c/_cacache", Checked));
    assert!(!check("tool.npm-cache", "/c/_cacache", ReportOnly));
    assert!(check("linux.xdg-user-cache", "/h/.cache/mozilla", Checked));
    // Unknown contents, user data and project output.
    assert!(!check("linux.xdg-user-cache", "/h/.cache/torch", Checked));
    assert!(!check("macos.user-caches", "/h/Library/Caches/x", Checked));
    for rule in [
        "windows.user-temp",
        "windows.huggingface-cache",
        "windows.crash-diagnostics",
        "rust.target",
        "node.modules",
        "tool.pnpm-store",
        "tool.npm-npx",
    ] {
        assert!(!check(rule, "/x", Checked), "{rule}");
    }
    close(&mut provider);
}

#[test]
fn a_removed_cache_is_gone_at_once_and_other_directories_are_refused() {
    use crate::trash_command::{moved, reviewed::remove_cache};
    let _gate = SESSION_FIXTURE_GATE.lock().unwrap();
    let (owner, mut provider, row, _bin) = fixture();
    let source = row.row.observed_native_path().unwrap();
    let cancel = CancellationToken::new();
    assert!(remove_cache(&row.row, &cancel).is_err());
    assert!(source.join("payload").exists());

    let mut cache = (*row.row).clone();
    cache.candidate.rule_id = "tool.pip-cache".into();
    cache.candidate.execution_policy = JunkExecutionPolicy::NativeRevalidationRequired;
    cache.candidate.blockers.clear();
    cache.candidate.project_context = None;
    let trashed = moved::summary();
    let space = remove_cache(&cache, &cancel).unwrap();
    assert!(space.freed.is_some());
    assert!(!source.exists());
    assert!(owner.path().join("Cargo.toml").exists());
    // It never went through the Trash.
    assert_eq!(moved::summary(), trashed);
    close(&mut provider);
}
