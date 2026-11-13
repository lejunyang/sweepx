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

fn wait_move(provider: &mut Provider) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut result = None;
    while provider.trash.is_some() || !provider.pending.is_empty() {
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
    assert!(!row.complete());
    let preview = provider.preview_reviewed_trash(&key).unwrap();
    assert!(preview.incomplete);
    assert!(
        matches!(preview.bytes, sweepx_model::ByteValue::LowerBound { value, .. } if value.0 == 16)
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
