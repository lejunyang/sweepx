use super::*;
use std::fs;
use std::sync::Mutex;
use std::time::Instant;

// These tests intentionally exercise the process-wide worker cap; serialize their admission,
// and explicitly observe worker exit so a previous test cannot consume the next one's permit.
static SESSION_TESTS: Mutex<()> = Mutex::new(());

#[test]
fn native_closed_candidate_reaches_session_mailbox_before_unrelated_subtree() {
    struct Probe<'a> {
        inner: Observer<'a>,
        target: PathBuf,
        unrelated: PathBuf,
        unrelated_seen: bool,
        early: bool,
    }
    impl ClassifiedScanObserver for Probe<'_> {
        fn on_progress(&mut self, root: &Path, event: &ProgressEvent) {
            if let ProgressEvent::EntryObserved { path, .. } = event {
                self.unrelated_seen |= path.starts_with(&self.unrelated) && path != &self.unrelated;
            }
            self.inner.on_progress(root, event);
        }
        fn on_boundary(&mut self, boundary: &sweepx_platform::BoundaryRecord) {
            self.inner.on_boundary(boundary);
        }
        fn on_directory_progress(&mut self, path: &Path, aggregate: &DirectoryAggregate) {
            self.inner.on_directory_progress(path, aggregate);
        }
        fn preferred_directory(&self) -> Option<PathBuf> {
            Some(self.target.clone())
        }
        fn on_candidate(
            &mut self,
            entry: &ScannedEntry,
            rule: &str,
            aggregate: &DirectoryAggregate,
        ) {
            if native_path(entry).as_ref() == Some(&self.target) {
                assert!(
                    !self.unrelated_seen,
                    "candidate must precede unrelated payload traversal"
                );
                assert!(aggregate.coverage.complete);
                self.early = true;
            }
            self.inner.on_candidate(entry, rule, aggregate);
        }
    }
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture_root(&fixture);
    fs::write(root.join("Cargo.toml"), b"[workspace]\nmembers=[]\n").unwrap();
    let target = root.join("target");
    fs::create_dir(&target).unwrap();
    fs::write(target.join("payload"), b"completed subtree").unwrap();
    let unrelated = root.join("unrelated");
    fs::create_dir(&unrelated).unwrap();
    for index in 0..64 {
        fs::write(unrelated.join(format!("file-{index}")), b"later").unwrap();
    }
    // Ordinary native metadata is the independent oracle, including host-created files.
    let logical: u128 = fs::read_dir(&target)
        .unwrap()
        .map(|entry| u128::from(fs::symlink_metadata(entry.unwrap().path()).unwrap().len()))
        .sum();
    let limits = JunkSessionLimits::default();
    let shared = Arc::new(Shared::new(limits));
    let cancel = CancellationToken::new();
    let mut writer = Writer::new(Arc::clone(&shared), JunkSessionRevision(1), cancel.clone());
    let service = JunkService::built_in().unwrap();
    let platform = PlatformJunkSetup::default();
    let mut pending = Rows::new();
    let mut presentations = PresentationIndex::default();
    let mut probe = Probe {
        inner: Observer {
            #[cfg(windows)]
            temp: temp_inventory::Capture::new(Arc::new(PlatformJunkSetup::default()), None, None),
            service: &service,
            platform: &platform,
            writer: &mut writer,
            pending: &mut pending,
            presentations: &mut presentations,
            paths: None,
            limits,
            retained_bytes: 0,
            retained_rows: 0,
            continue_on_candidate_limit: false,
            candidate_limit_reached: false,
            rules_digest: [0; 32],
            observed: 0,
        },
        target: target.clone(),
        unrelated,
        unrelated_seen: false,
        early: false,
    };
    Scanner::new(
        HostPlatformScanner::new(),
        ScannerOptions {
            // Observe candidate ordering from the native traversal, not a volume preview.
            accelerated_preview: false,
            max_workers: 1,
            ..Default::default()
        },
    )
    .scan_classified_with_observer(
        &[ScanRoot::new(root).unwrap()],
        &cancel,
        &service.with_platform(&platform.rules, &platform.evidence),
        &mut probe,
    )
    .unwrap();
    assert!(probe.early && probe.unrelated_seen);
    drop(probe);
    assert!(writer.fault.is_none());
    assert_eq!(pending.len(), 1);
    let session = JunkSession { shared };
    let event = std::iter::from_fn(|| session.try_next_event())
        .find(|event| {
            matches!(
                event.kind,
                JunkSessionEventKind::Candidate {
                    state: JunkSessionCandidateState::Base,
                    ..
                }
            )
        })
        .unwrap();
    let JunkSessionEventKind::Candidate { row, key, .. } = event.kind else {
        unreachable!()
    };
    assert_eq!(row.observed_native_path(), Some(target));
    assert_eq!(row.logical_bytes(), &sweepx_platform::known_u128(logical));
    assert!(row.complete());
    assert!(pending.contains_key(&key));
    session.close();
}

#[cfg(windows)]
#[test]
fn ordinary_scan_captures_all_temp_items_and_reuses_native_facts_after_source_changes() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().to_path_buf();
    let temp = root.join("Temp");
    fs::create_dir(&temp).unwrap();
    for n in 0..17_021 {
        fs::create_dir(temp.join(format!("small-{n:05}"))).unwrap();
    }
    fs::write(temp.join("small-00000/payload"), b"small").unwrap();
    let expected = fs::read_dir(&temp)
        .unwrap()
        .map(|e| e.unwrap().path().display().to_string())
        .collect::<BTreeSet<_>>();
    let rules =
        super::super::platform::select_platform_rules(&["windows.user-temp".into()]).unwrap();
    let setup = PlatformJunkSetup {
        evidence: super::super::platform::PlatformJunkEvidence::precompute_with_layout(
            &rules,
            |_| None,
            Vec::new(),
            Default::default(),
            CancellationToken::new(),
            |_| Some(temp.clone()),
        ),
        rules,
    };
    let mut worker = controlled_worker(&root);
    worker.request.include_platform_rules = true;
    worker.request.limits.max_candidates = 16;
    let shared = Arc::new(Shared::new(worker.request.limits));
    let job = Job {
        revision: JunkSessionRevision(1),
        selected: None,
        paths: None,
        cancel: shared.cancel_token(),
    };
    let session = JunkSession {
        shared: shared.clone(),
    };
    let events = std::thread::scope(|scope| {
        let task = scope.spawn(|| {
            let mut writer = Writer::new(shared.clone(), job.revision, job.cancel.clone());
            worker
                .run_with_discovery(&job, &mut writer, |_| Ok((setup, Vec::new())))
                .unwrap();
        });
        let events = drain_with_timeout(&session, job.revision, Duration::from_secs(90));
        task.join().unwrap();
        events
    });
    assert!(
        matches!(
            events.last().unwrap().kind,
            JunkSessionEventKind::Completed {
                outcome: JunkSessionOutcome::Complete,
                ..
            }
        ),
        "{events:?}"
    );
    let snapshots = events
        .iter()
        .filter_map(|event| {
            if let JunkSessionEventKind::TempInventory(snapshot) = &event.kind {
                Some(snapshot.clone())
            } else {
                None
            }
        })
        .collect::<Vec<_>>();
    assert_eq!(snapshots.len(), 1);
    let snapshot = &snapshots[0];
    let index = snapshot.open().unwrap();
    let mut actual = BTreeSet::new();
    let mut offset = 0;
    loop {
        let page = index.page("", offset).unwrap();
        assert_eq!(page.total, 17_021);
        if page.rows.is_empty() {
            break;
        }
        offset += page.rows.len() as u64;
        actual.extend(page.rows.into_iter().map(|r| r.path));
    }
    assert_eq!(actual, expected);
    let id = index.page("small-00000", 0).unwrap().rows[0].id;
    let source = index.entry(id).unwrap();
    assert_eq!(source.scan_id, snapshot.root().scan_id);
    assert_ne!(
        source.identity.as_ref().unwrap().scan_root_id,
        snapshot.root().identity.as_ref().unwrap().entry_id,
        "Temp is nested under the ordinary scan root"
    );
    source.validated_native_locator().unwrap().unwrap();
    sweepx_platform::windows::permanent::validate_selected_directory(
        &source,
        &CancellationToken::new(),
    )
    .unwrap();
    let before = index.observations().unwrap().get(id).unwrap().bytes;
    assert_eq!(before, sweepx_platform::known_u128(5));
    fs::write(temp.join("small-00000/payload"), b"changed after the scan").unwrap();
    fs::create_dir(temp.join("later-directory")).unwrap();
    for _ in 0..3 {
        let reader = snapshot.open().unwrap();
        assert_eq!(reader.page("", 0).unwrap().total, 17_021);
        assert_eq!(
            reader.page("later-directory", 0).unwrap().total,
            0,
            "opening/searching must not rescan"
        );
        assert_eq!(
            reader.observations().unwrap().get(id).unwrap().bytes,
            before,
            "opening must not measure again"
        );
        assert_eq!(
            reader
                .selected(
                    "small-",
                    &super::super::temp_inventory::InventorySelection::all(),
                    &CancellationToken::new(),
                    |_| Ok(())
                )
                .unwrap(),
            17_021
        );
    }
    let (container_key, container) = snapshot.container().unwrap();
    assert_eq!(
        container_key,
        current(&events).keys().copied().next().unwrap()
    );
    assert!(
        matches!(
            container.logical_bytes(),
            sweepx_model::EvidenceValue::NotChecked { .. }
        ),
        "the early container must not invent recursive sizes"
    );
    snapshot.invalidate();
    assert!(snapshot.open().is_err());
    assert!(index.validate_temp_purpose(&snapshot.setup).is_err());
    assert!(
        index.candidate(id, &snapshot.setup).is_err(),
        "previous readers cannot mint fresh cleanup candidates after a refresh"
    );
    assert_eq!(
        fs::read(temp.join("small-00000/payload")).unwrap(),
        b"changed after the scan"
    );
    session.close();
}

#[cfg(windows)]
#[test]
fn selected_temp_child_does_not_publish_shallow_ancestor_as_a_complete_inventory() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().to_path_buf();
    let temp = root.join("Temp");
    let chosen = temp.join("chosen");
    fs::create_dir_all(&chosen).unwrap();
    fs::create_dir(temp.join("unselected")).unwrap();
    fs::write(chosen.join("file"), b"selected payload").unwrap();
    let rules =
        super::super::platform::select_platform_rules(&["windows.user-temp".into()]).unwrap();
    let setup = PlatformJunkSetup {
        evidence: super::super::platform::PlatformJunkEvidence::precompute_with_layout(
            &rules,
            |_| None,
            Vec::new(),
            Default::default(),
            CancellationToken::new(),
            |_| Some(temp.clone()),
        ),
        rules,
    };
    let mut worker = controlled_worker(&root);
    worker.request.include_platform_rules = true;
    // This is a selected refresh of an already established scope, not a first full revision.
    worker.scan_roots = vec![root.clone()];
    let observed = Arc::new(Mutex::new(BTreeSet::new()));
    let observed_in_worker = observed.clone();
    worker.presentations.observe_path = Some(Box::new(move |path| {
        observed_in_worker
            .lock()
            .unwrap()
            .insert(path.to_path_buf());
    }));
    let payload = chosen.join("file");
    let shared = Arc::new(Shared::new(worker.request.limits));
    let job = Job {
        revision: JunkSessionRevision(1),
        selected: None,
        paths: Some(vec![chosen]),
        cancel: shared.cancel_token(),
    };
    let session = JunkSession {
        shared: shared.clone(),
    };
    let events = std::thread::scope(|scope| {
        let task = scope.spawn(|| {
            let mut writer = Writer::new(shared.clone(), job.revision, job.cancel.clone());
            worker
                .run_with_discovery(&job, &mut writer, |_| Ok((setup, Vec::new())))
                .unwrap();
        });
        let events = drain(&session, job.revision);
        task.join().unwrap();
        events
    });
    assert!(
        matches!(
            events.last().unwrap().kind,
            JunkSessionEventKind::Completed {
                outcome: JunkSessionOutcome::Complete,
                ..
            }
        ),
        "{events:?}"
    );
    assert!(
        observed.lock().unwrap().contains(&payload),
        "the selected subtree must actually be observed"
    );
    assert!(
        !events
            .iter()
            .any(|event| matches!(event.kind, JunkSessionEventKind::TempInventory(_)))
    );
    assert_eq!(
        fs::read_dir(temp).unwrap().count(),
        2,
        "scope observation must not mutate siblings"
    );
    session.close();
}

fn controlled_worker(root: &Path) -> Worker {
    let mut request = JunkSessionRequest::new(vec![root.to_path_buf()]);
    request.include_platform_rules = false;
    Worker {
        request,
        session_id: "controlled-presentation-session".into(),
        current: Rows::new(),
        presentations: PresentationIndex::default(),
        scan_roots: Vec::new(),
    }
}

fn controlled_revision(
    worker: &mut Worker,
    revision: u64,
    selected: Option<Vec<JunkCandidateKey>>,
) -> Vec<JunkSessionEvent> {
    controlled_scope_revision(worker, revision, selected, None)
}

#[test]
fn regular_temp_workspaces_coalesce_before_retention_and_leave_native_caches_current() {
    for with_gap in [false, true] {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture_root(&fixture);
        let temp = root.join("Temp");
        let local = root.join("Local");
        fs::create_dir_all(&temp).unwrap();
        fs::create_dir_all(&local).unwrap();
        let workspace = temp.join("old-ci");
        fs::create_dir(&workspace).unwrap();
        let mut expected_bytes = 0u128;
        for index in 0..40 {
            let payload = vec![b'x'; 512 * 1024 + index];
            project(&workspace, &format!("project-{index}"), &payload);
            fs::create_dir(workspace.join(format!("project-{index}/.git"))).unwrap();
        }
        let gapped = workspace.join("gapped");
        if with_gap {
            fs::create_dir(&gapped).unwrap();
            for index in 0..65 {
                fs::write(gapped.join(format!("file-{index}")), b"gap payload").unwrap();
            }
        }
        // The ordinary recursive walk is independent of classifier counts and policy.
        fn bytes(path: &Path) -> u128 {
            fs::read_dir(path)
                .unwrap()
                .map(|entry| {
                    let entry = entry.unwrap();
                    let meta = fs::symlink_metadata(entry.path()).unwrap();
                    if meta.is_dir() {
                        bytes(&entry.path())
                    } else {
                        u128::from(meta.len())
                    }
                })
                .sum()
        }
        expected_bytes += bytes(&workspace);
        fs::create_dir(temp.join("empty")).unwrap();
        fs::create_dir(temp.join("zero-file")).unwrap();
        fs::write(temp.join("zero-file/zero"), b"").unwrap();
        fs::create_dir(temp.join("wsl-crashes")).unwrap();
        fs::write(temp.join("wsl-crashes/report.dmp"), b"diagnostic").unwrap();
        for name in ["NVIDIA/DXCache", "NVIDIA/GLCache", "D3DSCache"] {
            fs::create_dir_all(local.join(name)).unwrap();
            fs::write(local.join(name).join("payload"), b"cache").unwrap();
        }
        let outside = project(&root, "outside-temp", b"keep project evidence");
        let rules = super::super::platform::load_platform_junk_rules()
            .unwrap()
            .into_iter()
            .filter(|r| {
                matches!(
                    r.id.as_str(),
                    "windows.user-temp"
                        | "windows.crash-diagnostics"
                        | "windows.nvidia-shader-cache"
                        | "windows.directx-shader-cache"
                        | "windows.huggingface-cache"
                )
            })
            .map(|mut rule| {
                rule.platform = "any".into();
                rule
            })
            .collect::<Vec<_>>();
        let setup = PlatformJunkSetup {
            evidence: super::super::platform::PlatformJunkEvidence::precompute_with_layout(
                &rules,
                |_| None,
                Vec::new(),
                super::super::layout::LayoutDiscoveryLimits::default(),
                CancellationToken::new(),
                |anchor| match anchor {
                    "temp" => Some(temp.clone()),
                    "local_app_data" => Some(local.clone()),
                    _ => None,
                },
            ),
            rules,
        };
        assert!(
            setup.evidence.layout_failure().is_some(),
            "missing unrelated model anchor makes the scope partial"
        );
        // Active Temp contents can change after discovery. Stable scope identity still holds;
        // this does not validate contents or permit reuse of an old filesystem cache.
        fs::write(temp.join("late-root-file"), b"new").unwrap();
        let mut worker = controlled_worker(&root);
        worker.request.include_platform_rules = true;
        worker.request.limits.max_candidates = 16;
        worker.request.limits.scan.max_directory_batch_entries = 2;
        worker.request.limits.scan.max_frontier_entries = 16;
        worker.request.limits.scan.max_retained_aggregates = 32;
        worker.request.limits.scan.max_directory_entries = 64;
        worker.request.limits.scan.max_classified_metadata_bytes = 256 * 1024;
        worker
            .request
            .limits
            .scan
            .max_classified_root_metadata_bytes = 256 * 1024;
        let shared = Arc::new(Shared::new(worker.request.limits));
        let job = Job {
            revision: JunkSessionRevision(1),
            selected: None,
            paths: None,
            cancel: shared.cancel_token(),
        };
        let session = JunkSession {
            shared: Arc::clone(&shared),
        };
        let events = std::thread::scope(|scope| {
            let task = scope.spawn(|| {
                let mut writer = Writer::new(Arc::clone(&shared), job.revision, job.cancel.clone());
                worker
                    .run_with_discovery(&job, &mut writer, |_| Ok((setup, Vec::new())))
                    .unwrap();
            });
            let events = drain(&session, job.revision);
            task.join().unwrap();
            events
        });
        session.close();
        assert!(matches!(
            events.last().unwrap().kind,
            JunkSessionEventKind::Completed {
                outcome: JunkSessionOutcome::Partial,
                replaced: false,
                ..
            }
        ));
        assert!(!events.iter().any(
            |e| matches!(&e.kind, JunkSessionEventKind::Error(f) if f.code == "resource_limit")
        ));
        let rows = current(&events);
        assert!(!events.iter().any(|e| matches!(&e.kind, JunkSessionEventKind::Boundary(b) if b.kind == sweepx_platform::BoundaryKind::ResourceLimit && (!with_gap || b.path != gapped))));
        let at = |path: &Path| {
            rows.values()
                .find(|row| row.observed_native_path().as_deref() == Some(path))
                .unwrap()
        };
        let ci = at(&workspace);
        assert_eq!(ci.candidate.rule_id, "windows.user-temp");
        assert_eq!(
            ci.candidate.execution_policy,
            super::super::candidate::JunkExecutionPolicy::RequireUserDataSelection
        );
        if with_gap {
            assert!(
                matches!(ci.logical_bytes(), sweepx_model::EvidenceValue::LowerBound {value, ..} if value.0 > 1024 * 1024 && value.0 <= expected_bytes)
            );
        } else {
            assert_eq!(
                ci.logical_bytes(),
                &sweepx_platform::known_u128(expected_bytes)
            );
        }
        assert_eq!(ci.complete(), !with_gap);
        assert!(rows.values().all(|row| {
            row.observed_native_path()
                .is_none_or(|path| path == workspace || !path.starts_with(&workspace))
        }));
        assert!(
            rows.values()
                .all(|row| row.observed_native_path().as_deref()
                    != Some(temp.join("empty").as_path()))
        );
        assert!(
            rows.values()
                .all(|row| row.observed_native_path().as_deref()
                    != Some(temp.join("zero-file").as_path()))
        );
        if with_gap {
            assert!(
                matches!(at(&temp).logical_bytes(), sweepx_model::EvidenceValue::LowerBound {value, ..} if value.0 > 1024 * 1024 && value.0 <= bytes(&temp))
            );
        } else {
            assert_eq!(
                at(&temp).logical_bytes(),
                &sweepx_platform::known_u128(bytes(&temp))
            );
        }
        assert_eq!(
            at(&temp.join("wsl-crashes")).candidate.rule_id,
            "windows.crash-diagnostics"
        );
        assert_eq!(at(&outside).candidate.rule_id, "rust.target");
        for name in ["NVIDIA/DXCache", "NVIDIA/GLCache", "D3DSCache"] {
            assert!(at(&local.join(name)).complete());
            assert!(
                at(&local.join(name))
                    .candidate
                    .project_execution_blocker()
                    .is_none()
            );
        }
        let mut discovery = super::super::layout::LayoutDiscovery::new(
            super::super::layout::LayoutDiscoveryLimits::default(),
            CancellationToken::new(),
        );
        let bound_temp = discovery.directory(&temp).unwrap();
        let mut presentation_only = ci.candidate.source_entry.as_ref().unwrap().clone();
        presentation_only.display_path = "/forged/display/path".into();
        assert_eq!(bound_temp.scope_depth(&presentation_only), Some(1));
        fs::rename(&temp, root.join("retained-old-temp")).unwrap();
        fs::create_dir_all(temp.join("old-ci")).unwrap();
        let fresh = Scanner::new(
            HostPlatformScanner::new(),
            ScannerOptions {
                accelerated_preview: false,
                ..Default::default()
            },
        )
        .scan(
            &[ScanRoot::new(temp.clone()).unwrap()],
            &CancellationToken::new(),
        )
        .unwrap();
        let replacement = fresh
            .entries
            .iter()
            .find(|entry| entry.object_type == sweepx_model::ObjectType::Directory)
            .unwrap();
        assert_eq!(
            bound_temp.scope_depth(replacement),
            None,
            "a replacement at the same Temp path cannot inherit the old scope identity"
        );
    }
}

fn controlled_scope_revision(
    worker: &mut Worker,
    revision: u64,
    selected: Option<Vec<JunkCandidateKey>>,
    paths: Option<Vec<PathBuf>>,
) -> Vec<JunkSessionEvent> {
    let shared = Arc::new(Shared::new(worker.request.limits));
    let job = Job {
        revision: JunkSessionRevision(revision),
        selected,
        paths,
        cancel: shared.cancel_token(),
    };
    let session = JunkSession {
        shared: Arc::clone(&shared),
    };
    let events = std::thread::scope(|scope| {
        let task = scope.spawn(|| {
            let mut writer = Writer::new(Arc::clone(&shared), job.revision, job.cancel.clone());
            if let Err(failure) = worker.run_with_discovery(&job, &mut writer, |_| {
                unreachable!("platform rules disabled")
            }) {
                writer.failure(failure);
                writer.finish(JunkSessionOutcome::Failed, false, 0);
            }
        });
        let events = drain(&session, job.revision);
        task.join().unwrap();
        events
    });
    session.close();
    events
}

#[test]
fn a_full_refresh_updates_the_row_in_place() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture_root(&fixture);
    let target = project(&root, "logical-project", b"old payload");
    let mut worker = controlled_worker(&root);
    let first = current(&controlled_revision(&mut worker, 1, None));
    assert_eq!(first.len(), 1);
    let key = *first.keys().next().unwrap();
    assert_eq!(first[&key].observed_native_path(), Some(target.clone()));
    fs::write(
        target.join("payload"),
        b"fresh changed payload after the first scan",
    )
    .unwrap();

    let events = controlled_scope_revision(&mut worker, 2, None, None);
    assert!(matches!(
        events.first().unwrap().kind,
        JunkSessionEventKind::Started {
            scope: JunkSessionScope::All
        }
    ));
    assert!(matches!(
        events.last().unwrap().kind,
        JunkSessionEventKind::Completed {
            outcome: JunkSessionOutcome::Complete,
            replaced: true,
            ..
        }
    ));
    let fresh = current(&events);
    assert_eq!(fresh.keys().copied().collect::<Vec<_>>(), vec![key]);
    assert_eq!(
        worker.current.keys().copied().collect::<Vec<_>>(),
        vec![key]
    );
    assert_eq!(fresh[&key].observed_native_path(), Some(target.clone()));
    let expected = fs::read_dir(&target)
        .unwrap()
        .map(|entry| u128::from(fs::symlink_metadata(entry.unwrap().path()).unwrap().len()))
        .sum::<u128>();
    assert_eq!(
        fresh[&key].logical_bytes(),
        &sweepx_platform::known_u128(expected)
    );
    assert!(fresh[&key].complete());
}

#[test]
fn cancelled_published_base_is_removed_by_a_complete_native_refresh() {
    use std::sync::mpsc::sync_channel;
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture_root(&fixture);
    let target = project(&root, "project", b"retained personal bytes");
    let mut worker = controlled_worker(&root);
    worker.request.limits.max_events = 1;
    let (sent, received) = sync_channel(1);
    let (resume, resumed) = sync_channel(1);
    worker.presentations.after_base_sent = Some(Box::new(move |key| {
        sent.send(key).unwrap();
        resumed.recv_timeout(Duration::from_secs(10)).unwrap();
    }));
    let shared = Arc::new(Shared::new(worker.request.limits));
    let job = Job {
        revision: JunkSessionRevision(1),
        selected: None,
        paths: None,
        cancel: shared.cancel_token(),
    };
    let session = JunkSession {
        shared: Arc::clone(&shared),
    };
    let (mut worker, key) = std::thread::scope(|scope| {
        let task = scope.spawn(move || {
            let mut writer = Writer::new(shared, job.revision, job.cancel.clone());
            worker
                .run_with_discovery(&job, &mut writer, |_| {
                    unreachable!("platform rules disabled")
                })
                .unwrap();
            worker
        });
        // A single reliable slot plus the publisher hook ensures that this real native Base
        // reaches the consumer while the worker cannot enter Formats/Current or Replacement.
        let deadline = Instant::now() + Duration::from_secs(10);
        let key = loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(!remaining.is_zero(), "native Base was not published");
            let Some(event) = session.next_event_timeout(remaining).unwrap() else {
                continue;
            };
            match event.kind {
                JunkSessionEventKind::Candidate {
                    key,
                    state: JunkSessionCandidateState::Base,
                    row,
                    ..
                } => {
                    assert_eq!(row.observed_native_path(), Some(target.clone()));
                    assert!(row.candidate.project_execution_blocker().is_some());
                    break key;
                }
                JunkSessionEventKind::Candidate { .. } | JunkSessionEventKind::Completed { .. } => {
                    panic!("Base boundary was bypassed")
                }
                _ => {}
            }
        };
        assert_eq!(received.recv_timeout(Duration::from_secs(10)).unwrap(), key);
        session.cancel();
        resume.send(()).unwrap();
        let cancelled = drain(&session, JunkSessionRevision(1));
        assert!(cancelled.iter().all(|event| !matches!(
            event.kind,
            JunkSessionEventKind::Removed { .. } | JunkSessionEventKind::Candidate { .. }
        )));
        assert!(matches!(
            cancelled.last().unwrap().kind,
            JunkSessionEventKind::Completed {
                outcome: JunkSessionOutcome::Cancelled,
                replaced: false,
                ..
            }
        ));
        (task.join().unwrap(), key)
    });
    session.close();
    worker.presentations.after_base_sent = None;
    assert!(worker.presentations.contains(&key));
    assert!(
        worker.current.contains_key(&key),
        "closed Base retains only a binding for a future fresh recheck"
    );
    assert!(
        worker.current[&key]
            .candidate
            .project_execution_blocker()
            .is_some()
    );

    // Losing the marker changes classification, while the native directory and user payload
    // stay present. Ordinary reads independently prove that a removed row is presentation only.
    fs::remove_file(target.parent().unwrap().join("Cargo.toml")).unwrap();
    let refreshed = controlled_revision(&mut worker, 2, None);
    assert_eq!(
        refreshed
            .iter()
            .filter(|event| matches!(event.kind, JunkSessionEventKind::Removed { key: old } if old == key))
            .count(),
        1
    );
    assert!(matches!(
        refreshed.last().unwrap().kind,
        JunkSessionEventKind::Completed {
            outcome: JunkSessionOutcome::Complete,
            replaced: true,
            candidate_count: 0,
            ..
        }
    ));
    assert!(current(&refreshed).is_empty());
    assert!(!worker.presentations.contains(&key));
    assert!(worker.current.is_empty());
    assert_eq!(
        fs::read(target.join("payload")).unwrap(),
        b"retained personal bytes"
    );
}

#[test]
fn selected_native_replacement_removes_unbound_rows_without_erasing_siblings() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture_root(&fixture);
    fs::write(root.join("Cargo.toml"), b"[workspace]\nmembers=[]\n").unwrap();
    let selected = root.join("target");
    fs::create_dir(&selected).unwrap();
    let base_target = project(&selected, "base", b"base personal");
    let history_target = project(&selected, "history", b"history personal");
    let sibling = project(&root, "sibling", b"sibling personal");
    // Obtain every row through the actual native scanner. A second worker retains only the
    // selected parent's current binding and publishes the others strictly as presentation.
    let mut source = controlled_worker(&root);
    let rows = current(&controlled_revision(&mut source, 1, None));
    let row_for = |path: &Path| {
        rows.iter()
            .find(|(_, row)| row.observed_native_path().as_deref() == Some(path))
            .map(|(key, row)| (*key, Arc::clone(row)))
            .unwrap()
    };
    let (selected_key, selected_row) = row_for(&selected);
    let (base_key, base_row) = row_for(&base_target);
    let (history_key, history_row) = row_for(&history_target);
    let (sibling_key, sibling_row) = row_for(&sibling);
    let mut worker = controlled_worker(&root);
    worker.scan_roots = vec![root.clone()];
    let shared = Arc::new(Shared::new(worker.request.limits));
    let mut writer = Writer::new(
        Arc::clone(&shared),
        JunkSessionRevision(1),
        shared.cancel_token(),
    );
    for (key, row, state) in [
        (
            selected_key,
            selected_row.clone(),
            JunkSessionCandidateState::Current,
        ),
        (base_key, base_row, JunkSessionCandidateState::Base),
        (history_key, history_row, JunkSessionCandidateState::Base),
        (sibling_key, sibling_row, JunkSessionCandidateState::Base),
    ] {
        worker
            .presentations
            .send_candidate(&mut writer, worker.request.limits, key, state, [0; 32], row)
            .unwrap();
    }
    worker.current.insert(selected_key, selected_row);
    assert!(!worker.current.contains_key(&base_key));
    assert!(!worker.current.contains_key(&history_key));
    let preview = JunkSession { shared };
    assert_eq!(std::iter::from_fn(|| preview.try_next_event()).count(), 4);
    preview.close();

    for path in [&base_target, &history_target] {
        fs::remove_file(path.parent().unwrap().join("Cargo.toml")).unwrap();
    }
    let refreshed = controlled_revision(&mut worker, 2, Some(vec![selected_key]));
    let removed: BTreeSet<_> = refreshed
        .iter()
        .filter_map(|event| match event.kind {
            JunkSessionEventKind::Removed { key } => Some(key),
            _ => None,
        })
        .collect();
    assert_eq!(removed, BTreeSet::from([base_key, history_key]));
    assert!(matches!(
        refreshed.last().unwrap().kind,
        JunkSessionEventKind::Completed {
            outcome: JunkSessionOutcome::Complete,
            replaced: true,
            ..
        }
    ));
    assert!(worker.presentations.contains(&selected_key));
    assert!(worker.presentations.contains(&sibling_key));
    assert!(!worker.presentations.contains(&base_key));
    assert!(!worker.presentations.contains(&history_key));
    assert_eq!(
        worker.current.keys().copied().collect::<Vec<_>>(),
        vec![selected_key]
    );
    for (path, payload) in [
        (&base_target, b"base personal".as_slice()),
        (&history_target, b"history personal".as_slice()),
        (&sibling, b"sibling personal".as_slice()),
    ] {
        assert_eq!(fs::read(path.join("payload")).unwrap(), payload);
    }
}

#[test]
fn cumulative_presentation_admission_rejects_untracked_native_rows_before_enqueue() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture_root(&fixture);
    let a = project(&root, "a", b"first personal");
    let b = project(&root, "b", b"second personal");
    let mut source = controlled_worker(&root);
    let rows = current(&controlled_revision(&mut source, 1, None));
    let row_for = |path: &Path| {
        rows.iter()
            .find(|(_, row)| row.observed_native_path().as_deref() == Some(path))
            .map(|(key, row)| (*key, Arc::clone(row)))
            .unwrap()
    };
    let (a_key, a_row) = row_for(&a);
    let (b_key, b_row) = row_for(&b);
    let mut limits = JunkSessionLimits {
        max_candidates: 1,
        ..Default::default()
    };
    let mut index = PresentationIndex::default();
    for (revision, state) in [
        (1, JunkSessionCandidateState::Base),
        (2, JunkSessionCandidateState::Current),
    ] {
        let shared = Arc::new(Shared::new(limits));
        let mut writer = Writer::new(
            Arc::clone(&shared),
            JunkSessionRevision(revision),
            shared.cancel_token(),
        );
        index
            .send_candidate(
                &mut writer,
                limits,
                a_key,
                state,
                [0; 32],
                Arc::clone(&a_row),
            )
            .unwrap();
        assert!(
            matches!(index.send_candidate(&mut writer, limits, b_key, JunkSessionCandidateState::Base, [0; 32], Arc::clone(&b_row)), Err(failure) if failure.code == "resource_limit")
        );
        let session = JunkSession { shared };
        let events: Vec<_> = std::iter::from_fn(|| session.try_next_event()).collect();
        assert_eq!(events.len(), 1);
        assert!(
            matches!(events[0].kind, JunkSessionEventKind::Candidate { key, .. } if key == a_key)
        );
        assert!(index.contains(&a_key));
        assert!(!index.contains(&b_key));
        session.close();
    }
    // The path's own bytes independently exceed this limit, regardless of node accounting.
    let path_bytes = a_row.observed_native_path().unwrap().as_os_str().len();
    limits.max_candidate_bytes = path_bytes - 1;
    let shared = Arc::new(Shared::new(limits));
    let mut writer = Writer::new(
        Arc::clone(&shared),
        JunkSessionRevision(3),
        shared.cancel_token(),
    );
    let mut tiny = PresentationIndex::default();
    assert!(
        matches!(tiny.send_candidate(&mut writer, limits, a_key, JunkSessionCandidateState::Base, [0; 32], a_row), Err(failure) if failure.code == "resource_limit")
    );
    assert!(!tiny.contains(&a_key));
    let session = JunkSession { shared };
    assert!(session.try_next_event().is_none());
    session.close();
    assert_eq!(fs::read(a.join("payload")).unwrap(), b"first personal");
    assert_eq!(fs::read(b.join("payload")).unwrap(), b"second personal");
}

#[test]
fn presentation_send_failures_preserve_old_scope_and_release_only_unsent_reservations() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture_root(&fixture);
    let a = project(&root, "a", b"first personal");
    let b = project(&root, "b", b"second personal");
    let mut source = controlled_worker(&root);
    let rows = current(&controlled_revision(&mut source, 1, None));
    let row_for = |path: &Path| {
        rows.iter()
            .find(|(_, row)| row.observed_native_path().as_deref() == Some(path))
            .map(|(key, row)| (*key, Arc::clone(row)))
            .unwrap()
    };
    let (a_key, a_row) = row_for(&a);
    let (b_key, b_row) = row_for(&b);
    let limits = JunkSessionLimits::default();
    let shared = Arc::new(Shared::new(limits));
    let mut writer = Writer::new(
        Arc::clone(&shared),
        JunkSessionRevision(1),
        shared.cancel_token(),
    );
    let mut index = PresentationIndex::default();
    index
        .send_candidate(
            &mut writer,
            limits,
            a_key,
            JunkSessionCandidateState::Base,
            [0; 32],
            Arc::clone(&a_row),
        )
        .unwrap();
    assert!(matches!(shared.pop().unwrap().kind,
        JunkSessionEventKind::Candidate { key, .. } if key == a_key));
    shared.close();
    // A closed reliable mailbox rejects both updates and new keys. A failed new reservation
    // must be rolled back, while an already published key remains available for replacement.
    for (key, row) in [(b_key, b_row.clone()), (a_key, a_row.clone())] {
        assert!(
            index
                .send_candidate(
                    &mut writer,
                    limits,
                    key,
                    JunkSessionCandidateState::Current,
                    [0; 32],
                    row,
                )
                .is_err()
        );
    }
    assert!(index.contains(&a_key));
    assert!(!index.contains(&b_key));
    assert!(matches!(index.send_candidate(
        &mut writer, limits, a_key, JunkSessionCandidateState::Base, [0; 32], b_row.clone(),
    ), Err(failure) if failure.code == "presentation_scope_changed"));
    let mut current = Rows::from([(a_key, a_row.clone())]);
    assert!(
        index
            .replace_complete(&mut writer, None, &Rows::new(), &mut current)
            .is_err()
    );
    assert!(index.contains(&a_key));
    assert!(Arc::ptr_eq(current.get(&a_key).unwrap(), &a_row));

    let shared = Arc::new(Shared::new(limits));
    let mut writer = Writer::new(
        Arc::clone(&shared),
        JunkSessionRevision(2),
        shared.cancel_token(),
    );
    index
        .replace_complete(&mut writer, None, &Rows::new(), &mut current)
        .unwrap();
    assert!(matches!(shared.pop().unwrap().kind,
        JunkSessionEventKind::Removed { key } if key == a_key));
    assert!(!index.contains(&a_key));
    assert!(current.is_empty());
    // The old failed reservation cannot consume the only slot after reliable removal.
    let one_slot = JunkSessionLimits {
        max_candidates: 1,
        ..limits
    };
    index
        .send_candidate(
            &mut writer,
            one_slot,
            b_key,
            JunkSessionCandidateState::Base,
            [0; 32],
            b_row,
        )
        .unwrap();
    assert!(matches!(shared.pop().unwrap().kind,
        JunkSessionEventKind::Candidate { key, .. } if key == b_key));
    assert!(shared.pop().is_none());
    shared.close();
    assert_eq!(fs::read(a.join("payload")).unwrap(), b"first personal");
    assert_eq!(fs::read(b.join("payload")).unwrap(), b"second personal");
}

#[test]
fn system_admission_rejects_explicit_roots_and_disabled_platform_rules() {
    let fixture = tempfile::tempdir().unwrap();
    let mut request = JunkSessionRequest::system();
    request.roots.push(fixture_root(&fixture));
    assert!(matches!(
        JunkSession::start(request),
        Err(JunkSessionControlError::InvalidRequest)
    ));
    let mut request = JunkSessionRequest::system();
    request.include_platform_rules = false;
    assert!(matches!(
        JunkSession::start(request),
        Err(JunkSessionControlError::InvalidRequest)
    ));
}

#[test]
fn discovered_root_admission_is_bounded_and_preserves_link_sensitive_spelling() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture_root(&fixture);
    assert_eq!(
        normalize_discovered_roots(Vec::new()).unwrap(),
        Vec::<PathBuf>::new()
    );
    assert!(normalize_discovered_roots(vec![root.clone(); 257]).is_err());
    assert!(normalize_discovered_roots(vec![PathBuf::from("relative")]).is_err());
    assert_eq!(
        normalize_discovered_roots(vec![root.clone(), root.join("nested")]).unwrap(),
        vec![root.clone()]
    );
    let sensitive = root.join("linked/../candidate");
    assert_eq!(
        normalize_discovered_roots(vec![sensitive.clone()]).unwrap(),
        vec![sensitive]
    );
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
#[test]
fn a_full_system_refresh_rediscovers_its_scope() {
    let _serial = SESSION_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let fixture = tempfile::tempdir().unwrap();
    let base = fixture_root(&fixture);
    let a = project(&base, "a", b"a-payload");
    let b = project(&base, "b", b"b-larger-payload");
    let mut worker = Worker {
        request: JunkSessionRequest::system(),
        session_id: "controlled-system-session".into(),
        current: Rows::new(),
        presentations: PresentationIndex::default(),
        scan_roots: Vec::new(),
    };
    let run = |worker: &mut Worker, revision, root: PathBuf| {
        // Inject only discovery inventory; native traversal, interpretation
        // and replacement are real. No process-global HOME or tool configuration is mutated.
        let shared = Arc::new(Shared::new(worker.request.limits));
        let job = Job {
            revision: JunkSessionRevision(revision),
            selected: None,
            paths: None,
            cancel: CancellationToken::new(),
        };
        let mut writer = Writer::new(Arc::clone(&shared), job.revision, job.cancel.clone());
        worker
            .run_with_discovery(&job, &mut writer, |_| {
                Ok((PlatformJunkSetup::default(), vec![root]))
            })
            .unwrap();
        let session = JunkSession { shared };
        let events = drain(&session, job.revision);
        session.close();
        events
    };
    let first = run(&mut worker, 1, a.parent().unwrap().to_path_buf());
    let rows = current(&first);
    let (&a_key, a_row) = rows.first_key_value().unwrap();
    assert_eq!(a_row.observed_native_path().as_ref(), Some(&a));
    assert_eq!(
        a_row.logical_bytes(),
        &sweepx_platform::known_u128(u128::from(fs::metadata(a.join("payload")).unwrap().len()))
    );
    let second = run(&mut worker, 2, b.parent().unwrap().to_path_buf());
    assert!(
        second.iter().any(
            |event| matches!(event.kind, JunkSessionEventKind::Removed { key } if key == a_key)
        )
    );
    let b_rows = current(&second);
    assert_eq!(
        b_rows
            .values()
            .next()
            .unwrap()
            .observed_native_path()
            .as_ref(),
        Some(&b)
    );
    assert_eq!(worker.scan_roots, vec![b.parent().unwrap().to_path_buf()]);
    assert!(!worker.current.contains_key(&a_key));
}

#[cfg(target_os = "macos")]
#[test]
fn the_progress_log_cap_does_not_make_a_large_directory_partial() {
    // Exceeds the production progress cap without changing production resource limits.
    let file_count = 32768;
    let _serial = SESSION_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let fixture = tempfile::tempdir().unwrap();
    let base = fixture_root(&fixture);
    let root = base.join("projects");
    fs::create_dir(&root).unwrap();
    let target = project(&root, "a", b"payload");
    for index in 0..file_count {
        fs::write(target.join(format!("file-{index:05}")), b"01234567").unwrap();
    }
    let lengths: Vec<_> = fs::read_dir(&target)
        .unwrap()
        .map(|entry| u128::from(fs::symlink_metadata(entry.unwrap().path()).unwrap().len()))
        .collect();
    let expected: u128 = lengths.iter().sum();
    let cold = JunkSession::start(JunkSessionRequest::new(vec![root.clone()])).unwrap();
    let cold_events = drain(&cold, JunkSessionRevision(1));
    assert!(matches!(
        cold_events.last().unwrap().kind,
        JunkSessionEventKind::Completed {
            outcome: JunkSessionOutcome::Complete,
            replaced: true,
            error_count: 0,
            ..
        }
    ));
    let initial = current(&cold_events);
    assert_eq!(initial.len(), 1);
    let aggregate = &initial
        .first_key_value()
        .unwrap()
        .1
        .directory_aggregate()
        .unwrap();
    assert_eq!(
        aggregate.apparent_logical_bytes,
        sweepx_model::ByteValue::Known {
            value: sweepx_model::DecimalU128::new(expected)
        }
    );
    assert_eq!(
        aggregate.direct_child_count,
        sweepx_model::CountValue::Known {
            value: sweepx_model::DecimalU128::new(lengths.len() as u128)
        }
    );
    shutdown(&cold);
}

fn fixture_root(fixture: &tempfile::TempDir) -> PathBuf {
    #[cfg(unix)]
    {
        fs::canonicalize(fixture.path()).unwrap()
    }
    #[cfg(not(unix))]
    {
        fixture.path().to_path_buf()
    }
}

fn project(root: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let project = root.join(name);
    fs::create_dir(&project).unwrap();
    fs::write(project.join("Cargo.toml"), b"[workspace]\nmembers=[]\n").unwrap();
    let target = project.join("target");
    fs::create_dir(&target).unwrap();
    fs::write(target.join("payload"), bytes).unwrap();
    target
}

#[test]
fn own_layout_markers_are_reobserved_on_selected_and_full_refresh() {
    let _serial = SESSION_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let fixture = tempfile::tempdir().unwrap();
    let base = fixture_root(&fixture);
    let root = base.join("project");
    let target = root.join(".dart_tool");
    fs::create_dir_all(&target).unwrap();
    fs::write(root.join("pubspec.yaml"), b"name: example\n").unwrap();
    fs::write(
        target.join("package_config.json"),
        b"{\"configVersion\":2,\"packages\":[]}",
    )
    .unwrap();
    fs::write(target.join("payload"), b"retained-user-payload").unwrap();
    let request = JunkSessionRequest::new(vec![root.clone()]);
    let session = JunkSession::start(request).unwrap();
    let rows = current(&drain(&session, JunkSessionRevision(1)));
    assert_eq!(rows.len(), 1);
    let key = *rows.keys().next().unwrap();
    assert_eq!(rows[&key].candidate.rule_id, "dart.tool-state");
    // A directory called package_config.json cannot replace the ordinary-file marker.
    fs::remove_file(target.join("package_config.json")).unwrap();
    fs::create_dir(target.join("package_config.json")).unwrap();
    let revision = session.refresh_selected(&[key]).unwrap();
    let events = drain(&session, revision);
    assert!(matches!(
        events.last().unwrap().kind,
        JunkSessionEventKind::Completed {
            outcome: JunkSessionOutcome::Complete,
            replaced: true,
            ..
        }
    ));
    assert!(current(&events).is_empty());
    assert!(events.iter().any(|event| matches!(event.kind, JunkSessionEventKind::Removed { key: removed } if removed == key)));
    // A subsequent full scan must not replay the old row.
    let revision = session.refresh_all().unwrap();
    let events = drain(&session, revision);
    assert!(matches!(
        events.last().unwrap().kind,
        JunkSessionEventKind::Completed {
            outcome: JunkSessionOutcome::Complete,
            ..
        }
    ));
    assert!(current(&events).is_empty());
    fs::remove_dir(target.join("package_config.json")).unwrap();
    fs::write(
        target.join("package_config.json"),
        b"{\"configVersion\":2,\"packages\":[]}",
    )
    .unwrap();
    let revision = session.refresh_all().unwrap();
    let rows = current(&drain(&session, revision));
    assert_eq!(rows.len(), 1);
    assert_eq!(*rows.keys().next().unwrap(), key);
    #[cfg(unix)]
    {
        fs::remove_file(target.join("package_config.json")).unwrap();
        fs::write(base.join("external-config.json"), b"{}").unwrap();
        std::os::unix::fs::symlink(
            base.join("external-config.json"),
            target.join("package_config.json"),
        )
        .unwrap();
        let revision = session.refresh_selected(&[key]).unwrap();
        let events = drain(&session, revision);
        assert!(current(&events).is_empty());
        assert!(events.iter().any(|event| matches!(event.kind, JunkSessionEventKind::Removed { key: removed } if removed == key)));
    }
    assert_eq!(
        fs::read(target.join("payload")).unwrap(),
        b"retained-user-payload"
    );
    shutdown(&session);
}
fn drain(session: &JunkSession, revision: JunkSessionRevision) -> Vec<JunkSessionEvent> {
    drain_with_timeout(session, revision, Duration::from_secs(10))
}
fn drain_with_timeout(
    session: &JunkSession,
    revision: JunkSessionRevision,
    timeout: Duration,
) -> Vec<JunkSessionEvent> {
    let deadline = Instant::now() + timeout;
    let mut events = Vec::new();
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "session did not produce a terminal event"
        );
        let event = session
            .next_event_timeout(remaining.min(Duration::from_secs(1)))
            .unwrap();
        if let Some(event) = event {
            assert_eq!(event.revision, revision);
            let finished = matches!(event.kind, JunkSessionEventKind::Completed { .. });
            events.push(event);
            if finished {
                return events;
            }
        }
    }
}
fn current(events: &[JunkSessionEvent]) -> BTreeMap<JunkCandidateKey, Arc<JunkSessionCandidate>> {
    events
        .iter()
        .filter_map(|event| match &event.kind {
            JunkSessionEventKind::Candidate {
                key,
                state: JunkSessionCandidateState::Current,
                row,
                ..
            } => Some((*key, Arc::clone(row))),
            _ => None,
        })
        .collect()
}
fn shutdown(session: &JunkSession) {
    session.close();
    assert!(
        session
            .wait_for_worker_exit(Duration::from_secs(3))
            .unwrap()
    );
}
fn git(root: &Path, args: &[&str]) -> std::process::Output {
    let mut command = std::process::Command::new("git");
    command.arg("-C").arg(root).args(args);
    for key in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_COMMON_DIR",
    ] {
        command.env_remove(key);
    }
    command.output().unwrap()
}

#[test]
fn fresh_sessions_and_selected_refresh_keep_stable_keys_current_git_and_native_accounting() {
    let _serial = SESSION_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture_root(&fixture);
    assert!(git(&root, &["init", "--quiet"]).status.success());
    fs::write(root.join(".gitignore"), b"target/\n").unwrap();
    let a = project(&root, "a", b"observed");
    let b = project(&root, "b", b"other-data");
    let mut request = JunkSessionRequest::new(vec![root.clone()]);
    request.limits.max_events = 1; // Exercise backpressure throughout the real native pipeline.
    let session = JunkSession::start(request).unwrap();
    session.set_visible_directory(Some(a.clone())).unwrap();
    let events = drain(&session, JunkSessionRevision(1));
    assert!(matches!(
        events.last().unwrap().kind,
        JunkSessionEventKind::Completed {
            outcome: JunkSessionOutcome::Complete,
            replaced: true,
            candidate_count: 2,
            ..
        }
    ));
    let rows = current(&events);
    assert_eq!(rows.len(), 2);
    let (a_key, a_row) = rows
        .iter()
        .find(|(_, row)| row.candidate.path == a.display().to_string())
        .unwrap();
    let (b_key, _) = rows
        .iter()
        .find(|(_, row)| row.candidate.path == b.display().to_string())
        .unwrap();
    assert_eq!(a_row.candidate.confidence.as_deref(), Some("high"));
    assert_eq!(
        git(&root, &["check-ignore", "--quiet", "--", "a/target"])
            .status
            .code(),
        Some(0)
    );
    let children: Vec<_> = fs::read_dir(&a).unwrap().map(Result::unwrap).collect();
    assert_eq!(children.len(), 1);
    assert_eq!(fs::symlink_metadata(children[0].path()).unwrap().len(), 8);
    assert_eq!(
        a_row.directory_aggregate().unwrap().apparent_logical_bytes,
        sweepx_platform::known_u128(8)
    );
    let initial_scan = a_row
        .candidate
        .source_entry
        .as_ref()
        .unwrap()
        .scan_id
        .clone();

    let other = JunkSession::start(JunkSessionRequest::new(vec![root.clone()])).unwrap();
    let other_rows = current(&drain(&other, JunkSessionRevision(1)));
    assert_eq!(
        rows.keys().collect::<Vec<_>>(),
        other_rows.keys().collect::<Vec<_>>()
    );
    assert_ne!(
        initial_scan,
        other_rows[a_key]
            .candidate
            .source_entry
            .as_ref()
            .unwrap()
            .scan_id
    );
    shutdown(&other);

    fs::write(a.join("payload"), b"new-current-data").unwrap();
    fs::write(root.join(".gitignore"), b"").unwrap();
    assert_eq!(
        git(&root, &["check-ignore", "--quiet", "--", "a/target"])
            .status
            .code(),
        Some(1)
    );
    let revision = session.refresh_selected(&[*a_key]).unwrap();
    assert_eq!(revision, JunkSessionRevision(2));
    let refreshed = drain(&session, revision);
    let fresh = current(&refreshed);
    assert_eq!(fresh.keys().copied().collect::<Vec<_>>(), vec![*a_key]);
    assert_eq!(fresh[a_key].candidate.confidence.as_deref(), Some("medium"));
    assert_ne!(
        initial_scan,
        fresh[a_key]
            .candidate
            .source_entry
            .as_ref()
            .unwrap()
            .scan_id
    );
    let native_length = fs::symlink_metadata(a.join("payload")).unwrap().len();
    assert_eq!(native_length, 16);
    assert_eq!(
        fresh[a_key]
            .directory_aggregate()
            .unwrap()
            .apparent_logical_bytes,
        sweepx_platform::known_u128(native_length.into())
    );
    assert!(
        !refreshed
            .iter()
            .any(|event| matches!(event.kind, JunkSessionEventKind::Removed { .. }))
    );
    assert!(!fresh.contains_key(b_key));
    assert!(refreshed.iter().all(|event| !matches!(&event.kind, JunkSessionEventKind::Progress { path, .. } if path.starts_with(b.parent().unwrap()))));
    assert_eq!(
        native_root_path(fresh[a_key].candidate.source_entry.as_ref().unwrap()),
        Some(root.clone())
    );

    fs::remove_file(a.parent().unwrap().join("Cargo.toml")).unwrap();
    let revision = session.refresh_selected(&[*a_key]).unwrap();
    let removed = drain(&session, revision);
    assert!(current(&removed).is_empty());
    assert!(
        removed.iter().any(
            |event| matches!(event.kind, JunkSessionEventKind::Removed { key } if key == *a_key)
        )
    );
    assert!(matches!(
        removed.last().unwrap().kind,
        JunkSessionEventKind::Completed {
            outcome: JunkSessionOutcome::Complete,
            replaced: true,
            candidate_count: 0,
            ..
        }
    ));
    assert_eq!(fs::read(a.join("payload")).unwrap(), b"new-current-data");
    // An unrelated old binding remains refreshable after the selected scope was replaced.
    let revision = session.refresh_selected(&[*b_key]).unwrap();
    assert_eq!(
        current(&drain(&session, revision))
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        vec![*b_key]
    );
    shutdown(&session);
}

#[test]
fn selected_refresh_keeps_ancestor_history_and_repeated_native_lineage_without_sibling_work() {
    let _serial = SESSION_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture_root(&fixture);
    fs::write(root.join("Cargo.toml"), b"[workspace]\nmembers=[]\n").unwrap();
    let ancestor = root.join("target");
    fs::create_dir(&ancestor).unwrap();
    fs::write(ancestor.join("Cargo.toml"), b"[workspace]\nmembers=[]\n").unwrap();
    let selected = ancestor.join("target");
    fs::create_dir(&selected).unwrap();
    fs::write(selected.join("payload"), b"before").unwrap();
    let sibling = project(&root, "sibling", b"untouched");
    for index in 0..128 {
        fs::write(sibling.join(format!("noise-{index}")), b"outside scope").unwrap();
    }
    let session = JunkSession::start(JunkSessionRequest::new(vec![root.clone()])).unwrap();
    let initial = drain(&session, JunkSessionRevision(1));
    let rows = current(&initial);
    let key_for = |path: &Path| {
        *rows
            .iter()
            .find(|(_, row)| row.observed_native_path().as_deref() == Some(path))
            .unwrap()
            .0
    };
    let selected_key = key_for(&selected);
    let ancestor_key = key_for(&ancestor);
    let sibling_key = key_for(&sibling);
    for payload in [
        b"after local refresh".as_slice(),
        b"second independent refresh".as_slice(),
    ] {
        fs::write(selected.join("payload"), payload).unwrap();
        let revision = session.refresh_selected(&[selected_key]).unwrap();
        let events = drain(&session, revision);
        assert!(matches!(
            events.last().unwrap().kind,
            JunkSessionEventKind::Completed {
                outcome: JunkSessionOutcome::Complete,
                replaced: true,
                ..
            }
        ));
        assert!(events.iter().any(|event| matches!(event.kind, JunkSessionEventKind::Invalidated { key } if key == ancestor_key)));
        assert!(events.iter().all(|event| !matches!(event.kind, JunkSessionEventKind::Invalidated { key } | JunkSessionEventKind::Removed { key } if key == sibling_key)));
        let fresh = current(&events);
        assert_eq!(
            fresh.keys().copied().collect::<Vec<_>>(),
            vec![selected_key]
        );
        let entry = fresh[&selected_key]
            .candidate
            .source_entry
            .as_ref()
            .unwrap();
        assert_eq!(native_root_path(entry), Some(root.clone()));
        assert!(entry.executable_native_locator().unwrap().is_some());
        let length = fs::read_dir(&selected)
            .unwrap()
            .map(|entry| u128::from(fs::symlink_metadata(entry.unwrap().path()).unwrap().len()))
            .sum();
        assert_eq!(
            fresh[&selected_key].logical_bytes(),
            &sweepx_platform::known_u128(length)
        );
        assert!(events.iter().all(|event| !matches!(&event.kind, JunkSessionEventKind::Progress { path, .. } if path.starts_with(sibling.parent().unwrap()))));
    }
    shutdown(&session);
}

#[test]
fn replacing_a_selected_object_fails_without_removing_old_evidence() {
    let _serial = SESSION_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture_root(&fixture);
    let target = project(&root, "project", b"old");
    let session = JunkSession::start(JunkSessionRequest::new(vec![root])).unwrap();
    let rows = current(&drain(&session, JunkSessionRevision(1)));
    let key = *rows.keys().next().unwrap();
    let old_target = target.with_file_name("retained-old-target");
    let unknown = JunkCandidateKey([0; 32]);
    assert_ne!(key, unknown);
    let revision = session.refresh_selected(&[unknown]).unwrap();
    let unknown_events = drain(&session, revision);
    assert!(unknown_events.iter().any(|event| matches!(&event.kind, JunkSessionEventKind::Error(failure) if failure.code == "unknown_candidate")));
    assert!(matches!(
        unknown_events.last().unwrap().kind,
        JunkSessionEventKind::Completed {
            outcome: JunkSessionOutcome::Failed,
            replaced: false,
            ..
        }
    ));
    assert!(
        !unknown_events
            .iter()
            .any(|event| matches!(event.kind, JunkSessionEventKind::Removed { .. }))
    );
    fs::rename(&target, &old_target).unwrap();
    fs::create_dir(&target).unwrap();
    fs::write(target.join("payload"), b"replacement").unwrap();
    let revision = session.refresh_selected(&[key]).unwrap();
    let events = drain(&session, revision);
    assert!(events.iter().any(|event| matches!(&event.kind, JunkSessionEventKind::Error(failure) if failure.code == "refresh_binding_changed")));
    assert!(!events.iter().any(|event| matches!(
        event.kind,
        JunkSessionEventKind::Removed { .. } | JunkSessionEventKind::Candidate { .. }
    )));
    assert!(matches!(
        events.last().unwrap().kind,
        JunkSessionEventKind::Completed {
            outcome: JunkSessionOutcome::Failed,
            replaced: false,
            ..
        }
    ));
    assert_eq!(fs::read(old_target.join("payload")).unwrap(), b"old");
    assert_eq!(fs::read(target.join("payload")).unwrap(), b"replacement");
    shutdown(&session);
}

#[test]
fn incomplete_refresh_does_not_remove_old_candidates_when_retained_boundaries_are_empty() {
    let _serial = SESSION_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture_root(&fixture);
    let target = project(&root, "project", b"retained");
    let mut request = JunkSessionRequest::new(vec![root.clone()]);
    request.limits.scan.max_classified_metadata_bytes = 128 * 1024;
    request.limits.scan.max_classified_root_metadata_bytes = 128 * 1024;
    request.limits.scan.max_retained_boundaries = 0;
    request.limits.scan.max_progress_events = 0;
    // Neither retained log can explain incompleteness; live failure/boundary observations
    // still prevent removing old candidates under genuine metadata pressure.
    let session = JunkSession::start(request).unwrap();
    let initial = drain(&session, JunkSessionRevision(1));
    assert!(matches!(
        initial.last().unwrap().kind,
        JunkSessionEventKind::Completed {
            outcome: JunkSessionOutcome::Complete,
            ..
        }
    ));
    let key = *current(&initial).keys().next().unwrap();
    fs::remove_file(target.parent().unwrap().join("Cargo.toml")).unwrap();
    // Pressure must be inside the selected subtree. Unrelated siblings are deliberately
    // omitted by local refresh and no longer consume its required classification metadata.
    for index in 0..256 {
        fs::create_dir(target.join(format!("extra-{index}"))).unwrap();
    }
    let revision = session.refresh_selected(&[key]).unwrap();
    let events = drain(&session, revision);
    assert!(events.iter().any(|event| matches!(&event.kind, JunkSessionEventKind::Boundary(boundary) if boundary.kind == sweepx_platform::BoundaryKind::ResourceLimit)));
    assert!(matches!(
        events.last().unwrap().kind,
        JunkSessionEventKind::Completed {
            outcome: JunkSessionOutcome::Partial,
            replaced: false,
            ..
        }
    ));
    assert!(
        !events
            .iter()
            .any(|event| matches!(event.kind, JunkSessionEventKind::Removed { .. }))
    );
    assert_eq!(fs::read(target.join("payload")).unwrap(), b"retained");
    for index in 0..256 {
        fs::remove_dir(target.join(format!("extra-{index}"))).unwrap();
    }
    // The old binding was preserved, so a complete retry can now establish actual disappearance.
    let revision = session.refresh_selected(&[key]).unwrap();
    let events = drain(&session, revision);
    assert!(matches!(
        events.last().unwrap().kind,
        JunkSessionEventKind::Completed {
            outcome: JunkSessionOutcome::Complete,
            replaced: true,
            ..
        }
    ));
    assert!(events.iter().any(|event| matches!(event.kind, JunkSessionEventKind::Removed { key: removed } if removed == key)));
    shutdown(&session);
}

#[test]
fn cancellation_and_retention_failure_have_explicit_terminals() {
    let _serial = SESSION_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture_root(&fixture);
    project(&root, "project", b"untouched");
    let mut request = JunkSessionRequest::new(vec![root.clone()]);
    request.limits.max_events = 1;
    let session = JunkSession::start(request).unwrap();
    // Started occupies the sole reliable slot, so the worker cannot pass Rules before we drain.
    session.cancel();
    let events = drain(&session, JunkSessionRevision(1));
    assert!(matches!(
        events.last().unwrap().kind,
        JunkSessionEventKind::Completed {
            outcome: JunkSessionOutcome::Cancelled,
            replaced: false,
            ..
        }
    ));
    assert!(current(&events).is_empty());
    shutdown(&session);

    let mut request = JunkSessionRequest::new(vec![root.clone()]);
    request.limits.max_candidate_bytes = 1;
    let limited = JunkSession::start(request).unwrap();
    let events = drain(&limited, JunkSessionRevision(1));
    assert!(events.iter().any(|event| matches!(&event.kind, JunkSessionEventKind::Error(failure) if failure.code == "resource_limit")));
    assert!(matches!(
        events.last().unwrap().kind,
        JunkSessionEventKind::Completed {
            outcome: JunkSessionOutcome::Failed,
            replaced: false,
            ..
        }
    ));
    assert!(current(&events).is_empty());
    shutdown(&limited);

    let mut request = JunkSessionRequest::new(vec![root]);
    request.project_rule_bytes = b"[]".to_vec();
    let invalid = JunkSession::start(request).unwrap();
    let events = drain(&invalid, JunkSessionRevision(1));
    assert!(events.iter().any(|event| matches!(&event.kind, JunkSessionEventKind::Error(failure) if failure.code == "rules_invalid")));
    assert!(matches!(
        events.last().unwrap().kind,
        JunkSessionEventKind::Completed {
            outcome: JunkSessionOutcome::Failed,
            ..
        }
    ));
    shutdown(&invalid);
}

#[test]
fn worker_cap_and_closing_an_undrained_session_are_bounded() {
    let _serial = SESSION_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture_root(&fixture);
    let sessions: Vec<_> = (0..4)
        .map(|_| {
            let mut request = JunkSessionRequest::new(vec![root.clone()]);
            request.limits.max_events = 1;
            JunkSession::start(request).unwrap()
        })
        .collect();
    assert!(matches!(
        JunkSession::start(JunkSessionRequest::new(vec![root])),
        Err(JunkSessionControlError::ResourceLimit)
    ));
    for session in &sessions {
        shutdown(session);
    }
}

#[cfg(unix)]
#[test]
fn lossy_display_aliases_have_distinct_native_candidate_keys() {
    let _serial = SESSION_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture_root(&fixture);
    project(&root, "project", b"payload");
    let session = JunkSession::start(JunkSessionRequest::new(vec![root])).unwrap();
    let rows = current(&drain(&session, JunkSessionRevision(1)));
    // The macOS fixture volume rejects malformed UTF-8 names (host EILSEQ). Exercise the
    // presentation-key codec with controlled model locators instead of claiming native I/O
    // support there. Both rows retain the same object identity, isolating the native path input.
    let original = &rows.values().next().unwrap().candidate;
    let mut cases = Vec::new();
    for byte in [0xfe, 0xff] {
        let mut candidate = original.clone();
        let source = candidate.source_entry.as_mut().unwrap();
        source.native_locator.as_mut().unwrap().parent_reopen_recipe[1].native_basename =
            sweepx_model::NativeName::UnixBytes(vec![b'p', byte]);
        let path = native_path(source).unwrap();
        candidate.path = path.display().to_string();
        cases.push((
            candidate_key(&candidate, &path).unwrap(),
            candidate.path,
            path,
        ));
    }
    assert_eq!(cases[0].1, cases[1].1);
    assert_ne!(cases[0].2, cases[1].2);
    assert_ne!(cases[0].0, cases[1].0);
    shutdown(&session);
}

#[test]
fn cargo_parent_context_is_current_on_selected_and_full_refresh() {
    use crate::junk::manifest::ProjectContextStatus;
    let _serial = SESSION_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    #[cfg(target_os = "linux")]
    let owner = tempfile::tempdir_in("/dev/shm").unwrap();
    #[cfg(not(target_os = "linux"))]
    let owner = tempfile::tempdir().unwrap();
    let base = fixture_root(&owner);
    let root = base.join("project");
    fs::create_dir_all(root.join("target")).unwrap();
    fs::write(root.join("target/personal"), b"preserved").unwrap();
    let manifest = root.join("Cargo.toml");
    let original = b"[workspace]\nmembers=['a']\n";
    fs::write(&manifest, original).unwrap();
    fs::create_dir(root.join(".cargo")).unwrap();
    let config = root.join(".cargo/config.toml");
    fs::write(&config, b"[build]\ntarget-dir='current'\n").unwrap();
    let mut request = JunkSessionRequest::new(vec![root.clone()]);
    request.include_platform_rules = false;
    let session = JunkSession::start(request).unwrap();
    let events = drain(&session, JunkSessionRevision(1));
    let rows = current(&events);
    assert_eq!(rows.len(), 1);
    let key = *rows.keys().next().unwrap();
    assert_eq!(
        rows[&key]
            .candidate
            .project_context
            .unwrap()
            .cargo_manifest
            .unwrap()
            .member_patterns,
        Some(1)
    );
    assert!(rows[&key].candidate.project_execution_blocker().is_some());
    assert_eq!(
        rows[&key]
            .candidate
            .project_context
            .unwrap()
            .cargo_config
            .unwrap()
            .config_toml
            .declared,
        Some(true)
    );
    // The checked row replaces an unread first one, so a slow reader may never see the first.
    for event in &events {
        if let JunkSessionEventKind::Candidate {
            state: JunkSessionCandidateState::Base,
            row,
            ..
        } = &event.kind
        {
            let context = row.candidate.project_context.unwrap();
            assert_eq!(context.status, ProjectContextStatus::NotChecked);
        }
    }
    fs::write(&manifest, b"[workspace]\nexclude=['a']\n").unwrap();
    fs::write(&config, b"[build]\njobs=2\n").unwrap();
    let revision = session.refresh_selected(&[key]).unwrap();
    let rows = current(&drain(&session, revision));
    assert_eq!(
        rows[&key].candidate.project_context.unwrap().status,
        ProjectContextStatus::Observed
    );
    assert_eq!(
        rows[&key]
            .candidate
            .project_context
            .unwrap()
            .cargo_manifest
            .unwrap()
            .member_patterns,
        None
    );
    assert!(rows[&key].complete());
    assert_eq!(
        rows[&key]
            .candidate
            .project_context
            .unwrap()
            .cargo_config
            .unwrap()
            .config_toml
            .declared,
        Some(false)
    );
    assert!(rows[&key].candidate.project_execution_blocker().is_some());
    fs::write(&manifest, b"[workspace]\nmembers=[").unwrap();
    let revision = session.refresh_all().unwrap();
    let rows = current(&drain(&session, revision));
    assert_eq!(
        rows[&key].candidate.project_context.unwrap().status,
        ProjectContextStatus::Invalid
    );
    assert!(rows[&key].candidate.project_execution_blocker().is_some());
    fs::write(&manifest, original).unwrap();
    fs::remove_file(&config).unwrap();
    let revision = session.refresh_all().unwrap();
    let rows = current(&drain(&session, revision));
    assert_eq!(
        rows[&key]
            .candidate
            .project_context
            .unwrap()
            .cargo_manifest
            .unwrap()
            .member_patterns,
        Some(1)
    );
    assert_eq!(
        fs::read(root.join("target/personal")).unwrap(),
        b"preserved"
    );
    assert_eq!(fs::read(&manifest).unwrap(), original);
    let config = rows[&key]
        .candidate
        .project_context
        .unwrap()
        .cargo_config
        .unwrap();
    assert_eq!(config.config_toml.declared, None);
    assert!(!config.precedence_complete);
    shutdown(&session);
}

#[test]
fn dart_content_is_current_on_selected_refresh_and_never_trash_authority() {
    use crate::junk::format::ProjectFormatStatus;
    let _serial = SESSION_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    #[cfg(target_os = "linux")]
    let owner = tempfile::tempdir_in("/dev/shm").unwrap();
    #[cfg(not(target_os = "linux"))]
    let owner = tempfile::tempdir().unwrap();
    let base = fixture_root(&owner);
    let root = base.join("project");
    fs::create_dir_all(root.join(".dart_tool")).unwrap();
    fs::write(root.join("pubspec.yaml"), b"name: example\n").unwrap();
    let file = root.join(".dart_tool/package_config.json");
    let body = br#"{"configVersion":2,"packages":[{"name":"example","rootUri":"../","packageUri":"lib/"}],"generator":"pub","generatorVersion":"3.6.0"}"#;
    fs::write(&file, body).unwrap();
    let mut request = JunkSessionRequest::new(vec![root]);
    request.include_platform_rules = false;
    let session = JunkSession::start(request).unwrap();
    let events = drain(&session, JunkSessionRevision(1));
    let rows = current(&events);
    assert_eq!(rows.len(), 1);
    let key = *rows.keys().next().unwrap();
    assert!(rows[&key].complete());
    assert_eq!(
        rows[&key].candidate.project_format.as_ref().unwrap().status,
        ProjectFormatStatus::Recognized
    );
    assert!(rows[&key].candidate.project_execution_blocker().is_some());
    // The checked row replaces an unread first one, so a slow reader may never see the first.
    for event in &events {
        if let JunkSessionEventKind::Candidate {
            state: JunkSessionCandidateState::Base,
            row,
            ..
        } = &event.kind
        {
            let format = row.candidate.project_format.as_ref().unwrap();
            assert_eq!(format.status, ProjectFormatStatus::NotChecked);
        }
    }
    fs::write(&file, vec![b'x'; body.len()]).unwrap();
    let revision = session.refresh_selected(&[key]).unwrap();
    let rows = current(&drain(&session, revision));
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[&key].candidate.project_format.as_ref().unwrap().status,
        ProjectFormatStatus::Invalid
    );
    assert_eq!(rows[&key].candidate.confidence.as_deref(), Some("low"));
    assert!(rows[&key].complete());
    assert!(rows[&key].candidate.project_execution_blocker().is_some());
    // Full revisions also reread contents, including rows whose filesystem cache is validated.
    fs::write(&file, body).unwrap();
    let revision = session.refresh_all().unwrap();
    let rows = current(&drain(&session, revision));
    assert_eq!(
        rows[&key].candidate.project_format.as_ref().unwrap().status,
        ProjectFormatStatus::Recognized
    );
    assert_eq!(fs::read(&file).unwrap(), body);
}

#[test]
fn legacy_svelte_content_changes_are_reobserved_in_selected_and_full_revisions() {
    use crate::junk::format::ProjectFormatStatus;
    use sweepx_fixtures::project_junk::{SVELTEKIT_AMBIENT, SVELTEKIT2_CONFIG};
    let _serial = SESSION_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    #[cfg(target_os = "linux")]
    let owner = tempfile::tempdir_in("/dev/shm").unwrap();
    #[cfg(not(target_os = "linux"))]
    let owner = tempfile::tempdir().unwrap();
    let base = fixture_root(&owner);
    let root = base.join("project");
    fs::create_dir_all(root.join(".svelte-kit")).unwrap();
    fs::write(root.join("svelte.config.js"), "export default {}\n").unwrap();
    let config = root.join(".svelte-kit/tsconfig.json");
    let ambient = root.join(".svelte-kit/ambient.d.ts");
    fs::write(&config, SVELTEKIT2_CONFIG).unwrap();
    fs::write(&ambient, SVELTEKIT_AMBIENT).unwrap();
    let mut request = JunkSessionRequest::new(vec![root]);
    request.include_platform_rules = false;
    let session = JunkSession::start(request).unwrap();
    let first = current(&drain(&session, JunkSessionRevision(1)));
    assert_eq!(first.len(), 1);
    let key = *first.keys().next().unwrap();
    assert_eq!(
        first[&key]
            .candidate
            .project_format
            .as_ref()
            .unwrap()
            .status,
        ProjectFormatStatus::Recognized
    );
    assert!(first[&key].candidate.project_execution_blocker().is_some());
    let changed = SVELTEKIT_AMBIENT.replace("$env/static/private", "$env/static/custom_");
    assert_eq!(changed.len(), SVELTEKIT_AMBIENT.len());
    fs::write(&ambient, changed.as_bytes()).unwrap();
    let revision = session.refresh_selected(&[key]).unwrap();
    let rows = current(&drain(&session, revision));
    assert_eq!(rows.len(), 1);
    assert!(rows[&key].complete());
    assert_eq!(
        rows[&key].candidate.project_format.as_ref().unwrap().status,
        ProjectFormatStatus::Unknown
    );
    assert_eq!(rows[&key].candidate.confidence.as_deref(), Some("low"));
    fs::write(&ambient, SVELTEKIT_AMBIENT).unwrap();
    let revision = session.refresh_all().unwrap();
    let rows = current(&drain(&session, revision));
    assert_eq!(
        rows[&key].candidate.project_format.as_ref().unwrap().status,
        ProjectFormatStatus::Recognized
    );
    assert!(rows[&key].candidate.project_execution_blocker().is_some());
    assert_eq!(fs::read(config).unwrap(), SVELTEKIT2_CONFIG.as_bytes());
}

#[test]
fn incomplete_tool_discovery_keeps_positive_rows_and_partial_terminal_state() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture_root(&fixture);
    let target = project(&root, "project", b"positive-row");
    let mut request = JunkSessionRequest::new(vec![root.clone()]);
    request.include_platform_rules = true;
    let shared = Arc::new(Shared::new(request.limits));
    let job = Job {
        revision: JunkSessionRevision(1),
        selected: None,
        paths: None,
        cancel: CancellationToken::new(),
    };
    let mut writer = Writer::new(Arc::clone(&shared), job.revision, job.cancel.clone());
    let mut worker = Worker {
        request,
        session_id: "controlled-incomplete-tool-discovery".into(),
        current: Rows::new(),
        presentations: PresentationIndex::default(),
        scan_roots: Vec::new(),
    };
    worker
        .run_with_discovery(&job, &mut writer, |_| {
            let rule = super::super::platform::load_platform_junk_rules()
                .unwrap()
                .into_iter()
                .find(|rule| rule.root_kind == "npm_reported_cache")
                .unwrap();
            let cancel = CancellationToken::new();
            cancel.cancel();
            let evidence = super::super::platform::PlatformJunkEvidence::precompute_with_cancel(
                std::slice::from_ref(&rule),
                cancel,
            );
            assert_eq!(
                evidence.layout_failure(),
                Some(super::super::platform::LayoutDiscoveryFailure::Cancelled)
            );
            assert_eq!(
                evidence.tool_discovery_failure(),
                Some(crate::tools::ToolDiscoveryFailure::Cancelled)
            );
            Ok((
                PlatformJunkSetup {
                    rules: vec![rule],
                    evidence,
                },
                Vec::new(),
            ))
        })
        .unwrap();
    let session = JunkSession { shared };
    let events = drain(&session, job.revision);
    assert!(events.iter().any(|event| matches!(&event.kind, JunkSessionEventKind::Error(failure) if failure.code == "layout_discovery_incomplete" || failure.code == "npm_discovery_incomplete")));
    assert!(matches!(
        events.last().unwrap().kind,
        JunkSessionEventKind::Completed {
            outcome: JunkSessionOutcome::Partial,
            ..
        }
    ));
    let rows = current(&events);
    assert_eq!(rows.len(), 1);
    let row = rows.values().next().unwrap();
    assert_eq!(row.observed_native_path().as_ref(), Some(&target));
    assert_eq!(
        row.logical_bytes(),
        &sweepx_platform::known_u128(u128::from(
            fs::symlink_metadata(target.join("payload")).unwrap().len()
        ))
    );
    assert_eq!(fs::read(target.join("payload")).unwrap(), b"positive-row");
    session.close();
}

#[test]
fn changed_directory_scopes_find_new_candidates_and_remove_deleted_ones_without_sibling_walks() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture_root(&fixture);
    let a = project(&root, "a", b"original");
    let b = project(&root, "b", b"unrelated");
    let mut worker = controlled_worker(&root);
    let first = controlled_revision(&mut worker, 1, None);
    let initial = current(&first);
    let a_key = *initial
        .iter()
        .find(|(_, row)| row.observed_native_path().as_ref() == Some(&a))
        .unwrap()
        .0;
    let b_key = *initial
        .iter()
        .find(|(_, row)| row.observed_native_path().as_ref() == Some(&b))
        .unwrap()
        .0;
    let b_scan = worker.current[&b_key]
        .candidate
        .source_entry
        .as_ref()
        .unwrap()
        .scan_id
        .clone();
    let observed = Arc::new(Mutex::new(BTreeSet::new()));
    let record = Arc::clone(&observed);
    worker.presentations.observe_path = Some(Box::new(move |path| {
        record.lock().unwrap().insert(path.to_path_buf());
    }));
    fs::write(a.join("payload"), vec![0; 4097]).unwrap();
    let modified = controlled_scope_revision(&mut worker, 2, None, Some(vec![a.clone()]));
    let oracle: u128 = fs::read_dir(&a)
        .unwrap()
        .map(|e| u128::from(fs::symlink_metadata(e.unwrap().path()).unwrap().len()))
        .sum();
    assert_eq!(
        worker.current[&a_key].logical_bytes(),
        &sweepx_platform::known_u128(oracle)
    );
    assert_eq!(
        worker.current[&b_key]
            .candidate
            .source_entry
            .as_ref()
            .unwrap()
            .scan_id,
        b_scan
    );
    assert!(!modified.iter().any(|event| matches!(&event.kind, JunkSessionEventKind::Progress { path, .. } if path.starts_with(&b) && path != &b)));

    assert!(observed.lock().unwrap().contains(&a.join("payload")));
    assert!(
        !observed
            .lock()
            .unwrap()
            .iter()
            .any(|path| path.starts_with(&b) && path != &b),
        "all native progress callbacks must omit sibling payloads"
    );
    fs::remove_dir_all(&a).unwrap();
    let removed = controlled_scope_revision(&mut worker, 3, None, Some(vec![root.join("a")]));
    assert!(
        removed.iter().any(
            |event| matches!(event.kind, JunkSessionEventKind::Removed { key } if key == a_key)
        )
    );
    assert!(!worker.current.contains_key(&a_key));
    fs::create_dir(&a).unwrap();
    fs::write(a.join("new-payload"), b"new current bytes").unwrap();
    let added = controlled_scope_revision(&mut worker, 4, None, Some(vec![root.join("a")]));
    let rows = current(&added);
    let row = rows
        .values()
        .find(|row| row.observed_native_path().as_ref() == Some(&a))
        .unwrap();
    let oracle: u128 = fs::read_dir(&a)
        .unwrap()
        .map(|e| u128::from(fs::symlink_metadata(e.unwrap().path()).unwrap().len()))
        .sum();
    assert_eq!(row.logical_bytes(), &sweepx_platform::known_u128(oracle));
    assert!(row.complete());
    assert_eq!(
        worker.current[&b_key]
            .candidate
            .source_entry
            .as_ref()
            .unwrap()
            .scan_id,
        b_scan
    );
}

#[test]
fn deep_scope_keeps_project_roots_and_includes_fresh_platform_rules() {
    use crate::junk::platform::{PlatformJunkEvidence, load_platform_junk_rules};
    let fixture = tempfile::tempdir().unwrap();
    let base = fixture_root(&fixture);
    let root = base.join("disk");
    fs::create_dir_all(&root).unwrap();
    let target = project(&root, "app", b"build payload");
    let cache = root.join("pip-cache");
    fs::create_dir_all(cache.join("wheels")).unwrap();
    fs::write(cache.join("wheels/payload"), b"cached wheel bytes").unwrap();
    let mut worker = controlled_worker(&root);
    worker.request = JunkSessionRequest::deep(vec![root.clone()]);
    let run = |worker: &mut Worker, revision| {
        let rules: Vec<_> = load_platform_junk_rules()
            .unwrap()
            .into_iter()
            .filter(|r| r.id == "tool.pip-cache")
            .collect();
        let evidence =
            PlatformJunkEvidence::precompute_with(&rules, |_| Some(cache.clone()), Vec::new());
        let shared = Arc::new(Shared::new(worker.request.limits));
        let job = Job {
            revision: JunkSessionRevision(revision),
            selected: None,
            paths: None,
            cancel: CancellationToken::new(),
        };
        let mut writer = Writer::new(Arc::clone(&shared), job.revision, job.cancel.clone());
        worker
            .run_with_discovery(&job, &mut writer, |_| {
                // Regular discovery would scan only cache; deep scope must retain the disk root.
                Ok((PlatformJunkSetup { rules, evidence }, vec![cache.clone()]))
            })
            .unwrap();
        let session = JunkSession { shared };
        let events = drain(&session, job.revision);
        session.close();
        events
    };
    let first = run(&mut worker, 1);
    assert!(matches!(
        first.last().unwrap().kind,
        JunkSessionEventKind::Completed {
            outcome: JunkSessionOutcome::Complete,
            ..
        }
    ));
    let rows = current(&first);
    let rules: BTreeSet<_> = rows
        .values()
        .map(|row| row.candidate.rule_id.as_str())
        .collect();
    assert_eq!(rules, BTreeSet::from(["rust.target", "tool.pip-cache"]));
    for row in rows.values() {
        let payload = if row.candidate.rule_id == "rust.target" {
            target.join("payload")
        } else {
            cache.join("wheels/payload")
        };
        assert_eq!(
            row.logical_bytes(),
            &sweepx_platform::known_u128(u128::from(fs::symlink_metadata(payload).unwrap().len()))
        );
    }
    for (key, row) in &rows {
        let job = Job {
            revision: JunkSessionRevision(2),
            selected: Some(vec![*key]),
            paths: None,
            cancel: CancellationToken::new(),
        };
        let ids = worker.discovery_rule_ids(&job).unwrap();
        if row.candidate.rule_id == "tool.pip-cache" {
            assert_eq!(ids, ["tool.pip-cache"]);
        } else {
            assert!(
                ids.is_empty(),
                "project-only rechecks do not invoke unrelated platform probes"
            );
        }
    }
    fs::rename(cache.join("wheels"), cache.join("no-longer-a-marker")).unwrap();
    let second = current(&run(&mut worker, 2));
    assert_eq!(second.len(), 1);
    assert_eq!(
        second.values().next().unwrap().candidate.rule_id,
        "rust.target"
    );
    assert!(cache.join("no-longer-a-marker/payload").exists());
}

#[test]
fn deep_candidate_limit_preserves_bounded_rows_and_finishes_read_only_traversal() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture_root(&fixture);
    let expected: BTreeSet<_> = (0..12)
        .map(|n| project(&root, &format!("project-{n}"), b"retained payload").join("payload"))
        .collect();
    let observed = Arc::new(Mutex::new(BTreeSet::new()));
    let callback = Arc::clone(&observed);
    let mut worker = controlled_worker(&root);
    worker.request.continue_on_candidate_limit = true;
    worker.request.limits.max_candidates = 1;
    worker.presentations.observe_path = Some(Box::new(move |path| {
        if path.file_name().is_some_and(|name| name == "payload") {
            callback.lock().unwrap().insert(path.to_path_buf());
        }
    }));
    let events = controlled_revision(&mut worker, 1, None);
    assert_eq!(*observed.lock().unwrap(), expected);
    assert_eq!(current(&events).len(), 1);
    assert!(events.iter().any(|event| matches!(&event.kind,
        JunkSessionEventKind::Error(failure) if failure.code == "resource_limit")));
    assert!(matches!(
        events.last().unwrap().kind,
        JunkSessionEventKind::Completed {
            outcome: JunkSessionOutcome::Partial,
            replaced: false,
            ..
        }
    ));
    assert_eq!(worker.current.len(), 1);
}

#[test]
fn directory_refresh_reconciles_deleted_children_without_reopening_stale_candidates() {
    let _serial = SESSION_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture_root(&fixture);
    fs::write(root.join("Cargo.toml"), b"[workspace]\nmembers=[]\n").unwrap();
    fs::create_dir(root.join("target")).unwrap();
    fs::write(root.join("target/payload"), b"fixture").unwrap();
    let session = JunkSession::start(JunkSessionRequest::new(vec![root.clone()])).unwrap();
    let first = drain(&session, JunkSessionRevision(1));
    let key = first
        .iter()
        .find_map(|e| match &e.kind {
            JunkSessionEventKind::Candidate { key, .. } => Some(*key),
            _ => None,
        })
        .unwrap();
    fs::remove_dir_all(root.join("target")).unwrap();
    let revision = session
        .refresh_directories(std::slice::from_ref(&root))
        .unwrap();
    let next = drain(&session, revision);
    assert!(next.iter().any(
        |e| matches!(e.kind, JunkSessionEventKind::Removed { key: removed } if removed == key)
    ));
    let revision = session
        .refresh_directories(&[root.parent().unwrap().into()])
        .unwrap();
    assert!(drain(&session, revision).iter().any(
        |e| matches!(&e.kind, JunkSessionEventKind::Error(f) if f.code == "scope_unavailable")
    ));
    session.close();
    assert!(
        session
            .wait_for_worker_exit(Duration::from_secs(10))
            .unwrap()
    );
}

#[test]
fn known_candidates_precede_optional_queries_and_new_locations_merge_once() {
    use crate::junk::platform::{PlatformJunkEvidence, load_platform_junk_rules};
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture_root(&fixture);
    let target = project(&root, "app", b"known payload");
    let cache = root.join("custom-pip");
    let mut worker = controlled_worker(&root);
    worker.request.include_platform_rules = true;
    let shared = Arc::new(Shared::new(worker.request.limits));
    let job = Job {
        revision: JunkSessionRevision(1),
        selected: None,
        paths: None,
        cancel: CancellationToken::new(),
    };
    let mut writer = Writer::new(shared.clone(), job.revision, job.cancel.clone());
    let mut early = Vec::new();
    worker.run_progressive_with(&job, &mut writer, |_| Ok(PlatformJunkSetup::default()), || {
        while let Some(event) = shared.pop() { early.push(event); }
        assert!(early.iter().any(|e| matches!(&e.kind, JunkSessionEventKind::Candidate { row, .. } if row.observed_native_path().as_ref() == Some(&target))));
        assert!(!early.iter().any(|e| matches!(e.kind, JunkSessionEventKind::Completed { .. })));
        fs::create_dir_all(cache.join("wheels")).unwrap();
        fs::write(cache.join("wheels/data"), b"new payload").unwrap();
        let rules = load_platform_junk_rules().unwrap().into_iter().filter(|r| r.id == "tool.pip-cache").collect::<Vec<_>>();
        let evidence = PlatformJunkEvidence::precompute_with(&rules, |_| Some(cache.clone()), Vec::new());
        Ok(PlatformJunkSetup { rules, evidence })
    }).unwrap();
    let session = JunkSession { shared };
    early.extend(drain(&session, job.revision));
    assert_eq!(
        early
            .iter()
            .filter(|e| matches!(e.kind, JunkSessionEventKind::Started { .. }))
            .count(),
        1
    );
    assert_eq!(
        early
            .iter()
            .filter(|e| matches!(e.kind, JunkSessionEventKind::Completed { .. }))
            .count(),
        1
    );
    assert_eq!(worker.current.len(), 2);
    assert!(
        worker
            .current
            .values()
            .any(|r| r.observed_native_path().as_ref() == Some(&cache))
    );
    assert!(matches!(
        early.last().unwrap().kind,
        JunkSessionEventKind::Completed {
            outcome: JunkSessionOutcome::Complete,
            ..
        }
    ));
    let initial_digest = early
        .iter()
        .find_map(|event| match &event.kind {
            JunkSessionEventKind::Candidate { rules_digest, .. } => Some(*rules_digest),
            _ => None,
        })
        .unwrap();
    assert_ne!(initial_digest, [0; 32]);
    for event in early {
        if let JunkSessionEventKind::Candidate { rules_digest, .. } = event.kind {
            assert_eq!(
                rules_digest, initial_digest,
                "one revision must retain its loaded-rule binding across both passes"
            );
        }
    }
    session.close();
}

#[test]
fn optional_probe_failure_keeps_known_rows_and_one_complete_terminal() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture_root(&fixture);
    project(&root, "app", b"still usable");
    let mut worker = controlled_worker(&root);
    let shared = Arc::new(Shared::new(worker.request.limits));
    let job = Job {
        revision: JunkSessionRevision(1),
        selected: None,
        paths: None,
        cancel: CancellationToken::new(),
    };
    let mut writer = Writer::new(shared.clone(), job.revision, job.cancel.clone());
    worker
        .run_progressive_with(
            &job,
            &mut writer,
            |_| Ok(PlatformJunkSetup::default()),
            || Err("OSDK version is not configured".into()),
        )
        .unwrap();
    let session = JunkSession { shared };
    let events = drain(&session, job.revision);
    assert_eq!(current(&events).len(), 1);
    assert!(
        events
            .iter()
            .any(|e| matches!(e.kind, JunkSessionEventKind::ToolQueryWarning(_)))
    );
    assert!(events.iter().any(|e| matches!(&e.kind, JunkSessionEventKind::Location { path, complete: Some(true) } if path == &root)));
    assert!(matches!(
        events.last().unwrap().kind,
        JunkSessionEventKind::Completed {
            outcome: JunkSessionOutcome::Complete,
            error_count: 0,
            ..
        }
    ));
    session.close();
}
