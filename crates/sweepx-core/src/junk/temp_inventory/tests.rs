use super::*;
use std::collections::BTreeSet;
use std::fs;

#[test]
fn tiny_unmeasured_selection_keeps_native_temp_purpose_and_measures_independently() {
    use crate::junk::candidate::JunkExecutionPolicy;
    use crate::junk::platform::{PlatformJunkEvidence, select_platform_rules};
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().join("root");
    let child = root.join("small-project");
    fs::create_dir_all(child.join("nested")).unwrap();
    fs::write(child.join("first"), b"first file").unwrap();
    fs::write(child.join("nested/second"), b"second file").unwrap();
    let expected = fs::metadata(child.join("first")).unwrap().len()
        + fs::metadata(child.join("nested/second")).unwrap().len();
    let rules = select_platform_rules(&["windows.user-temp".into()]).unwrap();
    let setup = PlatformJunkSetup {
        evidence: PlatformJunkEvidence::precompute_with_layout(
            &rules,
            |_| None,
            Vec::new(),
            Default::default(),
            CancellationToken::new(),
            |_| Some(root.clone()),
        ),
        rules,
    };
    let cancel = CancellationToken::new();
    let index =
        TempDirectoryIndex::build(root.clone(), Some(fixture.path()), &cancel, |_| {}).unwrap();
    index.validate_temp_purpose(&setup).unwrap();
    let id = index.page("small-project", 0).unwrap().rows[0].id;
    let row = index.candidate(id, &setup).unwrap();
    assert_eq!(
        row.candidate.execution_policy,
        JunkExecutionPolicy::RequireUserDataSelection
    );
    assert!(matches!(
        row.directory_aggregate().unwrap().apparent_logical_bytes,
        EvidenceValue::NotChecked { .. }
    ));
    let source = row.candidate.source_entry.as_ref().unwrap();
    sweepx_platform::windows::permanent::validate_selected_directory(source, &cancel).unwrap();
    let mut ids = DetailEntryIdAllocator::new(source.scan_id.clone()).unwrap();
    let measured = index.measure(id, &mut ids, &cancel).unwrap();
    assert_eq!(
        measured.apparent_logical_bytes,
        EvidenceValue::Known {
            value: DecimalU128(u128::from(expected))
        }
    );
    assert_eq!(fs::read(child.join("first")).unwrap(), b"first file");
    assert_eq!(
        fs::read(child.join("nested/second")).unwrap(),
        b"second file"
    );
}

#[test]
fn tiny_directories_beyond_the_old_ui_limit_are_searchable_and_selectable_across_pages() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().join("root");
    fs::create_dir(&root).unwrap();
    // A literal workload beyond the former 16,384 retained-row cap. Every item is tiny;
    // the independent ordinary walk below supplies the set oracle, not classifier constants.
    for number in 0..17_013 {
        fs::create_dir(root.join(format!("tiny-{number:05}"))).unwrap();
    }
    fs::write(root.join("ordinary-file"), b"not a directory").unwrap();
    fs::write(root.join("tiny-00000/payload"), b"small project").unwrap();
    fs::create_dir(root.join("tiny-00000/nested-not-direct")).unwrap();
    let expected = fs::read_dir(&root)
        .unwrap()
        .map(|e| e.unwrap())
        .filter(|e| e.file_type().unwrap().is_dir())
        .map(|e| e.path().display().to_string())
        .collect::<BTreeSet<_>>();
    let cancel = CancellationToken::new();
    let index =
        TempDirectoryIndex::build(root.clone(), Some(fixture.path()), &cancel, |_| {}).unwrap();
    assert_eq!(index.issue_count, 0);
    let mut actual = BTreeSet::new();
    let mut offset = 0;
    loop {
        let page = index.page("", offset).unwrap();
        assert_eq!(page.total, 17_013);
        assert!(page.rows.len() <= 256);
        if page.rows.is_empty() {
            break;
        }
        offset += page.rows.len() as u64;
        actual.extend(page.rows.into_iter().map(|r| r.path));
    }
    assert_eq!(actual, expected);
    assert_eq!(index.page("TINY-17012", 0).unwrap().total, 1);
    assert_eq!(index.page("tiny-17012 tiny-00000", 0).unwrap().total, 2);
    assert_eq!(index.page("nested-not-direct", 0).unwrap().total, 0);
    let all = InventorySelection::all();
    let mut visited = 0;
    assert_eq!(
        index
            .selected("tiny-", &all, &cancel, |_| {
                visited += 1;
                Ok(())
            })
            .unwrap(),
        17_013
    );
    assert_eq!(visited, 17_013); // All matches, not one page or the old 4,096-job queue.
    let id = index.page("tiny-17012", 0).unwrap().rows[0].id;
    let mut selection = InventorySelection::all();
    selection.toggle(id).unwrap();
    assert_eq!(
        index
            .selected("tiny-", &selection, &cancel, |_| Ok(()))
            .unwrap(),
        17_012
    );
    let observation = index.observations().unwrap().get(id).unwrap();
    assert!(matches!(
        observation.bytes,
        EvidenceValue::NotChecked { .. }
    ));
    assert_eq!(
        index
            .selected_observations("tiny-", &all, &cancel, |_, bytes| {
                assert!(matches!(bytes, EvidenceValue::NotChecked { .. }));
                Ok(())
            })
            .unwrap(),
        17_013
    );
    fs::create_dir(root.join("tiny-later")).unwrap();
    assert_eq!(
        index.page("tiny-later", 0).unwrap().total,
        0,
        "a later directory cannot join frozen intent"
    );
}

#[test]
fn readers_pin_native_facts_against_modification_and_replacements_are_rejected() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().join("root");
    fs::create_dir(&root).unwrap();
    let child = root.join("project");
    fs::create_dir(&child).unwrap();
    fs::write(child.join("sentinel"), b"keep").unwrap();
    let cancel = CancellationToken::new();
    let index =
        TempDirectoryIndex::build(root.clone(), Some(fixture.path()), &cancel, |_| {}).unwrap();
    let reader = index.reader().unwrap();
    let id = reader.page("project", 0).unwrap().rows[0].id;
    let path = index.directory.path().join("directories.sqlite");
    assert!(OpenOptions::new().write(true).open(&path).is_err());
    assert!(fs::rename(&path, path.with_extension("replaced")).is_err());
    let entry = reader.entry(id).unwrap();
    let moved = root.join("original");
    fs::rename(&child, &moved).unwrap();
    fs::create_dir(&child).unwrap();
    fs::write(child.join("sentinel"), b"replacement").unwrap();
    let mut ids = DetailEntryIdAllocator::new(entry.scan_id.clone()).unwrap();
    let error = reader.measure(id, &mut ids, &cancel).unwrap_err();
    assert!(error.contains("identity"), "{error}");
    assert_eq!(fs::read(child.join("sentinel")).unwrap(), b"replacement");
    assert_eq!(fs::read(moved.join("sentinel")).unwrap(), b"keep");
    drop(index);
    assert_eq!(
        reader.page("project", 0).unwrap().total,
        1,
        "reader owns the pin and directory lifetime"
    );
}

#[test]
fn a_selection_reader_releases_observations_before_visiting_each_page() {
    use std::sync::mpsc::sync_channel;
    use std::time::Duration;
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().join("temp");
    fs::create_dir(&root).unwrap();
    for n in 0..300 {
        fs::create_dir(root.join(n.to_string())).unwrap();
    }
    let cancel = CancellationToken::new();
    let index = TempDirectoryIndex::build(root, Some(fixture.path()), &cancel, |_| {}).unwrap();
    let observations = index.reader().unwrap().observations().unwrap();
    let (start, ready) = sync_channel(1);
    let (finished, result) = sync_channel(1);
    // A writer must be able to finish while the browsing callback is still active.
    let writer = std::thread::spawn(move || {
        let id = ready.recv_timeout(Duration::from_secs(5)).unwrap();
        finished.send(observations.cleaned(id, &Ok(()))).unwrap();
    });
    let mut first = true;
    index
        .selected_observations("", &InventorySelection::all(), &cancel, |id, _| {
            if first {
                first = false;
                start.send(id).unwrap();
                result.recv_timeout(Duration::from_secs(5)).unwrap()?;
            }
            Ok(())
        })
        .unwrap();
    writer.join().unwrap();
    assert_eq!(
        index
            .selected_observations("", &InventorySelection::all(), &cancel, |_, _| Ok(()))
            .unwrap(),
        299
    );
}

#[test]
fn late_size_failure_cannot_undo_a_confirmed_removal() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().join("root");
    fs::create_dir(&root).unwrap();
    fs::create_dir(root.join("project")).unwrap();
    let index = TempDirectoryIndex::build(
        root,
        Some(fixture.path()),
        &CancellationToken::new(),
        |_| {},
    )
    .unwrap();
    let id = index.page("", 0).unwrap().rows[0].id;
    let observations = index.observations().unwrap();
    observations.cleaned(id, &Ok(())).unwrap();
    observations
        .measurement_failed(id, "cancelled late observation")
        .unwrap();
    observations
        .measured(
            id,
            &EvidenceValue::Known {
                value: DecimalU128(123),
            },
        )
        .unwrap();
    let row = observations.get(id).unwrap();
    assert!(row.removed);
    assert!(row.error.is_empty());
    assert!(matches!(row.bytes, EvidenceValue::NotChecked { .. }));
    assert_eq!(
        index
            .selected_observations(
                "",
                &InventorySelection::all(),
                &CancellationToken::new(),
                |_, _| Ok(())
            )
            .unwrap(),
        0
    );
}

#[test]
fn late_original_scan_sizes_do_not_restore_certainty_after_a_partial_cleanup_failure() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().join("root");
    fs::create_dir(&root).unwrap();
    fs::create_dir(root.join("project")).unwrap();
    let index = TempDirectoryIndex::build(
        root,
        Some(fixture.path()),
        &CancellationToken::new(),
        |_| {},
    )
    .unwrap();
    let id = index.page("", 0).unwrap().rows[0].id;
    let mut observations = index.observations().unwrap();
    observations
        .measured(id, &sweepx_platform::known_u128(123))
        .unwrap();
    observations
        .cleaned(id, &Err("stopped after partial native work".into()))
        .unwrap();
    observations
        .measured_batch(&[(id, sweepx_platform::known_u128(456))])
        .unwrap();
    observations
        .measured(id, &sweepx_platform::known_u128(789))
        .unwrap();
    let row = observations.get(id).unwrap();
    assert!(!row.removed);
    assert!(matches!(row.bytes, EvidenceValue::NotChecked { .. }));
    assert_eq!(row.error, "stopped after partial native work");
}

#[test]
fn cancelled_enumeration_never_publishes_a_complete_index() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().join("root");
    fs::create_dir(&root).unwrap();
    for n in 0..600 {
        fs::create_dir(root.join(format!("child-{n}"))).unwrap();
    }
    let cancel = CancellationToken::new();
    let result = TempDirectoryIndex::build(root, Some(fixture.path()), &cancel, |count| {
        if count >= 256 {
            cancel.cancel();
        }
    });
    assert!(result.is_err_and(|e| e.contains("cancelled")));
    let remaining = fs::read_dir(fixture.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect::<Vec<_>>();
    assert_eq!(remaining, ["root"]);
}
