use super::*;

#[derive(Default)]
struct FileObserver {
    files: Vec<String>,
    coverage: BTreeMap<PathBuf, Coverage>,
}

impl ClassifiedScanObserver for FileObserver {
    fn wants_file_observations(&self) -> bool {
        true
    }

    fn streams_directory_coverage(&self) -> bool {
        true
    }

    fn on_entry(&mut self, entry: &ScannedEntry) {
        if entry.object_type == ObjectType::File {
            self.files.push(entry.display_path.clone());
        }
    }

    fn on_directory_coverage(&mut self, path: &Path, coverage: &Coverage) {
        assert!(
            self.coverage
                .insert(path.to_path_buf(), coverage.clone())
                .is_none()
        );
    }
}

struct FailingBranches {
    tree: NestedFanOutPlatform,
    resource_limit: bool,
}

impl PlatformScanner for FailingBranches {
    type DirectoryHandle = FanOutHandle;

    fn platform_name(&self) -> &'static str {
        "failing-branches"
    }

    fn admit_root(
        &self,
        root: &ScanRoot,
        cancel: &CancellationToken,
    ) -> Result<RootAdmission<FanOutHandle>, PlatformError> {
        self.tree.admit_root(root, cancel)
    }

    fn enumerate_children(
        &self,
        directory: &mut FanOutHandle,
        cancel: &CancellationToken,
        limits: DirectoryReadLimits,
    ) -> Result<DirectoryEntryBatch, PlatformError> {
        if directory.role == FanOutRole::Branch && directory.branch_index < 11 {
            return if self.resource_limit {
                Err(PlatformError::ResourceLimit(
                    "fixture enumeration limit".into(),
                ))
            } else {
                Err(PlatformError::Io {
                    path: directory.path.clone(),
                    detail: "fixture enumeration failure".into(),
                    io_kind: Some(std::io::ErrorKind::PermissionDenied),
                })
            };
        }
        self.tree.enumerate_children(directory, cancel, limits)
    }

    fn inspect_child(
        &self,
        parent: &FanOutHandle,
        child: &DirectoryEntryRecord,
        cancel: &CancellationToken,
    ) -> Result<WalkEntry<FanOutHandle>, PlatformError> {
        self.tree.inspect_child(parent, child, cancel)
    }

    fn inspect_child_with_directory_admission(
        &self,
        parent: &FanOutHandle,
        child: &DirectoryEntryRecord,
        cancel: &CancellationToken,
        admission: DirectoryHandleAdmission,
    ) -> Result<WalkEntry<FanOutHandle>, PlatformError> {
        self.tree
            .inspect_child_with_directory_admission(parent, child, cancel, admission)
    }

    fn is_same_mount(
        &self,
        root: &EntryMetadata,
        entry: &EntryMetadata,
    ) -> Result<bool, PlatformError> {
        self.tree.is_same_mount(root, entry)
    }
}

#[test]
fn failed_subtrees_release_active_states_without_hiding_their_coverage() {
    for resource_limit in [false, true] {
        let tree = NestedFanOutPlatform::new(12);
        let root = tree.root.clone();
        let mut observer = FileObserver::default();
        let summary = Scanner::new(
            FailingBranches {
                tree,
                resource_limit,
            },
            ScannerOptions {
                resource_limits: ScanResourceLimits {
                    max_frontier_entries: 3,
                    max_retained_aggregates: 4,
                    ..Default::default()
                },
                ..fixture_scanner_options()
            },
        )
        .scan_with_observer(
            &[ScanRoot::new(root.clone()).unwrap()],
            &CancellationToken::new(),
            &mut observer,
        )
        .unwrap();

        assert_eq!(
            observer.files,
            [root
                .join("dir-011")
                .join("leaf")
                .join("payload.bin")
                .display()
                .to_string()]
        );
        assert_eq!(observer.coverage.len(), 14);
        assert!(!observer.coverage[&root].complete);
        for index in 0..11 {
            assert!(!observer.coverage[&root.join(format!("dir-{index:03}"))].complete);
        }
        assert!(observer.coverage[&root.join("dir-011")].complete);
        assert!(summary.aggregates.len() <= 4);
        assert!(summary.progress_retention.finished);
        assert!(!aggregate_for_path(&summary, &root).coverage.complete);
        assert!(
            !summary
                .boundaries
                .iter()
                .any(|boundary| boundary.detail == "retained aggregate limit exceeded")
        );
    }
}
