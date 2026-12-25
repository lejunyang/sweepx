//! Streaming direct-child observations for disk-backed inventories. No recursive size claims.
use super::*;

/// One current observation from a bounded native enumeration batch.
pub enum DirectChildObservation {
    /// Identity-bound ordinary entry; directory contents have not been traversed.
    Entry(Box<ScannedEntry>),
    /// An explicit no-follow, mount, permission or other unavailable boundary.
    Boundary(BoundaryRecord),
    /// A native observation error that must remain visible in inventory coverage.
    Error(ErrorRecord),
}

#[cfg(all(
    test,
    any(
        all(target_os = "linux", feature = "platform-linux"),
        all(target_os = "macos", feature = "platform-macos"),
        all(windows, feature = "platform-windows"),
    )
))]
mod tests {
    use super::*;
    use crate::HostPlatformScanner;
    use std::collections::BTreeSet;
    use std::fs;

    #[test]
    fn direct_stream_keeps_native_boundaries_without_cumulative_work_or_row_caps() {
        let fixture = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let root = fixture.path().canonicalize().unwrap();
        #[cfg(windows)]
        let root = fixture.path().to_path_buf();
        for n in 0..12 {
            fs::create_dir(root.join(format!("child-{n}"))).unwrap();
        }
        fs::write(root.join("file"), b"observed").unwrap();
        fs::write(root.join("child-0/not-direct"), b"never enumerated").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(root.join("child-0"), root.join("linked")).unwrap();
        let expected = fs::read_dir(&root)
            .unwrap()
            .map(|e| e.unwrap())
            .filter(|e| !e.file_type().unwrap().is_symlink())
            .map(|e| e.path())
            .collect::<BTreeSet<_>>();
        let scanner = DetailRescanner::new(
            HostPlatformScanner::new(),
            ScanResourceLimits {
                max_directory_entries: 1,
                max_directory_bytes: 1,
                max_visited_entries: 1,
                max_directory_batch_entries: 2,
                max_directory_batch_bytes: 64 * 1024,
                ..Default::default()
            },
        );
        let cancel = CancellationToken::new();
        let scan = ScanId::new("streamed-native-inventory");
        let source = scanner.observe_root(root.clone(), &scan, &cancel).unwrap();
        let identity = source.identity.as_ref().unwrap();
        let request = DetailRescanRequest {
            source_scan_id: &scan,
            source_root_identity: identity,
            source_directory_identity: identity,
            directory_locator: source.native_locator.as_ref().unwrap(),
            revision: DecimalU128(1),
            max_rows: 1,
        };
        let mut ids = DetailEntryIdAllocator::new(scan.clone()).unwrap();
        let mut observed = BTreeSet::new();
        let mut boundaries = 0;
        scanner
            .stream_direct_children(request, &mut ids, &cancel, |observation| {
                match observation {
                    DirectChildObservation::Entry(entry) => {
                        observed.insert(PathBuf::from(entry.display_path));
                    }
                    DirectChildObservation::Boundary(_) => boundaries += 1,
                    DirectChildObservation::Error(_) => panic!("fixture observation failed"),
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(observed, expected);
        #[cfg(unix)]
        assert_eq!(boundaries, 1);
        #[cfg(windows)]
        assert_eq!(boundaries, 0);
        let mut delivered = 0;
        let error = scanner
            .stream_direct_children(request, &mut ids, &cancel, |_| {
                delivered += 1;
                if delivered == 2 {
                    Err(DetailRescanError::ResourceLimit)
                } else {
                    Ok(())
                }
            })
            .unwrap_err();
        assert_eq!(error, DetailRescanError::ResourceLimit);
        assert_eq!(delivered, 2);
        let error = scanner
            .stream_direct_children(request, &mut ids, &cancel, |_| {
                cancel.cancel();
                Ok(())
            })
            .unwrap_err();
        assert_eq!(error, DetailRescanError::Cancelled);
    }
}

impl<P: PlatformScanner> DetailRescanner<P> {
    /// Captures only a root's native identity and metadata, without enumerating its children.
    /// The returned directory length is not a recursive size. Reopening still revalidates it.
    /// Supply a distinct scan ID for each independently admitted root.
    pub fn observe_root(
        &self,
        path: std::path::PathBuf,
        scan_id: &ScanId,
        cancel: &CancellationToken,
    ) -> Result<ScannedEntry, DetailRescanError> {
        let root = ScanRoot::new(path).map_err(|_| DetailRescanError::InvalidRequest)?;
        let admission = self
            .platform
            .admit_root(&root, cancel)
            .map_err(map_platform_error)?;
        admission
            .validate_for_root(&root)
            .map_err(|_| DetailRescanError::Unavailable)?;
        self.volume_scope(&admission.metadata, cancel)?;
        let id = ScanEntryId::for_scan_ordinal(scan_id, 1)
            .map_err(|_| DetailRescanError::InvalidRequest)?;
        let identity = scan_object_identity(id.clone(), id, None, &admission.metadata);
        if !identity_is_known(&identity) {
            return Err(DetailRescanError::IdentityUnavailable);
        }
        let component = native_path_component(&identity, &admission.metadata);
        Ok(scanned_entry_from_metadata(
            scan_id,
            &admission.metadata,
            identity,
            native_locator_evidence(
                &admission.root_locator,
                &component,
                &ReopenRecipe::default(),
                &component,
            ),
            complete_coverage(),
        ))
    }

    /// Streams all immediate children through fixed-size batches, without retaining a row index.
    /// Cumulative work is not a memory allowance. Consumers must independently bound disk/output
    /// retention and propagate sink failures; cancellation never reports successful completion.
    /// Native parent handles and batch-bound Windows tokens retain their existing semantics.
    pub fn stream_direct_children<F>(
        &self,
        request: DetailRescanRequest<'_>,
        ids: &mut DetailEntryIdAllocator,
        cancel: &CancellationToken,
        mut sink: F,
    ) -> Result<(), DetailRescanError>
    where
        F: FnMut(DirectChildObservation) -> Result<(), DetailRescanError>,
    {
        self.validate_request(&request, ids)?;
        let mut reopened = self.reopen_target(&request, cancel)?;
        let limits = DirectoryReadLimits {
            max_batch_entries: self.limits.max_directory_batch_entries,
            max_batch_bytes: self.limits.max_directory_batch_bytes,
        };
        if limits.max_batch_entries == 0 || limits.max_batch_bytes == 0 {
            return Err(DetailRescanError::ResourceLimit);
        }
        loop {
            if cancel.is_cancelled() {
                return Err(DetailRescanError::Cancelled);
            }
            let batch = self
                .platform
                .enumerate_children(&mut reopened.target_handle, cancel, limits)
                .map_err(map_platform_error)?;
            let retained = batch.entries.iter().try_fold(0usize, |sum, entry| {
                sum.checked_add(entry.estimated_retained_bytes()?)
            });
            if batch.entries.len() > limits.max_batch_entries
                || retained.is_none_or(|bytes| bytes > limits.max_batch_bytes)
                || (batch.entries.is_empty() && !batch.end_of_directory)
            {
                return Err(DetailRescanError::Unavailable);
            }
            for child in batch.entries {
                if cancel.is_cancelled() {
                    return Err(DetailRescanError::Cancelled);
                }
                let walked = detail_child_observation(
                    &child.path,
                    inspect_detail_child(
                        &self.platform,
                        &reopened.target_handle,
                        &reopened.target_metadata.path,
                        &child,
                        cancel,
                        detail_directory_admission(self.limits.max_frontier_entries, 1),
                        &reopened.scope,
                    ),
                )?;
                let walked = reopened.scope.restrict_child(
                    &self.platform,
                    &reopened.root_metadata,
                    walked,
                )?;
                let metadata = match walked {
                    WalkEntry::Directory(opened) => opened.metadata,
                    WalkEntry::File(metadata) => metadata,
                    WalkEntry::Boundary(boundary) => {
                        sink(DirectChildObservation::Boundary(boundary))?;
                        continue;
                    }
                    WalkEntry::Error(error) => {
                        sink(DirectChildObservation::Error(error))?;
                        continue;
                    }
                    WalkEntry::Link(link) => {
                        let _ = link;
                        // Native no-follow links are an explicit omission, never an ordinary row.
                        sink(DirectChildObservation::Boundary(BoundaryRecord {
                            path: child.path,
                            kind: BoundaryKind::Symlink,
                            reason: ReasonCode::UnsupportedFilesystem,
                            detail: "linked entry not followed by direct inventory".into(),
                        }))?;
                        continue;
                    }
                    WalkEntry::CachedFile(_) => return Err(DetailRescanError::IdentityUnavailable),
                };
                let identity = scan_object_identity(
                    ids.allocate()?,
                    request.source_root_identity.entry_id.clone(),
                    Some(request.source_directory_identity.entry_id.clone()),
                    &metadata,
                );
                if !identity_is_known(&identity) {
                    return Err(DetailRescanError::IdentityUnavailable);
                }
                let component = native_path_component(&identity, &metadata);
                let mut parents = reopened.observed_locator.parent_reopen_recipe.clone();
                parents.push(reopened.observed_locator.entry.clone());
                let entry = scanned_entry_from_metadata(
                    request.source_scan_id,
                    &metadata,
                    identity,
                    native_locator_evidence(
                        request
                            .directory_locator
                            .scan_root_absolute_path
                            .as_ref()
                            .ok_or(DetailRescanError::InvalidRequest)?,
                        &request.directory_locator.scan_root,
                        &parents,
                        &component,
                    ),
                    complete_coverage(),
                );
                sink(DirectChildObservation::Entry(Box::new(entry)))?;
            }
            if batch.end_of_directory {
                return Ok(());
            }
        }
    }
}
