//! Directories whose loss would take a system, a user profile or SweepX's own records with it.
//!
//! The list is checked for every Trash and direct-deletion target. Rule roots can come from
//! configurable locations such as `HF_HUB_CACHE`, so a matching rule never replaces this check.

use std::path::{Component, Path, PathBuf};

/// Resolved protection scope for one check. Paths are compared with their canonical spelling,
/// so letter case, Windows short names and linked ancestors cannot hide a match.
#[derive(Default)]
struct Protected {
    /// Refused together with every ancestor; ordinary contents stay available.
    roots: Vec<PathBuf>,
    /// Refused together with every ancestor and everything inside.
    trees: Vec<PathBuf>,
}

impl Protected {
    fn covers(&self, path: &Path) -> bool {
        let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let spellings = |root: &PathBuf| {
            [Some(root.clone()), std::fs::canonicalize(root).ok()]
                .into_iter()
                .flatten()
        };
        self.roots
            .iter()
            .chain(&self.trees)
            .flat_map(spellings)
            .any(|root| root.starts_with(path) || root.starts_with(&resolved))
            || self
                .trees
                .iter()
                .flat_map(spellings)
                .any(|tree| path.starts_with(&tree) || resolved.starts_with(&tree))
    }
}

/// Whether `path` must never be moved to Trash or deleted.
pub(super) fn is_protected(path: &Path) -> bool {
    // A filesystem or drive root has no parent on any platform.
    if path.parent().is_none() || in_volume_metadata(path) {
        return true;
    }
    #[cfg(target_os = "macos")]
    if let Ok(inside) = path.strip_prefix("/System/Volumes/Data") {
        // The Data volume shows the same user files under a second name. Apply the ordinary
        // rules to that name instead of refusing the whole `/System` tree.
        return inside.as_os_str().is_empty() || is_protected(&Path::new("/").join(inside));
    }
    current().covers(path)
}

/// `$Recycle.Bin` and `System Volume Information` exist once at the top of every Windows volume.
fn in_volume_metadata(path: &Path) -> bool {
    if !cfg!(windows) {
        return false;
    }
    path.components()
        .find_map(|component| match component {
            Component::Normal(name) => Some(name.to_string_lossy().into_owned()),
            _ => None,
        })
        .is_some_and(|name| {
            ["$recycle.bin", "system volume information"].contains(&name.to_lowercase().as_str())
        })
}

fn variable(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

#[cfg(unix)]
fn current() -> Protected {
    let mut protected = Protected {
        roots: ["/bin", "/home", "/tmp", "/var"]
            .map(PathBuf::from)
            .to_vec(),
        trees: [
            "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/root", "/run", "/sbin", "/sys",
            "/usr",
        ]
        .map(PathBuf::from)
        .to_vec(),
    };
    #[cfg(target_os = "macos")]
    {
        protected.roots.extend(
            [
                "/Applications",
                "/Library",
                "/Users",
                "/Users/Shared",
                "/Volumes",
                "/opt",
                "/private/tmp",
                "/private/var",
            ]
            .map(PathBuf::from),
        );
        protected
            .trees
            .extend(["/System", "/private/etc"].map(PathBuf::from));
    }
    let home = variable("HOME");
    let state = variable("XDG_STATE_HOME")
        .or_else(|| home.as_ref().map(|home| home.join(".local/state")))
        .map(|state| state.join("sweepx"));
    // Trashing the Trash itself, or something already inside it, cannot be undone.
    #[cfg(target_os = "macos")]
    let trash = home.as_ref().map(|home| home.join(".Trash"));
    #[cfg(not(target_os = "macos"))]
    let trash = variable("XDG_DATA_HOME")
        .or_else(|| home.as_ref().map(|home| home.join(".local/share")))
        .map(|data| data.join("Trash"));
    protected.trees.extend(state.into_iter().chain(trash));
    protected.roots.extend(home);
    protected
}

#[cfg(windows)]
fn current() -> Protected {
    use windows::Win32::UI::Shell::{
        FOLDERID_LocalAppData, FOLDERID_Profile, FOLDERID_ProgramData, FOLDERID_ProgramFiles,
        FOLDERID_ProgramFilesX86, FOLDERID_Public, FOLDERID_RoamingAppData, FOLDERID_UserProfiles,
        FOLDERID_Windows,
    };
    // Windows itself is authoritative; variables cover a session where that lookup fails.
    let mut roots: Vec<PathBuf> = [
        &FOLDERID_Profile,
        &FOLDERID_UserProfiles,
        &FOLDERID_Public,
        &FOLDERID_ProgramFiles,
        &FOLDERID_ProgramFilesX86,
        &FOLDERID_ProgramData,
        &FOLDERID_RoamingAppData,
        &FOLDERID_LocalAppData,
    ]
    .into_iter()
    .filter_map(known_folder)
    .collect();
    roots.extend(
        [
            "USERPROFILE",
            "HOME",
            "PUBLIC",
            "ProgramFiles",
            "ProgramFiles(x86)",
            "ProgramW6432",
            "ProgramData",
            "APPDATA",
            "LOCALAPPDATA",
        ]
        .into_iter()
        .filter_map(variable),
    );
    let mut trees: Vec<PathBuf> = known_folder(&FOLDERID_Windows)
        .into_iter()
        .chain(variable("SystemRoot"))
        .collect();
    trees.extend(
        known_folder(&FOLDERID_LocalAppData)
            .into_iter()
            .chain(variable("LOCALAPPDATA"))
            .map(|base| base.join("sweepx").join("state")),
    );
    Protected { roots, trees }
}

/// Current locations of the user's primary folders, which OneDrive or a policy may redirect.
#[cfg(windows)]
pub(super) fn primary_user_folders() -> Vec<PathBuf> {
    use windows::Win32::UI::Shell::{
        FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_Downloads, FOLDERID_Music,
        FOLDERID_Pictures, FOLDERID_SkyDrive, FOLDERID_Videos,
    };
    [
        &FOLDERID_Desktop,
        &FOLDERID_Documents,
        &FOLDERID_Downloads,
        &FOLDERID_Pictures,
        &FOLDERID_Videos,
        &FOLDERID_Music,
        &FOLDERID_SkyDrive,
    ]
    .into_iter()
    .filter_map(known_folder)
    .collect()
}

#[cfg(windows)]
fn known_folder(id: &windows::core::GUID) -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::UI::Shell::{KF_FLAG_DONT_VERIFY, SHGetKnownFolderPath};
    // SAFETY: a null token selects the current user. The returned string is NUL-terminated,
    // read once and then released with the documented allocator.
    unsafe {
        let raw = SHGetKnownFolderPath(id, KF_FLAG_DONT_VERIFY, None).ok()?;
        let path = PathBuf::from(std::ffi::OsString::from_wide(raw.as_wide()));
        CoTaskMemFree(Some(raw.0.cast()));
        path.is_absolute().then_some(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roots_refuse_ancestors_and_trees_also_refuse_contents() {
        let owner = tempfile::tempdir().unwrap();
        let base = owner.path();
        let profile = base.join("Users").join("me");
        let system = base.join("Windows");
        for path in [&profile.join("cache"), &system.join("System32")] {
            std::fs::create_dir_all(path).unwrap();
        }
        let protected = Protected {
            roots: vec![profile.clone()],
            trees: vec![system.clone()],
        };
        for path in [
            base.to_path_buf(),
            base.join("Users"),
            profile.clone(),
            system.clone(),
            system.join("System32"),
            system.join("absent"),
        ] {
            assert!(protected.covers(&path), "{}", path.display());
        }
        for path in [
            profile.join("cache"),
            base.join("Users/other"),
            base.join("Windows.old"),
        ] {
            assert!(!protected.covers(&path), "{}", path.display());
        }
        #[cfg(unix)]
        {
            let alias = base.join("alias");
            std::os::unix::fs::symlink(base.join("Users"), &alias).unwrap();
            assert!(protected.covers(&alias.join("me")));
            assert!(!protected.covers(&alias.join("me/cache")));
        }
        #[cfg(windows)]
        assert!(protected.covers(&base.join("USERS").join("ME")));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_top_level_directories_are_refused_without_blocking_their_contents() {
        for path in [
            "/Applications",
            "/Library",
            "/System",
            "/System/Library/CoreServices",
            "/Users",
            "/Volumes",
            "/private",
            "/private/var",
            "/System/Volumes/Data",
            "/System/Volumes/Data/Users",
        ] {
            assert!(is_protected(Path::new(path)), "{path}");
        }
        for path in [
            "/Library/Caches/example",
            "/Users/example/project/target",
            "/System/Volumes/Data/Users/example/project/target",
        ] {
            assert!(!is_protected(Path::new(path)), "{path}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_system_and_profile_directories_are_refused_without_blocking_their_contents() {
        use windows::Win32::UI::Shell::{FOLDERID_Profile, FOLDERID_Windows};
        let profile = known_folder(&FOLDERID_Profile).unwrap();
        let system = known_folder(&FOLDERID_Windows).unwrap();
        let local = variable("LOCALAPPDATA").unwrap();
        for path in [
            PathBuf::from(r"C:\"),
            PathBuf::from(r"D:\$RECYCLE.BIN\S-1-5-21"),
            PathBuf::from(r"D:\System Volume Information"),
            profile.clone(),
            profile.parent().unwrap().to_path_buf(),
            system.clone(),
            system.join("System32"),
            variable("ProgramFiles").unwrap(),
            variable("ProgramData").unwrap(),
            local.clone(),
            local.join("sweepx"),
            local.join(r"sweepx\state\operations"),
        ] {
            assert!(is_protected(&path), "{}", path.display());
        }
        for path in [
            profile.join(r"project\target"),
            local.join(r"D3DSCache"),
            variable("ProgramFiles").unwrap().join("Example"),
            PathBuf::from(r"D:\projects\$recycle.bin-notes"),
        ] {
            assert!(!is_protected(&path), "{}", path.display());
        }
    }
}
