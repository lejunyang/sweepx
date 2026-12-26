//! Private access to the SweepX state directory: retained native handles, owner and permission
//! checks, and a shared size limit for everything kept there.

/// Retained native directory handles and resource admission for private state.
#[cfg(any(unix, windows))]
pub mod native;
#[cfg(any(unix, windows))]
pub mod state_directory;
#[cfg(any(windows, test))]
mod windows_state_policy;
/// Windows state-directory security checks, shared with application state admission.
#[cfg(windows)]
pub mod windows_state_security;

/// Upper bound for the summed length of all files in the state directory.
pub const STATE_DIRECTORY_BYTE_CAP: u64 = 512 * 1024 * 1024;
