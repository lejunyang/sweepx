//! Read-only observations of running processes and of the processes that hold one object open.
//!
//! Nothing here needs elevation. Processes that cannot be queried are left out, and only
//! processes of the caller's own logon session count: services such as search indexing or virus
//! scanning open files for moments and do not mean that a program is being used. An observation
//! is never a lock. Another process can open the object right after it was read.

use std::ffi::OsString;
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use windows_sys::Wdk::Storage::FileSystem::{
    FileProcessIdsUsingFileInformation, NtQueryInformationFile,
};
use windows_sys::Wdk::System::Threading::{
    NtQueryInformationProcess, ProcessCommandLineInformation,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_NO_MORE_FILES, HANDLE, INVALID_HANDLE_VALUE, RtlNtStatusToDosError,
    STATUS_BUFFER_OVERFLOW, STATUS_BUFFER_TOO_SMALL, STATUS_INFO_LENGTH_MISMATCH, UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcessId, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};

/// Upper bound for one process or command-line answer; larger answers are refused.
const MAX_ANSWER_BYTES: usize = 1024 * 1024;
/// More processes than this is not an ordinary desktop, and the listing is refused.
const MAX_PROCESSES: usize = 65_536;

/// One running process of the caller's logon session.
#[derive(Debug, Clone)]
pub struct RunningProcess {
    /// Process ID, valid only as long as the process runs.
    pub id: u32,
    /// Executable file name, for example `chrome.exe`.
    pub name: String,
}

struct Owned(HANDLE);
impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: this wrapper is the only owner of a handle a successful open returned.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

fn session_of(id: u32) -> Option<u32> {
    let mut session = 0;
    // SAFETY: the output points to a live local integer.
    (unsafe { ProcessIdToSessionId(id, &mut session) } != 0).then_some(session)
}

/// Lists the processes of the caller's logon session, itself included.
pub fn running_processes() -> io::Result<Vec<RunningProcess>> {
    // SAFETY: no pointers are passed; the result is checked and then owned.
    let own = session_of(unsafe { GetCurrentProcessId() }).ok_or_else(io::Error::last_os_error)?;
    // SAFETY: as above.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let snapshot = Owned(snapshot);
    // SAFETY: an all-zero PROCESSENTRY32W is valid; its size field is set before use.
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
    let mut processes = Vec::new();
    // SAFETY: the snapshot stays open and the entry is a live, correctly sized structure.
    let mut more = unsafe { Process32FirstW(snapshot.0, &mut entry) };
    while more != 0 {
        if processes.len() >= MAX_PROCESSES {
            return Err(io::Error::other("too many processes"));
        }
        if session_of(entry.th32ProcessID) == Some(own) {
            let length = entry
                .szExeFile
                .iter()
                .position(|unit| *unit == 0)
                .unwrap_or(entry.szExeFile.len());
            processes.push(RunningProcess {
                id: entry.th32ProcessID,
                name: String::from_utf16_lossy(&entry.szExeFile[..length]),
            });
        }
        // SAFETY: as for the first call.
        more = unsafe { Process32NextW(snapshot.0, &mut entry) };
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() != Some(ERROR_NO_MORE_FILES as i32) || processes.is_empty() {
        return Err(error);
    }
    Ok(processes)
}

/// Executable path and command line of one process. Parts the system does not reveal are empty.
pub fn process_invocation(id: u32) -> (OsString, OsString) {
    // SAFETY: no pointers are passed; a null result means that the process cannot be queried.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, id) };
    if handle.is_null() {
        return Default::default();
    }
    let handle = Owned(handle);
    let mut image = vec![0u16; 32_768];
    let mut length = image.len() as u32;
    // SAFETY: the buffer holds `length` units and the process handle stays open.
    let known =
        unsafe { QueryFullProcessImageNameW(handle.0, 0, image.as_mut_ptr(), &mut length) } != 0;
    let image = if known {
        OsString::from_wide(&image[..length as usize])
    } else {
        OsString::new()
    };
    (image, command_line(&handle).unwrap_or_default())
}

fn command_line(process: &Owned) -> Option<OsString> {
    // u64 storage keeps the UNICODE_STRING at the start aligned.
    let mut storage = vec![0u64; 512];
    loop {
        let bytes = storage.len() * size_of::<u64>();
        let mut needed = 0;
        // SAFETY: the output points to `bytes` writable, aligned bytes; the handle stays open.
        let status = unsafe {
            NtQueryInformationProcess(
                process.0,
                ProcessCommandLineInformation,
                storage.as_mut_ptr().cast(),
                bytes as u32,
                &mut needed,
            )
        };
        if needs_more(status) && (bytes..MAX_ANSWER_BYTES).contains(&(needed as usize)) {
            storage.resize(needed as usize / size_of::<u64>() + 1, 0);
            continue;
        }
        if status < 0 {
            return None;
        }
        // SAFETY: success places a UNICODE_STRING at the start of the aligned buffer.
        let text = unsafe { storage.as_ptr().cast::<UNICODE_STRING>().read() };
        let start = storage.as_ptr() as usize;
        let from = (text.Buffer as usize).checked_sub(start)?;
        let to = from.checked_add(text.Length as usize)?;
        if to > bytes || !text.Length.is_multiple_of(2) || !(text.Buffer as usize).is_multiple_of(2)
        {
            return None;
        }
        // SAFETY: the string lies inside the live buffer, checked above.
        let units =
            unsafe { std::slice::from_raw_parts(text.Buffer, usize::from(text.Length) / 2) };
        return Some(OsString::from_wide(units));
    }
}

fn needs_more(status: i32) -> bool {
    matches!(
        status,
        STATUS_INFO_LENGTH_MISMATCH | STATUS_BUFFER_TOO_SMALL | STATUS_BUFFER_OVERFLOW
    )
}

/// IDs of the processes that hold this file or directory open, from any session, without the
/// caller itself. A link is asked about itself and never followed.
pub fn object_users(path: &Path) -> io::Result<Vec<u32>> {
    let object = std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    // FILE_PROCESS_IDS_USING_FILE_INFORMATION is a u32 count, padding, then pointer-sized IDs.
    let mut storage = vec![0usize; 64];
    loop {
        let bytes = storage.len() * size_of::<usize>();
        // SAFETY: an all-zero status block is valid output storage.
        let mut block: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
        // SAFETY: the output points to `bytes` writable, aligned bytes; the file stays open.
        let status = unsafe {
            NtQueryInformationFile(
                object.as_raw_handle(),
                &mut block,
                storage.as_mut_ptr().cast(),
                bytes as u32,
                FileProcessIdsUsingFileInformation,
            )
        };
        if needs_more(status) && bytes < MAX_ANSWER_BYTES {
            storage.resize(storage.len() * 2, 0);
            continue;
        }
        if status < 0 {
            // SAFETY: a pure status translation without pointers.
            let code = unsafe { RtlNtStatusToDosError(status) };
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        // SAFETY: the count is the first field of the aligned answer.
        let count = unsafe { storage.as_ptr().cast::<u32>().read() } as usize;
        // SAFETY: no pointers are passed.
        let own = unsafe { GetCurrentProcessId() } as usize;
        return Ok(storage[1..]
            .iter()
            .take(count)
            .filter(|id| **id != own)
            .filter_map(|id| u32::try_from(*id).ok())
            .collect());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    #[test]
    fn a_program_is_found_by_its_command_line_open_file_and_working_directory() {
        let fixture = tempfile::tempdir().unwrap();
        let held = fixture.path().join("held file.txt");
        let free = fixture.path().join("free.txt");
        std::fs::write(&held, b"held").unwrap();
        std::fs::write(&free, b"free").unwrap();
        // `sort` keeps its redirected output open while it waits for input.
        let mut child = Command::new("cmd.exe")
            .args(["/d", "/c", "sort", "/rec", "4096"])
            .current_dir(fixture.path())
            .stdin(Stdio::piped())
            .stdout(std::fs::File::options().append(true).open(&held).unwrap())
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(500));
        let running = running_processes().unwrap();
        let of_file = object_users(&held).unwrap();
        let of_directory = object_users(fixture.path()).unwrap();
        let of_free = object_users(&free).unwrap();
        let (image, command) = process_invocation(child.id());
        drop(child.stdin.take());
        child.wait().unwrap();

        assert!(running.iter().any(
            |process| process.id == child.id() && process.name.eq_ignore_ascii_case("cmd.exe")
        ));
        assert!(of_file.contains(&child.id()), "{of_file:?}");
        assert!(of_directory.contains(&child.id()), "{of_directory:?}");
        assert!(of_free.is_empty(), "{of_free:?}");
        assert!(image.to_string_lossy().to_lowercase().ends_with("cmd.exe"));
        assert!(command.to_string_lossy().contains("/rec"), "{command:?}");
    }

    #[test]
    fn missing_objects_and_ended_processes_are_not_mistaken_for_users() {
        let fixture = tempfile::tempdir().unwrap();
        assert_eq!(
            object_users(&fixture.path().join("absent"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        let (image, command) = process_invocation(u32::MAX - 3);
        assert!(image.is_empty() && command.is_empty());
    }
}
