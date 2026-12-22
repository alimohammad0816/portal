//! OpenVPN runs in a job that ends with the daemon, however that happens.
//! Windows wouldn't stop it otherwise.

use std::os::windows::io::RawHandle;
use std::sync::OnceLock;

use tracing::warn;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject,
};

struct Job(HANDLE);

// SAFETY: a job's handle may be used from any thread.
unsafe impl Send for Job {}
// SAFETY: as above.
unsafe impl Sync for Job {}

fn job() -> Option<&'static Job> {
    // Never closed: the system does that when the daemon is gone, and then
    // ends what's in it.
    static JOB: OnceLock<Option<Job>> = OnceLock::new();
    JOB.get_or_init(|| {
        // SAFETY: a plain structure, as long as the call is told.
        unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if job.is_null() {
                return None;
            }
            let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast(),
                size_of_val(&limits) as u32,
            );
            (ok != 0).then_some(Job(job))
        }
    })
    .as_ref()
}

/// End this process together with the daemon.
pub fn adopt(process: RawHandle) {
    // SAFETY: the caller's handle is open.
    let ok = job().is_some_and(|j| unsafe { AssignProcessToJobObject(j.0, process) } != 0);
    if !ok {
        warn!(
            "OpenVPN might outlive a crash: {}",
            std::io::Error::last_os_error()
        );
    }
}
