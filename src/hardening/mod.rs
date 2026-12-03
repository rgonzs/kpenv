use anyhow::Result;
use serde::{Deserialize, Serialize};

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DumpProtection {
    CoreDisabled,
    WerHeapExcluded,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessProtection {
    DenyAttach,
    NotDumpable,
    RestrictedDacl,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectionReport {
    pub worker_pid: u32,
    pub dumps: DumpProtection,
    pub process: ProcessProtection,
}

#[cfg(windows)]
mod windows;

pub fn apply() -> Result<ProtectionReport> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        use anyhow::{Context, bail};
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // Restrictions apply only to this disposable resolver process.
        if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("could not disable worker core dumps");
        }
        let mut actual = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // Verify the effective limit rather than assuming the call worked.
        if unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut actual) } != 0
            || actual.rlim_cur != 0
            || actual.rlim_max != 0
        {
            bail!("worker core dump protection could not be verified")
        }
        #[cfg(target_os = "macos")]
        let process = {
            // macOS rejects future debugger attachment to this process.
            if unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) } != 0 {
                return Err(std::io::Error::last_os_error())
                    .context("could not restrict worker debugger attachment");
            }
            ProcessProtection::DenyAttach
        };
        #[cfg(target_os = "linux")]
        let process = {
            // Non-dumpable processes restrict ptrace and /proc memory access.
            if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
                return Err(std::io::Error::last_os_error())
                    .context("could not restrict worker memory access");
            }
            if unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) } != 0 {
                bail!("worker dumpability protection could not be verified")
            }
            ProcessProtection::NotDumpable
        };
        Ok(ProtectionReport {
            worker_pid: std::process::id(),
            dumps: DumpProtection::CoreDisabled,
            process,
        })
    }
    #[cfg(windows)]
    {
        windows::apply()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        anyhow::bail!("protected resolution is not supported on this operating system")
    }
}
