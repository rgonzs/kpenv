use super::{DumpProtection, ProcessProtection, ProtectionReport};
use anyhow::{Context, Result, bail};
use std::{ffi::c_void, ptr};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::{ACL, Authorization::*, DACL_SECURITY_INFORMATION, NO_INHERITANCE},
    System::{
        Diagnostics::Debug::IsDebuggerPresent,
        ErrorReporting::{WER_FAULT_REPORTING_FLAG_NOHEAP, WerGetFlags, WerSetFlags},
        Threading::*,
    },
};

struct LocalAllocation(*mut c_void);
impl Drop for LocalAllocation {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // These buffers are allocated by the Windows security APIs.
            unsafe { LocalFree(self.0) };
        }
    }
}

fn sid(text: &str) -> Result<LocalAllocation> {
    let text: Vec<u16> = text.encode_utf16().chain(Some(0)).collect();
    let mut result = ptr::null_mut();
    // The input is null-terminated and result receives a LocalFree allocation.
    if unsafe { ConvertStringSidToSidW(text.as_ptr(), &mut result) } == 0 {
        return Err(std::io::Error::last_os_error())
            .context("could not construct worker security identity");
    }
    Ok(LocalAllocation(result))
}

fn initial_wer_flags(status: i32, flags: u32) -> Result<u32> {
    const SETTINGS_NOT_FOUND: i32 = 0x80070490u32 as i32;
    match status {
        // A new process may not have initialized its WER settings yet.
        SETTINGS_NOT_FOUND => Ok(0),
        status if status >= 0 => Ok(flags),
        _ => bail!("could not read worker WER settings (HRESULT {status:#x})"),
    }
}

pub(super) fn apply() -> Result<ProtectionReport> {
    // Existing debugger handles cannot be revoked by changing a DACL.
    if unsafe { IsDebuggerPresent() } != 0 {
        bail!("protected resolver cannot run under a debugger")
    }
    let process = unsafe { GetCurrentProcess() };
    let mut flags = 0;
    // Preserve existing reporting settings while requesting no heap collection.
    let status = unsafe { WerGetFlags(process, &mut flags) };
    let flags = initial_wer_flags(status, flags)?;
    let status = unsafe { WerSetFlags(flags | WER_FAULT_REPORTING_FLAG_NOHEAP) };
    if status < 0 {
        bail!("could not exclude the worker heap from WER reports (HRESULT {status:#x})")
    }
    let mut verified = 0;
    if unsafe { WerGetFlags(process, &mut verified) } < 0
        || verified & WER_FAULT_REPORTING_FLAG_NOHEAP == 0
    {
        bail!("worker WER protection could not be verified")
    }
    let everyone = sid("S-1-1-0")?;
    let owner_rights = sid("S-1-3-4")?;
    let mut old_acl: *mut ACL = ptr::null_mut();
    let mut descriptor = ptr::null_mut();
    // The descriptor owns old_acl until it is released below.
    let status = unsafe {
        GetSecurityInfo(
            process,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut old_acl,
            ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(std::io::Error::from_raw_os_error(status as i32))
            .context("could not read worker process permissions");
    }
    let _descriptor = LocalAllocation(descriptor);
    const WRITE_DAC: u32 = 0x00040000;
    const WRITE_OWNER: u32 = 0x00080000;
    let denied = PROCESS_VM_READ
        | PROCESS_VM_WRITE
        | PROCESS_VM_OPERATION
        | PROCESS_CREATE_THREAD
        | PROCESS_DUP_HANDLE
        | PROCESS_SET_INFORMATION
        | PROCESS_CREATE_PROCESS
        | WRITE_DAC
        | WRITE_OWNER;
    let entries = [everyone.0, owner_rights.0].map(|identity| EXPLICIT_ACCESS_W {
        grfAccessPermissions: denied,
        grfAccessMode: DENY_ACCESS,
        grfInheritance: NO_INHERITANCE,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: ptr::null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
            ptstrName: identity.cast(),
        },
    });
    let mut new_acl = ptr::null_mut();
    // All referenced SIDs and the original ACL remain alive during both calls.
    let status = unsafe {
        SetEntriesInAclW(
            entries.len() as u32,
            entries.as_ptr(),
            old_acl,
            &mut new_acl,
        )
    };
    if status != 0 {
        return Err(std::io::Error::from_raw_os_error(status as i32))
            .context("could not construct worker process permissions");
    }
    let _new_acl = LocalAllocation(new_acl.cast());
    let status = unsafe {
        SetSecurityInfo(
            process,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            new_acl,
            ptr::null_mut(),
        )
    };
    if status != 0 {
        return Err(std::io::Error::from_raw_os_error(status as i32))
            .context("could not restrict worker process permissions");
    }
    Ok(ProtectionReport {
        worker_pid: std::process::id(),
        dumps: DumpProtection::WerHeapExcluded,
        process: ProcessProtection::RestrictedDacl,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_wer_settings_preserve_flags_and_reject_other_errors() {
        assert_eq!(initial_wer_flags(0, 0x10).unwrap(), 0x10);
        assert_eq!(initial_wer_flags(0x80070490u32 as i32, 0x10).unwrap(), 0);
        assert!(initial_wer_flags(0x80070005u32 as i32, 0).is_err());
    }
}
