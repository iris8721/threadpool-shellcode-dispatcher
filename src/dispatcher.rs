use crate::pattern::Pattern;
use std::fmt;
use std::mem::{size_of, transmute};
use windows::core::{s, PCSTR};
use windows::Win32::Foundation::{
    CloseHandle, DuplicateHandle, HANDLE, INVALID_HANDLE_VALUE, NTSTATUS,
};
use windows::Win32::System::Diagnostics::Debug::{ReadProcessMemory, WriteProcessMemory};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, MODULEENTRY32W, TH32CS_SNAPMODULE,
    TH32CS_SNAPMODULE32,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
use windows::Win32::System::Memory::{
    SetProcessValidCallTargets, VirtualAllocEx, VirtualFreeEx, VirtualProtectEx,
    CFG_CALL_TARGET_INFO, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READ,
    PAGE_PROTECTION_FLAGS, PAGE_READWRITE,
};
use windows::Win32::System::SystemServices::CFG_CALL_TARGET_VALID;
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, PROCESS_ACCESS_RIGHTS, PROCESS_DUP_HANDLE,
    PROCESS_VM_OPERATION, PROCESS_VM_READ, PROCESS_VM_WRITE,
};

const PAGE_SIZE: usize = 0x1000;
const STATUS_SUCCESS: NTSTATUS = NTSTATUS(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    EmptyCode,
    OpenProcessFailed,
    ResolveFunctionFailed,
    ThreadPoolNotFound,
    CompletionPortNotFound,
    DuplicateHandleFailed,
    AllocationFailed,
    ReadFailed,
    WriteFailed,
    ProtectionFailed,
    CallTargetFailed,
    QueueFailed(NTSTATUS),
    ReclaimFailed,
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyCode => formatter.write_str("code is empty"),
            Self::OpenProcessFailed => formatter.write_str("failed to open target process"),
            Self::ResolveFunctionFailed => {
                formatter.write_str("failed to resolve NtSetIoCompletion")
            }
            Self::ThreadPoolNotFound => formatter.write_str("target thread pool was not found"),
            Self::CompletionPortNotFound => {
                formatter.write_str("target completion port was not found")
            }
            Self::DuplicateHandleFailed => {
                formatter.write_str("failed to duplicate completion-port handle")
            }
            Self::AllocationFailed => formatter.write_str("failed to allocate target memory"),
            Self::ReadFailed => formatter.write_str("failed to read target memory"),
            Self::WriteFailed => formatter.write_str("failed to write target memory"),
            Self::ProtectionFailed => formatter.write_str("failed to protect target memory"),
            Self::CallTargetFailed => {
                formatter.write_str("failed to register the callback with CFG")
            }
            Self::QueueFailed(status) => {
                write!(formatter, "NtSetIoCompletion failed with {status:?}")
            }
            Self::ReclaimFailed => formatter.write_str("failed to reclaim target memory"),
        }
    }
}

impl std::error::Error for Error {}

pub struct Dispatch {
    process: Process,
    base: u64,
    len: usize,
}

impl Dispatch {
    pub fn address(&self) -> u64 {
        self.base
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub unsafe fn reclaim(self) -> Result<(), Error> {
        let reclaimed =
            unsafe { VirtualFreeEx(self.process.handle.0, self.base as *mut _, 0, MEM_RELEASE) }
                .is_ok();
        if reclaimed {
            Ok(())
        } else {
            Err(Error::ReclaimFailed)
        }
    }
}

#[repr(C, align(16))]
struct DispatchObject {
    reserved: [u8; 0x38],
    callback: u64,
    numa_node: u32,
    ideal_processor: u8,
    tail: [u8; 3],
}

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

struct Process {
    pid: u32,
    handle: OwnedHandle,
}

impl Process {
    fn open(pid: u32, access: PROCESS_ACCESS_RIGHTS) -> Result<Self, Error> {
        let handle =
            unsafe { OpenProcess(access, false, pid) }.map_err(|_| Error::OpenProcessFailed)?;
        Ok(Self {
            pid,
            handle: OwnedHandle(handle),
        })
    }

    fn read(&self, address: u64, output: &mut [u8]) -> Result<(), Error> {
        let mut read = 0;
        unsafe {
            ReadProcessMemory(
                self.handle.0,
                address as *const _,
                output.as_mut_ptr().cast(),
                output.len(),
                Some(&mut read),
            )
        }
        .map_err(|_| Error::ReadFailed)?;
        if read == output.len() {
            Ok(())
        } else {
            Err(Error::ReadFailed)
        }
    }

    fn read_u64(&self, address: u64) -> Result<u64, Error> {
        let mut bytes = [0; 8];
        self.read(address, &mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn read_i32(&self, address: u64) -> Result<i32, Error> {
        let mut bytes = [0; 4];
        self.read(address, &mut bytes)?;
        Ok(i32::from_le_bytes(bytes))
    }

    fn write(&self, address: u64, input: &[u8]) -> Result<(), Error> {
        let mut written = 0;
        unsafe {
            WriteProcessMemory(
                self.handle.0,
                address as *mut _,
                input.as_ptr().cast(),
                input.len(),
                Some(&mut written),
            )
        }
        .map_err(|_| Error::WriteFailed)?;
        if written == input.len() {
            Ok(())
        } else {
            Err(Error::WriteFailed)
        }
    }

    fn allocate(&self, size: usize) -> Result<u64, Error> {
        let address = unsafe {
            VirtualAllocEx(
                self.handle.0,
                None,
                size,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        if address.is_null() {
            Err(Error::AllocationFailed)
        } else {
            Ok(address as u64)
        }
    }

    fn protect(
        &self,
        address: u64,
        size: usize,
        protection: PAGE_PROTECTION_FLAGS,
    ) -> Result<(), Error> {
        let mut previous = PAGE_PROTECTION_FLAGS::default();
        unsafe {
            VirtualProtectEx(
                self.handle.0,
                address as *const _,
                size,
                protection,
                &mut previous,
            )
        }
        .map_err(|_| Error::ProtectionFailed)
    }

    fn duplicate(&self, handle: HANDLE) -> Result<OwnedHandle, Error> {
        let mut duplicate = HANDLE::default();
        unsafe {
            DuplicateHandle(
                self.handle.0,
                handle,
                GetCurrentProcess(),
                &mut duplicate,
                0,
                false,
                windows::Win32::Foundation::DUPLICATE_SAME_ACCESS,
            )
        }
        .map_err(|_| Error::DuplicateHandleFailed)?;
        if duplicate.is_invalid() || duplicate.0.is_null() {
            Err(Error::DuplicateHandleFailed)
        } else {
            Ok(OwnedHandle(duplicate))
        }
    }

    fn module(&self, name: &str) -> Option<MODULEENTRY32W> {
        let snapshot =
            unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, self.pid) }
                .ok()?;
        let snapshot = OwnedHandle(snapshot);
        let mut entry = MODULEENTRY32W {
            dwSize: size_of::<MODULEENTRY32W>() as u32,
            ..Default::default()
        };
        unsafe { Module32FirstW(snapshot.0, &mut entry) }.ok()?;
        loop {
            let length = entry
                .szModule
                .iter()
                .position(|&unit| unit == 0)
                .unwrap_or(entry.szModule.len());
            if String::from_utf16_lossy(&entry.szModule[..length]).eq_ignore_ascii_case(name) {
                return Some(entry);
            }
            if unsafe { Module32NextW(snapshot.0, &mut entry) }.is_err() {
                return None;
            }
        }
    }

    fn find_pattern(&self, module: &str, pattern: &Pattern) -> Result<u64, Error> {
        let entry = self.module(module).ok_or(Error::ThreadPoolNotFound)?;
        let base = entry.modBaseAddr as usize as u64;
        let mut image = vec![0; entry.modBaseSize as usize];
        self.read(base, &mut image)?;
        pattern
            .scan(&image)
            .map(|offset| base + offset as u64)
            .ok_or(Error::ThreadPoolNotFound)
    }

    fn resolve_relative(&self, instruction: u64, size: u64) -> Result<u64, Error> {
        let displacement = self.read_i32(instruction + size - 4)?;
        Ok(instruction
            .wrapping_add(size)
            .wrapping_add_signed(i64::from(displacement)))
    }
}

type NtSetIoCompletion = unsafe extern "system" fn(
    HANDLE,
    *mut core::ffi::c_void,
    *mut core::ffi::c_void,
    NTSTATUS,
    u32,
) -> NTSTATUS;

pub fn send(pid: u32, code: &[u8]) -> Result<Dispatch, Error> {
    if code.is_empty() {
        return Err(Error::EmptyCode);
    }
    let process = Process::open(
        pid,
        PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_DUP_HANDLE,
    )?;
    let set_completion: NtSetIoCompletion = unsafe {
        let ntdll = GetModuleHandleA(PCSTR(s!("ntdll.dll").as_ptr()))
            .map_err(|_| Error::ResolveFunctionFailed)?;
        transmute(
            GetProcAddress(ntdll, PCSTR(s!("NtSetIoCompletion").as_ptr()))
                .ok_or(Error::ResolveFunctionFailed)?,
        )
    };

    let pattern = Pattern::parse("48 3B 0D ? ? ? ? 0F 84 ? ? ? ? 48 3B 0D")
        .map_err(|_| Error::ThreadPoolNotFound)?;
    let reference = process.find_pattern("ntdll.dll", &pattern)?;
    let global_pool = process
        .read_u64(process.resolve_relative(reference, 7)?)
        .map_err(|_| Error::ThreadPoolNotFound)?;
    if global_pool == 0 {
        return Err(Error::ThreadPoolNotFound);
    }

    let completion_port = process
        .read_u64(global_pool + 0x40)
        .map_err(|_| Error::CompletionPortNotFound)?;
    if completion_port == 0 || completion_port == INVALID_HANDLE_VALUE.0 as u64 {
        return Err(Error::CompletionPortNotFound);
    }
    let local_port = process.duplicate(HANDLE(completion_port as *mut _))?;

    let code_size = code.len().next_multiple_of(PAGE_SIZE);
    let allocation_size = PAGE_SIZE + code_size;
    let base = process.allocate(allocation_size)?;
    let callback = base + PAGE_SIZE as u64;
    let object = DispatchObject {
        reserved: [0; 0x38],
        callback,
        numa_node: 0,
        ideal_processor: 0,
        tail: [0; 3],
    };
    let object_bytes = unsafe {
        std::slice::from_raw_parts(
            (&object as *const DispatchObject).cast(),
            size_of::<DispatchObject>(),
        )
    };

    let prepare = (|| {
        process.write(base, object_bytes)?;
        process.write(callback, code)?;
        process.protect(callback, code_size, PAGE_EXECUTE_READ)?;
        let mut target = [CFG_CALL_TARGET_INFO {
            Offset: 0,
            Flags: CFG_CALL_TARGET_VALID as usize,
        }];
        unsafe {
            SetProcessValidCallTargets(
                process.handle.0,
                callback as *const _,
                code_size,
                &mut target,
            )
        }
        .map_err(|_| Error::CallTargetFailed)
    })();
    if let Err(error) = prepare {
        unsafe {
            let _ = VirtualFreeEx(process.handle.0, base as *mut _, 0, MEM_RELEASE);
        }
        return Err(error);
    }

    let status = unsafe {
        set_completion(
            local_port.0,
            base as *mut _,
            std::ptr::null_mut(),
            STATUS_SUCCESS,
            0,
        )
    };
    if status != STATUS_SUCCESS {
        unsafe {
            let _ = VirtualFreeEx(process.handle.0, base as *mut _, 0, MEM_RELEASE);
        }
        return Err(Error::QueueFailed(status));
    }

    Ok(Dispatch {
        process,
        base,
        len: allocation_size,
    })
}
