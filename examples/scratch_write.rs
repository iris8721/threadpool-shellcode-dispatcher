use std::time::{Duration, Instant};
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows::Win32::System::Memory::{VirtualAllocEx, MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_VM_OPERATION, PROCESS_VM_READ};

fn main() {
    let mut arguments = std::env::args().skip(1);
    let pid = arguments
        .next()
        .and_then(|value| value.parse().ok())
        .expect("usage: scratch_write <pid>");
    let process = unsafe { OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_READ, false, pid) }
        .expect("failed to open process");
    let scratch = unsafe {
        VirtualAllocEx(
            process,
            None,
            0x1000,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    } as u64;
    assert_ne!(scratch, 0, "failed to allocate scratch page");

    let expected = 0xc0ffee_0001u64;
    let mut code = vec![0x48, 0xb9];
    code.extend_from_slice(&scratch.to_le_bytes());
    code.extend_from_slice(&[0x48, 0xb8]);
    code.extend_from_slice(&expected.to_le_bytes());
    code.extend_from_slice(&[0x48, 0x89, 0x01, 0x31, 0xc0, 0xc3]);
    let dispatch = courier::send(pid, &code).expect("dispatch failed");

    let deadline = Instant::now() + Duration::from_secs(2);
    let observed = loop {
        let mut bytes = [0; 8];
        let mut read = 0;
        let succeeded = unsafe {
            ReadProcessMemory(
                process,
                scratch as *const _,
                bytes.as_mut_ptr().cast(),
                bytes.len(),
                Some(&mut read),
            )
        }
        .is_ok();
        if succeeded && read == bytes.len() && u64::from_le_bytes(bytes) == expected {
            break true;
        }
        if Instant::now() >= deadline {
            break false;
        }
        std::thread::sleep(Duration::from_millis(25));
    };

    unsafe {
        dispatch
            .reclaim()
            .expect("failed to reclaim dispatch memory");
        let _ = CloseHandle(process);
    }
    assert!(observed, "callback did not update the scratch page");
}
