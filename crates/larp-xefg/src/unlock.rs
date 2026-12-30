// SPDX-License-Identifier: GPL-3.0-or-later
//
// Intel `libxess_fg.dll` multi-frame unlock.
// Adapted for VODKA Continued from OptiScaler / AMD-NR `XeFGUnlock`,
// Coldwood1026 `XeFGPacing.h`, `HJY-hajiyang/VDL-FSR`, and Siley's
// XeSS 3x/4x patch.

//! Intel `libxess_fg.dll` multi-frame unlock (1.3.1.78 / XeSS SDK 3.0.1 / 3.0.2).
//!
//! Opt-in only: [`unlock_opted_in`] returns `false` unless
//! `LARP_XESS_MFG_UNLOCK` is explicitly set to `1`, `on`, `true`, or `yes`.
//!
//! Before modifying executable code, headers are checked through
//! `VirtualQuery`, every patch RVA is bounds-checked against `SizeOfImage`,
//! original bytes are copied into owned `Vec<u8>` buffers (no `&'static [u8]`
//! aliasing of mutable code pages), and `FlushInstructionCache` runs before
//! restoring page protection.

use std::ffi::c_void;
use std::ptr;
use std::sync::OnceLock;

use windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache;
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READWRITE, PAGE_GUARD, PAGE_NOACCESS,
    VirtualProtect, VirtualQuery,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

/// The only provider build this patch table was verified against.
pub(crate) const BUILD_NAME: &str = "libxess_fg.dll 1.3.1.78 (XeSS SDK 3.0.1 / 3.0.2)";
pub(crate) const BUILD_TIMESTAMP: u32 = 0x69cb_0f4d;
pub(crate) const BUILD_SIZE_OF_IMAGE: u32 = 0x015e_d000;

const DOS_MAGIC: u16 = 0x5a4d;
const PE_SIGNATURE: u32 = 0x0000_4550;
const PE32_PLUS_MAGIC: u16 = 0x020b;
const LFANEW_OFFSET: usize = 0x3c;
const LFANEW_MIN: usize = 0x40;
const LFANEW_MAX: usize = 0x10000;
const NT_TIMESTAMP_OFFSET: usize = 8;
const NT_OPTIONAL_OFFSET: usize = 24;
const NT_SIZE_OF_IMAGE_OFFSET: usize = NT_OPTIONAL_OFFSET + 56;
const NT_MIN_HEADER_LEN: usize = NT_SIZE_OF_IMAGE_OFFSET + 4;

const P1_OFFSET: u32 = 0x20da4f;
const P1_EXPECTED: &[u8] = &[0x0f, 0x85, 0xcc, 0x00, 0x00, 0x00];
const P1_PATCHED: &[u8] = &[0xe9, 0xcd, 0x00, 0x00, 0x00, 0x90];
const P1_NAME: &str = "U1/frame-count-fallback";

const P2_OFFSET: u32 = 0x1a5de4;
const P2_EXPECTED: &[u8] = &[0x74, 0x09];
const P2_PATCHED: &[u8] = &[0xeb, 0x06];
const P2_NAME: &str = "U2/model-downgrade";

const P3_OFFSET: u32 = 0x1a517d;
const P3_EXPECTED: &[u8] = &[0xbb, 0x03, 0x00, 0x00, 0x00];
const P3_NAME: &str = "U3/default-ceiling";

const P4_OFFSET: u32 = 0x1a45c2;
const P4_EXPECTED: &[u8] = &[0xc7, 0x87, 0x6c, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00];
const P4_NAME: &str = "U4/override-clamp";

const P5_OFFSET: u32 = 0x20973b;
const P5_EXPECTED: &[u8] = &[0xb8, 0x01, 0x00, 0x00, 0x00];
const P5_NAME: &str = "U5/reported-maximum";

struct Plan {
    name: &'static str,
    offset: u32,
    expected: &'static [u8],
    patched: Vec<u8>,
}

struct PatchRecord {
    offset: u32,
    expected: &'static [u8],
}

/// Handle describing successfully applied unlock patches so they can be
/// rolled back cleanly if pacing installation fails.
pub(crate) struct AppliedPatch {
    pub(crate) build: &'static str,
    pub(crate) max_interpolated: u32,
    records: Vec<PatchRecord>,
}

struct WriteError {
    message: String,
    wrote: bool,
    prev_protect: u32,
}

fn plan(frames: u32) -> [Plan; 5] {
    let n = frames.to_le_bytes();
    [
        Plan {
            name: P1_NAME,
            offset: P1_OFFSET,
            expected: P1_EXPECTED,
            patched: P1_PATCHED.to_vec(),
        },
        Plan {
            name: P2_NAME,
            offset: P2_OFFSET,
            expected: P2_EXPECTED,
            patched: P2_PATCHED.to_vec(),
        },
        Plan {
            name: P3_NAME,
            offset: P3_OFFSET,
            expected: P3_EXPECTED,
            patched: [b"\xbb".as_slice(), &n].concat(),
        },
        Plan {
            name: P4_NAME,
            offset: P4_OFFSET,
            expected: P4_EXPECTED,
            patched: [b"\xc7\x87\x6c\x01\x00\x00".as_slice(), &n].concat(),
        },
        Plan {
            name: P5_NAME,
            offset: P5_OFFSET,
            expected: P5_EXPECTED,
            patched: [b"\xb8".as_slice(), &n].concat(),
        },
    ]
}

fn parse_opt_in(value: Option<&str>) -> bool {
    matches!(
        value.unwrap_or_default().trim().to_ascii_lowercase().as_str(),
        "1" | "on" | "true" | "yes"
    )
}

/// Returns `true` only when `LARP_XESS_MFG_UNLOCK` is explicitly set to
/// `1`, `on`, `true`, or `yes` (ASCII case-insensitive, trimmed).
pub fn unlock_opted_in() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| parse_opt_in(std::env::var("LARP_XESS_MFG_UNLOCK").ok().as_deref()))
}

fn check_mapped_readable(ptr: *const u8, min_len: usize) -> Result<usize, String> {
    if ptr.is_null() {
        return Err("null address while verifying PE headers".to_owned());
    }
    // SAFETY: `VirtualQuery` inspects virtual memory metadata without reading `ptr`.
    let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
    let queried = unsafe { VirtualQuery(ptr.cast(), &mut mbi, size_of_val(&mbi)) };
    if queried == 0 {
        return Err(format!("VirtualQuery failed for {ptr:p}"));
    }
    if mbi.State != MEM_COMMIT {
        return Err(format!("PE header region at {ptr:p} is not committed"));
    }
    if (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0 {
        return Err(format!("PE header region at {ptr:p} is not readable"));
    }
    let region_start = mbi.BaseAddress as usize;
    let region_end = region_start
        .checked_add(mbi.RegionSize)
        .ok_or_else(|| "PE header region size overflow".to_owned())?;
    let addr = ptr as usize;
    if addr < region_start || addr >= region_end {
        return Err(format!("PE header address {ptr:p} outside queried region"));
    }
    let available = region_end - addr;
    if available < min_len {
        return Err(format!(
            "PE header region at {ptr:p} too small ({available} < {min_len} bytes)"
        ));
    }
    Ok(available)
}

/// Verifies `offset + len <= size_of_image` without overflow.
pub(crate) fn check_rva(
    size_of_image: u32,
    offset: u32,
    len: usize,
    label: &str,
) -> Result<(), String> {
    let end = (offset as usize)
        .checked_add(len)
        .ok_or_else(|| format!("{label}: RVA {offset:#x} + {len} overflows"))?;
    if end > size_of_image as usize {
        return Err(format!(
            "{label}: RVA range {offset:#x}..{end:#x} exceeds SizeOfImage {size_of_image:#x}"
        ));
    }
    Ok(())
}

/// Copies `len` bytes out of `base + offset` into an owned buffer so no
/// long-lived slice aliases mutable executable memory.
///
/// # Safety
/// Caller must ensure `base + offset .. base + offset + len` is committed,
/// readable, and remains mapped for the duration of the copy.
pub(crate) unsafe fn read_bytes(base: *const u8, offset: u32, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    // SAFETY: caller validated bounds and readability.
    unsafe {
        ptr::copy_nonoverlapping(base.add(offset as usize), out.as_mut_ptr(), len);
    }
    out
}

fn verify_pe32_plus_expected(
    base: *const u8,
    expected_timestamp: u32,
    expected_size_of_image: u32,
) -> Result<u32, String> {
    check_mapped_readable(base, LFANEW_MIN)?;
    // SAFETY: `check_mapped_readable` verified at least 0x40 committed readable bytes.
    let dos = unsafe { read_bytes(base, 0, LFANEW_MIN) };
    let mz = u16::from_le_bytes([dos[0], dos[1]]);
    if mz != DOS_MAGIC {
        return Err("not a PE module (missing MZ signature)".to_owned());
    }
    let lfanew = u32::from_le_bytes([
        dos[LFANEW_OFFSET],
        dos[LFANEW_OFFSET + 1],
        dos[LFANEW_OFFSET + 2],
        dos[LFANEW_OFFSET + 3],
    ]) as usize;
    if !(LFANEW_MIN..=LFANEW_MAX).contains(&lfanew) {
        return Err(format!("unreasonable PE header offset {lfanew:#x}"));
    }
    let nt_addr = (base as usize)
        .checked_add(lfanew)
        .ok_or_else(|| format!("PE header offset {lfanew:#x} overflows address space"))?;
    let nt_ptr = nt_addr as *const u8;
    check_mapped_readable(nt_ptr, NT_MIN_HEADER_LEN)?;
    // SAFETY: `check_mapped_readable` verified `NT_MIN_HEADER_LEN` committed readable bytes at `nt_ptr`.
    let nt = unsafe { read_bytes(nt_ptr, 0, NT_MIN_HEADER_LEN) };
    let sig = u32::from_le_bytes([nt[0], nt[1], nt[2], nt[3]]);
    if sig != PE_SIGNATURE {
        return Err("not a PE module (missing PE signature)".to_owned());
    }
    let timestamp = u32::from_le_bytes([
        nt[NT_TIMESTAMP_OFFSET],
        nt[NT_TIMESTAMP_OFFSET + 1],
        nt[NT_TIMESTAMP_OFFSET + 2],
        nt[NT_TIMESTAMP_OFFSET + 3],
    ]);
    let magic = u16::from_le_bytes([nt[NT_OPTIONAL_OFFSET], nt[NT_OPTIONAL_OFFSET + 1]]);
    if magic != PE32_PLUS_MAGIC {
        return Err(format!("PE32+ magic expected, got {magic:#x}"));
    }
    let size_of_image = u32::from_le_bytes([
        nt[NT_SIZE_OF_IMAGE_OFFSET],
        nt[NT_SIZE_OF_IMAGE_OFFSET + 1],
        nt[NT_SIZE_OF_IMAGE_OFFSET + 2],
        nt[NT_SIZE_OF_IMAGE_OFFSET + 3],
    ]);
    if timestamp != expected_timestamp || size_of_image != expected_size_of_image {
        return Err(format!(
            "unrecognised libxess_fg build (timestamp {timestamp:#x}, SizeOfImage {size_of_image:#x}; \
             the patch table is for {BUILD_NAME})"
        ));
    }
    Ok(size_of_image)
}

/// Validates that `base` is the known `libxess_fg.dll` 1.3.1.78 PE32+ image
/// and returns its `SizeOfImage`.
pub(crate) fn verify_pe32_plus(base: *const u8) -> Result<u32, String> {
    verify_pe32_plus_expected(base, BUILD_TIMESTAMP, BUILD_SIZE_OF_IMAGE)
}

fn set_protection(ptr: *const u8, len: usize, protection: u32) -> Result<u32, String> {
    let mut old = 0u32;
    // SAFETY: caller verified `ptr..ptr+len` is inside the mapped module.
    let ok = unsafe { VirtualProtect(ptr.cast::<c_void>(), len, protection, &mut old) };
    if ok == 0 {
        return Err(format!("VirtualProtect failed for {len} bytes at {ptr:p}"));
    }
    Ok(old)
}

/// Writes `bytes` to `ptr` with RWX transition and `FlushInstructionCache`
/// before restoring the previous page protection.
pub(crate) fn write_code(ptr: *mut u8, bytes: &[u8]) -> Result<(), String> {
    write_raw(ptr, bytes).map_err(|e| e.message)
}

fn write_raw(ptr: *mut u8, bytes: &[u8]) -> Result<(), WriteError> {
    let old = set_protection(ptr.cast_const(), bytes.len(), PAGE_EXECUTE_READWRITE).map_err(
        |message| WriteError {
            message,
            wrote: false,
            prev_protect: 0,
        },
    )?;
    // SAFETY: `ptr..ptr+bytes.len()` is writable and `bytes` is a valid source.
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
        FlushInstructionCache(GetCurrentProcess(), ptr.cast(), bytes.len());
    }
    // SAFETY: restore the original protection over the same range.
    let mut tmp = 0u32;
    let restored = unsafe { VirtualProtect(ptr.cast::<c_void>(), bytes.len(), old, &mut tmp) };
    if restored == 0 {
        return Err(WriteError {
            message: format!("VirtualProtect restore failed for {} bytes at {ptr:p}", bytes.len()),
            wrote: true,
            prev_protect: old,
        });
    }
    Ok(())
}

fn restore_in_place(ptr: *mut u8, expected: &[u8], prev_protect: u32) {
    // SAFETY: `write_raw` left `ptr` writable after `copy_nonoverlapping` succeeded
    // and restoring `prev_protect` failed; copy `expected` back, flush I-cache,
    // and make a best-effort attempt to restore protection.
    unsafe {
        ptr::copy_nonoverlapping(expected.as_ptr(), ptr, expected.len());
        FlushInstructionCache(GetCurrentProcess(), ptr.cast(), expected.len());
        let mut tmp = 0u32;
        let _ = VirtualProtect(ptr.cast::<c_void>(), expected.len(), prev_protect, &mut tmp);
    }
}

fn rollback_records(base: *mut u8, records: &[PatchRecord]) {
    for done in records.iter().rev() {
        // SAFETY: every recorded offset was bounds-checked against `SizeOfImage`.
        let ptr = unsafe { base.add(done.offset as usize) };
        let _ = write_raw(ptr, done.expected);
    }
}

fn apply_with_plan(
    base: *mut u8,
    size_of_image: u32,
    frames: u32,
    plans: &[Plan],
) -> Result<AppliedPatch, String> {
    // Validate every RVA bound and expected byte sequence before the first write.
    for p in plans {
        check_rva(size_of_image, p.offset, p.expected.len(), p.name)?;
        if p.patched.len() != p.expected.len() {
            return Err(format!(
                "{}: patched length {} != expected length {}",
                p.name,
                p.patched.len(),
                p.expected.len()
            ));
        }
        // SAFETY: `check_rva` verified the range lies inside the PE image.
        let got = unsafe { read_bytes(base.cast_const(), p.offset, p.expected.len()) };
        if got != p.expected {
            return Err(format!(
                "{} at {:#x} has unexpected bytes ({:02x?}); expected {:02x?}; provider left untouched",
                p.name, p.offset, got, p.expected
            ));
        }
    }

    let mut records: Vec<PatchRecord> = Vec::with_capacity(plans.len());
    for p in plans {
        // SAFETY: `check_rva` verified `p.offset + p.patched.len() <= size_of_image`.
        let ptr = unsafe { base.add(p.offset as usize) };
        if let Err(err) = write_raw(ptr, &p.patched) {
            if err.wrote {
                restore_in_place(ptr, p.expected, err.prev_protect);
            }
            rollback_records(base, &records);
            return Err(format!(
                "{}: {}; earlier patches rolled back",
                p.name, err.message
            ));
        }
        // SAFETY: range verified above; copy out for readback comparison.
        let got = unsafe { read_bytes(base.cast_const(), p.offset, p.patched.len()) };
        if got != p.patched {
            let _ = write_raw(ptr, p.expected);
            rollback_records(base, &records);
            return Err(format!(
                "{} at {:#x} did not read back as written; earlier patches rolled back",
                p.name, p.offset
            ));
        }
        records.push(PatchRecord {
            offset: p.offset,
            expected: p.expected,
        });
        tracing::debug!(
            patch = p.name,
            offset = format_args!("{:#x}", p.offset),
            "XeSS frame generation: provider patch applied"
        );
    }
    tracing::info!(
        build = BUILD_NAME,
        interpolated = frames,
        multiplier = frames + 1,
        "XeSS frame generation: libxess_fg multi-frame unlock applied"
    );
    Ok(AppliedPatch {
        build: BUILD_NAME,
        max_interpolated: frames,
        records,
    })
}

/// Unlocks `module` (the `HMODULE` of `libxess_fg.dll`) for `max_interpolated`
/// interpolated frames (`2` = 3x, `3` = 4x, `5` = experimental 6x).
pub(crate) fn apply(module: *mut c_void, max_interpolated: u32) -> Result<AppliedPatch, String> {
    if module.is_null() {
        return Err("libxess_fg.dll module handle is null".to_owned());
    }
    if !(2..=5).contains(&max_interpolated) {
        return Err(format!(
            "interpolated frame count {max_interpolated} out of the table's 2..=5 range"
        ));
    }
    let base = module.cast::<u8>();
    let size_of_image = verify_pe32_plus(base.cast_const())?;
    let plans = plan(max_interpolated);
    apply_with_plan(base, size_of_image, max_interpolated, &plans)
}

/// Restores every byte patched by [`apply`] in reverse order.
pub(crate) fn rollback(module: *mut c_void, applied: &AppliedPatch) {
    if module.is_null() {
        return;
    }
    rollback_records(module.cast::<u8>(), &applied.records);
    tracing::warn!(
        build = applied.build,
        "XeSS frame generation: multi-frame unlock rolled back"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_pe(size: usize, lfanew: u32, magic: u16, timestamp: u32, size_of_image: u32) -> Vec<u8> {
        let mut buf = vec![0xCCu8; size];
        buf[0..2].copy_from_slice(&DOS_MAGIC.to_le_bytes());
        buf[LFANEW_OFFSET..LFANEW_OFFSET + 4].copy_from_slice(&lfanew.to_le_bytes());
        let nt = lfanew as usize;
        if nt + NT_MIN_HEADER_LEN <= buf.len() {
            buf[nt..nt + 4].copy_from_slice(&PE_SIGNATURE.to_le_bytes());
            buf[nt + NT_TIMESTAMP_OFFSET..nt + NT_TIMESTAMP_OFFSET + 4]
                .copy_from_slice(&timestamp.to_le_bytes());
            buf[nt + NT_OPTIONAL_OFFSET..nt + NT_OPTIONAL_OFFSET + 2]
                .copy_from_slice(&magic.to_le_bytes());
            buf[nt + NT_SIZE_OF_IMAGE_OFFSET..nt + NT_SIZE_OF_IMAGE_OFFSET + 4]
                .copy_from_slice(&size_of_image.to_le_bytes());
        }
        buf
    }

    #[test]
    fn opt_in_env_parser_defaults_off() {
        for off in [None, Some(""), Some(" "), Some("0"), Some("off"), Some("false"), Some("no"), Some("maybe"), Some("2")] {
            assert!(!parse_opt_in(off), "{off:?} must stay disabled");
        }
        for on in [Some("1"), Some(" 1 "), Some("on"), Some("ON"), Some("true"), Some("True"), Some("yes"), Some("YES")] {
            assert!(parse_opt_in(on), "{on:?} must opt in");
        }
    }

    #[test]
    fn generated_plan_matches_known_fragments() {
        let p = plan(2);
        assert_eq!(p[0].patched, P1_PATCHED);
        assert_eq!(p[1].patched, P2_PATCHED);
        assert_eq!(p[2].patched, [0xbb, 0x02, 0x00, 0x00, 0x00]);
        assert_eq!(
            p[3].patched,
            [0xc7, 0x87, 0x6c, 0x01, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]
        );
        assert_eq!(p[4].patched, [0xb8, 0x02, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn null_module_is_rejected() {
        assert!(apply(ptr::null_mut(), 3).is_err());
    }

    #[test]
    fn synthetic_pe_patch_readback_and_rollback() {
        let size = 4096usize;
        let mut pe = synthetic_pe(size, 0x80, PE32_PLUS_MAGIC, BUILD_TIMESTAMP, size as u32);
        let plans = [
            Plan {
                name: "S1",
                offset: 0x200,
                expected: P1_EXPECTED,
                patched: P1_PATCHED.to_vec(),
            },
            Plan {
                name: "S2",
                offset: 0x300,
                expected: P2_EXPECTED,
                patched: P2_PATCHED.to_vec(),
            },
        ];
        for p in &plans {
            pe[p.offset as usize..p.offset as usize + p.expected.len()].copy_from_slice(p.expected);
        }

        let verified = verify_pe32_plus_expected(pe.as_ptr(), BUILD_TIMESTAMP, size as u32)
            .expect("valid synthetic PE32+");
        assert_eq!(verified, size as u32);

        let applied = apply_with_plan(pe.as_mut_ptr(), verified, 3, &plans)
            .expect("synthetic patch should apply");
        for p in &plans {
            let got = &pe[p.offset as usize..p.offset as usize + p.patched.len()];
            assert_eq!(got, p.patched.as_slice());
        }

        rollback(pe.as_mut_ptr().cast(), &applied);
        for p in &plans {
            let got = &pe[p.offset as usize..p.offset as usize + p.expected.len()];
            assert_eq!(got, p.expected);
        }
    }

    #[test]
    fn bad_timestamp_and_size_of_image_are_rejected() {
        let size = 4096usize;
        let bad_ts = synthetic_pe(size, 0x80, PE32_PLUS_MAGIC, BUILD_TIMESTAMP ^ 1, size as u32);
        assert!(verify_pe32_plus_expected(bad_ts.as_ptr(), BUILD_TIMESTAMP, size as u32).is_err());

        let bad_soi = synthetic_pe(size, 0x80, PE32_PLUS_MAGIC, BUILD_TIMESTAMP, (size + 0x1000) as u32);
        assert!(verify_pe32_plus_expected(bad_soi.as_ptr(), BUILD_TIMESTAMP, size as u32).is_err());

        let bad_magic = synthetic_pe(size, 0x80, 0x010b, BUILD_TIMESTAMP, size as u32);
        assert!(verify_pe32_plus_expected(bad_magic.as_ptr(), BUILD_TIMESTAMP, size as u32).is_err());
    }

    #[test]
    fn out_of_bounds_lfanew_and_rva_are_rejected() {
        let size = 4096usize;
        let too_small = synthetic_pe(size, 0x20, PE32_PLUS_MAGIC, BUILD_TIMESTAMP, size as u32);
        assert!(verify_pe32_plus_expected(too_small.as_ptr(), BUILD_TIMESTAMP, size as u32).is_err());

        let too_large = synthetic_pe(size, 0x20000, PE32_PLUS_MAGIC, BUILD_TIMESTAMP, size as u32);
        assert!(verify_pe32_plus_expected(too_large.as_ptr(), BUILD_TIMESTAMP, size as u32).is_err());

        let past_region = synthetic_pe(size, 0x0ff0, PE32_PLUS_MAGIC, BUILD_TIMESTAMP, size as u32);
        assert!(verify_pe32_plus_expected(past_region.as_ptr(), BUILD_TIMESTAMP, size as u32).is_err());

        assert!(check_rva(0x1000, 0x1000, 1, "edge").is_err());
        assert!(check_rva(0x1000, 0x0ffe, 4, "straddle").is_err());
        assert!(check_rva(0x1000, u32::MAX, 2, "overflow").is_err());
        assert!(check_rva(0x1000, 0x0ffc, 4, "fit").is_ok());

        let mut pe = synthetic_pe(size, 0x80, PE32_PLUS_MAGIC, BUILD_TIMESTAMP, size as u32);
        let oob_plan = [Plan {
            name: "OOB",
            offset: size as u32 - 2,
            expected: P1_EXPECTED,
            patched: P1_PATCHED.to_vec(),
        }];
        assert!(apply_with_plan(pe.as_mut_ptr(), size as u32, 3, &oob_plan).is_err());
    }
}
