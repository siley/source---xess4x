// SPDX-License-Identifier: GPL-3.0-or-later
//
// Intel `libxess_fg.dll` multi-frame pacing.
// Adapted for VODKA Continued from Coldwood1026 `XeFGPacing.h`,
// OptiScaler / AMD-NR `XeFGUnlock`, `HJY-hajiyang/VDL-FSR`, and Siley's
// XeSS 3x/4x patch.

//! Intel `libxess_fg.dll` multi-frame pacing (1.3.1.78 / XeSS SDK 3.0.1 / 3.0.2).
//!
//! Above 2x the provider's own present loop hands every generated frame to the
//! swap chain back to back and only schedules the burst's last frame. The
//! 16-byte present and deadline thunks are redirected so each generated frame
//! is scheduled (or, when the provider's scheduler is dormant or deadline
//! hooking fails, wall-clock paced) on its own time slot. 2x never enters the
//! pacing or deadline-rewrite paths.
//!
//! Concurrency model (no `UnsafeCell` aliasing UB):
//! - Immutable install-time pointers and flags live in [`INSTALLED`] (`OnceLock`).
//! - Mutable timing/pacing counters live in [`PACER`] (`Mutex`).
//! - [`PACER`] is NEVER held across `wait_until()`, `sched()`, or `native_present()`.

use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering::Relaxed};
use std::sync::{Mutex, OnceLock};

use windows_sys::Win32::System::Performance::{QueryPerformanceCounter, QueryPerformanceFrequency};

use crate::stats::{Ledger, Picture, Window};
use crate::unlock::{check_rva, read_bytes, verify_pe32_plus, write_code};

const PRESENT_THUNK_RVA: u32 = 0x25C0;
const NATIVE_PRESENT_RVA: u32 = 0x21F730;
const PACED_CALLER_RVA: u32 = 0x2202ED;
const LAST_FRAME_CALLER_RVA: u32 = 0x220467;
const LIMITER_ENABLED_OFFSET: usize = 0x340;
const BURST_LIMITER_FIELD: usize = 0x28;
const SCHED_THUNK_RVA: u32 = 0x3100;
const SCHED_FN_RVA: u32 = 0x21EE30;
const BURST_GATE_OFFSET: usize = 0xC0;
const SCHED_LIMITER_OFFSET: usize = 0x340;
const SCHED_ENABLE_OFFSET: usize = 0x341;
const RING_SNAPSHOT_FN_RVA: u32 = 0x224CF0;
const RING_OFFSET: usize = 0x168;
const TIMESTAMP_THUNK_RVA: u32 = 0x3430;
const TIMESTAMP_FN_RVA: u32 = 0x224B30;
const RING_MEASURED_OFFSET: usize = 0x1B8;

const THUNK_SIZE: usize = 16;

const TIMESTAMP_THUNK_EXPECTED: [u8; THUNK_SIZE] = [
    0xE9, 0xFB, 0x16, 0x22, 0x00, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
];
const SCHED_THUNK_EXPECTED: [u8; THUNK_SIZE] = [
    0xE9, 0x2B, 0xBD, 0x21, 0x00, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
];
const PRESENT_THUNK_EXPECTED: [u8; THUNK_SIZE] = [
    0xE9, 0x6B, 0xD1, 0x21, 0x00, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
];

const SAMPLE_COUNT: usize = 15;
const SCHED_LOG_LIMIT: u32 = 12;
/// A gap longer than this (under 4 real frames/s) is a stall, not a frame.
const MAX_PERIOD_NS: i64 = 250_000_000;

type PresentFn =
    unsafe extern "system" fn(*mut c_void, u32, u32, u64, *mut c_void, *mut c_void, u64) -> i64;
type SchedFn = unsafe extern "system" fn(*mut c_void, *mut c_void, u8, *mut c_void, u32) -> u8;
type RingSnapshotFn = unsafe extern "system" fn(*mut c_void, *mut c_void) -> *mut c_void;
type TimestampFn =
    unsafe extern "system" fn(*mut c_void, *mut i64, *mut c_void, *mut c_void, u32, u32) -> *mut c_void;

/// Cross-thread values read by the render thread and updated by the present thread.
static RENDER_TIME_NS: AtomicI64 = AtomicI64::new(0);
static FED_FRAME_TIME_BITS: AtomicU64 = AtomicU64::new(0);

/// Immutable hook metadata published once at install time.
struct Installed {
    base: usize,
    freq: i64,
    native_present: PresentFn,
    sched_native: Option<SchedFn>,
    ring_snapshot: Option<RingSnapshotFn>,
    ts_native: Option<TimestampFn>,
    stall_filter: bool,
    deadline_shift: i64,
}

// SAFETY: all fields are immutable after `OnceLock` publication and point into
// the mapped `libxess_fg.dll` module for the lifetime of the process.
unsafe impl Send for Installed {}
unsafe impl Sync for Installed {}

static INSTALLED: OnceLock<Installed> = OnceLock::new();

struct PacerState {
    last_burst_qpc: i64,
    period_ns: i64,
    interval_qpc: i64,
    samples: [i64; SAMPLE_COUNT],
    sample_count: usize,
    sample_pos: usize,
    logged_first_burst: bool,
    sched_logged: u32,
    sched_last_index: u64,
    sched_calls: i64,
    sched_refused: i64,
    sched_wait_qpc: i64,
    burst_block_qpc: i64,
    ring: usize,
    next_deadline_ns: i64,
    burst_step_ns: i64,
    last_ts_index: u32,
    last_ts_count_plus1: u32,
    ts_calls: i64,
    ts_rebased: i64,
    ts_clamped: i64,
}

impl PacerState {
    const fn new() -> PacerState {
        PacerState {
            last_burst_qpc: 0,
            period_ns: 0,
            interval_qpc: 0,
            samples: [0; SAMPLE_COUNT],
            sample_count: 0,
            sample_pos: 0,
            logged_first_burst: false,
            sched_logged: 0,
            sched_last_index: u64::MAX,
            sched_calls: 0,
            sched_refused: 0,
            sched_wait_qpc: 0,
            burst_block_qpc: 0,
            ring: 0,
            next_deadline_ns: 0,
            burst_step_ns: 0,
            last_ts_index: 0,
            last_ts_count_plus1: 0,
            ts_calls: 0,
            ts_rebased: 0,
            ts_clamped: 0,
        }
    }

    fn reset_cadence(&mut self) {
        self.last_burst_qpc = 0;
        self.period_ns = 0;
        self.interval_qpc = 0;
        self.samples = [0; SAMPLE_COUNT];
        self.sample_count = 0;
        self.sample_pos = 0;
        self.burst_block_qpc = 0;
        self.ring = 0;
        self.next_deadline_ns = 0;
        self.burst_step_ns = 0;
        self.last_ts_index = 0;
        self.last_ts_count_plus1 = 0;
    }

    fn take_report_counters(&mut self) -> ReportCounters {
        let out = ReportCounters {
            period_ns: self.period_ns,
            interval_qpc: self.interval_qpc,
            sched_calls: self.sched_calls,
            sched_refused: self.sched_refused,
            sched_wait_qpc: self.sched_wait_qpc,
            ts_calls: self.ts_calls,
            ts_rebased: self.ts_rebased,
            ts_clamped: self.ts_clamped,
        };
        self.sched_calls = 0;
        self.sched_refused = 0;
        self.sched_wait_qpc = 0;
        self.ts_calls = 0;
        self.ts_rebased = 0;
        self.ts_clamped = 0;
        out
    }
}

struct ReportCounters {
    period_ns: i64,
    interval_qpc: i64,
    sched_calls: i64,
    sched_refused: i64,
    sched_wait_qpc: i64,
    ts_calls: i64,
    ts_rebased: i64,
    ts_clamped: i64,
}

static PACER: Mutex<PacerState> = Mutex::new(PacerState::new());
static LEDGER: Mutex<Ledger> = Mutex::new(Ledger::new());

fn lock_pacer() -> std::sync::MutexGuard<'static, PacerState> {
    PACER.lock().unwrap_or_else(|e| e.into_inner())
}

fn lock_ledger() -> std::sync::MutexGuard<'static, Ledger> {
    LEDGER.lock().unwrap_or_else(|e| e.into_inner())
}

/// A switch that is on unless set to an off word.
fn not_off(value: Option<&str>) -> bool {
    !matches!(
        value.unwrap_or_default().trim().to_ascii_lowercase().as_str(),
        "0" | "off" | "false" | "no"
    )
}

fn pacing_enabled() -> bool {
    not_off(std::env::var("LARP_XESS_FG_PACING").ok().as_deref())
}

fn use_scheduler() -> bool {
    not_off(std::env::var("LARP_XESS_FG_SCHED").ok().as_deref())
}

fn stall_filter() -> bool {
    not_off(std::env::var("LARP_XESS_FG_STALL_GAP").ok().as_deref())
}

fn parse_shift(value: Option<&str>) -> i64 {
    value
        .and_then(|v| v.trim().parse::<i64>().ok())
        .unwrap_or(0)
        .clamp(-3, 3)
}

fn deadline_shift() -> i64 {
    parse_shift(std::env::var("LARP_XESS_FG_DEADLINE_SHIFT").ok().as_deref())
}

fn is_stall(ns: i64, filter: bool) -> bool {
    filter && ns > MAX_PERIOD_NS
}

fn push_period(s: &mut PacerState, ns: i64, filter: bool) {
    if ns <= 0 || is_stall(ns, filter) {
        return;
    }
    s.samples[s.sample_pos] = ns;
    s.sample_pos = (s.sample_pos + 1) % SAMPLE_COUNT;
    if s.sample_count < SAMPLE_COUNT {
        s.sample_count += 1;
    }
    let count = s.sample_count;
    let mut sorted = [0i64; SAMPLE_COUNT];
    sorted[..count].copy_from_slice(&s.samples[..count]);
    sorted[..count].sort_unstable();
    s.period_ns = sorted[count / 2];
}

fn note_frame(s: &mut PacerState, index: u64, count: u64, now_qpc: i64, freq: i64, filter: bool) {
    if index > 1 {
        return;
    }
    if s.last_burst_qpc != 0 {
        let period = ns_from_qpc(freq, now_qpc - s.last_burst_qpc);
        push_period(s, period, filter);
    }
    if s.period_ns > 0 {
        let block_ns = ns_from_qpc(freq, s.burst_block_qpc);
        let render_ns = if s.period_ns > block_ns { s.period_ns - block_ns } else { 0 };
        RENDER_TIME_NS.store(render_ns, Relaxed);
    }
    s.burst_block_qpc = 0;
    s.last_burst_qpc = now_qpc;
    if s.period_ns > 0 && freq > 0 {
        s.interval_qpc = qpc_from_ns(freq, s.period_ns / (count as i64 + 1));
    }
}

fn slot_target(burst_qpc: i64, interval_qpc: i64, index: u64, count: u64, now_qpc: i64) -> i64 {
    let index = index.clamp(1, count.max(1));
    let ideal = burst_qpc + interval_qpc * index as i64;
    if now_qpc <= ideal {
        return ideal;
    }
    let end = burst_qpc + interval_qpc * count as i64;
    if now_qpc >= end {
        return now_qpc;
    }
    let left = (count - index + 1) as i64;
    now_qpc + (end - now_qpc) / left
}

fn wait_until(freq: i64, target_qpc: i64) {
    let mut now = now_qpc();
    let yield_below = qpc_from_ns(freq, 200_000);
    while now < target_qpc {
        if target_qpc - now > yield_below {
            std::thread::yield_now();
        } else {
            std::hint::spin_loop();
        }
        now = now_qpc();
    }
}

/// Only 3x..=6x bursts (`count` in `2..=5`) are paced; 2x (`count == 1`) is untouched.
fn should_pace_count(count: u64) -> bool {
    (2..=5).contains(&count)
}

/// Only 3x..=6x deadlines (`count_plus1 > 2`) are rewritten; 2x is untouched.
fn should_rewrite_ts(index: u32, count_plus1: u32) -> bool {
    (1..=5).contains(&index) && count_plus1 > 2
}

/// Wall-clock pacing fallback. Releases `PACER` before waiting and re-acquires
/// briefly afterwards to credit `burst_block_qpc` so `render_time_ms()` stays accurate.
fn pace_frame(inst: &Installed, index: u64, count: u64) -> i64 {
    let multiplier = count as i64 + 1;
    if multiplier <= 2 {
        return 0;
    }
    let now = now_qpc();
    let (target_qpc, interval_qpc, first_period_ns) = {
        let mut s = lock_pacer();
        note_frame(&mut s, index, count, now, inst.freq, inst.stall_filter);
        let ready = if index <= 1 {
            s.period_ns > 0 && s.interval_qpc > 0
        } else {
            s.interval_qpc > 0
        };
        if !ready {
            return s.interval_qpc;
        }
        let first_period_ns = if index <= 1 && !s.logged_first_burst {
            s.logged_first_burst = true;
            Some(s.period_ns)
        } else {
            None
        };
        let mut target = slot_target(s.last_burst_qpc, s.interval_qpc, index, count, now);
        let latest = now + qpc_from_ns(inst.freq, s.period_ns);
        if target > latest {
            target = latest;
        }
        (target, s.interval_qpc, first_period_ns)
    };
    if let Some(period_ns) = first_period_ns {
        tracing::info!(
            "XeFG pacing: {}X, real frame {:.3} ms -> {:.3} ms per generated frame",
            multiplier,
            period_ns as f64 / 1_000_000.0,
            (period_ns / multiplier) as f64 / 1_000_000.0,
        );
    }
    let before = now_qpc();
    wait_until(inst.freq, target_qpc);
    let waited = (now_qpc() - before).max(0);
    if waited > 0 {
        let mut s = lock_pacer();
        s.burst_block_qpc = s.burst_block_qpc.saturating_add(waited);
    }
    interval_qpc
}

/// Hands one generated frame to Intel's scheduler without holding `PACER`
/// across `snapshot` or `sched`.
///
/// # Safety
/// `ctx` and `burst` must point to live provider structures for the active call.
unsafe fn schedule_frame(inst: &Installed, ctx: *mut c_void, burst: *const u8, index: u64) -> i64 {
    let (Some(snapshot), Some(sched)) = (inst.ring_snapshot, inst.sched_native) else {
        return lock_pacer().interval_qpc;
    };
    let ring = (ctx as usize).wrapping_add(RING_OFFSET);
    {
        let mut s = lock_pacer();
        s.ring = ring;
    }

    let mut timing = [0u8; 0x20];
    // SAFETY: `ring` lies inside the live provider context; `timing` is 32 bytes.
    unsafe { snapshot(ring as *mut c_void, timing.as_mut_ptr().cast()) };

    // SAFETY: live burst structure owned by the provider present loop.
    let gate = unsafe { *burst.add(BURST_GATE_OFFSET) & 1 };
    let count = unsafe { read_unaligned(burst.add(8).cast::<u64>()) };
    let before = now_qpc();
    let interval_qpc = {
        let mut s = lock_pacer();
        note_frame(&mut s, index, count, before, inst.freq, inst.stall_filter);
        s.interval_qpc
    };

    // SAFETY: live provider handles; `PACER` is not held across this call.
    let scheduled =
        unsafe { sched(ctx, burst.cast_mut().cast(), gate, timing.as_mut_ptr().cast(), index as u32) };
    let after = now_qpc();
    let elapsed = (after - before).max(0);

    let should_log = {
        let mut s = lock_pacer();
        s.sched_calls += 1;
        if scheduled == 0 {
            s.sched_refused += 1;
        }
        s.sched_wait_qpc = s.sched_wait_qpc.saturating_add(elapsed);
        s.burst_block_qpc = s.burst_block_qpc.saturating_add(elapsed);
        if s.sched_logged < SCHED_LOG_LIMIT && index != s.sched_last_index {
            s.sched_last_index = index;
            s.sched_logged += 1;
            true
        } else {
            false
        }
    };

    if should_log {
        let ctx_bytes = ctx.cast::<u8>().cast_const();
        // SAFETY: live context and initialized `timing` buffer.
        let (limiter, enable, samples, median) = unsafe {
            (
                *ctx_bytes.add(SCHED_LIMITER_OFFSET),
                *ctx_bytes.add(SCHED_ENABLE_OFFSET),
                read_unaligned(timing.as_ptr().cast::<u64>()),
                read_unaligned(timing.as_ptr().add(8).cast::<i64>()),
            )
        };
        tracing::debug!(
            "XeFG pacing: frame {}/{} -> {} in {:.3} ms (ctx+0x340 {} ctx+0x341 {}, ring {} samples, median {})",
            index,
            count + 1,
            if scheduled != 0 { "scheduled" } else { "REFUSED" },
            ms_from_qpc(inst.freq, elapsed),
            limiter,
            enable,
            samples,
            median,
        );
    }
    interval_qpc
}

fn provider_paces_last_frame(ctx: *mut c_void, burst: *const u8, count: u64) -> bool {
    if count <= 2 {
        return false;
    }
    let ctx_bytes = ctx.cast::<u8>().cast_const();
    // SAFETY: both pointers are inside the provider's live context/burst.
    unsafe {
        *ctx_bytes.add(LIMITER_ENABLED_OFFSET) != 0
            && read_unaligned(burst.add(BURST_LIMITER_FIELD).cast::<u32>()) == 0
    }
}

fn scheduler_usable(ctx: *mut c_void) -> bool {
    let ctx_bytes = ctx.cast::<u8>().cast_const();
    // SAFETY: the provider's context is alive during its own present.
    unsafe {
        *ctx_bytes.add(SCHED_LIMITER_OFFSET) == 0 && *ctx_bytes.add(SCHED_ENABLE_OFFSET) != 0
    }
}

/// Paces a burst loop's generated frame or post-loop last frame.
/// Returns `Some((index, count, interval_ns))` when the call was recognised
/// as a 3x..=6x generated frame, or `None` for 2x / unknown callers.
///
/// # Safety
/// `ctx`, `arg5`, and `arg6` must match the provider's internal present ABI.
unsafe fn try_pace(
    inst: &Installed,
    ctx: *mut c_void,
    arg5: *mut c_void,
    arg6: *mut c_void,
    arg7: u64,
    is_last: bool,
) -> Option<(u64, u64, i64)> {
    if arg5.is_null() {
        return None;
    }
    let flag = arg7 as u8;
    if (flag == 1) == is_last {
        return None;
    }
    // SAFETY: `arg5` points 0x38 bytes into the live burst structure.
    let burst = unsafe { arg5.cast::<u8>().cast_const().offset(-0x38) };
    let count = unsafe { read_unaligned(burst.add(8).cast::<u64>()) };
    if !should_pace_count(count) {
        return None;
    }

    let mut index = count;
    if !is_last {
        let frames = unsafe { read_unaligned(burst.cast::<*const u8>()) };
        if frames.is_null() || (arg6 as usize) < (frames as usize) {
            return None;
        }
        let offset = arg6 as usize - frames as usize;
        if offset % 8 != 0 {
            return None;
        }
        index = (offset / 8) as u64;
        if index < 1 || index >= count {
            return None;
        }
    }

    let scheduler_live = inst.sched_native.is_some() && scheduler_usable(ctx);
    let interval_qpc = if scheduler_live {
        if !is_last {
            // SAFETY: live context and burst pointers.
            unsafe { schedule_frame(inst, ctx, burst, index) }
        } else {
            lock_pacer().interval_qpc
        }
    } else if !(is_last && provider_paces_last_frame(ctx, burst, count)) {
        pace_frame(inst, index, count)
    } else {
        lock_pacer().interval_qpc
    };
    Some((index, count, ns_from_qpc(inst.freq, interval_qpc)))
}

fn note_picture(picture: Picture, freq: i64) {
    let now_ns = ns_from_qpc(freq, now_qpc());
    let window = lock_ledger().shown(picture, now_ns);
    let report = match window {
        Window::Open => return,
        Window::Restarted => None,
        Window::Closed(report) => Some(report),
    };
    let counters = lock_pacer().take_report_counters();
    if let Some(report) = report {
        tracing::debug!(
            "XeFG pacing: {}X, real frame {:.2} ms ({:.1} fps), target {:.2} ms/frame; {report}; \
             scheduler {} calls, {} refused, {:.2} ms avg inside; \
             deadlines {} calls, {} rebased, {} clamped; render-est {:.2} ms, fed {:.2} ms",
            report.multiplier,
            counters.period_ns as f64 / 1_000_000.0,
            if counters.period_ns > 0 {
                1e9 / counters.period_ns as f64
            } else {
                0.0
            },
            ms_from_qpc(freq, counters.interval_qpc),
            counters.sched_calls,
            counters.sched_refused,
            if counters.sched_calls > 0 {
                ms_from_qpc(freq, counters.sched_wait_qpc / counters.sched_calls)
            } else {
                0.0
            },
            counters.ts_calls,
            counters.ts_rebased,
            counters.ts_clamped,
            RENDER_TIME_NS.load(Relaxed) as f64 / 1_000_000.0,
            f64::from_bits(FED_FRAME_TIME_BITS.load(Relaxed)),
        );
    }
}

fn rewrite_deadline(
    s: &mut PacerState,
    native_out: i64,
    median: i64,
    measured_ms: Option<f32>,
    index: u32,
    count_plus1: u32,
    deadline_shift: i64,
) -> Option<i64> {
    if !should_rewrite_ts(index, count_plus1) {
        return None;
    }
    let unit = median / i64::from(count_plus1);
    if unit <= 0 {
        return None;
    }
    s.ts_calls += 1;

    let fresh = index == 1 || index <= s.last_ts_index || count_plus1 != s.last_ts_count_plus1;
    if fresh {
        let mut native_unit = unit;
        if let Some(mut f) = measured_ms {
            if !(f >= 0.125f32) || f > 500.0f32 {
                f = 500.0f32;
            }
            let f_ns = (f * 1_000_000.0f32) as i64;
            let clamped_unit = f_ns / i64::from(count_plus1);
            if clamped_unit < native_unit {
                native_unit = clamped_unit;
                s.ts_clamped += 1;
            }
        }
        s.next_deadline_ns =
            native_out + i64::from(index) * (unit - native_unit) + deadline_shift * unit;
        s.burst_step_ns = unit;
        s.ts_rebased += 1;
    } else {
        s.next_deadline_ns += s.burst_step_ns;
    }
    s.last_ts_index = index;
    s.last_ts_count_plus1 = count_plus1;
    Some(s.next_deadline_ns)
}

unsafe extern "system" fn ts_detour(
    a1: *mut c_void,
    out: *mut i64,
    lookup: *mut c_void,
    timing: *mut c_void,
    index: u32,
    count_plus1: u32,
) -> *mut c_void {
    let Some(inst) = INSTALLED.get() else {
        return out.cast();
    };
    let Some(native) = inst.ts_native else {
        return out.cast();
    };
    // SAFETY: forwarded verbatim to Intel's original function without holding any lock.
    let result = unsafe { native(a1, out, lookup, timing, index, count_plus1) };
    if out.is_null() || timing.is_null() || !should_rewrite_ts(index, count_plus1) {
        return result;
    }
    // SAFETY: `timing` and `out` are non-null provider pointers valid for this call.
    let median = unsafe { read_unaligned(timing.cast::<u8>().cast_const().add(8).cast::<i64>()) };
    let native_out = unsafe { *out };
    let updated = {
        let mut s = lock_pacer();
        let measured_ms = if s.ring != 0 {
            let ptr = (s.ring as *const u8).wrapping_add(RING_MEASURED_OFFSET);
            // SAFETY: `s.ring` points into the live provider context owned by this thread.
            Some(unsafe { read_unaligned(ptr.cast::<f32>()) })
        } else {
            None
        };
        rewrite_deadline(
            &mut s,
            native_out,
            median,
            measured_ms,
            index,
            count_plus1,
            inst.deadline_shift,
        )
    };
    if let Some(deadline) = updated {
        // SAFETY: `out` is non-null and writable.
        unsafe { *out = deadline };
    }
    result
}

/// Naked wrapper: capture return address before the compiler prologue modifies
/// `[rsp]`, then forward all arguments plus caller to `present_detour_impl`.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "system" fn present_detour(
    _ctx: *mut c_void,
    _a2: u32,
    _a3: u32,
    _a4: u64,
    _arg5: *mut c_void,
    _arg6: *mut c_void,
    _arg7: u64,
) -> i64 {
    core::arch::naked_asm!(
        "sub rsp, 0x48",
        "mov r10, r9",
        "mov r11, r8",
        "mov rax, rdx",
        "mov rdx, rcx",
        "mov rcx, [rsp+0x48]",
        "mov r8, rax",
        "mov r9, r11",
        "mov [rsp+0x20], r10",
        "mov rax, [rsp+0x70]",
        "mov [rsp+0x28], rax",
        "mov rax, [rsp+0x78]",
        "mov [rsp+0x30], rax",
        "mov rax, [rsp+0x80]",
        "mov [rsp+0x38], rax",
        "call {helper}",
        "add rsp, 0x48",
        "ret",
        helper = sym present_detour_impl,
    );
}

#[cfg(target_arch = "x86_64")]
unsafe extern "system" fn present_detour_impl(
    caller: usize,
    ctx: *mut c_void,
    a2: u32,
    a3: u32,
    a4: u64,
    arg5: *mut c_void,
    arg6: *mut c_void,
    arg7: u64,
) -> i64 {
    let Some(inst) = INSTALLED.get() else {
        return 0;
    };
    let last = caller == inst.base.wrapping_add(LAST_FRAME_CALLER_RVA as usize);
    let picture = if last || caller == inst.base.wrapping_add(PACED_CALLER_RVA as usize) {
        // SAFETY: recognised internal caller from the provider's burst loop.
        unsafe { try_pace(inst, ctx, arg5, arg6, arg7, last) }.map(|(index, count, interval_ns)| {
            Picture::Generated {
                index: index as u32,
                count: count as u32,
                interval_ns,
            }
        })
    } else {
        Some(Picture::Title)
    };
    // SAFETY: forwarded verbatim to Intel's original function with no locks held.
    let result = unsafe { (inst.native_present)(ctx, a2, a3, a4, arg5, arg6, arg7) };
    if let Some(picture) = picture {
        note_picture(picture, inst.freq);
    }
    result
}

/// Redirects one 16-byte thunk slot (`E9 rel32` + 11x `0xCC`) to a 14-byte
/// `jmp qword ptr [rip+0]` trampoline.
unsafe fn hook_thunk(
    base: *mut u8,
    size_of_image: u32,
    rva: u32,
    expected: &[u8; THUNK_SIZE],
    detour: *const c_void,
) -> Result<(), String> {
    check_rva(size_of_image, rva, THUNK_SIZE, "thunk")?;
    // SAFETY: `check_rva` verified `rva..rva+THUNK_SIZE` is inside the image.
    let got = unsafe { read_bytes(base.cast_const(), rva, THUNK_SIZE) };
    if got.as_slice() != expected.as_slice() {
        return Err(format!("thunk at {rva:#x} has unexpected bytes ({got:02x?})"));
    }
    let mut replacement = [0xCCu8; THUNK_SIZE];
    replacement[0] = 0xFF;
    replacement[1] = 0x25;
    replacement[2..6].fill(0);
    let target = detour as usize as u64;
    replacement[6..14].copy_from_slice(&target.to_le_bytes());
    // SAFETY: range verified above.
    let thunk = unsafe { base.add(rva as usize) };
    write_code(thunk, &replacement)?;
    // SAFETY: verify written bytes via owned copy.
    let readback = unsafe { read_bytes(base.cast_const(), rva, THUNK_SIZE) };
    if readback.as_slice() != replacement.as_slice() {
        return Err(format!("thunk at {rva:#x} failed readback verification"));
    }
    Ok(())
}

fn now_qpc() -> i64 {
    let mut v = 0i64;
    // SAFETY: valid stack out pointer.
    unsafe { QueryPerformanceCounter(&mut v) };
    v
}

fn ns_from_qpc(freq: i64, delta: i64) -> i64 {
    if freq > 0 {
        saturate(i128::from(delta) * 1_000_000_000 / i128::from(freq))
    } else {
        0
    }
}

fn qpc_from_ns(freq: i64, ns: i64) -> i64 {
    if freq > 0 {
        saturate(i128::from(ns) * i128::from(freq) / 1_000_000_000)
    } else {
        0
    }
}

fn saturate(v: i128) -> i64 {
    v.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

fn ms_from_qpc(freq: i64, qpc: i64) -> f64 {
    if freq > 0 {
        (qpc as f64 * 1000.0) / freq as f64
    } else {
        0.0
    }
}

unsafe fn read_unaligned<T: Copy>(p: *const T) -> T {
    // SAFETY: caller guarantees `p` is readable for `size_of::<T>()` bytes.
    unsafe { ptr::read_unaligned(p) }
}

/// Redirects the provider's present (and, when available, deadline) thunks.
///
/// Returns:
/// - `Ok(false)` when explicitly disabled via `LARP_XESS_FG_PACING`.
/// - `Ok(true)` when pacing hooks are installed (or already installed).
/// - `Err(reason)` when enabled and hooking failed (caller rolls back unlock).
pub(crate) fn install(module: *mut c_void) -> Result<bool, String> {
    if !pacing_enabled() {
        tracing::info!("XeFG pacing: disabled by LARP_XESS_FG_PACING");
        return Ok(false);
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = module;
        return Err("XeFG pacing requires x86_64".to_owned());
    }
    #[cfg(target_arch = "x86_64")]
    {
        if INSTALLED.get().is_some() {
            return Ok(true);
        }
        if module.is_null() {
            return Err("libxess_fg.dll module handle is null".to_owned());
        }
        let base = module.cast::<u8>();
        let size_of_image = verify_pe32_plus(base.cast_const())?;

        // Bounds-check every thunk and target RVA before writing any hook.
        check_rva(size_of_image, PRESENT_THUNK_RVA, THUNK_SIZE, "PRESENT_THUNK_RVA")?;
        check_rva(size_of_image, NATIVE_PRESENT_RVA, 1, "NATIVE_PRESENT_RVA")?;
        check_rva(size_of_image, SCHED_THUNK_RVA, THUNK_SIZE, "SCHED_THUNK_RVA")?;
        check_rva(size_of_image, SCHED_FN_RVA, 1, "SCHED_FN_RVA")?;
        check_rva(size_of_image, RING_SNAPSHOT_FN_RVA, 1, "RING_SNAPSHOT_FN_RVA")?;
        check_rva(size_of_image, TIMESTAMP_THUNK_RVA, THUNK_SIZE, "TIMESTAMP_THUNK_RVA")?;
        check_rva(size_of_image, TIMESTAMP_FN_RVA, 1, "TIMESTAMP_FN_RVA")?;

        let mut freq = 0i64;
        // SAFETY: valid stack out pointer.
        if unsafe { QueryPerformanceFrequency(&mut freq) } == 0 || freq <= 0 {
            return Err("no performance counter available for pacing".to_owned());
        }

        // Verify the present thunk before patching anything so a mismatch fails
        // cleanly without leaving `INSTALLED` set or modifying the deadline thunk.
        // SAFETY: `PRESENT_THUNK_RVA` verified inside image.
        let present_bytes = unsafe { read_bytes(base.cast_const(), PRESENT_THUNK_RVA, THUNK_SIZE) };
        if present_bytes.as_slice() != PRESENT_THUNK_EXPECTED.as_slice() {
            return Err(format!(
                "present thunk at {PRESENT_THUNK_RVA:#x} has unexpected bytes ({present_bytes:02x?})"
            ));
        }

        let want_sched = use_scheduler();
        let filter = stall_filter();
        let shift = deadline_shift();

        // SAFETY: all RVAs checked against verified PE32+ `SizeOfImage`.
        let native_present: PresentFn = unsafe {
            std::mem::transmute::<*const c_void, PresentFn>(
                base.add(NATIVE_PRESENT_RVA as usize).cast(),
            )
        };

        let (mut sched_native, mut ring_snapshot, mut ts_native) = (None, None, None);
        if !want_sched {
            tracing::info!(
                "XeFG pacing: provider scheduler disabled (LARP_XESS_FG_SCHED=0); using wall-clock pacing"
            );
        } else {
            // SAFETY: `SCHED_THUNK_RVA` verified inside image.
            let sched_bytes = unsafe { read_bytes(base.cast_const(), SCHED_THUNK_RVA, THUNK_SIZE) };
            if sched_bytes.as_slice() == SCHED_THUNK_EXPECTED.as_slice() {
                // SAFETY: hooking the deadline thunk first ensures we never publish
                // Intel's scheduler with broken deadlines.
                match unsafe {
                    hook_thunk(
                        base,
                        size_of_image,
                        TIMESTAMP_THUNK_RVA,
                        &TIMESTAMP_THUNK_EXPECTED,
                        ts_detour as *const () as *const c_void,
                    )
                } {
                    Ok(()) => {
                        // SAFETY: RVAs verified above and match the 1.3.1.78 build.
                        unsafe {
                            sched_native = Some(std::mem::transmute::<*const c_void, SchedFn>(
                                base.add(SCHED_FN_RVA as usize).cast(),
                            ));
                            ring_snapshot =
                                Some(std::mem::transmute::<*const c_void, RingSnapshotFn>(
                                    base.add(RING_SNAPSHOT_FN_RVA as usize).cast(),
                                ));
                            ts_native = Some(std::mem::transmute::<*const c_void, TimestampFn>(
                                base.add(TIMESTAMP_FN_RVA as usize).cast(),
                            ));
                        }
                        tracing::info!(
                            "XeFG pacing: scheduling every generated frame via provider scheduler (thunk {SCHED_THUNK_RVA:#x}, deadline shift {shift})"
                        );
                    }
                    Err(why) => {
                        tracing::warn!(
                            %why,
                            "XeFG pacing: deadline thunk failed to hook; falling back cleanly to wall-clock pacing"
                        );
                    }
                }
            } else {
                tracing::warn!(
                    "XeFG pacing: scheduler thunk at {SCHED_THUNK_RVA:#x} has unexpected bytes; falling back to wall-clock pacing"
                );
            }
        }

        // Publish `INSTALLED` before redirecting `PRESENT_THUNK_RVA` so the very
        // first call through the hook observes complete immutable metadata.
        let _ = INSTALLED.set(Installed {
            base: base as usize,
            freq,
            native_present,
            sched_native,
            ring_snapshot,
            ts_native,
            stall_filter: filter,
            deadline_shift: shift,
        });

        // SAFETY: `PRESENT_THUNK_RVA` verified above.
        if let Err(why) = unsafe {
            hook_thunk(
                base,
                size_of_image,
                PRESENT_THUNK_RVA,
                &PRESENT_THUNK_EXPECTED,
                present_detour as *const () as *const c_void,
            )
        } {
            // If we already patched the deadline thunk, restore it cleanly.
            if ts_native.is_some() {
                // SAFETY: `TIMESTAMP_THUNK_RVA` verified above.
                let ts_ptr = unsafe { base.add(TIMESTAMP_THUNK_RVA as usize) };
                let _ = write_code(ts_ptr, &TIMESTAMP_THUNK_EXPECTED);
            }
            return Err(format!("present thunk hook failed: {why}"));
        }

        tracing::info!(
            "XeFG pacing: generated frames are paced above 2X (thunk {:#x} -> {:#x})",
            PRESENT_THUNK_RVA,
            present_detour as *const () as usize,
        );
        Ok(true)
    }
}

/// Milliseconds the game spent rendering the latest real frame (measured
/// real-frame period minus this burst's pacing wait time). Zero until a burst
/// has been measured.
pub fn render_time_ms() -> f64 {
    let ns = RENDER_TIME_NS.load(Relaxed);
    if ns > 0 { ns as f64 / 1_000_000.0 } else { 0.0 }
}

/// Records the `frameRenderTime` fed to `libxess_fg.dll`, for debug reports.
pub fn note_fed_frame_time(ms: f64) {
    FED_FRAME_TIME_BITS.store(ms.to_bits(), Relaxed);
}

/// Clears transient cadence state and `render_time_ms()` when frame generation
/// disables or pauses.
pub fn reset_pacing_state() {
    RENDER_TIME_NS.store(0, Relaxed);
    FED_FRAME_TIME_BITS.store(0, Relaxed);
    lock_pacer().reset_cadence();
    lock_ledger().reset();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    static TEST_LOCK: Mutex<()> = Mutex::new(());

    static SAW_A2: AtomicU64 = AtomicU64::new(0);
    static SAW_A3: AtomicU64 = AtomicU64::new(0);
    static SAW_A4: AtomicU64 = AtomicU64::new(0);
    static SAW_ARG5: AtomicUsize = AtomicUsize::new(0);
    static SAW_ARG6: AtomicUsize = AtomicUsize::new(0);
    static SAW_ARG7: AtomicU64 = AtomicU64::new(0);

    unsafe extern "system" fn mock_present(
        _ctx: *mut c_void,
        a2: u32,
        a3: u32,
        a4: u64,
        arg5: *mut c_void,
        arg6: *mut c_void,
        arg7: u64,
    ) -> i64 {
        SAW_A2.store(a2 as u64, Relaxed);
        SAW_A3.store(a3 as u64, Relaxed);
        SAW_A4.store(a4, Relaxed);
        SAW_ARG5.store(arg5 as usize, Relaxed);
        SAW_ARG6.store(arg6 as usize, Relaxed);
        SAW_ARG7.store(arg7, Relaxed);
        0x1234
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn naked_present_detour_forwards_every_argument() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _ = INSTALLED.set(Installed {
            base: 0,
            freq: 10_000_000,
            native_present: mock_present,
            sched_native: None,
            ring_snapshot: None,
            ts_native: None,
            stall_filter: true,
            deadline_shift: 0,
        });
        // SAFETY: calls our naked trampoline forwarding to `mock_present`.
        let ret = unsafe {
            present_detour(
                0x10 as *mut c_void,
                0x1111,
                0x2222,
                0x3333_4444_5555_6666,
                0x20 as *mut c_void,
                0x30 as *mut c_void,
                0x7777_8888_9999_aaaa,
            )
        };
        assert_eq!(ret, 0x1234);
        assert_eq!(SAW_A2.load(Relaxed), 0x1111);
        assert_eq!(SAW_A3.load(Relaxed), 0x2222);
        assert_eq!(SAW_A4.load(Relaxed), 0x3333_4444_5555_6666);
        assert_eq!(SAW_ARG5.load(Relaxed), 0x20);
        assert_eq!(SAW_ARG6.load(Relaxed), 0x30);
        assert_eq!(SAW_ARG7.load(Relaxed), 0x7777_8888_9999_aaaa);
    }

    #[test]
    fn two_times_is_skipped_by_try_pace_and_ts_detour() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert!(!should_pace_count(0));
        assert!(!should_pace_count(1), "2x must bypass try_pace");
        assert!(should_pace_count(2));
        assert!(should_pace_count(3));
        assert!(should_pace_count(5));
        assert!(!should_pace_count(6));

        assert!(!should_rewrite_ts(0, 4));
        assert!(!should_rewrite_ts(1, 2), "2x must bypass ts_detour");
        assert!(!should_rewrite_ts(1, 1));
        assert!(should_rewrite_ts(1, 3));
        assert!(should_rewrite_ts(3, 4));
        assert!(!should_rewrite_ts(6, 6));

        // Synthetic burst header with count == 1 (2x) placed 0x38 bytes before arg5.
        let mut burst = [0u8; 0x100];
        burst[8..16].copy_from_slice(&1u64.to_le_bytes());
        let arg5 = unsafe { burst.as_mut_ptr().add(0x38).cast::<c_void>() };
        let inst = Installed {
            base: 0,
            freq: 10_000_000,
            native_present: mock_present,
            sched_native: None,
            ring_snapshot: None,
            ts_native: None,
            stall_filter: true,
            deadline_shift: 0,
        };
        let res = unsafe { try_pace(&inst, ptr::null_mut(), arg5, ptr::null_mut(), 0, true) };
        assert!(res.is_none(), "try_pace must skip 2x burst");

        let mut s = PacerState::new();
        assert_eq!(rewrite_deadline(&mut s, 1000, 40_000_000, None, 1, 2, 0), None);
        assert_eq!(s.ts_calls, 0);
    }

    #[test]
    fn deadline_rewrite_steps_and_clamps_above_2x() {
        let mut s = PacerState::new();
        // 4x (count_plus1 == 4), 40 ms period -> 10 ms step.
        let d1 = rewrite_deadline(&mut s, 100_000_000, 40_000_000, Some(20.0), 1, 4, 0).unwrap();
        // native_unit = min(10ms, 20ms/4=5ms) = 5ms -> rebase adds 1 * (10ms - 5ms) = +5ms.
        assert_eq!(d1, 105_000_000);
        assert_eq!(s.ts_clamped, 1);
        assert_eq!(s.ts_rebased, 1);
        let d2 = rewrite_deadline(&mut s, 0, 40_000_000, Some(20.0), 2, 4, 0).unwrap();
        let d3 = rewrite_deadline(&mut s, 0, 40_000_000, Some(20.0), 3, 4, 0).unwrap();
        assert_eq!(d2, 115_000_000);
        assert_eq!(d3, 125_000_000);
    }

    #[test]
    fn qpc_conversions_round_trip_and_avoid_overflow() {
        let freq = 10_000_000i64;
        assert_eq!(ns_from_qpc(freq, 100), 10_000);
        assert_eq!(qpc_from_ns(freq, 10_000), 100);
        let ten_hours = 36_000 * freq;
        assert_eq!(ns_from_qpc(freq, ten_hours), 36_000_000_000_000);
        assert_eq!(qpc_from_ns(freq, 36_000_000_000_000), ten_hours);
    }

    #[test]
    fn stall_periods_are_not_samples() {
        let mut s = PacerState::new();
        push_period(&mut s, 16_000_000, true);
        push_period(&mut s, MAX_PERIOD_NS + 1, true);
        assert_eq!(s.sample_count, 1);
        assert_eq!(s.period_ns, 16_000_000);
        assert!(!is_stall(MAX_PERIOD_NS, true));
        assert!(!is_stall(MAX_PERIOD_NS + 1, false));
    }

    #[test]
    fn switches_default_to_usual_pacing() {
        assert!(not_off(None) && not_off(Some("")) && not_off(Some("1")));
        assert!(!not_off(Some("0")) && !not_off(Some(" Off ")));
        assert_eq!(parse_shift(None), 0);
        assert_eq!(parse_shift(Some("one")), 0);
        assert_eq!(parse_shift(Some(" -1 ")), -1);
        assert_eq!((parse_shift(Some("9")), parse_shift(Some("-9"))), (3, -3));
    }

    #[test]
    fn slot_targets_and_late_frame_spreading() {
        for index in 1..=5 {
            assert_eq!(slot_target(0, 1000, index, 5, 0), 1000 * index as i64);
        }
        assert_eq!(slot_target(0, 1000, 2, 5, 3000), 3500);
        assert_eq!(slot_target(0, 1000, 3, 5, 3500), 4000);
        assert_eq!(slot_target(0, 1000, 5, 5, 4500), 5000);
        assert_eq!(slot_target(0, 1000, 3, 5, 6000), 6000);
    }

    #[test]
    fn reset_pacing_state_clears_render_time_and_cadence() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        RENDER_TIME_NS.store(12_345_000, Relaxed);
        note_fed_frame_time(12.345);
        {
            let mut s = lock_pacer();
            s.period_ns = 16_666_000;
            s.interval_qpc = 41_666;
            s.burst_block_qpc = 10_000;
            s.last_burst_qpc = 99_999;
            s.sample_count = 4;
            s.ring = 0x1234;
        }
        assert!(render_time_ms() > 0.0);

        reset_pacing_state();
        assert_eq!(render_time_ms(), 0.0);
        assert_eq!(FED_FRAME_TIME_BITS.load(Relaxed), 0);
        let s = lock_pacer();
        assert_eq!(s.period_ns, 0);
        assert_eq!(s.interval_qpc, 0);
        assert_eq!(s.burst_block_qpc, 0);
        assert_eq!(s.last_burst_qpc, 0);
        assert_eq!(s.sample_count, 0);
        assert_eq!(s.ring, 0);
    }
}
