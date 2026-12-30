//! Intel `libxess_fg.dll` multi-frame pacing.
//!
//! Above 2x the provider's own present loop hands every generated frame to
//! the swap chain back to back and only schedules the burst's last frame, so
//! the extra pictures arrive as one clump followed by a gap. This ports the
//! pacing engine from OptiScaler / AMD-NR's `XeFGPacing.h` (Coldwood1026,
//! GPL-3.0): the 16-byte present, scheduler and deadline thunks of the known
//! 1.3.1.78 build are redirected so each generated frame is scheduled (or,
//! when the provider's scheduler is dormant, wall-clock paced) on its own
//! time slot. 2x never enters the pacing paths and is left untouched.

use std::cell::UnsafeCell;
use std::ffi::c_void;
use std::ptr::{self, null_mut};
use std::sync::{Mutex, OnceLock};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering::Relaxed};

use windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache;
use windows_sys::Win32::System::Memory::{PAGE_EXECUTE_READWRITE, VirtualProtect};
use windows_sys::Win32::System::Performance::{QueryPerformanceCounter, QueryPerformanceFrequency};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

use crate::fgstats::{Ledger, Picture, Report, Window};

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
const SCHED_LOG_LIMIT: i32 = 12;
/// A gap between two burst starts longer than this (under 4 real frames a
/// second) is a stall (loading, alt-tab, a hitch), not a frame: it is not
/// taken as a sample, so the pacing does not stretch the next bursts by it.
const MAX_PERIOD_NS: i64 = 250_000_000;

type PresentFn = unsafe extern "system" fn(*mut c_void, u32, u32, u64, *mut c_void, *mut c_void, u64) -> i64;
type SchedFn = unsafe extern "system" fn(*mut c_void, *mut c_void, u8, *mut c_void, u32) -> u8;
type RingSnapshotFn = unsafe extern "system" fn(*mut c_void, *mut c_void) -> *mut c_void;
type TimestampFn = unsafe extern "system" fn(*mut c_void, *mut i64, *mut c_void, *mut c_void, u32, u32) -> *mut c_void;

/// Cross-thread values: the render thread reads the render estimate and logs
/// what it fed the provider while the present thread updates the estimate.
static RENDER_TIME_NS: AtomicI64 = AtomicI64::new(0);
static FED_FRAME_TIME_BITS: AtomicU64 = AtomicU64::new(0);

struct State {
    base: usize,
    native_present: Option<PresentFn>,
    enabled: bool,
    freq: i64,
    last_burst_qpc: i64,
    period_ns: i64,
    interval_qpc: i64,
    target_qpc: i64,
    samples: [i64; SAMPLE_COUNT],
    sample_count: i32,
    sample_pos: i32,
    paced_frames: i64,
    paced_bursts: i64,
    logged_first_burst: bool,
    sched_native: Option<SchedFn>,
    ring_snapshot: Option<RingSnapshotFn>,
    sched_logged: i32,
    sched_last_index: u64,
    sched_calls: i64,
    sched_refused: i64,
    sched_wait_qpc: i64,
    burst_block_qpc: i64,
    ts_native: Option<TimestampFn>,
    ring: *mut u8,
    next_deadline_ns: i64,
    burst_step_ns: i64,
    last_ts_index: u32,
    last_ts_count_plus1: u32,
    ts_calls: i64,
    ts_rebased: i64,
    ts_clamped: i64,
}

impl State {
    const fn new() -> State {
        State {
            base: 0,
            native_present: None,
            enabled: false,
            freq: 0,
            last_burst_qpc: 0,
            period_ns: 0,
            interval_qpc: 0,
            target_qpc: 0,
            samples: [0; SAMPLE_COUNT],
            sample_count: 0,
            sample_pos: 0,
            paced_frames: 0,
            paced_bursts: 0,
            logged_first_burst: false,
            sched_native: None,
            ring_snapshot: None,
            sched_logged: 0,
            sched_last_index: u64::MAX,
            sched_calls: 0,
            sched_refused: 0,
            sched_wait_qpc: 0,
            burst_block_qpc: 0,
            ts_native: None,
            ring: null_mut(),
            next_deadline_ns: 0,
            burst_step_ns: 0,
            last_ts_index: 0,
            last_ts_count_plus1: 0,
            ts_calls: 0,
            ts_rebased: 0,
            ts_clamped: 0,
        }
    }
}

struct SyncCell(UnsafeCell<State>);

// SAFETY: the provider's present thread owns the pacing loop; the render
// thread only touches the atomics above.
unsafe impl Sync for SyncCell {}

static STATE: SyncCell = SyncCell(UnsafeCell::new(State::new()));

fn state_ptr() -> *mut State {
    STATE.0.get()
}

/// A switch that is on unless set to an off word.
fn not_off(value: Option<&str>) -> bool {
    !matches!(value.unwrap_or_default().trim().to_ascii_lowercase().as_str(), "0" | "off" | "false" | "no")
}

fn enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| not_off(std::env::var("LARP_XESS_FG_PACING").ok().as_deref()))
}

/// `LARP_XESS_FG_SCHED=0` (a test): the provider's scheduler and deadlines are
/// left alone and the wall clock paces every generated frame ([`pace_frame`]).
fn use_scheduler() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| not_off(std::env::var("LARP_XESS_FG_SCHED").ok().as_deref()))
}

/// `LARP_XESS_FG_STALL_GAP=0` (a test): stalls ([`MAX_PERIOD_NS`]) are taken as
/// frames.
fn stall_filter() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| not_off(std::env::var("LARP_XESS_FG_STALL_GAP").ok().as_deref()))
}

/// `LARP_XESS_FG_DEADLINE_SHIFT=<-3..3>` (a test): the slots every deadline given
/// to the provider's scheduler is moved by; -1 is one slot earlier.
fn deadline_shift() -> i64 {
    static SHIFT: OnceLock<i64> = OnceLock::new();
    *SHIFT.get_or_init(|| parse_shift(std::env::var("LARP_XESS_FG_DEADLINE_SHIFT").ok().as_deref()))
}

fn parse_shift(value: Option<&str>) -> i64 {
    value.and_then(|v| v.trim().parse::<i64>().ok()).unwrap_or(0).clamp(-3, 3)
}

/// The pictures shown, for the report. The title's own present may come from
/// another thread than the provider's, so it is not part of [`State`].
static LEDGER: Mutex<Ledger> = Mutex::new(Ledger::new());

/// Counts a picture that was just handed to the swap chain, and logs the
/// window it closes. Reads [`State`] only for a generated picture, on the
/// provider's present thread.
unsafe fn note_picture(picture: Picture, freq: i64) {
    let now_ns = ns_from_qpc(freq, now_qpc());
    let window = LEDGER.lock().unwrap_or_else(|e| e.into_inner()).shown(picture, now_ns);
    let report = match window {
        Window::Open => return,
        Window::Restarted => None,
        Window::Closed(report) => Some(report),
    };
    let s = unsafe { &mut *state_ptr() };
    if let Some(report) = report {
        log_report(s, &report);
    }
    s.sched_calls = 0;
    s.sched_refused = 0;
    s.sched_wait_qpc = 0;
    s.ts_calls = 0;
    s.ts_rebased = 0;
    s.ts_clamped = 0;
}

fn log_report(s: &State, report: &Report) {
    let period_ns = s.period_ns;
    tracing::info!(
        "XeFG pacing: {}X, real frame {:.2} ms ({:.1} fps), target {:.2} ms/frame; {report}; scheduler {} calls, {} refused, {:.2} ms avg inside; deadlines {} calls, {} rebased, {} clamped; render-est {:.2} ms, fed {:.2} ms",
        report.multiplier,
        period_ns as f64 / 1_000_000.0,
        if period_ns > 0 { 1e9 / period_ns as f64 } else { 0.0 },
        ms_from_qpc(s.freq, s.interval_qpc),
        s.sched_calls,
        s.sched_refused,
        if s.sched_calls > 0 { ms_from_qpc(s.freq, s.sched_wait_qpc / s.sched_calls) } else { 0.0 },
        s.ts_calls,
        s.ts_rebased,
        s.ts_clamped,
        RENDER_TIME_NS.load(Relaxed) as f64 / 1_000_000.0,
        f64::from_bits(FED_FRAME_TIME_BITS.load(Relaxed)),
    );
}

/// Whether a time between two burst starts is a stall, not a frame.
fn is_stall(ns: i64, filter: bool) -> bool {
    filter && ns > MAX_PERIOD_NS
}

fn push_period(s: &mut State, ns: i64) {
    if ns <= 0 || is_stall(ns, stall_filter()) {
        return;
    }
    s.samples[s.sample_pos as usize] = ns;
    s.sample_pos = (s.sample_pos + 1) % SAMPLE_COUNT as i32;
    if s.sample_count < SAMPLE_COUNT as i32 {
        s.sample_count += 1;
    }
    let count = s.sample_count as usize;
    let mut sorted = [0i64; SAMPLE_COUNT];
    sorted[..count].copy_from_slice(&s.samples[..count]);
    for i in 1..count {
        let key = sorted[i];
        let mut j = i as isize - 1;
        while j >= 0 && sorted[j as usize] > key {
            sorted[(j + 1) as usize] = sorted[j as usize];
            j -= 1;
        }
        sorted[(j + 1) as usize] = key;
    }
    s.period_ns = sorted[count / 2];
}

/// Burst bookkeeping, shared by both pacing paths: the gap between two burst
/// starts is one real frame, and the median of recent ones divided by the
/// multiplier is the interval they are both aiming at.
unsafe fn note_frame(s: &mut State, index: u64, count: u64, now_qpc: i64) {
    if index > 1 {
        return;
    }
    if s.last_burst_qpc != 0 {
        let period = ns_from_qpc(s.freq, now_qpc - s.last_burst_qpc);
        push_period(s, period);
    }
    if s.period_ns > 0 {
        let block_ns = ns_from_qpc(s.freq, s.burst_block_qpc);
        let render_ns = if s.period_ns > block_ns { s.period_ns - block_ns } else { 0 };
        RENDER_TIME_NS.store(render_ns, Relaxed);
    }
    s.burst_block_qpc = 0;
    s.last_burst_qpc = now_qpc;
    s.paced_bursts += 1;
    if s.period_ns > 0 && s.freq > 0 {
        s.interval_qpc = qpc_from_ns(s.freq, s.period_ns / (count as i64 + 1));
    }
}

/// When generated frame `index` (1..=`count`) of the burst that started at
/// `burst_qpc` should go out. On time it is its own slot, `index` intervals
/// after the burst start. Late (the provider's work ran past the slot), the
/// frames left are spread evenly up to the last frame's slot instead of
/// going out back to back: at 6x the slots are short, and one late frame
/// would otherwise clump the rest of the burst behind it. Past the last slot
/// they go out at once.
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

/// Wall-clock pacing fallback, used when the provider's scheduler is dormant.
/// `index` is the frame's position in the burst (0 is the real frame, the loop
/// presents 1..count-1) and `count` is the number of generated frames.
unsafe fn pace_frame(index: u64, count: u64) {
    let multiplier = count as i64 + 1;
    // 2x is what the provider already schedules correctly, and it is the only
    // setting where this block is bypassed anyway.
    if multiplier <= 2 {
        return;
    }

    let now = now_qpc();
    let s = unsafe { &mut *state_ptr() };
    unsafe { note_frame(s, index, count, now) };

    if index <= 1 {
        // Nothing to pace against until a whole real frame has been seen.
        if s.period_ns <= 0 || s.interval_qpc <= 0 {
            return;
        }
        if !s.logged_first_burst {
            s.logged_first_burst = true;
            tracing::info!(
                "XeFG pacing: {}X, real frame {:.3} ms -> {:.3} ms per generated frame",
                multiplier,
                s.period_ns as f64 / 1_000_000.0,
                (s.period_ns / multiplier) as f64 / 1_000_000.0,
            );
        }
    } else if s.interval_qpc <= 0 {
        return;
    }
    s.target_qpc = slot_target(s.last_burst_qpc, s.interval_qpc, index, count, now);

    // If a hitch has already put us a whole frame behind, give up on this
    // burst rather than stalling the present thread trying to catch up.
    let latest = now + qpc_from_ns(s.freq, s.period_ns);
    if s.target_qpc > latest {
        s.target_qpc = latest;
    }

    wait_until(s.freq, s.target_qpc);
    s.paced_frames += 1;
}

/// Hands one generated frame to the provider's own scheduler.
unsafe fn schedule_frame(ctx: *mut c_void, burst: *const u8, index: u64) {
    let (ring, snapshot, sched, freq) = unsafe {
        let s = &mut *state_ptr();
        s.ring = (ctx as *mut u8).add(RING_OFFSET);
        (s.ring, s.ring_snapshot, s.sched_native, s.freq)
    };
    let (Some(snapshot), Some(sched)) = (snapshot, sched) else {
        return;
    };

    let mut timing = [0u8; 0x20];
    unsafe { snapshot(ring.cast(), timing.as_mut_ptr().cast()) };

    let gate = unsafe { *burst.add(BURST_GATE_OFFSET) & 1 };
    let count = unsafe { read_unaligned(burst.add(8).cast::<u64>()) };
    let before = now_qpc();
    {
        let s = unsafe { &mut *state_ptr() };
        unsafe { note_frame(s, index, count, before) };
    }

    let scheduled = unsafe { sched(ctx, burst.cast_mut().cast(), gate, timing.as_mut_ptr().cast(), index as u32) };
    let after = now_qpc();

    let s = unsafe { &mut *state_ptr() };
    s.sched_calls += 1;
    if scheduled == 0 {
        s.sched_refused += 1;
    }
    s.sched_wait_qpc += after - before;
    s.burst_block_qpc += after - before;

    if s.sched_logged < SCHED_LOG_LIMIT && index != s.sched_last_index {
        s.sched_last_index = index;
        s.sched_logged += 1;
        let ctx_bytes = ctx as *const u8;
        let limiter = unsafe { *ctx_bytes.add(SCHED_LIMITER_OFFSET) };
        let enable = unsafe { *ctx_bytes.add(SCHED_ENABLE_OFFSET) };
        let samples = unsafe { read_unaligned(timing.as_ptr().cast::<u64>()) };
        let median = unsafe { read_unaligned(timing.as_ptr().add(8).cast::<i64>()) };
        tracing::info!(
            "XeFG pacing: frame {}/{} -> {} in {:.3} ms (ctx+0x340 {} ctx+0x341 {}, ring {} samples, median {})",
            index,
            count + 1,
            if scheduled != 0 { "scheduled" } else { "REFUSED" },
            ms_from_qpc(freq, after - before),
            limiter,
            enable,
            samples,
            median,
        );
    }
}

/// The provider's limiter already holds the burst's last frame back under
/// these conditions, so we must not hold it back a second time.
fn provider_paces_last_frame(ctx: *mut c_void, burst: *const u8, count: u64) -> bool {
    if count <= 2 {
        return false;
    }
    let ctx_bytes = ctx as *const u8;
    // SAFETY: both pointers are inside the provider's live context/burst.
    unsafe {
        *ctx_bytes.add(LIMITER_ENABLED_OFFSET) != 0
            && read_unaligned(burst.add(BURST_LIMITER_FIELD).cast::<u32>()) == 0
    }
}

fn scheduler_usable(ctx: *mut c_void) -> bool {
    let ctx_bytes = ctx as *const u8;
    // SAFETY: the provider's context is alive during its own present.
    unsafe {
        *ctx_bytes.add(SCHED_LIMITER_OFFSET) == 0 && *ctx_bytes.add(SCHED_ENABLE_OFFSET) != 0
    }
}

/// Called from the present thunk: paces the burst loop's generated frames and
/// the post-loop last frame, leaving every other caller untouched. The frame's
/// index and its burst's count, or `None` for a call it does not know.
unsafe fn try_pace(
    ctx: *mut c_void,
    arg5: *mut c_void,
    arg6: *mut c_void,
    arg7: u64,
    is_last: bool,
) -> Option<(u64, u64)> {
    if arg5.is_null() {
        return None;
    }

    // arg7 is 1 for the loop's presents and 0 for the last one; anything else
    // is not a call this hook should be touching. Only the low byte is written.
    let flag = arg7 as u8;
    if (flag == 1) == is_last {
        return None;
    }

    let burst = unsafe { (arg5 as *const u8).offset(-0x38) };
    let count = unsafe { read_unaligned(burst.add(8).cast::<u64>()) };
    if !(1..=5).contains(&count) {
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
        // The loop presents frames 1..count-1.
        if index < 1 || index >= count {
            return None;
        }
    }

    let scheduler_live = unsafe { (*state_ptr()).sched_native.is_some() } && scheduler_usable(ctx);
    if scheduler_live {
        // The provider's own call keeps the last frame; only the loop's
        // frames need the missing schedule call.
        if !is_last {
            unsafe { schedule_frame(ctx, burst, index) };
        }
    } else if !(is_last && provider_paces_last_frame(ctx, burst, count)) {
        unsafe { pace_frame(index, count) };
    }
    Some((index, count))
}

/// Provider's deadline arithmetic (`0x3430 -> 0x224B30`). The provider only
/// anchors `index == 1` and clamps the step; this rewrites the out pointer so
/// every frame of a burst steps by `median / (count + 1)`.
unsafe extern "system" fn ts_detour(
    a1: *mut c_void,
    out: *mut i64,
    lookup: *mut c_void,
    timing: *mut c_void,
    index: u32,
    count_plus1: u32,
) -> *mut c_void {
    let native = unsafe { (*state_ptr()).ts_native };
    let result = match native {
        Some(f) => unsafe { f(a1, out, lookup, timing, index, count_plus1) },
        None => return out.cast(),
    };

    if out.is_null() || timing.is_null() || index == 0 || index > 5 || count_plus1 < 2 {
        return result;
    }

    let median = unsafe { read_unaligned((timing as *const u8).add(8).cast::<i64>()) };
    let unit = median / i64::from(count_plus1);
    if unit <= 0 {
        return result;
    }

    let s = unsafe { &mut *state_ptr() };
    s.ts_calls += 1;

    let fresh = index == 1 || index <= s.last_ts_index || count_plus1 != s.last_ts_count_plus1;
    if fresh {
        let mut native_unit = unit;
        if !s.ring.is_null() {
            let mut f = unsafe { read_unaligned(s.ring.add(RING_MEASURED_OFFSET).cast::<f32>()) };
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
        let native_out = unsafe { *out };
        s.next_deadline_ns = native_out + i64::from(index) * (unit - native_unit) + deadline_shift() * unit;
        s.burst_step_ns = unit;
        s.ts_rebased += 1;
    } else {
        s.next_deadline_ns += s.burst_step_ns;
    }

    s.last_ts_index = index;
    s.last_ts_count_plus1 = count_plus1;
    unsafe { *out = s.next_deadline_ns };
    result
}

/// Naked wrapper: capture the return address before the compiler's prologue
/// changes `[rsp]`, then forward all present arguments plus that caller to
/// `present_detour_impl`. The thunk is a plain `call`, so `[rsp]` at entry is
/// the call site (`0x2202ED`, `0x220467`, or one of the two other callers).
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
    let (enabled, base, native, freq) = unsafe {
        let s = &*state_ptr();
        (s.enabled, s.base, s.native_present, s.freq)
    };
    let mut picture = None;
    if enabled {
        let last = caller == base.wrapping_add(LAST_FRAME_CALLER_RVA as usize);
        if last || caller == base.wrapping_add(PACED_CALLER_RVA as usize) {
            if let Some((index, count)) = unsafe { try_pace(ctx, arg5, arg6, arg7, last) } {
                let interval_ns = ns_from_qpc(freq, unsafe { (*state_ptr()).interval_qpc });
                picture = Some(Picture::Generated { index: index as u32, count: count as u32, interval_ns });
            }
        } else {
            // Taken, as VDL-FSR does, for the title's own picture: the thunk's other
            // two callers are not checked further. Only the report rests on it.
            picture = Some(Picture::Title);
        }
    }
    let result = match native {
        Some(f) => unsafe { f(ctx, a2, a3, a4, arg5, arg6, arg7) },
        None => 0,
    };
    if let Some(picture) = picture {
        unsafe { note_picture(picture, freq) };
    }
    result
}

fn write_verified(dst: *mut u8, bytes: &[u8]) -> bool {
    let mut old = 0u32;
    // SAFETY: the caller verified `dst..dst+len` is inside the loaded module.
    unsafe {
        if VirtualProtect(dst.cast(), bytes.len(), PAGE_EXECUTE_READWRITE, &mut old) == 0 {
            return false;
        }
        ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len());
        FlushInstructionCache(GetCurrentProcess(), dst.cast(), bytes.len());
        let mut ignored = 0u32;
        VirtualProtect(dst.cast(), bytes.len(), old, &mut ignored);
        std::slice::from_raw_parts(dst, bytes.len()) == bytes
    }
}

/// Redirects one 16 byte thunk slot to `detour`. Every entry of the table has
/// the same shape (a 5 byte E9 rel32 and 11 bytes of int3), so a 14 byte
/// `jmp qword ptr [rip+0]` fits exactly. The slot is checked before writing.
unsafe fn hook_thunk(
    base: *mut u8,
    rva: u32,
    target_rva: u32,
    expected: &[u8; THUNK_SIZE],
    detour: *const c_void,
) -> bool {
    let thunk = unsafe { base.add(rva as usize) };
    let got = unsafe { std::slice::from_raw_parts(thunk, THUNK_SIZE) };
    if got != expected {
        tracing::warn!("XeFG pacing: thunk at {:#x} has unexpected bytes, not hooking", rva);
        return false;
    }
    let mut replacement = [0xCCu8; THUNK_SIZE];
    replacement[0] = 0xFF;
    replacement[1] = 0x25;
    replacement[2..6].fill(0);
    let target = detour as usize as u64;
    replacement[6..14].copy_from_slice(&target.to_le_bytes());
    if !write_verified(thunk, &replacement) {
        tracing::warn!("XeFG pacing: failed to write the thunk at {:#x}", rva);
        return false;
    }
    let _ = target_rva;
    true
}

fn now_qpc() -> i64 {
    let mut v = 0i64;
    // SAFETY: a valid out pointer; KUSER_SHARED_DATA read on Windows.
    unsafe { QueryPerformanceCounter(&mut v) };
    v
}

// In i128: a gap of a few hours (a paused or minimised game) times 1e9
// overflows i64 and would wrap into a bogus period.
fn ns_from_qpc(freq: i64, delta: i64) -> i64 {
    if freq > 0 { saturate(i128::from(delta) * 1_000_000_000 / i128::from(freq)) } else { 0 }
}

fn qpc_from_ns(freq: i64, ns: i64) -> i64 {
    if freq > 0 { saturate(i128::from(ns) * i128::from(freq) / 1_000_000_000) } else { 0 }
}

fn saturate(v: i128) -> i64 {
    v.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

fn ms_from_qpc(freq: i64, qpc: i64) -> f64 {
    if freq > 0 { (qpc as f64 * 1000.0) / freq as f64 } else { 0.0 }
}

unsafe fn read_unaligned<T: Copy>(p: *const T) -> T {
    unsafe { ptr::read_unaligned(p) }
}

/// Redirects the provider's present, scheduler and deadline thunks. Safe to
/// call more than once; a mismatch leaves the provider presenting as it did.
pub(crate) fn install(module: *mut c_void) -> bool {
    if !enabled() {
        tracing::info!("XeFG pacing: disabled by LARP_XESS_FG_PACING");
        return false;
    }
    if module.is_null() {
        return false;
    }
    let base = module.cast::<u8>();
    // SAFETY: called once on the startup thread before the provider's context
    // is made or any present runs.
    unsafe {
        let s = &mut *state_ptr();
        if s.enabled {
            return true;
        }
        *s = State::new();
        let mut freq = 0i64;
        if QueryPerformanceFrequency(&mut freq) == 0 || freq <= 0 {
            tracing::warn!("XeFG pacing: no performance counter, not hooking");
            return false;
        }
        s.freq = freq;
        s.base = base as usize;

        s.native_present = Some(std::mem::transmute::<*const c_void, PresentFn>(
            base.add(NATIVE_PRESENT_RVA as usize).cast(),
        ));
        if !hook_thunk(
            base,
            PRESENT_THUNK_RVA,
            NATIVE_PRESENT_RVA,
            &PRESENT_THUNK_EXPECTED,
            present_detour as *const () as *const c_void,
        ) {
            s.native_present = None;
            return false;
        }
        tracing::info!(
            "XeFG pacing: generated frames are paced above 2X (thunk {:#x} -> {:#x})",
            PRESENT_THUNK_RVA,
            present_detour as *const () as usize,
        );

        // The scheduler is reached directly at 0x21EE30; verify its thunk is
        // the build we expect before trusting the burst layout, otherwise the
        // wall clock fallback paces the frames instead.
        let sched_ok = std::slice::from_raw_parts(base.add(SCHED_THUNK_RVA as usize), THUNK_SIZE)
            == SCHED_THUNK_EXPECTED.as_slice();
        if !use_scheduler() {
            tracing::info!(
                "XeFG pacing: the provider's scheduler is left out (LARP_XESS_FG_SCHED=0); the wall clock paces every generated frame"
            );
        } else if sched_ok {
            s.sched_native = Some(std::mem::transmute::<*const c_void, SchedFn>(
                base.add(SCHED_FN_RVA as usize).cast(),
            ));
            s.ring_snapshot = Some(std::mem::transmute::<*const c_void, RingSnapshotFn>(
                base.add(RING_SNAPSHOT_FN_RVA as usize).cast(),
            ));
            tracing::info!(
                "XeFG pacing: scheduling every generated frame through the provider's own scheduler (thunk {:#x})",
                SCHED_THUNK_RVA,
            );

            s.ts_native = Some(std::mem::transmute::<*const c_void, TimestampFn>(
                base.add(TIMESTAMP_FN_RVA as usize).cast(),
            ));
            if hook_thunk(
                base,
                TIMESTAMP_THUNK_RVA,
                TIMESTAMP_FN_RVA,
                &TIMESTAMP_THUNK_EXPECTED,
                ts_detour as *const () as *const c_void,
            ) {
                tracing::info!(
                    "XeFG pacing: deadlines come from the burst's own frame interval (thunk {:#x}), moved by {} slots",
                    TIMESTAMP_THUNK_RVA,
                    deadline_shift(),
                );
            } else {
                s.ts_native = None;
            }
        } else {
            tracing::warn!(
                "XeFG pacing: scheduler thunk at {:#x} has unexpected bytes; falling back to the wall clock",
                SCHED_THUNK_RVA,
            );
        }

        s.enabled = true;
        true
    }
}

/// Milliseconds of frame the game actually got to render, i.e. the measured
/// real-frame period with this burst's pacing block taken back out. Zero until
/// a burst has been measured, which the caller uses as its fallback signal.
pub(crate) fn render_time_ms() -> f64 {
    let ns = RENDER_TIME_NS.load(Relaxed);
    if ns > 0 { ns as f64 / 1_000_000.0 } else { 0.0 }
}

/// Records the `frameRenderTime` handed to the provider, for the pacing report.
pub(crate) fn note_fed_frame_time(ms: f64) {
    FED_FRAME_TIME_BITS.store(ms.to_bits(), Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, AtomicUsize};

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

    #[test]
    fn naked_present_detour_forwards_every_argument() {
        // SAFETY: the test drives the global state alone and restores it.
        unsafe {
            *state_ptr() = State::new();
            (*state_ptr()).native_present = Some(mock_present);
            let ret = present_detour(
                0x10 as *mut c_void,
                0x1111,
                0x2222,
                0x3333_4444_5555_6666,
                0x20 as *mut c_void,
                0x30 as *mut c_void,
                0x7777_8888_9999_aaaa,
            );
            *state_ptr() = State::new();
            assert_eq!(ret, 0x1234);
            assert_eq!(SAW_A2.load(Relaxed), 0x1111);
            assert_eq!(SAW_A3.load(Relaxed), 0x2222);
            assert_eq!(SAW_A4.load(Relaxed), 0x3333_4444_5555_6666);
            assert_eq!(SAW_ARG5.load(Relaxed), 0x20);
            assert_eq!(SAW_ARG6.load(Relaxed), 0x30);
            assert_eq!(SAW_ARG7.load(Relaxed), 0x7777_8888_9999_aaaa);
        }
    }

    #[test]
    fn thunk_replacements_are_expected_shape() {
        // The 14 byte absolute jmp fits the 16 byte thunk slots used above 2X.
        let mut replacement = [0xCCu8; THUNK_SIZE];
        replacement[0] = 0xFF;
        replacement[1] = 0x25;
        replacement[2..6].fill(0);
        replacement[6..14].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        assert_eq!(&replacement[..6], &[0xFF, 0x25, 0, 0, 0, 0]);
        assert_eq!(replacement[14], 0xCC);
    }

    #[test]
    fn qpc_conversions_round_trip() {
        let freq = 10_000_000i64;
        assert_eq!(ns_from_qpc(freq, 100), 10_000);
        assert_eq!(qpc_from_ns(freq, 10_000), 100);
    }

    #[test]
    fn qpc_conversions_do_not_overflow_long_gaps() {
        let freq = 10_000_000i64;
        // Ten hours of counter ticks.
        let ten_hours = 36_000 * freq;
        assert_eq!(ns_from_qpc(freq, ten_hours), 36_000_000_000_000);
        assert_eq!(qpc_from_ns(freq, 36_000_000_000_000), ten_hours);
    }

    #[test]
    fn stall_periods_are_not_samples() {
        let mut s = State::new();
        push_period(&mut s, 16_000_000);
        push_period(&mut s, MAX_PERIOD_NS + 1);
        assert_eq!(s.sample_count, 1);
        assert_eq!(s.period_ns, 16_000_000);
        assert!(!is_stall(MAX_PERIOD_NS, true));
        assert!(!is_stall(MAX_PERIOD_NS + 1, false), "LARP_XESS_FG_STALL_GAP=0");
    }

    #[test]
    fn test_switches_default_to_the_usual_pacing() {
        assert!(not_off(None) && not_off(Some("")) && not_off(Some("1")));
        assert!(!not_off(Some("0")) && !not_off(Some(" Off ")));
        assert_eq!(parse_shift(None), 0);
        assert_eq!(parse_shift(Some("one")), 0);
        assert_eq!(parse_shift(Some(" -1 ")), -1);
        assert_eq!((parse_shift(Some("9")), parse_shift(Some("-9"))), (3, -3));
    }

    #[test]
    fn on_time_frames_take_their_slots() {
        // 6x: 5 generated frames, 1000-tick interval.
        for index in 1..=5 {
            assert_eq!(slot_target(0, 1000, index, 5, 0), 1000 * index as i64);
        }
    }

    #[test]
    fn late_frames_spread_up_to_the_last_slot() {
        // Frame 2 is due at 2000 but it is 3000: frames 2..=5 share 3000..5000.
        assert_eq!(slot_target(0, 1000, 2, 5, 3000), 3500);
        // Then frame 3, due at 3000, comes at 3500: 3..=5 share 3500..5000.
        assert_eq!(slot_target(0, 1000, 3, 5, 3500), 4000);
        // The last frame keeps its own slot.
        assert_eq!(slot_target(0, 1000, 5, 5, 4500), 5000);
    }

    #[test]
    fn frames_past_the_last_slot_go_out_at_once() {
        assert_eq!(slot_target(0, 1000, 3, 5, 6000), 6000);
    }
}

