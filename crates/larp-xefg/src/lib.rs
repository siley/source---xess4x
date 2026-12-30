// SPDX-License-Identifier: GPL-3.0-or-later
//
// Shared Intel `libxess_fg.dll` multi-frame unlock and pacing.
// Adapted for VODKA Continued from OptiScaler / AMD-NR `XeFGUnlock`,
// Coldwood1026 `XeFGPacing.h`, `HJY-hajiyang/VDL-FSR`, and Siley's
// XeSS 3x/4x patch.

//! Opt-in multi-frame unlock and per-frame pacing for Intel `libxess_fg.dll`
//! 1.3.1.78 (XeSS SDK 3.0.1 / 3.0.2) on non-Intel GPUs.
//!
//! Call [`prepare_mfg`] once after loading `libxess_fg.dll` and before calling
//! `xefgSwapChainD3D12CreateContext`. Both unlock and pacing are skipped on
//! Intel GPUs, and [`prepare_mfg`] rolls back the unlock patches if pacing
//! fails while enabled.

mod pacing;
mod stats;
mod unlock;

use std::ffi::c_void;
use std::sync::Mutex;

pub use pacing::{note_fed_frame_time, render_time_ms, reset_pacing_state};
pub use unlock::unlock_opted_in;

/// Result of preparing `libxess_fg.dll` for multi-frame generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unlocked {
    /// Human-readable description of the verified `libxess_fg.dll` build.
    pub build: &'static str,
    /// Maximum interpolated frame count unlocked (e.g. `2` = 3x, `3` = 4x).
    pub max_interpolated: u32,
    /// Whether per-frame pacing hooks were installed (`false` only when
    /// explicitly disabled via `LARP_XESS_FG_PACING=0/off/false/no`).
    pub paced: bool,
}

static INSTALL: Mutex<Option<Result<Unlocked, String>>> = Mutex::new(None);

fn validate_request(max_interpolated: u32, is_intel_gpu: bool) -> Result<(), String> {
    if is_intel_gpu {
        return Err("Intel GPUs already support XeSS multi-frame generation natively".to_owned());
    }
    if max_interpolated < 2 {
        return Err(format!("max_interpolated ({max_interpolated}) must be at least 2 (3x)"));
    }
    Ok(())
}

/// Applies the `libxess_fg.dll` multi-frame unlock and (unless explicitly
/// disabled by `LARP_XESS_FG_PACING`) installs the per-frame pacing hooks.
///
/// Serialized and idempotent per process: subsequent calls return the cached
/// outcome of the first attempt after argument validation.
///
/// If pacing is enabled and fails to install, the unlock patches are rolled
/// back before returning `Err`.
pub fn prepare_mfg(
    module: *mut c_void,
    max_interpolated: u32,
    is_intel_gpu: bool,
) -> Result<Unlocked, String> {
    validate_request(max_interpolated, is_intel_gpu)?;
    let mut slot = INSTALL.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(cached) = slot.as_ref() {
        return cached.clone();
    }
    let result = (|| {
        let applied = unlock::apply(module, max_interpolated)?;
        match pacing::install(module) {
            Ok(paced) => Ok(Unlocked {
                build: applied.build,
                max_interpolated: applied.max_interpolated,
                paced,
            }),
            Err(why) => {
                unlock::rollback(module, &applied);
                Err(format!("pacing install failed ({why}); unlock rolled back"))
            }
        }
    })();
    *slot = Some(result.clone());
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_intel_gpu_and_sub_3x_requests() {
        assert!(validate_request(3, true).is_err());
        assert!(validate_request(2, true).is_err());
        assert!(validate_request(0, false).is_err());
        assert!(validate_request(1, false).is_err());
        assert!(validate_request(2, false).is_ok());
        assert!(validate_request(3, false).is_ok());
    }
}
