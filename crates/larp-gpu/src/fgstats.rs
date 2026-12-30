//! How evenly a frame generator's pictures were shown: the gaps between them,
//! and how far each generated picture was from its slot after the title's own.
//! It only observes; nothing here changes the pacing.
//!
//! After HJY-hajiyang/VDL-FSR (GPL-3.0), `fgstats.rs` and `xepacing.rs`.
//! Times are nanoseconds on any one clock.

/// A gap this close to the target interval is on time.
const ON_TIME_NS: i64 = 500_000;
/// The time a report covers.
const WINDOW_NS: i64 = 5_000_000_000;
/// The most gaps kept for a report (6x at 120 frames a second is 3600).
const MOST_GAPS: usize = 8192;
/// The most generated pictures to one of the title's (6x).
const MOST_GENERATED: usize = 5;

/// A picture that was just shown.
#[derive(Clone, Copy)]
pub(crate) enum Picture {
    /// The title's own.
    Title,
    /// Generated picture `index` (from 1) of `count`, paced `interval_ns` apart
    /// (0: not known yet).
    Generated { index: u32, count: u32, interval_ns: i64 },
}

fn ms(ns: i64) -> f64 {
    ns as f64 / 1e6
}

/// What a picture did to the window.
pub(crate) enum Window {
    /// It was counted.
    Open,
    /// It began a new window; what the last one held is dropped.
    Restarted,
    /// It closed the window.
    Closed(Box<Report>),
}

fn percentile(samples: &mut [u32], share: f64) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    samples.sort_unstable();
    let idx = ((samples.len() - 1) as f64 * share.clamp(0.0, 1.0)).round() as usize;
    samples[idx] as f64 / 1000.0
}

impl Report {
    fn generated(&self) -> u32 {
        self.slots.iter().map(|s| s.count).sum()
    }

    fn expected(&self) -> u32 {
        self.titles * (self.multiplier - 1)
    }
}

impl std::fmt::Display for Report {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "gap median {:.2} / 95th percentile {:.2} / longest {:.2} ms, {:.0}% on time (within {:.1} ms), {} under half a slot; \
             {:.1} pictures a second over {} gaps; generated {} of {} for {} of the title's; \
             slot error ms, mean/size/longest (late: over half a slot)",
            self.median_ms,
            self.p95_ms,
            self.longest_ms,
            self.on_time_percent,
            ms(ON_TIME_NS),
            self.short_gaps,
            self.per_second,
            self.gaps,
            self.generated(),
            self.expected(),
            self.titles,
        )?;
        for (i, s) in self.slots.iter().enumerate().filter(|(_, s)| s.measured > 0) {
            let n = f64::from(s.measured);
            write!(
                f,
                " {}: {:+.2}/{:.2}/{:.2} ({} late)",
                i + 1,
                ms(s.sum_ns) / n,
                ms(s.abs_sum_ns) / n,
                ms(s.longest_ns),
                s.late
            )?;
        }
        Ok(())
    }
}

/// The errors of one slot's pictures.
#[derive(Clone, Copy)]
struct Slot {
    /// Pictures shown in it, and those whose slot's time was known.
    count: u32,
    measured: u32,
    sum_ns: i64,
    abs_sum_ns: i64,
    longest_ns: i64,
    late: u32,
}

impl Slot {
    const NONE: Slot = Slot { count: 0, measured: 0, sum_ns: 0, abs_sum_ns: 0, longest_ns: 0, late: 0 };
}

/// The pictures shown since the last report.
pub(crate) struct Ledger {
    /// 0: no generated picture yet.
    started_ns: i64,
    last_ns: i64,
    title_ns: i64,
    count: u32,
    interval_ns: i64,
    gaps_us: Vec<u32>,
    short_gaps: u32,
    titles: u32,
    slots: [Slot; MOST_GENERATED],
}

/// A closed window.
pub(crate) struct Report {
    pub(crate) multiplier: u32,
    gaps: usize,
    per_second: f64,
    median_ms: f64,
    p95_ms: f64,
    longest_ms: f64,
    on_time_percent: f64,
    short_gaps: u32,
    titles: u32,
    slots: [Slot; MOST_GENERATED],
}

impl Ledger {
    pub(crate) const fn new() -> Ledger {
        Ledger {
            started_ns: 0,
            last_ns: 0,
            title_ns: 0,
            count: 0,
            interval_ns: 0,
            gaps_us: Vec::new(),
            short_gaps: 0,
            titles: 0,
            slots: [Slot::NONE; MOST_GENERATED],
        }
    }

    /// Counts a picture shown at `now_ns` (never 0).
    pub(crate) fn shown(&mut self, picture: Picture, now_ns: i64) -> Window {
        let (index, count) = match picture {
            Picture::Title => {
                if self.started_ns != 0 {
                    self.gap(now_ns);
                    self.titles += 1;
                }
                self.last_ns = now_ns;
                self.title_ns = now_ns;
                return Window::Open;
            }
            Picture::Generated { index, count, interval_ns } => {
                if index == 0 || index > count || count as usize > MOST_GENERATED {
                    return Window::Open;
                }
                if count < 2 {
                    // 2x: the library's own pacing, with no slots to measure by.
                    self.started_ns = 0;
                    return Window::Open;
                }
                self.interval_ns = interval_ns;
                (index, count)
            }
        };
        // Long past its end, the window is mostly a pause (generation off, a menu).
        let restarted =
            self.started_ns == 0 || count != self.count || now_ns - self.started_ns > 2 * WINDOW_NS;
        if restarted {
            self.restart(now_ns, count);
            // The title's picture this one follows.
            self.titles = u32::from(self.title_ns != 0);
        }
        self.gap(now_ns);
        self.last_ns = now_ns;
        let slot = &mut self.slots[index as usize - 1];
        slot.count += 1;
        if self.title_ns != 0 && self.interval_ns > 0 {
            let error = now_ns - self.title_ns - self.interval_ns * i64::from(index);
            slot.measured += 1;
            slot.sum_ns += error;
            slot.abs_sum_ns += error.abs();
            slot.longest_ns = slot.longest_ns.max(error.abs());
            slot.late += u32::from(error > self.interval_ns / 2);
        }
        // Closed on a frame's last picture: whole frames only.
        if index == count && now_ns - self.started_ns >= WINDOW_NS {
            let report = self.report(now_ns);
            self.restart(now_ns, count);
            return Window::Closed(Box::new(report));
        }
        if restarted { Window::Restarted } else { Window::Open }
    }

    fn gap(&mut self, now_ns: i64) {
        if self.last_ns == 0 || self.gaps_us.len() >= MOST_GAPS {
            return;
        }
        let gap = now_ns - self.last_ns;
        self.short_gaps += u32::from(gap < self.interval_ns / 2);
        self.gaps_us.push((gap / 1_000).clamp(0, i64::from(u32::MAX)) as u32);
    }

    fn restart(&mut self, now_ns: i64, count: u32) {
        self.started_ns = now_ns;
        self.count = count;
        self.gaps_us.clear();
        self.short_gaps = 0;
        self.titles = 0;
        self.slots = [Slot::NONE; MOST_GENERATED];
    }

    fn report(&mut self, now_ns: i64) -> Report {
        let gaps = self.gaps_us.len();
        let on_time = self
            .gaps_us
            .iter()
            .filter(|&&us| (i64::from(us) * 1_000 - self.interval_ns).abs() <= ON_TIME_NS)
            .count();
        let mut percentile = |share| percentile(&mut self.gaps_us, share);
        Report {
            multiplier: self.count + 1,
            gaps,
            per_second: gaps as f64 * 1e9 / (now_ns - self.started_ns).max(1) as f64,
            median_ms: percentile(0.5),
            p95_ms: percentile(0.95),
            longest_ms: percentile(1.0),
            on_time_percent: on_time as f64 * 100.0 / gaps.max(1) as f64,
            short_gaps: self.short_gaps,
            titles: self.titles,
            slots: self.slots,
        }
    }
}

/// Presents in a row that showed fewer pictures than the multiplier.
pub(crate) struct ShortRun {
    multiplier: u32,
    run: u32,
    said: bool,
}

/// The presents in a row [`ShortRun`] waits for: a few seconds, past a level's
/// first frames and a changed multiplier.
const SHORT_RUN: u32 = 180;

impl ShortRun {
    pub(crate) const fn new() -> ShortRun {
        ShortRun { multiplier: 0, run: 0, said: false }
    }

    /// Counts a present that showed `shown` pictures while `multiplier` was
    /// asked for. Whether to warn: once per multiplier.
    pub(crate) fn presented(&mut self, shown: u32, multiplier: u32) -> bool {
        if multiplier != self.multiplier {
            *self = ShortRun { multiplier, ..ShortRun::new() };
        }
        if shown == 0 {
            // No figure for this present.
            return false;
        }
        self.run = if shown < multiplier { self.run.saturating_add(1) } else { 0 };
        let warn = self.run >= SHORT_RUN && !self.said;
        self.said |= warn;
        warn
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: i64 = 1_000_000;

    fn generated(index: u32, count: u32, interval_ns: i64) -> Picture {
        Picture::Generated { index, count, interval_ns }
    }

    /// Shows `frames` of the title's at 4x, 10 ms apart, from `from`; `moved`
    /// shifts generated picture `index`. The reports, and the next frame's time.
    fn run_4x(ledger: &mut Ledger, from: i64, frames: i64, moved: impl Fn(u32) -> i64) -> (Vec<Report>, i64) {
        let mut reports = Vec::new();
        for f in 0..frames {
            let at = from + f * 40 * MS;
            assert!(matches!(ledger.shown(Picture::Title, at), Window::Open));
            for k in 1..=3u32 {
                let now = at + i64::from(k) * 10 * MS + moved(k);
                if let Window::Closed(r) = ledger.shown(generated(k, 3, 10 * MS), now) {
                    reports.push(*r);
                }
            }
        }
        (reports, from + frames * 40 * MS)
    }

    #[test]
    fn even_pictures_are_all_on_time() {
        let (reports, _) = run_4x(&mut Ledger::new(), MS, 260, |_| 0);
        assert_eq!(reports.len(), 2);
        for r in &reports {
            assert_eq!(r.multiplier, 4);
            assert!((r.median_ms - 10.0).abs() < 1e-6 && (r.longest_ms - 10.0).abs() < 1e-6);
            assert!((r.on_time_percent - 100.0).abs() < 1e-6);
            assert!((r.per_second - 100.0).abs() < 1.0, "{}", r.per_second);
            assert_eq!(r.short_gaps, 0);
            // Whole frames: nothing generated is missing.
            assert_eq!(r.generated(), r.expected());
        }
    }

    #[test]
    fn a_late_slot_is_told_from_the_others() {
        // The second generated picture goes out 6 ms late: 16 ms, then 4 ms.
        let (reports, _) = run_4x(&mut Ledger::new(), MS, 140, |k| if k == 2 { 6 * MS } else { 0 });
        let r = &reports[0];
        assert_eq!((r.slots[0].late, r.slots[2].late), (0, 0));
        assert_eq!(r.slots[1].late, r.slots[1].count);
        assert_eq!(r.slots[1].longest_ns, 6 * MS);
        assert_eq!(r.short_gaps, r.titles, "one gap under half a slot a frame");
        assert!((r.on_time_percent - 50.0).abs() < 1.0, "{}", r.on_time_percent);
        assert!((r.longest_ms - 16.0).abs() < 1e-6);
        let said = r.to_string();
        assert!(said.contains("2: +6.00/6.00/6.00"), "{said}");
    }

    #[test]
    fn pictures_not_generated_are_missed() {
        let mut ledger = Ledger::new();
        let (_, next) = run_4x(&mut ledger, MS, 100, |_| 0);
        // Ten frames without inputs: the title's own alone.
        for f in 0..10 {
            ledger.shown(Picture::Title, next + f * 40 * MS);
        }
        let (reports, _) = run_4x(&mut ledger, next + 400 * MS, 30, |_| 0);
        assert_eq!(reports[0].expected() - reports[0].generated(), 30);
    }

    #[test]
    fn another_multiplier_starts_over() {
        let mut ledger = Ledger::new();
        let (_, next) = run_4x(&mut ledger, MS, 100, |_| 0);
        ledger.shown(Picture::Title, next);
        assert!(matches!(ledger.shown(generated(1, 2, 13 * MS), next + 13 * MS), Window::Restarted));
        assert!(matches!(ledger.shown(generated(2, 2, 13 * MS), next + 26 * MS), Window::Open));
        assert_eq!((ledger.titles, ledger.gaps_us.len()), (1, 2));
    }

    #[test]
    fn two_times_and_a_long_pause_are_not_reported() {
        let mut ledger = Ledger::new();
        // 2x is the library's own pacing.
        for f in 1..1000 {
            assert!(matches!(ledger.shown(Picture::Title, f * 20 * MS), Window::Open));
            assert!(matches!(ledger.shown(generated(1, 1, 0), f * 20 * MS + 10 * MS), Window::Open));
        }
        assert!(ledger.gaps_us.is_empty());
        // Generation off for a minute: no report of a minute, and nothing piles up.
        let (_, next) = run_4x(&mut ledger, 20_000 * MS, 50, |_| 0);
        for f in 0..60_000 {
            ledger.shown(Picture::Title, next + f * MS);
        }
        assert!(ledger.gaps_us.len() <= MOST_GAPS);
        assert!(matches!(ledger.shown(generated(1, 3, 10 * MS), next + 60_010 * MS), Window::Restarted));
    }

    #[test]
    fn a_picture_with_no_known_slot_has_no_error() {
        let mut ledger = Ledger::new();
        ledger.shown(Picture::Title, MS);
        ledger.shown(generated(1, 3, 0), 50 * MS);
        assert_eq!((ledger.slots[0].count, ledger.slots[0].longest_ns, ledger.slots[0].late), (1, 0, 0));
        // Out of what the library is asked for: not counted.
        for odd in [generated(0, 3, MS), generated(4, 3, MS), generated(1, 9, MS)] {
            assert!(matches!(ledger.shown(odd, 51 * MS), Window::Open));
        }
        assert_eq!(ledger.slots.iter().map(|s| s.count).sum::<u32>(), 1);
    }

    #[test]
    fn short_presents_are_said_once_a_multiplier() {
        let mut run = ShortRun::new();
        let said = |run: &mut ShortRun, shown, multiplier, times| {
            (0..times).filter(|_| run.presented(shown, multiplier)).count()
        };
        assert_eq!(said(&mut run, 2, 4, SHORT_RUN - 1), 0);
        // One whole present starts the run over; one with no figure does not.
        assert_eq!(said(&mut run, 4, 4, 1), 0);
        assert_eq!(said(&mut run, 2, 4, SHORT_RUN - 1), 0);
        assert_eq!(said(&mut run, 0, 4, 5), 0);
        assert_eq!(said(&mut run, 2, 4, 1), 1);
        assert_eq!(said(&mut run, 2, 4, 1000), 0);
        assert_eq!(said(&mut run, 2, 6, 1000), 1);
        assert_eq!(said(&mut run, 6, 6, 1000), 0);
    }
}
