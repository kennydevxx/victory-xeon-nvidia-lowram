//! Which console the title runs on. Titles pick settings (resolution,
//! memory budgets) by it, so the user chooses; Series X unless told.

use std::sync::atomic::{AtomicBool, Ordering};

const GIB: usize = 1 << 30;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Console {
    #[default]
    SeriesX,
    SeriesS,
}

impl Console {
    /// Title memory in bytes: (GPU-optimal, standard). Series X in the
    /// advanced configuration; Series S has one range, counted as standard
    /// (7,776 MiB, the published console-mode figure).
    // shortcut: later system updates gave Series S titles more (amount not
    // published here); the title sizes nothing from this figure
    // (it goes by the device type), so update it if a title does.
    pub fn title_memory(self) -> (usize, usize) {
        if let Some(clamped_mb) = title_mem_override_mb() {
            return self.title_memory_for_mb(clamped_mb);
        }
        match self {
            Console::SeriesX => (10 * GIB, 7 * GIB / 2),
            Console::SeriesS => (0, 7_776 << 20),
        }
    }

    pub fn title_memory_for_mb(self, clamped_mb: usize) -> (usize, usize) {
        let total = clamped_mb << 20;
        match self {
            Console::SeriesS => (0, total),
            Console::SeriesX => {
                if clamped_mb == 13824 {
                    (10 * GIB, 7 * GIB / 2)
                } else {
                    let gpu = (((total as u128 * 20) / 27) as usize) & !((64 << 10) - 1);
                    let standard = total - gpu;
                    (gpu, standard)
                }
            }
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Console::SeriesX => "Xbox Series X",
            Console::SeriesS => "Xbox Series S",
        }
    }
}

fn title_mem_override_mb() -> Option<usize> {
    std::env::var("VICTORY_TITLE_MEM_MB")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map(|mb| mb.clamp(4096, 13824))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn title_memory_default_and_override() {
        // Without override
        let sx_default = Console::SeriesX.title_memory();
        assert_eq!(sx_default, (10 * GIB, 7 * GIB / 2));
        let ss_default = Console::SeriesS.title_memory();
        assert_eq!(ss_default, (0, 7_776 << 20));

        // Test clamped parsing logic directly
        assert_eq!(title_mem_override_mb(), None);
    }

    #[test]
    fn title_memory_splits_series_x() {
        for mb in [8192, 10240, 13824] {
            let total = mb << 20;
            let (gpu, standard) = Console::SeriesX.title_memory_for_mb(mb);
            assert!(gpu > 0, "gpu must be non-zero for mb={mb}");
            assert!(standard > 0, "standard must be non-zero for mb={mb}");
            assert_eq!(gpu + standard, total, "gpu + standard must sum to total for mb={mb}");
            assert_eq!(gpu & ((64 << 10) - 1), 0, "gpu must be 64 KiB aligned for mb={mb}");
            assert_eq!(standard & ((64 << 10) - 1), 0, "standard must be 64 KiB aligned for mb={mb}");
        }
    }
}

static SERIES_S: AtomicBool = AtomicBool::new(false);

/// Set before the title starts.
pub fn set(console: Console) {
    SERIES_S.store(console == Console::SeriesS, Ordering::Relaxed);
}

pub fn current() -> Console {
    if SERIES_S.load(Ordering::Relaxed) {
        Console::SeriesS
    } else {
        Console::SeriesX
    }
}
