//! Bookkeeping of the pass over the view heap's buffer views for shaders
//! that pick them by a computed index (`draw::State::heap_buffers`): which
//! slots it looks at again, and the span of each host copy their views
//! read. Kept apart from D3D12 so that it can be tested alone.
//!
//! The pass used to look again at every buffer view of the heap (81,000 in
//! the world) every 16 passes, and to rebuild the spans of all host copies
//! from all views every pass. Now a slot is looked at again only when
//! - its buffer view was written or went (the heap's own set of changes);
//! - the view table entry its record names was freed (the title released
//!   the resource: `descriptor::forget`), which leaves the record as it was;
//! - its record in title memory is not the one seen at the last look (a
//!   record copied by the title itself, past the API); a compare of 12
//!   bytes per slot in slot order, no lock and no lookup;
//! - it found no host copy at its last look: every 16 passes, as before;
//! - every [`FULL_EVERY`] passes, all of them, as a safety net.
//!
//! The span of a copy is worked out again only when one of its slots went.
//!
//! From fork pull request #523, as darkworldhm's snapshot carries it. Here
//! the pass is taken only with `VICTORY_HEAP_PASS_MARKED` ([`marked`]);
//! unset, `draw::State::heap_buffers` runs as it always did.

use std::collections::{BTreeMap, HashMap};

/// Fast non-cryptographic integer hasher for slot/copy maps (avoids SipHash
/// across ~10k slot updates per frame).
#[derive(Default)]
struct FastHasher(u64);

impl std::hash::Hasher for FastHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.0 = self.0.rotate_left(5) ^ u64::from(byte);
        }
    }
    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.write_usize(i as usize);
    }
    #[inline]
    fn write_usize(&mut self, i: usize) {
        let mut x = i as u64;
        x ^= x >> 30;
        x = x.wrapping_mul(0xbf58476d1ce4e5b9);
        x ^= x >> 27;
        x = x.wrapping_mul(0x94d049bb133111eb);
        x ^= x >> 31;
        self.0 = self.0.rotate_left(7) ^ x;
    }
}

type FastMap<K, V> = HashMap<K, V, std::hash::BuildHasherDefault<FastHasher>>;

const PAGE_BITS: u32 = 8;
const PAGE_LEN: usize = 1 << PAGE_BITS;
const PAGE_MASK: usize = PAGE_LEN - 1;
/// Slots below 2,097,152 live in O(1) 256-slot pages; larger indices fall back
/// to an ordered `BTreeMap`.
const MAX_PAGED_SLOT: u32 = 1 << 21;

/// One 256-slot page of kept buffer views. `records` is kept separate from
/// `meta` so [`Picked::plan`] scans only `mask` + `records` sequentially in
/// ascending slot order without touching copy/range metadata.
struct SlotPage {
    mask: [u64; 4],
    records: [Record; PAGE_LEN],
    meta: [(usize, u64, u64); PAGE_LEN],
}

impl SlotPage {
    fn boxed() -> Box<Self> {
        Box::new(Self {
            mask: [0; 4],
            records: [[0; 3]; PAGE_LEN],
            meta: [(0, 0, 0); PAGE_LEN],
        })
    }

    #[inline]
    fn is_empty(&self) -> bool {
        (self.mask[0] | self.mask[1] | self.mask[2] | self.mask[3]) == 0
    }
}

struct SlotMap {
    pages: Vec<Option<Box<SlotPage>>>,
    overflow: BTreeMap<u32, Slot>,
    len: usize,
}

impl SlotMap {
    fn new() -> Self {
        Self {
            pages: Vec::new(),
            overflow: BTreeMap::new(),
            len: 0,
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.len
    }

    fn clear(&mut self) {
        self.pages.clear();
        self.overflow.clear();
        self.len = 0;
    }

    #[inline]
    fn get(&self, slot: u32) -> Option<Slot> {
        if slot < MAX_PAGED_SLOT {
            let page_idx = (slot >> PAGE_BITS) as usize;
            let page = self.pages.get(page_idx)?.as_deref()?;
            let local = (slot as usize) & PAGE_MASK;
            let word = local >> 6;
            let bit = 1u64 << (local & 63);
            if (page.mask[word] & bit) == 0 {
                return None;
            }
            let (copy, from, to) = page.meta[local];
            Some(Slot {
                copy,
                from,
                to,
                record: page.records[local],
            })
        } else {
            self.overflow.get(&slot).copied()
        }
    }

    #[inline]
    fn get_record(&self, slot: u32) -> Option<Record> {
        if slot < MAX_PAGED_SLOT {
            let page_idx = (slot >> PAGE_BITS) as usize;
            let page = self.pages.get(page_idx)?.as_deref()?;
            let local = (slot as usize) & PAGE_MASK;
            let word = local >> 6;
            let bit = 1u64 << (local & 63);
            ((page.mask[word] & bit) != 0).then(|| page.records[local])
        } else {
            self.overflow.get(&slot).map(|s| s.record)
        }
    }

    #[inline]
    fn insert(&mut self, slot: u32, value: Slot) {
        if slot < MAX_PAGED_SLOT {
            let page_idx = (slot >> PAGE_BITS) as usize;
            if page_idx >= self.pages.len() {
                self.pages.resize_with(page_idx + 1, || None);
            }
            let page = self.pages[page_idx].get_or_insert_with(SlotPage::boxed);
            let local = (slot as usize) & PAGE_MASK;
            let word = local >> 6;
            let bit = 1u64 << (local & 63);
            if (page.mask[word] & bit) == 0 {
                page.mask[word] |= bit;
                self.len += 1;
            }
            page.records[local] = value.record;
            page.meta[local] = (value.copy, value.from, value.to);
        } else if self.overflow.insert(slot, value).is_none() {
            self.len += 1;
        }
    }

    #[inline]
    fn remove(&mut self, slot: u32) -> Option<Slot> {
        if slot < MAX_PAGED_SLOT {
            let page_idx = (slot >> PAGE_BITS) as usize;
            let page_slot = self.pages.get_mut(page_idx)?;
            let page = page_slot.as_deref_mut()?;
            let local = (slot as usize) & PAGE_MASK;
            let word = local >> 6;
            let bit = 1u64 << (local & 63);
            if (page.mask[word] & bit) == 0 {
                return None;
            }
            page.mask[word] &= !bit;
            self.len -= 1;
            let (copy, from, to) = page.meta[local];
            let old = Slot {
                copy,
                from,
                to,
                record: page.records[local],
            };
            if page.is_empty() {
                *page_slot = None;
            }
            Some(old)
        } else {
            let old = self.overflow.remove(&slot)?;
            self.len -= 1;
            Some(old)
        }
    }

    #[inline]
    fn for_each_record(&self, mut f: impl FnMut(u32, Record)) {
        for (page_idx, page) in self.pages.iter().enumerate() {
            let Some(page) = page.as_deref() else {
                continue;
            };
            let base = (page_idx as u32) << PAGE_BITS;
            for (word_idx, &word) in page.mask.iter().enumerate() {
                let mut bits = word;
                while bits != 0 {
                    let bit = bits.trailing_zeros() as usize;
                    bits &= bits - 1;
                    let local = (word_idx << 6) | bit;
                    f(base | (local as u32), page.records[local]);
                }
            }
        }
        for (&slot, s) in &self.overflow {
            f(slot, s.record);
        }
    }

    fn for_each_slot(&self, mut f: impl FnMut(u32, Slot)) {
        for (page_idx, page) in self.pages.iter().enumerate() {
            let Some(page) = page.as_deref() else {
                continue;
            };
            let base = (page_idx as u32) << PAGE_BITS;
            for (word_idx, &word) in page.mask.iter().enumerate() {
                let mut bits = word;
                while bits != 0 {
                    let bit = bits.trailing_zeros() as usize;
                    bits &= bits - 1;
                    let local = (word_idx << 6) | bit;
                    let (copy, from, to) = page.meta[local];
                    f(
                        base | (local as u32),
                        Slot {
                            copy,
                            from,
                            to,
                            record: page.records[local],
                        },
                    );
                }
            }
        }
        for (&slot, &s) in &self.overflow {
            f(slot, s);
        }
    }
}

struct OrphanPage {
    mask: [u64; 4],
    records: [Record; PAGE_LEN],
}

impl OrphanPage {
    fn boxed() -> Box<Self> {
        Box::new(Self {
            mask: [0; 4],
            records: [[0; 3]; PAGE_LEN],
        })
    }

    #[inline]
    fn is_empty(&self) -> bool {
        (self.mask[0] | self.mask[1] | self.mask[2] | self.mask[3]) == 0
    }
}

struct OrphanMap {
    pages: Vec<Option<Box<OrphanPage>>>,
    overflow: BTreeMap<u32, Record>,
}

impl OrphanMap {
    fn new() -> Self {
        Self {
            pages: Vec::new(),
            overflow: BTreeMap::new(),
        }
    }

    fn clear(&mut self) {
        self.pages.clear();
        self.overflow.clear();
    }

    #[inline]
    fn get(&self, slot: u32) -> Option<Record> {
        if slot < MAX_PAGED_SLOT {
            let page_idx = (slot >> PAGE_BITS) as usize;
            let page = self.pages.get(page_idx)?.as_deref()?;
            let local = (slot as usize) & PAGE_MASK;
            let word = local >> 6;
            let bit = 1u64 << (local & 63);
            ((page.mask[word] & bit) != 0).then(|| page.records[local])
        } else {
            self.overflow.get(&slot).copied()
        }
    }

    #[inline]
    fn insert(&mut self, slot: u32, record: Record) {
        if slot < MAX_PAGED_SLOT {
            let page_idx = (slot >> PAGE_BITS) as usize;
            if page_idx >= self.pages.len() {
                self.pages.resize_with(page_idx + 1, || None);
            }
            let page = self.pages[page_idx].get_or_insert_with(OrphanPage::boxed);
            let local = (slot as usize) & PAGE_MASK;
            let word = local >> 6;
            let bit = 1u64 << (local & 63);
            page.mask[word] |= bit;
            page.records[local] = record;
        } else {
            self.overflow.insert(slot, record);
        }
    }

    #[inline]
    fn remove(&mut self, slot: u32) {
        if slot < MAX_PAGED_SLOT {
            let page_idx = (slot >> PAGE_BITS) as usize;
            let Some(page_slot) = self.pages.get_mut(page_idx) else {
                return;
            };
            let Some(page) = page_slot.as_deref_mut() else {
                return;
            };
            let local = (slot as usize) & PAGE_MASK;
            let word = local >> 6;
            let bit = 1u64 << (local & 63);
            if (page.mask[word] & bit) != 0 {
                page.mask[word] &= !bit;
                if page.is_empty() {
                    *page_slot = None;
                }
            }
        } else {
            self.overflow.remove(&slot);
        }
    }

    #[inline]
    fn for_each(&self, mut f: impl FnMut(u32, Record)) {
        for (page_idx, page) in self.pages.iter().enumerate() {
            let Some(page) = page.as_deref() else {
                continue;
            };
            let base = (page_idx as u32) << PAGE_BITS;
            for (word_idx, &word) in page.mask.iter().enumerate() {
                let mut bits = word;
                while bits != 0 {
                    let bit = bits.trailing_zeros() as usize;
                    bits &= bits - 1;
                    let local = (word_idx << 6) | bit;
                    f(base | (local as u32), page.records[local]);
                }
            }
        }
        for (&slot, &record) in &self.overflow {
            f(slot, record);
        }
    }
}

/// Passes between two looks at every slot, besides those marked.
pub(crate) const FULL_EVERY: u64 = 256;
/// Passes between two looks at slots that found no host copy (and between
/// two looks at every slot with the old pass).
pub(crate) const ORPHANS_EVERY: u64 = 16;

/// What `VICTORY_HEAP_PASS_MARKED` says: 0 unset (off), 1 on, 2 in turn.
fn mode() -> u8 {
    static MODE: std::sync::OnceLock<u8> = std::sync::OnceLock::new();
    *MODE.get_or_init(|| match std::env::var("VICTORY_HEAP_PASS_MARKED").as_deref() {
        Ok("0") => 0,
        Ok("alt") => 2,
        _ => 1,
    })
}

/// Whether the switch is set at all (`1` or `alt`): the table entries freed
/// are then noted for the pass (`descriptor::forget`), in both phases of
/// `alt`.
pub(crate) fn marked_set() -> bool {
    mode() != 0
}

/// Set when `alt` turns the marked pass on again: what it kept is from
/// before the other pass's turn, and the other pass took the heap's changes
/// meanwhile. The marked pass then starts anew (every slot), and has the
/// other pass start anew at its next turn.
pub(crate) static RESUMED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Set when `alt` turns the marked pass off: see [`marked_paused`].
static PAUSED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// With `alt` only: whether the marked pass's turn has just ended (true
/// once for each end), so that what it kept can be let go for the other
/// pass's turn. False, with nothing but the switch read, when the switch
/// is unset or `1`.
pub(crate) fn marked_paused() -> bool {
    mode() == 2 && PAUSED.swap(false, std::sync::atomic::Ordering::Relaxed)
}

/// Whether the pass over the heap's buffer views looks only at marked
/// slots now (`VICTORY_HEAP_PASS_MARKED=1`; off by default: every slot
/// every 16 passes, as before). `alt`: twenty seconds with, twenty without,
/// in turn, each change said in the log; the first pass of each turn looks
/// at every slot.
pub(crate) fn marked() -> bool {
    match mode() {
        0 => false,
        1 => true,
        _ => {
            use std::sync::atomic::Ordering::Relaxed;
            static EPOCH: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
            let on = (EPOCH.get_or_init(std::time::Instant::now).elapsed().as_secs() / 20) % 2 == 1;
            static LAST: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(2);
            if LAST.swap(u8::from(on), Relaxed) != u8::from(on) {
                if on {
                    RESUMED.store(true, Relaxed);
                } else {
                    PAUSED.store(true, Relaxed);
                }
                tracing::info!(
                    "the pass over the heap's buffer views looks only at marked slots from now (VICTORY_HEAP_PASS_MARKED=alt): {}",
                    if on { "ON" } else { "off, every slot every 16 passes as usual" }
                );
            }
            on
        }
    }
}

/// A slot's record in title memory: the tag and two words
/// (`descriptor::record_at`).
pub(crate) type Record = [u32; 3];

#[derive(Clone, Copy)]
struct Slot {
    copy: usize,
    from: u64,
    to: u64,
    record: Record,
}

struct Copy<C> {
    copy: C,
    /// Tracked slot -> `(from, to)` byte span, stored inline so recomputing
    /// a stale copy span scans `slots.values()` linearly without looking up
    /// every slot in `Picked::slots`.
    slots: FastMap<u32, (u64, u64)>,
    from: u64,
    to: u64,
    /// A slot went: the span is worked out again from those left.
    stale: bool,
}

/// What a pass looks at (see the module).
pub(crate) struct Picked<C> {
    passes: u64,
    /// In slot order (256-slot pages with separate record arrays so
    /// [`Picked::plan`] scans linearly in slot order with O(1) lookup/update).
    slots: SlotMap,
    copies: FastMap<usize, Copy<C>>,
    /// Slots that found no host copy, with the record seen. In slot order
    /// as `slots` is.
    orphans: OrphanMap,
    /// View table entry -> slots whose record named it at their last look
    /// (some may name another by now: checked when used).
    by_entry: FastMap<u32, Vec<u32>>,
    /// Table entries freed since the last pass; `None`: not known.
    forgotten: Option<Vec<u32>>,
    /// The old pass's rules, kept for the tests.
    full: bool,
}

impl<C: Clone> Picked<C> {
    pub(crate) fn new(full: bool) -> Self {
        Picked {
            passes: 0,
            slots: SlotMap::new(),
            copies: FastMap::default(),
            orphans: OrphanMap::new(),
            by_entry: FastMap::default(),
            forgotten: None,
            full,
        }
    }

    /// View table entries were freed (`None`: some were, which is not
    /// known): their slots are looked at next pass. Every heap's pass is
    /// told, though one of them asks.
    pub(crate) fn note_forgotten(&mut self, entries: Option<&[u32]>) {
        match (entries, &mut self.forgotten) {
            (Some(new), Some(kept)) => kept.extend_from_slice(new),
            _ => self.forgotten = None,
        }
    }

    /// The slots this pass looks at again, in order. `changed`: the slots
    /// whose buffer view was written or went since the last pass (and the
    /// entries [`Picked::note_forgotten`] was told of: if it was told it
    /// does not know, all slots are looked at); `all`: every slot that holds a
    /// buffer view; `record`: a slot's record now; `entry`: the table
    /// entry a record names, if it names one.
    pub(crate) fn plan(
        &mut self,
        changed: Vec<u32>,
        all: impl FnOnce() -> Vec<u32>,
        record: impl Fn(u32) -> Option<Record>,
        entry: impl Fn(Record) -> Option<u32>,
    ) -> Vec<u32> {
        let pass = self.passes;
        self.passes += 1;
        let forgotten = self.forgotten.replace(Vec::new());
        if self.full {
            if pass.is_multiple_of(ORPHANS_EVERY) {
                self.clear();
                return all();
            }
            return changed;
        }
        let Some(forgotten) = forgotten else {
            self.clear();
            return all();
        };
        if pass.is_multiple_of(FULL_EVERY) {
            self.clear();
            return all();
        }
        let mut due = changed;
        for e in forgotten {
            if let Some(slots) = self.by_entry.remove(&e) {
                // Only those whose record still names the entry.
                for s in slots {
                    if self.record_of(s).is_some_and(|r| entry(r) == Some(e)) {
                        self.forget(s);
                        due.push(s);
                    }
                }
            }
        }
        self.slots.for_each_record(|slot, kept_rec| {
            if record(slot) != Some(kept_rec) {
                due.push(slot);
            }
        });
        let orphans_too = pass.is_multiple_of(ORPHANS_EVERY);
        self.orphans.for_each(|slot, seen| {
            if orphans_too || record(slot) != Some(seen) {
                due.push(slot);
            }
        });
        due.sort_unstable();
        due.dedup();
        due
    }

    /// Whether slot `slot` is currently kept with `record` (and has a host copy).
    pub(crate) fn is_kept_record(&self, slot: u32, record: Record) -> bool {
        self.slots.get_record(slot) == Some(record)
    }

    /// The record seen at slot `slot`'s last look, if it is kept.
    pub(crate) fn record_of(&self, slot: u32) -> Option<Record> {
        self.slots.get_record(slot).or_else(|| self.orphans.get(slot))
    }

    fn clear(&mut self) {
        self.slots.clear();
        self.copies.clear();
        self.orphans.clear();
        self.by_entry.clear();
    }

    fn forget_slot_only(&mut self, slot: u32) {
        let Some(old) = self.slots.remove(slot) else {
            return;
        };
        if let Some(copy) = self.copies.get_mut(&old.copy) {
            copy.slots.remove(&slot);
            if copy.slots.is_empty() {
                self.copies.remove(&old.copy);
            } else if old.from <= copy.from || old.to >= copy.to {
                copy.stale = true;
            }
        }
    }

    /// What slot `slot` held is let go (it is looked at now).
    pub(crate) fn forget(&mut self, slot: u32) {
        self.orphans.remove(slot);
        self.forget_slot_only(slot);
    }

    /// Slot `slot` (with `record`, naming table entry `entry`) reads title
    /// memory `[from, to)` through host copy `copy` (`key`: its identity).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn keep(&mut self, slot: u32, key: usize, copy: &C, from: u64, to: u64, record: Record, entry: Option<u32>) {
        self.orphans.remove(slot);
        if let Some(old) = self.slots.get(slot)
            && old.copy == key
            && old.from == from
            && old.to == to
        {
            if old.record != record {
                self.note_entry(slot, entry);
                self.slots.insert(slot, Slot { copy: key, from, to, record });
            }
            return;
        }
        self.forget_slot_only(slot);
        self.note_entry(slot, entry);
        self.slots.insert(slot, Slot { copy: key, from, to, record });
        let c = self.copies.entry(key).or_insert_with(|| Copy {
            copy: copy.clone(),
            slots: FastMap::default(),
            from,
            to,
            stale: false,
        });
        c.slots.insert(slot, (from, to));
        c.from = c.from.min(from);
        c.to = c.to.max(to);
    }

    /// Slot `slot` holds a buffer view whose memory has no host copy yet.
    pub(crate) fn orphan(&mut self, slot: u32, record: Record, entry: Option<u32>) {
        self.forget_slot_only(slot);
        self.note_entry(slot, entry);
        self.orphans.insert(slot, record);
    }

    fn note_entry(&mut self, slot: u32, entry: Option<u32>) {
        // Only kept with the incremental pass (the old one does not use it).
        if let Some(e) = entry
            && !self.full
        {
            // (Maybe twice: the pass's set of due slots takes it once.)
            self.by_entry.entry(e).or_default().push(slot);
        }
    }

    /// The views kept.
    pub(crate) fn views(&self) -> usize {
        self.slots.len()
    }

    /// Per host copy, the span its views read: `(copy, from, to)`.
    pub(crate) fn spans(&mut self) -> Vec<(C, u64, u64)> {
        if self.full {
            // As the old pass did: from every view, every pass.
            let mut spans: FastMap<usize, (u64, u64)> = FastMap::default();
            self.slots.for_each_slot(|_, s| {
                let span = spans.entry(s.copy).or_insert((s.from, s.to));
                span.0 = span.0.min(s.from);
                span.1 = span.1.max(s.to);
            });
            return spans
                .into_iter()
                .filter_map(|(key, (from, to))| Some((self.copies.get(&key)?.copy.clone(), from, to)))
                .collect();
        }
        self.copies
            .values_mut()
            .map(|c| {
                if c.stale {
                    c.stale = false;
                    let (mut from, mut to) = (u64::MAX, 0);
                    for &(s_from, s_to) in c.slots.values() {
                        from = from.min(s_from);
                        to = to.max(s_to);
                    }
                    (c.from, c.to) = (from, to);
                }
                (c.copy.clone(), c.from, c.to)
            })
            .collect()
    }

    /// Removes only copies matching `pred` (and their tracked slots), leaving
    /// all other active copies and slots untouched. Returns the removed copies.
    pub(crate) fn prune_copies(&mut self, mut pred: impl FnMut(&C) -> bool) -> Vec<C> {
        let keys: Vec<usize> = self
            .copies
            .iter()
            .filter(|(_, entry)| pred(&entry.copy))
            .map(|(&key, _)| key)
            .collect();
        let mut removed = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(entry) = self.copies.remove(&key) {
                for slot in entry.slots.keys().copied() {
                    self.slots.remove(slot);
                }
                removed.push(entry.copy);
            }
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A heap of slots with records, as title memory holds them.
    struct Heap {
        records: HashMap<u32, Record>,
    }

    impl Heap {
        fn record(&self, slot: u32) -> Option<Record> {
            self.records.get(&slot).copied()
        }
    }

    fn entry(r: Record) -> Option<u32> {
        Some(r[1])
    }

    /// One pass: plans, then "looks" at each due slot: a slot reads 16
    /// bytes from `slot * 16` of copy `slot / 4`.
    fn pass(p: &mut Picked<u32>, heap: &Heap, changed: Vec<u32>, forgotten: Vec<u32>) -> Vec<u32> {
        p.note_forgotten(Some(&forgotten));
        let due = p.plan(
            changed,
            || {
                let mut all: Vec<u32> = heap.records.keys().copied().collect();
                all.sort_unstable();
                all
            },
            |s| heap.record(s),
            entry,
        );
        for &slot in &due {
            let Some(record) = heap.record(slot) else {
                p.forget(slot);
                continue;
            };
            let copy = slot / 4;
            let from = u64::from(slot) * 16;
            p.keep(slot, copy as usize, &copy, from, from + 16, record, entry(record));
        }
        due
    }

    fn heap(n: u32) -> Heap {
        Heap {
            records: (0..n).map(|s| (s, [1, 100 + s, 1])).collect(),
        }
    }

    #[test]
    fn only_slots_changed_since_the_last_pass_are_looked_at_again() {
        let mut heap = heap(64);
        let mut p = Picked::new(false);
        // The first pass looks at all of them.
        assert_eq!(pass(&mut p, &heap, vec![], vec![]).len(), 64);
        assert_eq!(p.views(), 64);
        // Nothing changed: nothing is looked at.
        assert!(pass(&mut p, &heap, vec![], vec![]).is_empty());
        // A view written through the API.
        heap.records.insert(5, [1, 500, 1]);
        assert_eq!(pass(&mut p, &heap, vec![5], vec![]), vec![5]);
        // A record copied past the API: found by its words alone.
        heap.records.insert(9, [1, 900, 1]);
        assert_eq!(pass(&mut p, &heap, vec![], vec![]), vec![9]);
        // The resource of entry 117 (slot 17) released: the record is as
        // it was, the slot is looked at all the same; slot 5 no longer
        // names its old entry 105 and is not.
        assert_eq!(pass(&mut p, &heap, vec![], vec![117, 105]), vec![17]);
        // And the next pass leaves them alone again.
        assert!(pass(&mut p, &heap, vec![], vec![]).is_empty());
    }

    #[test]
    fn a_slot_that_went_shrinks_its_copy_span() {
        let mut heap = heap(8);
        let mut p = Picked::new(false);
        pass(&mut p, &heap, vec![], vec![]);
        let span = |p: &mut Picked<u32>, copy: u32| p.spans().into_iter().find(|s| s.0 == copy).map(|s| (s.1, s.2));
        assert_eq!(span(&mut p, 1), Some((64, 128)));
        heap.records.remove(&7);
        pass(&mut p, &heap, vec![7], vec![]);
        assert_eq!(span(&mut p, 1), Some((64, 112)));
        for s in 4..7 {
            heap.records.remove(&s);
        }
        pass(&mut p, &heap, vec![4, 5, 6], vec![]);
        assert_eq!(span(&mut p, 1), None);
        assert_eq!(span(&mut p, 0), Some((0, 64)));
    }

    #[test]
    fn orphans_are_tried_again_every_16_passes_and_all_slots_now_and_then() {
        let heap = heap(4);
        let mut p: Picked<u32> = Picked::new(false);
        let _ = p.plan(vec![], || vec![0, 1, 2, 3], |s| heap.record(s), entry);
        for s in 0..3 {
            p.keep(s, 0, &0, 0, 16, heap.record(s).unwrap(), None);
        }
        p.orphan(3, heap.record(3).unwrap(), None);
        for n in 1..FULL_EVERY {
            let due = p.plan(vec![], || vec![0, 1, 2, 3], |s| heap.record(s), entry);
            let want: Vec<u32> = if n.is_multiple_of(ORPHANS_EVERY) { vec![3] } else { vec![] };
            assert_eq!(due, want, "pass {n}");
        }
        let due = p.plan(vec![], || vec![0, 1, 2, 3], |s| heap.record(s), entry);
        assert_eq!(due, vec![0, 1, 2, 3]);
    }

    #[test]
    fn the_old_pass_looks_at_all_every_16_passes() {
        let heap = heap(4);
        let mut p: Picked<u32> = Picked::new(true);
        for n in 0..40u64 {
            let due = p.plan(vec![2], || vec![0, 1, 2, 3], |s| heap.record(s), entry);
            let want: Vec<u32> = if n.is_multiple_of(ORPHANS_EVERY) { vec![0, 1, 2, 3] } else { vec![2] };
            assert_eq!(due, want, "pass {n}");
        }
    }

    #[test]
    fn is_kept_record_matches_only_kept_non_orphans() {
        let heap = heap(4);
        let mut p: Picked<u32> = Picked::new(false);
        p.keep(0, 0, &0, 0, 16, heap.record(0).unwrap(), None);
        p.orphan(1, heap.record(1).unwrap(), None);

        assert!(p.is_kept_record(0, heap.record(0).unwrap()));
        assert!(!p.is_kept_record(0, [1, 999, 1])); // modified record
        assert!(!p.is_kept_record(1, heap.record(1).unwrap())); // orphan is not kept
        assert!(!p.is_kept_record(2, heap.record(2).unwrap())); // unrecorded slot
    }

    #[test]
    fn prune_copies_removes_only_matching_copies_and_their_slots() {
        let heap = heap(8);
        let mut p: Picked<u32> = Picked::new(false);
        for s in 0..8 {
            let copy = s / 4;
            let from = u64::from(s) * 16;
            p.keep(s, copy as usize, &copy, from, from + 16, heap.record(s).unwrap(), None);
        }
        assert_eq!(p.views(), 8);

        let removed = p.prune_copies(|&copy| copy == 0);
        assert_eq!(removed, vec![0]);
        assert_eq!(p.views(), 4);
        for s in 0..4 {
            assert!(!p.is_kept_record(s, heap.record(s).unwrap()));
        }
        for s in 4..8 {
            assert!(p.is_kept_record(s, heap.record(s).unwrap()));
        }
    }

    #[test]
    fn paged_and_overflow_slots_preserve_order_and_inline_spans() {
        let mut p: Picked<u32> = Picked::new(false);
        let high = MAX_PAGED_SLOT + 7;
        let rec_a = [1, 10, 1];
        let rec_b = [1, 20, 1];
        let rec_c = [1, 30, 1];
        p.keep(513, 0, &0, 100, 200, rec_a, Some(10));
        p.keep(3, 0, &0, 0, 64, rec_b, Some(20));
        p.keep(high, 0, &0, 300, 400, rec_c, Some(30));
        assert_eq!(p.views(), 3);
        assert_eq!(p.spans(), vec![(0, 0, 400)]);

        // Replacing same (copy, from, to) with new record keeps span non-stale and updates entry.
        p.keep(high, 0, &0, 300, 400, [1, 31, 1], Some(31));
        assert!(p.is_kept_record(high, [1, 31, 1]));
        assert_eq!(p.spans(), vec![(0, 0, 400)]);

        // Shrinking via forget recomputes span from inline copy slots (without touching `slots`).
        p.forget(high);
        assert_eq!(p.views(), 2);
        assert_eq!(p.spans(), vec![(0, 0, 200)]);

        // Forgetting remaining slots empties pages cleanly.
        p.forget(3);
        p.forget(513);
        assert_eq!(p.views(), 0);
        assert!(p.spans().is_empty());
        assert!(p.slots.pages.iter().all(Option::is_none));
    }
}
