use std::alloc::{GlobalAlloc, Layout, System};

/// An allocator that writes zeros over each block before it frees the block. Thus a buffer that a
/// dependency frees keeps no secret, for example a string of the user interface. A buffer that the
/// program still holds keeps its bytes.
pub(crate) struct ClearOnFree<A>(pub(crate) A);

#[global_allocator]
static ALLOCATOR: ClearOnFree<System> = ClearOnFree(System);

// SAFETY: each method gives its arguments to the inner allocator without a change. `dealloc`
// writes only to the block that the caller frees. `realloc` keeps the default method of the trait.
// That method copies the bytes to a new block and frees the old block through `dealloc`.
unsafe impl<A: GlobalAlloc> GlobalAlloc for ClearOnFree<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller keeps the contract of `GlobalAlloc::alloc`.
        unsafe { self.0.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller keeps the contract of `GlobalAlloc::alloc_zeroed`.
        unsafe { self.0.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` points to the `layout.size()` bytes of a block that the caller frees.
        unsafe { std::ptr::write_bytes(ptr, 0, layout.size()) };
        // The block is free after the next call. Without this use of the pointer, the compiler
        // could remove the zeros as writes that nothing reads.
        std::hint::black_box(ptr);
        // SAFETY: the caller keeps the contract of `GlobalAlloc::dealloc`.
        unsafe { self.0.dealloc(ptr, layout) }
    }
}

/// A test searches the memory of the process for this text. The needle keeps each byte XOR a
/// mask, so the test does not hold a copy of the text.
#[cfg(test)]
pub(crate) struct Needle(Vec<u8>);

#[cfg(test)]
impl Needle {
    pub(crate) const MASK: u8 = 0x5a;

    pub(crate) fn new(text: &str) -> Self {
        assert!(!text.is_empty(), "a needle needs a text");
        Self(text.bytes().map(|byte| byte ^ Self::MASK).collect())
    }

    /// A needle for bytes that the caller masked with `MASK`, for example a key.
    pub(crate) fn from_masked(masked: Vec<u8>) -> Self {
        assert!(!masked.is_empty(), "a needle needs bytes");
        Self(masked)
    }

    fn is_in(&self, haystack: &[u8]) -> bool {
        let Some((first, rest)) = self.0.split_first() else {
            return false;
        };
        for (start, byte) in haystack.iter().enumerate() {
            if byte ^ Self::MASK == *first
                && haystack
                    .get(start + 1..start + 1 + rest.len())
                    .is_some_and(|tail| {
                        tail.iter()
                            .zip(rest)
                            .all(|(byte, masked)| byte ^ Self::MASK == *masked)
                    })
            {
                return true;
            }
        }
        false
    }
}

/// Returns the index of each needle that the private memory of the process holds. The search reads
/// the heap, the stacks and the other private memory of all threads.
#[cfg(test)]
pub(crate) fn find_in_memory(needles: &[Needle]) -> Vec<usize> {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_PRIVATE, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READ,
        PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS, PAGE_READONLY,
        PAGE_READWRITE, PAGE_WRITECOPY, VirtualQuery,
    };

    // A search copies the memory of other tests into its buffer, also their secrets. Only one
    // search runs at a time, so each search skips the only buffer. When the search ends, the
    // buffer returns its pages to Windows.
    static ONE_SEARCH: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _search = ONE_SEARCH
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let readable = PAGE_READONLY
        | PAGE_READWRITE
        | PAGE_WRITECOPY
        | PAGE_EXECUTE_READ
        | PAGE_EXECUTE_READWRITE
        | PAGE_EXECUTE_WRITECOPY;
    let mut buffer = ScanBuffer::new();
    let mut found = Vec::new();
    let mut address = 0_usize;
    loop {
        let mut info = MEMORY_BASIC_INFORMATION::default();
        // SAFETY: VirtualQuery writes at most the given number of bytes to `info`.
        let written = unsafe {
            VirtualQuery(
                std::ptr::without_provenance(address),
                &raw mut info,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if written == 0 {
            return found;
        }
        let start = info.BaseAddress.addr();
        let size = info.RegionSize;
        if info.State == MEM_COMMIT
            && info.Type == MEM_PRIVATE
            && info.Protect & readable != 0
            && info.Protect & (PAGE_GUARD | PAGE_NOACCESS) == 0
            && start != buffer.address()
        {
            buffer.search(start, size, needles, &mut found);
        }
        match start.checked_add(size) {
            Some(next) if next > address => address = next,
            _ => return found,
        }
    }
}

/// The buffer of `find_in_memory`. It has its own region, so the search can skip it.
#[cfg(test)]
struct ScanBuffer {
    start: std::ptr::NonNull<u8>,
}

#[cfg(test)]
impl ScanBuffer {
    const LEN: usize = 1 << 20;

    fn new() -> Self {
        use windows_sys::Win32::System::Memory::{
            MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc,
        };
        // SAFETY: the address argument is null, so VirtualAlloc selects a free region.
        let start = unsafe {
            VirtualAlloc(
                std::ptr::null(),
                Self::LEN,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        Self {
            start: std::ptr::NonNull::new(start.cast()).expect("the test gets 1 MiB of memory"),
        }
    }

    fn address(&self) -> usize {
        self.start.as_ptr().addr()
    }

    /// Reads the region in parts. Two parts overlap by one byte less than the longest needle, so
    /// a needle across a boundary stays visible.
    fn search(&mut self, start: usize, size: usize, needles: &[Needle], found: &mut Vec<usize>) {
        use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
        use windows_sys::Win32::System::Threading::GetCurrentProcess;

        let overlap = needles
            .iter()
            .map(|needle| needle.0.len())
            .max()
            .unwrap_or(1)
            - 1;
        let mut offset = 0;
        while offset < size {
            let len = (size - offset).min(Self::LEN);
            let mut read = 0;
            // SAFETY: ReadProcessMemory writes at most `len` bytes to the buffer, which has
            // `Self::LEN` bytes. It fails without a fault if another thread frees the region.
            let copied = unsafe {
                ReadProcessMemory(
                    GetCurrentProcess(),
                    std::ptr::without_provenance(start + offset),
                    self.start.as_ptr().cast(),
                    len,
                    &raw mut read,
                )
            };
            if copied != 0 || read > 0 {
                // SAFETY: ReadProcessMemory wrote `read` bytes to the start of the buffer.
                let haystack = unsafe { std::slice::from_raw_parts(self.start.as_ptr(), read) };
                for (index, needle) in needles.iter().enumerate() {
                    if !found.contains(&index) && needle.is_in(haystack) {
                        found.push(index);
                    }
                }
            }
            if offset + len >= size {
                break;
            }
            offset += len - overlap.min(len - 1);
        }
    }
}

#[cfg(test)]
impl Drop for ScanBuffer {
    fn drop(&mut self) {
        use windows_sys::Win32::System::Memory::{MEM_RELEASE, VirtualFree};
        // A test process ends soon, so a region that stays reserved has no effect on a result.
        // SAFETY: the region comes from VirtualAlloc in `new`, and nothing uses it after the drop.
        let _ = unsafe { VirtualFree(self.start.as_ptr().cast(), 0, MEM_RELEASE) };
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    /// The inner allocator of the tests. It records whether the last freed block had only
    /// zeros.
    #[derive(Default)]
    struct Probe {
        freed_zeros: Cell<Option<bool>>,
    }

    // SAFETY: each method gives its arguments to `System` without a change.
    unsafe impl GlobalAlloc for Probe {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            // SAFETY: the caller keeps the contract of `GlobalAlloc::alloc`.
            unsafe { System.alloc(layout) }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            // SAFETY: the block has `layout.size()` bytes until the call to `System` below.
            let bytes = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            self.freed_zeros
                .set(Some(bytes.iter().all(|byte| *byte == 0)));
            // SAFETY: the caller keeps the contract of `GlobalAlloc::dealloc`.
            unsafe { System.dealloc(ptr, layout) }
        }
    }

    #[test]
    fn a_freed_block_has_only_zeros() {
        let allocator = ClearOnFree(Probe::default());
        let layout = Layout::from_size_align(48, 8).unwrap();
        // SAFETY: the test writes only to the 48 bytes of the block, and frees the block once.
        unsafe {
            let block = allocator.alloc(layout);
            assert!(!block.is_null());
            block.write_bytes(0xa5, layout.size());
            allocator.dealloc(block, layout);
        }
        assert_eq!(allocator.0.freed_zeros.get(), Some(true));
    }

    #[test]
    fn a_moved_block_leaves_only_zeros() {
        let allocator = ClearOnFree(Probe::default());
        let layout = Layout::from_size_align(48, 8).unwrap();
        // SAFETY: the test writes only inside the blocks, and frees each block once.
        unsafe {
            let block = allocator.alloc(layout);
            assert!(!block.is_null());
            block.write_bytes(0xa5, layout.size());
            let moved = allocator.realloc(block, layout, 4096);
            assert!(!moved.is_null());
            assert_eq!(allocator.0.freed_zeros.get(), Some(true));
            assert!(
                std::slice::from_raw_parts(moved, 48)
                    .iter()
                    .all(|byte| *byte == 0xa5)
            );
            allocator.dealloc(moved, Layout::from_size_align(4096, 8).unwrap());
        }
    }

    #[test]
    fn find_in_memory_finds_a_live_text() {
        let text = format!("needle {:x}", std::process::id() ^ 0x5eed_5eed);
        let needle = Needle::new(&text);
        assert_eq!(find_in_memory(std::slice::from_ref(&needle)), vec![0]);
        drop(text);
        assert_eq!(find_in_memory(&[needle]), Vec::<usize>::new());
    }
}
