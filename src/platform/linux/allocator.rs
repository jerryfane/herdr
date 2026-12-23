//! The memory allocator of the static (musl) release builds.
//!
//! musl's malloc serializes every allocation and free of the process on one lock. The server
//! runs hundreds of threads (a reader per pane, API connections, transcript readers), so under
//! load its main loop spent a third of its time waiting for that lock, and stood still while a
//! new server read the agents' transcripts after a live handoff. jemalloc gives threads their
//! own caches and arenas. It replaces the C `malloc` too, for SQLite and libghostty-vt. Builds
//! against glibc keep the system allocator.

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// jemalloc's options, read once at its start (`malloc_conf` in jemalloc(3)).
///
/// - `retain:false`: unused memory goes back with `munmap`. The default is `madvise`, which
///   fails on pages the server locked (`[server] lock_memory`), so they would never go back.
/// - `narenas:8`: the default, four per CPU, spreads the same memory over many more
///   half-empty arenas than the server's busy threads need.
/// - `muzzy_decay_ms:0`: no second, `madvise`d stage before memory goes back.
/// - `background_thread:true`: decays idle arenas' dirty pages on a background thread so memory
///   freed by exited or quiet threads is returned even without further allocation activity in
///   those arenas.
#[repr(transparent)]
pub struct Options(*const std::ffi::c_char);

// SAFETY: it points at a constant, NUL-terminated string.
unsafe impl Sync for Options {}

#[allow(non_upper_case_globals)] // jemalloc looks this symbol up by name.
#[export_name = "malloc_conf"]
pub static malloc_conf: Options = Options(
    c"retain:false,narenas:8,dirty_decay_ms:5000,muzzy_decay_ms:0,background_thread:true".as_ptr(),
);
