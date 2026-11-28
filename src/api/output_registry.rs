//! Process-wide registry of live `pane.stream` output rings, keyed by public
//! pane id.
//!
//! The app loop installs a `Weak` handle when a viewer attaches so the
//! connection thread can reach the shared ring and drain raw bytes without
//! routing every byte back through the single-threaded app. Only the app loop
//! mutates the map (attach/detach are serialized there), while connection
//! threads only look rings up.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, Weak};

use crate::pane::OutputRing;

static REGISTERED_OUTPUT_RINGS: OnceLock<Mutex<HashMap<String, Weak<OutputRing>>>> =
    OnceLock::new();
static REGISTERED_ATTACHMENT_RINGS: OnceLock<Mutex<HashMap<u64, Weak<OutputRing>>>> =
    OnceLock::new();

fn registry() -> &'static Mutex<HashMap<String, Weak<OutputRing>>> {
    REGISTERED_OUTPUT_RINGS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn attachment_registry() -> &'static Mutex<HashMap<u64, Weak<OutputRing>>> {
    REGISTERED_ATTACHMENT_RINGS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Publish (or refresh) the ring for `pane_id`. Idempotent: co-viewers of the
/// same pane share one ring, so re-registering the same ring is a no-op.
pub(crate) fn register(pane_id: &str, ring: &Arc<OutputRing>) {
    let Ok(mut rings) = registry().lock() else {
        return;
    };
    rings.insert(pane_id.to_string(), Arc::downgrade(ring));
}

/// Publish the ring for one specific stream open attachment id so concurrent
/// pane-id rebindings (e.g. `workspace.move` shifting ordinal `1-1`) cannot
/// hand a stream another pane's ring.
pub(crate) fn register_attachment(attachment_id: u64, ring: &Arc<OutputRing>) {
    let Ok(mut rings) = attachment_registry().lock() else {
        return;
    };
    rings.insert(attachment_id, Arc::downgrade(ring));
}

/// Remove the ring entry for `pane_id`. Called by the app when the last viewer
/// detaches.
pub(crate) fn unregister(pane_id: &str) {
    let Ok(mut rings) = registry().lock() else {
        return;
    };
    rings.remove(pane_id);
}

/// Remove the ring entry for `pane_id` only if it still points at `ring` (or
/// has already died), so closing an older attachment whose pane spelling now
/// names a different terminal never unpublishes the other terminal's live ring.
pub(crate) fn unregister_if_same(pane_id: &str, ring: &Weak<OutputRing>) {
    let Ok(mut rings) = registry().lock() else {
        return;
    };
    let should_remove = rings
        .get(pane_id)
        .is_some_and(|existing| Weak::ptr_eq(existing, ring) || existing.upgrade().is_none());
    if should_remove {
        rings.remove(pane_id);
    }
}

/// Remove one per-open attachment entry.
pub(crate) fn unregister_attachment(attachment_id: u64) {
    let Ok(mut rings) = attachment_registry().lock() else {
        return;
    };
    rings.remove(&attachment_id);
}

/// Resolve the live ring for `pane_id`, dropping the entry if it has died.
pub(crate) fn lookup(pane_id: &str) -> Option<Arc<OutputRing>> {
    let Ok(mut rings) = registry().lock() else {
        return None;
    };
    match rings.get(pane_id).and_then(Weak::upgrade) {
        Some(ring) => Some(ring),
        None => {
            rings.remove(pane_id);
            None
        }
    }
}

/// Resolve the live ring bound to `attachment_id`, dropping the entry if it has
/// died.
pub(crate) fn lookup_attachment(attachment_id: u64) -> Option<Arc<OutputRing>> {
    let Ok(mut rings) = attachment_registry().lock() else {
        return None;
    };
    match rings.get(&attachment_id).and_then(Weak::upgrade) {
        Some(ring) => Some(ring),
        None => {
            rings.remove(&attachment_id);
            None
        }
    }
}
