//! Keystrokes and pastes a client typed into a hibernated pane. They wake its
//! agent and are held until it is awake, then written in the order they were
//! typed; a wake that gives up drops them. Clicks wake the agent too but are
//! not held: their positions point into the saved screen, not the relaunch.
//!
//! They were typed for the agent's prompt, so they are written only once the
//! resumed agent is idle. A resumed agent that asks a question first drops
//! them, and so does input the user types into the woken agent before it is
//! idle: that input was typed for what the user now sees, and the held input
//! must not follow it.

use std::collections::HashMap;
use std::time::Instant;

use tracing::{debug, info, warn};

use super::HeadlessServer;
use crate::app::hibernate::HeldWakeInputFate;
use crate::protocol::ClientPaneInputEvent;
use crate::server::pane_input::{apply_client_terminal_input_events, ForwardedInput};
use crate::terminal::TerminalId;

/// Input held for one pane is capped here, so one paste the client transport
/// accepted (`MAX_INPUT_PAYLOAD`) always fits.
const MAX_HELD_BYTES: usize = 1024 * 1024;

/// Bytes a held key event stands for, beyond the text it generates.
const HELD_KEY_EVENT_SIZE: usize = 16;

/// Input one client sent to a waking pane, as it sent it.
pub(super) enum HeldInput {
    /// A shell client's keys, committed text and pastes.
    Events(Vec<ClientPaneInputEvent>),
    /// An attached client's raw bytes.
    Bytes(Vec<u8>),
}

#[derive(Default)]
struct Held {
    items: Vec<HeldInput>,
    bytes: usize,
    /// Input past the cap was dropped; later input is too, so what is
    /// delivered is always what the client typed first, without gaps.
    overflowed: bool,
}

/// Input held for each waking pane, by its terminal.
#[derive(Default)]
pub(super) struct HeldWakeInputs {
    by_terminal: HashMap<TerminalId, Held>,
}

impl HeldWakeInputs {
    pub(super) fn holds(&self, terminal_id: &TerminalId) -> bool {
        self.by_terminal.contains_key(terminal_id)
    }

    /// Holds `events`' keys, text and pastes; clicks and scrolls are dropped.
    pub(super) fn hold_events(
        &mut self,
        terminal_id: &TerminalId,
        events: Vec<ClientPaneInputEvent>,
    ) {
        let events: Vec<_> = events
            .into_iter()
            .filter(|event| !matches!(event, ClientPaneInputEvent::Mouse { .. }))
            .collect();
        if events.is_empty() {
            return;
        }
        let size = events.iter().map(held_event_size).sum();
        self.hold(terminal_id, HeldInput::Events(events), size);
    }

    pub(super) fn hold_bytes(&mut self, terminal_id: &TerminalId, data: Vec<u8>) {
        if data.is_empty() {
            return;
        }
        let size = data.len();
        self.hold(terminal_id, HeldInput::Bytes(data), size);
    }

    /// Drops what is held for `terminal_id` when `events` type into its woken
    /// agent before the held input was written.
    pub(super) fn supersede_with(
        &mut self,
        terminal_id: &TerminalId,
        events: &[ClientPaneInputEvent],
    ) {
        if self.holds(terminal_id) && events.iter().any(types_text) {
            self.supersede(terminal_id);
        }
    }

    /// Drops what is held for `terminal_id` when `data` types into its woken
    /// agent before the held input was written.
    pub(super) fn supersede_with_bytes(&mut self, terminal_id: &TerminalId, data: &[u8]) {
        if !data.is_empty() {
            self.supersede(terminal_id);
        }
    }

    fn supersede(&mut self, terminal_id: &TerminalId) {
        if let Some(held) = self.by_terminal.remove(terminal_id) {
            debug!(
                terminal = %terminal_id,
                bytes = held.bytes,
                "dropped input held for a woken pane: newer input reached its agent first"
            );
        }
    }

    fn hold(&mut self, terminal_id: &TerminalId, input: HeldInput, size: usize) {
        let held = self.by_terminal.entry(terminal_id.clone()).or_default();
        if held.overflowed || held.bytes.saturating_add(size) > MAX_HELD_BYTES {
            if !held.overflowed {
                warn!(
                    terminal = %terminal_id,
                    held = held.bytes,
                    max = MAX_HELD_BYTES,
                    "input typed into a waking pane exceeds what is held; the rest is dropped"
                );
                held.overflowed = true;
            }
            return;
        }
        held.bytes += size;
        held.items.push(input);
    }
}

/// A key press or repeat, committed text or a paste.
fn types_text(event: &ClientPaneInputEvent) -> bool {
    match event {
        ClientPaneInputEvent::Key { kind, .. } => {
            !matches!(kind, crate::protocol::ClientKeyKind::Release)
        }
        ClientPaneInputEvent::TextCommit(text) | ClientPaneInputEvent::Paste(text) => {
            !text.is_empty()
        }
        ClientPaneInputEvent::Mouse { .. } => false,
    }
}

fn held_event_size(event: &ClientPaneInputEvent) -> usize {
    match event {
        ClientPaneInputEvent::Key { generated_text, .. } => {
            HELD_KEY_EVENT_SIZE + generated_text.as_ref().map_or(0, String::len)
        }
        ClientPaneInputEvent::TextCommit(text) | ClientPaneInputEvent::Paste(text) => text.len(),
        ClientPaneInputEvent::Mouse { .. } => 0,
    }
}

impl HeadlessServer {
    /// Writes the input held for every pane whose agent is now awake, and
    /// drops it for panes whose wake gave up or that are gone.
    pub(super) fn deliver_held_wake_input(&mut self) {
        if self.held_wake_input.by_terminal.is_empty() {
            return;
        }
        let settled: Vec<(TerminalId, HeldWakeInputFate)> = self
            .held_wake_input
            .by_terminal
            .keys()
            .filter_map(|terminal_id| {
                let fate = self.app.held_wake_input_fate(terminal_id);
                (fate != HeldWakeInputFate::Hold).then(|| (terminal_id.clone(), fate))
            })
            .collect();
        for (terminal_id, fate) in settled {
            let Some(held) = self.held_wake_input.by_terminal.remove(&terminal_id) else {
                continue;
            };
            if fate == HeldWakeInputFate::Discard {
                let agent_state = self
                    .app
                    .state
                    .terminals
                    .get(&terminal_id)
                    .map(|terminal| terminal.state);
                if agent_state == Some(crate::detect::AgentState::Blocked) {
                    info!(
                        terminal = %terminal_id,
                        bytes = held.bytes,
                        "dropped input typed into a waking pane: the resumed agent asks a question"
                    );
                } else {
                    debug!(
                        terminal = %terminal_id,
                        bytes = held.bytes,
                        ?agent_state,
                        "dropped input typed into a pane whose wake gave up"
                    );
                }
                continue;
            }
            for input in held.items {
                match input {
                    HeldInput::Events(events) => self.write_held_events(&terminal_id, &events),
                    HeldInput::Bytes(data) => {
                        if let Err(err) = self.write_terminal_attach_input(&terminal_id, data) {
                            warn!(terminal = %terminal_id, err = %err, "held attach input failed");
                        }
                    }
                }
            }
        }
    }

    /// Writes a shell client's held events as its live input path would.
    fn write_held_events(&mut self, terminal_id: &TerminalId, events: &[ClientPaneInputEvent]) {
        let Some(runtime) = self.app.terminal_runtimes.get(terminal_id) else {
            return;
        };
        let mut forwarded = ForwardedInput::default();
        let result = apply_client_terminal_input_events(
            runtime,
            events,
            true,
            &mut forwarded,
            Some((
                terminal_id,
                &self.app.byte_zero_attribution_queue,
                &self.app.event_tx,
            )),
        );
        if forwarded.keyboard {
            if let Some((_, pane_id)) = self.app.state.pane_location_for_terminal(terminal_id) {
                self.note_interactive_input(pane_id, Instant::now());
            }
        }
        for pending in forwarded.pending_attributions {
            pending.finish(&mut self.app);
        }
        if let Err(err) = result {
            warn!(terminal = %terminal_id, err = %err, "held client shell input failed");
        }
    }
}
