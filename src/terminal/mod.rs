mod composer;
pub mod hibernation;
mod history_read;
mod id;
mod runtime;
mod runtime_registry;
pub mod state;
mod title;

pub(crate) use composer::{
    assess_composer, fresh_composer_attempt_id, ComposerAssessment, ComposerAssessmentState,
    ComposerCursorObservation, ComposerInputSource, ComposerRegionObservation,
    ComposerStyleObservation, ComposerVisualObservation, ComposerWrite, PromptSubmitWatch,
};
pub use hibernation::{Hibernation, HibernationPhase};
pub(crate) use history_read::{merge_scrolled_up, snapshot_text, ScreenSnapshot, UpwardMerge};
pub use id::TerminalId;
pub use runtime::TerminalRuntime;
pub(crate) use runtime_registry::TerminalRuntimeRegistry;
pub use state::{
    AgentMetadataReport, EffectivePresentation, EffectiveStateChange, ProviderWait, RestoreDirWait,
    TerminalState, TerminalStateMutation, TurnOrigin, TurnOutcome,
};
pub(crate) use state::{AgySurveyDismissState, TurnCounterResetPath, TurnRecord, TurnReplayError};
pub(crate) use title::stripped_terminal_title;
