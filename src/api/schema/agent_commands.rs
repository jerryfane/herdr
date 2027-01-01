//! `agent.commands.list` and `agent.commands.run`: an agent's slash commands,
//! its models and thinking levels, and running one of them (omp agents).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentCommandsListParams {
    pub target: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentCommandsRunParams {
    pub target: String,
    /// One line that starts with `/` and names a command of
    /// `agent.commands.list` (or one of its aliases).
    pub command: String,
}

/// What running a command does, as far as a client has to know beforehand.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AgentCommandKind {
    /// Runs, and may print something.
    Run,
    /// Opens a window in the agent's terminal.
    Window,
    /// Picks the model: `/model PROVIDER/ID`.
    Models,
    /// Picks the thinking level: `/effort LEVEL`.
    Thinking,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentCommandOption {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentCommand {
    /// Without the leading `/`.
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// What to type after the name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<AgentCommandOption>,
    pub kind: AgentCommandKind,
    /// Stops the answer the agent is writing.
    #[serde(default, skip_serializing_if = "super::is_false")]
    pub interrupts: bool,
}

/// A model the agent can use now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentModel {
    /// `PROVIDER/ID`, as `/model` takes it.
    pub id: String,
    pub name: String,
    pub provider: String,
    /// The provider's name for people.
    pub provider_name: String,
    /// The thinking levels it has; empty when it has none.
    pub thinking: Vec<String>,
}

/// The model and thinking level an agent uses; each left out when unknown.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentModelChoice {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thinking: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AgentCommandRunStatus {
    /// The agent answered; `output` holds what it printed, if anything.
    Done,
    /// A window is open in the agent's terminal.
    Window,
    /// The agent took the command, and showed no answer in time.
    Sent,
}
