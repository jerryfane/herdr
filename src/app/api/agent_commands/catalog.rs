//! What omp says it has, as herdr offers it: its slash commands and models.

use std::collections::HashMap;

use serde::Deserialize;

use crate::api::schema::{AgentCommand, AgentCommandKind, AgentCommandOption, AgentModel};

/// Commands a client never offers: they end or replace the agent, or need a
/// browser or an account on this machine.
const HIDDEN: &[&str] = &[
    "quit", "exit", "q", "restart", "update", "logout", "login", "share", "collab",
];
/// omp's own commands that open a window in its terminal.
const WINDOWS: &[&str] = &[
    "switch",
    "session",
    "changelog",
    "tools",
    "context",
    "commit",
    "marketplace",
    "move",
    "goal",
    "usage",
];
/// omp's own commands that stop the answer it is writing.
const INTERRUPTS: &[&str] = &["compact", "handoff", "move", "wt"];

pub(super) struct Catalog {
    pub(super) commands: Vec<AgentCommand>,
    pub(super) models: Vec<AgentModel>,
    /// Every name and alias, to its place in `commands`.
    names: HashMap<String, usize>,
}

/// `get_available_commands` data.
#[derive(Deserialize)]
pub(super) struct OmpCommands {
    commands: Vec<OmpCommand>,
}

#[derive(Deserialize)]
struct OmpCommand {
    name: String,
    #[serde(default)]
    aliases: Vec<String>,
    description: Option<String>,
    input: Option<OmpInput>,
    #[serde(default)]
    subcommands: Vec<OmpSubcommand>,
    source: Option<String>,
}

#[derive(Deserialize)]
struct OmpInput {
    hint: Option<String>,
}

#[derive(Deserialize)]
struct OmpSubcommand {
    name: String,
    description: Option<String>,
}

/// `get_available_models` data.
#[derive(Deserialize)]
pub(super) struct OmpModels {
    models: Vec<OmpModel>,
}

#[derive(Deserialize)]
struct OmpModel {
    id: String,
    name: Option<String>,
    provider: String,
    thinking: Option<OmpThinking>,
}

#[derive(Deserialize)]
struct OmpThinking {
    #[serde(default)]
    efforts: Vec<String>,
}

impl Catalog {
    pub(super) fn new(commands: OmpCommands, models: OmpModels) -> Self {
        let mut offered = Vec::new();
        let mut names = HashMap::new();
        for command in commands.commands {
            if HIDDEN.contains(&command.name.as_str()) || names.contains_key(&command.name) {
                continue;
            }
            for name in std::iter::once(&command.name).chain(&command.aliases) {
                if !HIDDEN.contains(&name.as_str()) {
                    names.entry(name.clone()).or_insert(offered.len());
                }
            }
            offered.push(command.into_offered());
        }
        // Every omp has it, but the omp asked here, without add-ons, leaves it
        // out. Alone it opens a menu in the terminal.
        names.entry("review".to_owned()).or_insert_with(|| {
            offered.push(AgentCommand {
                name: "review".to_owned(),
                description: Some("Launch interactive code review".to_owned()),
                hint: Some("[pull request] [instructions]".to_owned()),
                options: Vec::new(),
                kind: AgentCommandKind::Window,
                interrupts: false,
            });
            offered.len() - 1
        });
        Self {
            commands: offered,
            models: models
                .models
                .into_iter()
                .map(OmpModel::into_offered)
                .collect(),
            names,
        }
    }

    /// The command a typed line runs, and what follows its name.
    /// `/force:tool` and `/skill:name` carry their argument after a colon.
    pub(super) fn find<'a>(&self, line: &'a str) -> Option<(&AgentCommand, &'a str)> {
        let typed = line.strip_prefix('/')?;
        let (word, rest) = typed.split_once(char::is_whitespace).unwrap_or((typed, ""));
        let (index, rest) = match self.names.get(word) {
            Some(index) => (index, rest),
            None => {
                let (name, rest) = typed.split_once(':')?;
                (self.names.get(name)?, rest)
            }
        };
        Some((&self.commands[*index], rest.trim()))
    }
}

impl OmpCommand {
    fn into_offered(self) -> AgentCommand {
        // An add-on's or a file's command may reuse a name omp has no longer.
        let own = self
            .source
            .as_deref()
            .is_none_or(|source| source == "builtin");
        let kind = match self.name.as_str() {
            _ if !own => AgentCommandKind::Run,
            "model" => AgentCommandKind::Models,
            "effort" => AgentCommandKind::Thinking,
            name if WINDOWS.contains(&name) => AgentCommandKind::Window,
            _ => AgentCommandKind::Run,
        };
        AgentCommand {
            interrupts: own && INTERRUPTS.contains(&self.name.as_str()),
            kind,
            description: non_empty(self.description),
            hint: non_empty(self.input.and_then(|input| input.hint)),
            options: self
                .subcommands
                .into_iter()
                .map(|option| AgentCommandOption {
                    name: option.name,
                    description: non_empty(option.description),
                })
                .collect(),
            name: self.name,
        }
    }
}

impl OmpModel {
    fn into_offered(self) -> AgentModel {
        AgentModel {
            id: format!("{}/{}", self.provider, self.id),
            name: non_empty(self.name).unwrap_or(self.id),
            provider_name: provider_name(&self.provider).to_owned(),
            provider: self.provider,
            thinking: self
                .thinking
                .map(|thinking| thinking.efforts)
                .unwrap_or_default(),
        }
    }
}

fn non_empty(text: Option<String>) -> Option<String> {
    text.filter(|text| !text.trim().is_empty())
}

fn provider_name(provider: &str) -> &str {
    match provider {
        "anthropic" => "Claude",
        "openai-codex" => "ChatGPT",
        "openai" => "OpenAI",
        "google" | "google-antigravity" | "google-gemini-cli" | "google-vertex" => "Google",
        "github-copilot" => "GitHub Copilot",
        "xai" => "xAI",
        "openrouter" => "OpenRouter",
        "deepseek" => "DeepSeek",
        "mistral" => "Mistral",
        "groq" => "Groq",
        "ollama" => "Ollama",
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn catalog() -> Catalog {
        let commands = serde_json::from_value(serde_json::json!({ "commands": [
            { "name": "model", "aliases": ["models"], "description": "Show current model selection",
              "input": { "hint": "[model]" }, "source": "builtin" },
            { "name": "effort", "description": "Set effort", "source": "builtin",
              "subcommands": [{ "name": "low", "description": "Light reasoning", "usage": "" }] },
            { "name": "share", "aliases": ["publish"], "description": "Share", "source": "builtin" },
            { "name": "quit", "aliases": ["q"], "description": "Quit", "source": "builtin" },
            { "name": "compact", "description": "", "source": "builtin" },
            { "name": "context", "source": "builtin" },
            { "name": "wt", "aliases": ["worktree"], "source": "builtin" },
            { "name": "force", "aliases": ["force:"], "source": "builtin" },
            { "name": "tools", "description": "My own", "source": "file" },
        ]}))
        .unwrap();
        let models = serde_json::from_value(serde_json::json!({ "models": [
            { "id": "claude-opus-5-6", "name": "Opus 5.6", "provider": "anthropic",
              "reasoning": true, "thinking": { "mode": "effort", "efforts": ["low", "high"] } },
            { "id": "small/1", "provider": "pretend" },
        ]}))
        .unwrap();
        Catalog::new(commands, models)
    }

    #[test]
    fn offers_what_a_client_can_use_and_says_what_it_does() {
        let catalog = catalog();
        let offered: Vec<_> = catalog
            .commands
            .iter()
            .map(|command| (command.name.as_str(), command.kind, command.interrupts))
            .collect();
        assert_eq!(
            offered,
            [
                ("model", AgentCommandKind::Models, false),
                ("effort", AgentCommandKind::Thinking, false),
                ("compact", AgentCommandKind::Run, true),
                ("context", AgentCommandKind::Window, false),
                ("wt", AgentCommandKind::Run, true),
                ("force", AgentCommandKind::Run, false),
                // A file's command, not omp's window of that name.
                ("tools", AgentCommandKind::Run, false),
                ("review", AgentCommandKind::Window, false),
            ]
        );
        assert_eq!(
            serde_json::to_value(&catalog.models).unwrap(),
            serde_json::json!([
                { "id": "anthropic/claude-opus-5-6", "name": "Opus 5.6", "provider": "anthropic",
                  "provider_name": "Claude", "thinking": ["low", "high"] },
                { "id": "pretend/small/1", "name": "small/1", "provider": "pretend",
                  "provider_name": "pretend", "thinking": [] },
            ])
        );
    }

    #[test]
    fn finds_the_command_a_line_runs() {
        let catalog = catalog();
        let find = |line| {
            catalog
                .find(line)
                .map(|(command, rest)| (command.name.as_str(), rest))
        };
        assert_eq!(find("/models pretend/a:b"), Some(("model", "pretend/a:b")));
        assert_eq!(find("/worktree fix it"), Some(("wt", "fix it")));
        assert_eq!(find("/force:bash run ls"), Some(("force", "bash run ls")));
        assert_eq!(find("/publish"), None);
        assert_eq!(find("/q"), None);
        assert_eq!(find("/nothing"), None);
    }
}
