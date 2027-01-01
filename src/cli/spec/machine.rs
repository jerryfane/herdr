use clap::{Arg, ArgAction, Command};

use super::{json_flag, option};

pub(super) fn command() -> Command {
    Command::new("machine")
        .about("Manage saved SSH machines")
        .subcommand(
            Command::new("list")
                .about("List saved SSH machines")
                .arg(json_flag()),
        )
        .subcommand(
            Command::new("status")
                .about("Check saved machines without prompting for authentication, with coordinator and federation health when a local server runs")
                .arg(Arg::new("machine").value_name("LABEL_OR_ID"))
                .arg(json_flag()),
        )
        .subcommand(
            Command::new("reconnect")
                .about("Authenticate a saved machine in this terminal and verify connectivity")
                .arg(Arg::new("machine").value_name("LABEL_OR_ID").required(true)),
        )
        .subcommand(
            Command::new("add")
                .about("Prepare the remote herdrup server and save an SSH machine")
                .arg(
                    Arg::new("ssh-target")
                        .value_name("SSH_TARGET")
                        .required(true),
                )
                .arg(
                    option("label", "LABEL").help(
                        "Set the machine label shown in the sidebar (defaults to the SSH host, or host/session)",
                    ),
                )
                .arg(
                    option("remote-session", "NAME")
                        .help("Select a session explicitly (default without an interactive terminal)"),
                ),
        )
        .subcommand(
            profile_command("rename", "Rename a saved SSH machine").arg(
                option("label", "LABEL")
                    .required(true)
                    .help("Set the machine label shown in the sidebar"),
            ),
        )
        .subcommand(
            profile_command("grant", "Grant a selected live remote agent reverse observe/interact on a trusted machine")
                .arg(Arg::new("agent-terminal-id").value_name("MACHINE/TERMINAL_ID").required(true))
                .arg(Arg::new("observe").long("observe").action(ArgAction::SetTrue))
                .arg(Arg::new("interact").long("interact").action(ArgAction::SetTrue))
                .arg(option("observe-peer", "ALIAS").action(ArgAction::Append))
                .arg(option("interact-peer", "ALIAS").action(ArgAction::Append))
                .after_help("Requires a pinned saved federation machine and explicit reverse_coordinator_machine_id on the remote. Same-user processes can spoof the granted pane identity; this is not per-process isolation."),
        )
        .subcommand(
            profile_command("revoke", "Revoke a selected remote agent's reverse access")
                .arg(Arg::new("agent-terminal-id").value_name("MACHINE/TERMINAL_ID").required(true)),
        )
        .subcommand(profile_command("remove", "Remove a saved SSH machine"))
        .subcommand(profile_command("enable", "Enable a saved SSH machine"))
        .subcommand(profile_command("disable", "Disable a saved SSH machine"))
        .subcommand(
            Command::new("federate")
                .about("Opt a saved SSH machine into federation and pin its identity")
                .arg(Arg::new("machine").value_name("LABEL_OR_ID").required(true))
                .arg(
                    Arg::new("migrate-all-legacy")
                        .long("migrate-all-legacy")
                        .action(ArgAction::SetTrue)
                        .help("Explicitly migrate every legacy SSH peer in one policy update"),
                ),
        )
        .subcommand(
            Command::new("unfederate")
                .about("Stop federating a saved SSH machine")
                .arg(Arg::new("machine").value_name("LABEL_OR_ID").required(true)),
        )
}

fn profile_command(name: &'static str, about: &'static str) -> Command {
    Command::new(name).about(about).arg(
        Arg::new("profile-id")
            .value_name("PROFILE_ID")
            .required(true),
    )
}
