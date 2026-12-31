//! `herdr show`: ask connected HerdrUp apps to open the tools panel for a pane.

use std::path::Path;

use clap::{Arg, ArgAction, ArgGroup, ArgMatches, Command, ValueHint};

use crate::api::schema::{Method, PaneShowToolParams, PaneToolKind, Request};

use super::projection::{self, ParseError};

pub(crate) fn command() -> Command {
    Command::new("show")
        .about("Opens the HerdrUp tools panel on connected apps")
        .arg(
            Arg::new("path")
                .value_name("PATH")
                .value_hint(ValueHint::FilePath)
                .help("File to open in Preview (relative paths resolve against cwd)"),
        )
        .arg(
            Arg::new("terminal")
                .long("terminal")
                .value_name("ID")
                .help("Pane or terminal id to show in Terminal"),
        )
        .arg(
            Arg::new("files")
                .long("files")
                .action(ArgAction::SetTrue)
                .help("Open the Files tool"),
        )
        .arg(
            Arg::new("prompts")
                .long("prompts")
                .action(ArgAction::SetTrue)
                .help("Open the Prompts tool"),
        )
        .arg(
            Arg::new("url")
                .long("url")
                .value_name("URL")
                .value_hint(ValueHint::Url)
                .help(
                    "Web page to open, for example a site you are running: http://localhost:5173",
                ),
        )
        .arg(
            Arg::new("pane")
                .long("pane")
                .value_name("ID")
                .help("Target pane id (defaults to $HERDR_PANE_ID)"),
        )
        .arg(
            Arg::new("json")
                .long("json")
                .action(ArgAction::SetTrue)
                .help("Print the API response as JSON"),
        )
        .group(
            ArgGroup::new("tool_target")
                .args(["path", "terminal", "files", "prompts", "url"])
                .required(true)
                .multiple(false),
        )
}

fn build_request_with_env(
    matches: &ArgMatches,
    env_pane_id: Option<&str>,
    cwd: &Path,
) -> Result<Request, ParseError> {
    let pane_id = matches
        .get_one::<String>("pane")
        .map(String::as_str)
        .or(env_pane_id)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            ParseError::Usage(
                "pane id is required: pass --pane <id> or run inside a Herdr pane (HERDR_PANE_ID)"
                    .into(),
            )
        })?
        .to_owned();

    let url = matches.get_one::<String>("url").cloned();
    if url.as_deref() == Some("") {
        return Err(ParseError::Usage(
            "--url needs an address, for example http://localhost:5173".into(),
        ));
    }
    let (tool, path, terminal_id) = if let Some(raw_path) = matches.get_one::<String>("path") {
        let candidate = Path::new(raw_path);
        let resolved = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            cwd.join(candidate)
        };
        (
            PaneToolKind::Preview,
            Some(resolved.to_string_lossy().into_owned()),
            None,
        )
    } else if let Some(target_terminal) = matches.get_one::<String>("terminal") {
        (PaneToolKind::Terminal, None, Some(target_terminal.clone()))
    } else if matches.get_flag("files") {
        (PaneToolKind::Files, None, None)
    } else if matches.get_flag("prompts") {
        (PaneToolKind::Prompts, None, None)
    } else if url.is_some() {
        (PaneToolKind::Browser, None, None)
    } else {
        return Err(ParseError::Usage(
            "expected a <path>, --terminal <id>, --files, --prompts, or --url <url>".into(),
        ));
    };

    Ok(Request {
        id: "cli:show".into(),
        method: Method::PaneShowTool(PaneShowToolParams {
            pane_id,
            tool,
            path,
            terminal_id,
            url,
        }),
    })
}

pub(super) fn run_show_command(args: &[String]) -> std::io::Result<i32> {
    let json = args.iter().any(|arg| arg == "--json");
    let env_pane_id = std::env::var("HERDR_PANE_ID").ok();
    let cwd = std::env::current_dir()?;
    let request = match projection::parse(command(), args, |matches| {
        build_request_with_env(matches, env_pane_id.as_deref(), &cwd)
    }) {
        Ok(request) => request,
        Err(ParseError::Clap(error)) => return super::print_clap_error(&error),
        Err(ParseError::Usage(message)) => {
            eprintln!("{message}");
            return Ok(2);
        }
        Err(ParseError::Io(error)) => return Err(error),
    };
    let response = if matches!(&request.method, Method::PaneShowTool(params) if params.url.is_some())
    {
        // A server without the capability drops the address and would still report success.
        match super::send_request_if_supported(&request, |capabilities| {
            capabilities.pane_show_tool_url
        })? {
            Some(response) => response,
            None => {
                eprintln!(
                    "the server at {} does not support --url; update it",
                    super::target::socket_label()
                );
                return Ok(1);
            }
        }
    } else {
        super::send_request(&request)?
    };
    if json || response.get("error").is_some() {
        return super::print_response(&response);
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str], env_pane: Option<&str>, cwd: &str) -> Result<Request, ParseError> {
        let owned: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
        projection::parse(command(), &owned, |matches| {
            build_request_with_env(matches, env_pane, Path::new(cwd))
        })
    }

    #[test]
    fn preview_resolves_relative_path_against_cwd_and_defaults_pane_from_env() {
        let req = parse(&["notes/demo.png"], Some("w1:p1"), "/tmp/work").unwrap();
        assert_eq!(
            req.method,
            Method::PaneShowTool(PaneShowToolParams {
                pane_id: "w1:p1".into(),
                tool: PaneToolKind::Preview,
                path: Some("/tmp/work/notes/demo.png".into()),
                terminal_id: None,
                url: None,
            })
        );
    }

    #[test]
    fn preview_keeps_absolute_path_and_pane_flag_overrides_env() {
        let req = parse(
            &["/var/log/out.txt", "--pane", "w2:p3"],
            Some("w1:p1"),
            "/tmp/work",
        )
        .unwrap();
        assert_eq!(
            req.method,
            Method::PaneShowTool(PaneShowToolParams {
                pane_id: "w2:p3".into(),
                tool: PaneToolKind::Preview,
                path: Some("/var/log/out.txt".into()),
                terminal_id: None,
                url: None,
            })
        );
    }

    #[test]
    fn terminal_files_and_prompts_modes_parse() {
        let term = parse(&["--terminal", "w1:p2"], Some("w1:p1"), "/tmp").unwrap();
        assert_eq!(
            term.method,
            Method::PaneShowTool(PaneShowToolParams {
                pane_id: "w1:p1".into(),
                tool: PaneToolKind::Terminal,
                path: None,
                terminal_id: Some("w1:p2".into()),
                url: None,
            })
        );

        let files = parse(&["--files"], Some("w1:p1"), "/tmp").unwrap();
        assert_eq!(
            files.method,
            Method::PaneShowTool(PaneShowToolParams {
                pane_id: "w1:p1".into(),
                tool: PaneToolKind::Files,
                path: None,
                terminal_id: None,
                url: None,
            })
        );

        let prompts = parse(&["--prompts"], Some("w1:p1"), "/tmp").unwrap();
        assert_eq!(
            prompts.method,
            Method::PaneShowTool(PaneShowToolParams {
                pane_id: "w1:p1".into(),
                tool: PaneToolKind::Prompts,
                path: None,
                terminal_id: None,
                url: None,
            })
        );
    }

    #[test]
    fn url_opens_the_browser_tool_and_excludes_other_tools() {
        let url = "http://localhost:5173/shop?id=1";
        let req = parse(&["--url", url], Some("w1:p1"), "/tmp").unwrap();
        assert_eq!(
            req.method,
            Method::PaneShowTool(PaneShowToolParams {
                pane_id: "w1:p1".into(),
                tool: PaneToolKind::Browser,
                path: None,
                terminal_id: None,
                url: Some(url.into()),
            })
        );
        assert!(parse(&["--url", url, "--files"], Some("w1:p1"), "/tmp").is_err());
        assert!(matches!(
            parse(&["--url", ""], Some("w1:p1"), "/tmp"),
            Err(ParseError::Usage(_))
        ));
    }

    #[test]
    fn missing_pane_errors_with_usage() {
        let err = parse(&["--files"], None, "/tmp").unwrap_err();
        assert!(matches!(err, ParseError::Usage(_)));
    }
}
