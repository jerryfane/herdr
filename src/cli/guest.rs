use crate::api::schema::{
    AgentGroupFolder, AgentGroupsGetParams, GuestAuditParams, GuestInviteCreateParams,
    GuestListParams, GuestRemoveDeviceParams, GuestRevokeParams, GuestUpdateParams, Method,
    Request,
};

const HELP: &str = "Usage:
  herdr guest invite <agent> --name <name> [--owner-name NAME] [--machine-label LABEL] [--ttl SECS] [--share-gram] [--machine ALIAS]
  herdr guest invite --folder <id-or-name> --name <name> [--owner-name NAME] [--machine-label LABEL] [--ttl SECS] [--share-gram] [--machine ALIAS]
  herdr guest list [--machine ALIAS]
  herdr guest share-gram <guest-id> on|off [--machine ALIAS]
  herdr guest relabel <label> [--guest ID | --invite ID] [--machine ALIAS]
  herdr guest revoke <guest-or-invite-id> [--machine ALIAS]
  herdr guest revoke --person <person> [--machine ALIAS]
  herdr guest remove-device <guest-id> <fingerprint> [--machine ALIAS]
  herdr guest log [<guest-id>] [--limit N] [--machine ALIAS]

Share one named, running agent — or dynamically share an owner folder
(--folder) — with one outside person through the HerdrUp guest relay. For a
folder share, live folder membership decides which agents the guest may use:
adding an agent grants access automatically and removing one or deleting the
folder revokes it immediately. The guest can prompt shared agents (labeled
\"<name> (via HerdrUp): \") and watch their terminals, but cannot type into a
terminal or reach any unshared pane. With --share-gram (or share-gram on later)
the guest also sees every Gram shared agents send from the moment the guest
accepted, with their files. Invites work once and expire after 24 hours by
default. A guest may bind the share to their HerdrUp account to use it from
each of their devices ([guest] accounts): revoke --person (the person from
guest list) revokes all of a person's shares at once, and remove-device drops
one of their devices. relabel renames this machine for every existing guest and
pending invite (or the one given); guests see the new label when they next
connect, and a pending invite keeps showing the old name until it is accepted.
--machine runs the command on that saved SSH machine.";

/// Options that take no value.
const FLAGS: &[&str] = &["share-gram"];

pub(super) fn run_guest_command(args: &[String]) -> std::io::Result<i32> {
    let result = match args.first().map(String::as_str) {
        Some("invite") => invite(&args[1..]),
        Some("list") => list(&args[1..]),
        Some("share-gram") => share_gram(&args[1..]),
        Some("relabel") => relabel(&args[1..]),
        Some("revoke") => revoke(&args[1..]),
        Some("remove-device") => remove_device(&args[1..]),
        Some("log") => log(&args[1..]),
        Some("help" | "--help" | "-h") => {
            println!("{HELP}");
            return Ok(0);
        }
        _ => Err(String::new()),
    };
    match result {
        Ok(code) => Ok(code),
        Err(message) => {
            if !message.is_empty() {
                eprintln!("{message}");
            }
            eprintln!("{HELP}");
            Ok(2)
        }
    }
}

/// Positional arguments plus `--flag value` options and value-less [`FLAGS`].
pub(super) struct Parsed {
    pub(super) positional: Vec<String>,
    options: Vec<(String, String)>,
}

impl Parsed {
    pub(super) fn option(&self, name: &str) -> Option<String> {
        self.options
            .iter()
            .rev()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.clone())
    }

    fn flag(&self, name: &str) -> bool {
        self.options.iter().any(|(key, _)| key == name)
    }
}

pub(super) fn parse(args: &[String], known: &[&str]) -> Result<Parsed, String> {
    let mut parsed = Parsed {
        positional: Vec::new(),
        options: Vec::new(),
    };
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if let Some(name) = arg.strip_prefix("--") {
            if !known.contains(&name) {
                return Err(format!("unknown option: {arg}"));
            }
            if FLAGS.contains(&name) {
                parsed.options.push((name.to_string(), String::new()));
                continue;
            }
            let value = iter
                .next()
                .ok_or_else(|| format!("{arg} requires a value"))?;
            parsed.options.push((name.to_string(), value.clone()));
        } else {
            parsed.positional.push(arg.clone());
        }
    }
    Ok(parsed)
}

pub(super) fn send(id: &str, method: Method) -> std::io::Result<i32> {
    super::print_response(&super::send_request(&Request {
        id: id.into(),
        method,
    })?)
}

fn invite(args: &[String]) -> Result<i32, String> {
    let params = invite_params(args, resolve_folder_id)?;
    send("cli:guest:invite", Method::GuestInviteCreate(params)).map_err(|err| err.to_string())
}

fn invite_params(
    args: &[String],
    resolve_folder: impl FnOnce(&str, Option<&str>) -> Result<String, String>,
) -> Result<GuestInviteCreateParams, String> {
    let parsed = parse(
        args,
        &[
            "folder",
            "name",
            "owner-name",
            "machine-label",
            "ttl",
            "share-gram",
            "machine",
        ],
    )?;
    let folder = parsed.option("folder");
    let machine = parsed.option("machine");
    let (target, folder_id) = match (parsed.positional.as_slice(), folder) {
        ([target], None) => (Some(target.clone()), None),
        ([], Some(folder_ref)) => {
            let folder_id = resolve_folder(&folder_ref, machine.as_deref())?;
            (None, Some(folder_id))
        }
        ([_, ..], Some(_)) => return Err("invite takes an agent or --folder, not both".into()),
        ([], None) => return Err("invite takes an agent or --folder".into()),
        ([_, _, ..], None) => return Err("invite takes exactly one agent".into()),
    };
    let name = parsed.option("name").ok_or("--name is required")?;
    let ttl_secs = parsed
        .option("ttl")
        .map(|ttl| ttl.parse::<u64>().map_err(|_| "--ttl must be seconds"))
        .transpose()?;
    let owner_name = parsed
        .option("owner-name")
        .or_else(|| super::login_user_from_env(|name| std::env::var_os(name)))
        .unwrap_or_else(|| "owner".into());
    let machine_label = parsed
        .option("machine-label")
        .unwrap_or_else(default_machine_label);
    Ok(GuestInviteCreateParams {
        target,
        folder_id,
        name,
        owner_name,
        machine_label,
        machine_label_rev: None,
        ttl_secs,
        share_gram: parsed.flag("share-gram"),
        machine,
    })
}

fn resolve_folder_id(query: &str, machine: Option<&str>) -> Result<String, String> {
    let response = super::send_request(&Request {
        id: "cli:guest:invite:groups".into(),
        method: Method::AgentGroupsGet(AgentGroupsGetParams {
            machine: machine.map(str::to_string),
        }),
    })
    .map_err(|err| err.to_string())?;
    if let Some(err) = response.get("error") {
        let message = err
            .get("message")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("failed to query agent folders");
        return Err(message.to_string());
    }
    let folders: Vec<AgentGroupFolder> = response
        .get("result")
        .and_then(|result| result.get("folders"))
        .cloned()
        .and_then(|value| serde_json::from_value(value).ok())
        .unwrap_or_default();
    resolve_folder_ref(query, &folders)
}

fn resolve_folder_ref(query: &str, folders: &[AgentGroupFolder]) -> Result<String, String> {
    if let Some(exact) = folders.iter().find(|folder| folder.id == query) {
        return Ok(exact.id.clone());
    }
    let named: Vec<&AgentGroupFolder> = folders
        .iter()
        .filter(|folder| folder.name == query)
        .collect();
    match named.as_slice() {
        [only] => Ok(only.id.clone()),
        [_, _, ..] => Err(format!(
            "multiple folders named {query:?}; pass the folder id instead"
        )),
        [] => Ok(query.to_string()),
    }
}

/// Turn Gram sharing on or off for an accepted guest.
fn share_gram(args: &[String]) -> Result<i32, String> {
    let parsed = parse(args, &["machine"])?;
    let [guest_id, setting] = parsed.positional.as_slice() else {
        return Err("share-gram takes a guest id and on or off".into());
    };
    let share_gram = match setting.as_str() {
        "on" => true,
        "off" => false,
        _ => return Err("share-gram takes on or off".into()),
    };
    send(
        "cli:guest:update",
        Method::GuestUpdate(GuestUpdateParams {
            guest_id: Some(guest_id.clone()),
            share_gram: Some(share_gram),
            machine: parsed.option("machine"),
            ..Default::default()
        }),
    )
    .map_err(|err| err.to_string())
}

/// Set the machine label existing guests and pending invites show.
fn relabel(args: &[String]) -> Result<i32, String> {
    send(
        "cli:guest:relabel",
        Method::GuestUpdate(relabel_params(args)?),
    )
    .map_err(|err| err.to_string())
}

fn relabel_params(args: &[String]) -> Result<GuestUpdateParams, String> {
    let parsed = parse(args, &["guest", "invite", "machine"])?;
    let [label] = parsed.positional.as_slice() else {
        return Err("relabel takes exactly one label".into());
    };
    let guest_id = parsed.option("guest");
    let invite_id = parsed.option("invite");
    if guest_id.is_some() && invite_id.is_some() {
        return Err("relabel takes --guest or --invite, not both".into());
    }
    Ok(GuestUpdateParams {
        guest_id,
        invite_id,
        machine_label: Some(label.clone()),
        // The rename's wall-clock ms, stamped here: this CLI also runs on Windows against a
        // remote host, where the unix-only guest store does not exist.
        machine_label_rev: Some(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|since| since.as_millis() as u64)
                .unwrap_or_default(),
        ),
        machine: parsed.option("machine"),
        ..Default::default()
    })
}

fn list(args: &[String]) -> Result<i32, String> {
    let parsed = parse(args, &["machine"])?;
    if !parsed.positional.is_empty() {
        return Err("list takes no arguments".into());
    }
    send(
        "cli:guest:list",
        Method::GuestList(GuestListParams {
            machine: parsed.option("machine"),
        }),
    )
    .map_err(|err| err.to_string())
}

/// Revoke by guest id, falling back to an invite id; or every share of one
/// person with `--person`.
fn revoke(args: &[String]) -> Result<i32, String> {
    let parsed = parse(args, &["machine", "person"])?;
    if let Some(person) = parsed.option("person") {
        if !parsed.positional.is_empty() {
            return Err("revoke takes an id or --person, not both".into());
        }
        return send(
            "cli:guest:revoke",
            Method::GuestRevoke(GuestRevokeParams {
                person: Some(person),
                machine: parsed.option("machine"),
                ..Default::default()
            }),
        )
        .map_err(|err| err.to_string());
    }
    let [id] = parsed.positional.as_slice() else {
        return Err("revoke takes exactly one id".into());
    };
    let request = |guest: bool| Request {
        id: "cli:guest:revoke".into(),
        method: Method::GuestRevoke(GuestRevokeParams {
            guest_id: guest.then(|| id.clone()),
            invite_id: (!guest).then(|| id.clone()),
            person: None,
            machine: parsed.option("machine"),
        }),
    };
    let response = super::send_request(&request(true)).map_err(|err| err.to_string())?;
    let response = if response["error"]["code"] == "guest_not_found" {
        super::send_request(&request(false)).map_err(|err| err.to_string())?
    } else {
        response
    };
    super::print_response(&response).map_err(|err| err.to_string())
}

/// Drop one device from an account-bound share.
fn remove_device(args: &[String]) -> Result<i32, String> {
    let parsed = parse(args, &["machine"])?;
    let [guest_id, fingerprint] = parsed.positional.as_slice() else {
        return Err("remove-device takes a guest id and a device fingerprint".into());
    };
    send(
        "cli:guest:remove-device",
        Method::GuestRemoveDevice(GuestRemoveDeviceParams {
            guest_id: guest_id.clone(),
            fingerprint: fingerprint.clone(),
            machine: parsed.option("machine"),
        }),
    )
    .map_err(|err| err.to_string())
}

fn log(args: &[String]) -> Result<i32, String> {
    let parsed = parse(args, &["limit", "machine"])?;
    let guest_id = match parsed.positional.as_slice() {
        [] => None,
        [id] => Some(id.clone()),
        _ => return Err("log takes at most one guest id".into()),
    };
    let limit = parsed
        .option("limit")
        .map(|limit| {
            limit
                .parse::<usize>()
                .map_err(|_| "--limit must be a number")
        })
        .transpose()?;
    send(
        "cli:guest:log",
        Method::GuestAudit(GuestAuditParams {
            guest_id,
            limit,
            before_ms: None,
            machine: parsed.option("machine"),
        }),
    )
    .map_err(|err| err.to_string())
}

fn default_machine_label() -> String {
    #[cfg(unix)]
    {
        let mut buffer = [0u8; 256];
        // SAFETY: the buffer is valid for its length; gethostname NUL-terminates
        // on success within it.
        let status = unsafe { libc::gethostname(buffer.as_mut_ptr().cast(), buffer.len()) };
        if status == 0 {
            let end = buffer
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(buffer.len());
            if let Ok(name) = std::str::from_utf8(&buffer[..end]) {
                if !name.is_empty() {
                    return name.to_string();
                }
            }
        }
    }
    std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Herdr".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|arg| (*arg).to_string()).collect()
    }

    #[test]
    fn relabel_builds_a_scoped_or_host_wide_update() {
        let all = relabel_params(&args(&["Jerry's Mac"])).unwrap();
        assert_eq!(all.machine_label.as_deref(), Some("Jerry's Mac"));
        assert!(all.machine_label_rev.is_some_and(|rev| rev > 0));
        assert_eq!(
            (all.guest_id, all.invite_id, all.share_gram),
            (None, None, None)
        );
        let one = relabel_params(&args(&["Mac", "--guest", "g1"])).unwrap();
        assert_eq!(one.guest_id.as_deref(), Some("g1"));
        let invite =
            relabel_params(&args(&["Mac", "--invite", "i1", "--machine", "studio"])).unwrap();
        assert_eq!(invite.invite_id.as_deref(), Some("i1"));
        assert_eq!(invite.machine.as_deref(), Some("studio"));
        assert!(relabel_params(&args(&["Mac", "--guest", "g", "--invite", "i"])).is_err());
        assert!(relabel_params(&args(&[])).is_err());
        assert!(relabel_params(&args(&["a", "b"])).is_err());
    }

    #[test]
    fn invite_supports_single_agent_or_folder_and_resolves_folder_names() {
        let folders = vec![
            AgentGroupFolder {
                id: "f-rev".into(),
                name: "Reviews".into(),
                order: 0,
                members: vec!["llm-opt".into()],
            },
            AgentGroupFolder {
                id: "f-dup-1".into(),
                name: "Dup".into(),
                order: 1,
                members: vec![],
            },
            AgentGroupFolder {
                id: "f-dup-2".into(),
                name: "Dup".into(),
                order: 2,
                members: vec![],
            },
        ];

        // Single-agent invite remains unchanged.
        let single = invite_params(&args(&["llm-opt", "--name", "alice"]), |_, _| {
            panic!("should not resolve folder for single agent")
        })
        .unwrap();
        assert_eq!(single.target.as_deref(), Some("llm-opt"));
        assert_eq!(single.folder_id, None);
        assert_eq!(single.name, "alice");

        // Folder invite by display name resolves to folder id.
        let by_name = invite_params(
            &args(&["--folder", "Reviews", "--name", "bob", "--share-gram"]),
            |q, m| {
                assert_eq!(m, None);
                resolve_folder_ref(q, &folders)
            },
        )
        .unwrap();
        assert_eq!(by_name.target, None);
        assert_eq!(by_name.folder_id.as_deref(), Some("f-rev"));
        assert!(by_name.share_gram);

        // Folder invite by exact id resolves directly.
        let by_id = invite_params(&args(&["--folder", "f-rev", "--name", "bob"]), |q, m| {
            assert_eq!(m, None);
            resolve_folder_ref(q, &folders)
        })
        .unwrap();
        assert_eq!(by_id.folder_id.as_deref(), Some("f-rev"));

        // Ambiguous folder display name is rejected with a clear error.
        let dup = invite_params(&args(&["--folder", "Dup", "--name", "bob"]), |q, _| {
            resolve_folder_ref(q, &folders)
        })
        .unwrap_err();
        assert!(dup.contains("multiple folders named"), "{dup}");

        // Remote --machine routes folder lookup to that target machine and resolves display names!
        let remote_folders = vec![AgentGroupFolder {
            id: "remote-f1".into(),
            name: "Remote Reviews".into(),
            order: 0,
            members: vec!["agent-remote".into()],
        }];
        let remote = invite_params(
            &args(&[
                "--folder",
                "Remote Reviews",
                "--name",
                "bob",
                "--machine",
                "studio",
            ]),
            |q, m| {
                assert_eq!(m, Some("studio"));
                resolve_folder_ref(q, &remote_folders)
            },
        )
        .unwrap();
        assert_eq!(remote.folder_id.as_deref(), Some("remote-f1"));
        assert_eq!(remote.machine.as_deref(), Some("studio"));

        // Both positional agent and --folder, or neither, are rejected.
        assert!(invite_params(
            &args(&["llm-opt", "--folder", "f-rev", "--name", "bob"]),
            |q, _| Ok(q.to_string()),
        )
        .is_err());
        assert!(invite_params(&args(&["--name", "bob"]), |q, _| Ok(q.to_string())).is_err());
    }

    /// [14] P3: `cli::spec` help/completions align with the parser (`--folder`
    /// optional without positional `<AGENT>`).
    #[test]
    fn cli_spec_guest_invite_accepts_folder_without_positional_agent() {
        let cmd = crate::cli::spec::command();
        let matches = cmd
            .try_get_matches_from([
                "herdr",
                "guest",
                "invite",
                "--folder",
                "Reviews",
                "--name",
                "alice",
                "--share-gram",
                "--machine",
                "studio",
            ])
            .expect("spec must accept --folder without positional agent");
        let ("guest", guest_matches) = matches.subcommand().unwrap() else {
            panic!("expected guest subcommand");
        };
        let ("invite", invite_matches) = guest_matches.subcommand().unwrap() else {
            panic!("expected invite subcommand");
        };
        assert_eq!(
            invite_matches
                .get_one::<String>("folder")
                .map(String::as_str),
            Some("Reviews")
        );
        assert!(invite_matches.get_one::<String>("agent").is_none());
        assert!(invite_matches.get_flag("share-gram"));
    }
}
