use crate::api::schema::{
    GuestAuditParams, GuestInviteCreateParams, GuestListParams, GuestRemoveDeviceParams,
    GuestRevokeParams, GuestUpdateParams, Method, Request,
};

fn help_text() -> String {
    let cli = crate::brand::cli_name();
    format!(
        "Usage:
  {cli} guest invite <agent> --name <name> [--owner-name NAME] [--machine-label LABEL] [--ttl SECS] [--share-gram] [--share-sites] [--machine ALIAS]
  {cli} guest invite --folder <id-or-name> --name <name> [--owner-name NAME] [--machine-label LABEL] [--ttl SECS] [--share-gram] [--share-sites] [--machine ALIAS]
  {cli} guest list [--machine ALIAS]
  {cli} guest share-gram <guest-id> on|off [--machine ALIAS]
  {cli} guest relabel <label> [--guest ID | --invite ID] [--machine ALIAS]
  {cli} guest revoke <guest-or-invite-id> [--machine ALIAS]
  {cli} guest revoke --person <person> [--machine ALIAS]
  {cli} guest remove-device <guest-id> <fingerprint> [--machine ALIAS]
  {cli} guest log [<guest-id>] [--limit N] [--machine ALIAS]

Share one named, running agent — or dynamically share an owner folder
(--folder) — with one outside person through the herdrup guest relay. For a
folder share, live folder membership decides which agents the guest may use:
adding an agent grants access automatically and removing one or deleting the
folder revokes it immediately. The guest can prompt shared agents (labeled
\"<name> (via HerdrUp): \") and watch their terminals, but cannot type into a
terminal or reach any unshared pane. With --share-gram (or share-gram on later)
the guest also sees every Gram shared agents send from the moment the guest
accepted, with their files. Invites work once and expire after 24 hours by
default. A guest may bind the share to their herdrup account to use it from
each of their devices ([guest] accounts): revoke --person (the person from
guest list) revokes all of a person's shares at once, and remove-device drops
one of their devices. relabel renames this machine for every existing guest and
pending invite (or the one given); guests see the new label when they next
connect, and a pending invite keeps showing the old name until it is accepted.
--machine runs the command on that saved SSH machine."
    )
}

/// Options that take no value.
const FLAGS: &[&str] = &["share-gram", "share-sites"];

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
            println!("{}", help_text());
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
            eprintln!("{}", help_text());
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
    let params = invite_params(args)?;
    send("cli:guest:invite", Method::GuestInviteCreate(params)).map_err(|err| err.to_string())
}

fn invite_params(args: &[String]) -> Result<GuestInviteCreateParams, String> {
    let parsed = parse(
        args,
        &[
            "folder",
            "name",
            "owner-name",
            "machine-label",
            "ttl",
            "share-gram",
            "share-sites",
            "machine",
        ],
    )?;
    let folder = parsed.option("folder");
    let machine = parsed.option("machine");
    let (target, folder_id, resolve_folder_name) = match (parsed.positional.as_slice(), folder) {
        ([target], None) => (Some(target.clone()), None, false),
        ([], Some(folder_ref)) => (None, Some(folder_ref), true),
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
        resolve_folder_name,
        name,
        owner_name,
        machine_label,
        machine_label_rev: None,
        ttl_secs,
        share_gram: parsed.flag("share-gram"),
        share_sites: parsed.flag("share-sites"),
        machine,
    })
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
        include_folders: true,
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
            include_folders: true,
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
    std::env::var("COMPUTERNAME").unwrap_or_else(|_| crate::brand::PRODUCT_NAME.into())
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
    fn invite_supports_single_agent_or_folder_and_defers_atomic_resolution_to_destination() {
        // Single-agent invite remains unchanged (never sets resolve_folder_name).
        let single = invite_params(&args(&["llm-opt", "--name", "alice"])).unwrap();
        assert_eq!(single.target.as_deref(), Some("llm-opt"));
        assert_eq!(single.folder_id, None);
        assert!(!single.resolve_folder_name);
        assert_eq!(single.name, "alice");

        // Folder invite passes the selector verbatim with `resolve_folder_name: true`
        // so the destination host resolves id-or-name and binds its incarnation
        // atomically in one RPC (eliminating two-RPC lookup->create races).
        let by_name = invite_params(&args(&[
            "--folder",
            "Reviews",
            "--name",
            "bob",
            "--share-gram",
        ]))
        .unwrap();
        assert_eq!(by_name.target, None);
        assert_eq!(by_name.folder_id.as_deref(), Some("Reviews"));
        assert!(by_name.resolve_folder_name);
        assert!(by_name.share_gram);

        // Remote --machine routes the atomic invite creation directly to that machine.
        let remote = invite_params(&args(&[
            "--folder",
            "Remote Reviews",
            "--name",
            "bob",
            "--machine",
            "studio",
        ]))
        .unwrap();
        assert_eq!(remote.folder_id.as_deref(), Some("Remote Reviews"));
        assert!(remote.resolve_folder_name);
        assert_eq!(remote.machine.as_deref(), Some("studio"));

        // Both positional agent and --folder, or neither, are rejected.
        assert!(invite_params(&args(&["llm-opt", "--folder", "f-rev", "--name", "bob"])).is_err());
        assert!(invite_params(&args(&["--name", "bob"])).is_err());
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

        // [14] P3: Spec rejects dual selector, neither selector, and missing --name.
        for invalid in [
            &[
                "herdr", "guest", "invite", "llm-opt", "--folder", "Reviews", "--name", "alice",
            ][..],
            &["herdr", "guest", "invite", "--name", "alice"][..],
            &["herdr", "guest", "invite", "llm-opt"][..],
            &["herdr", "guest", "invite", "--folder", "Reviews"][..],
        ] {
            assert!(
                crate::cli::spec::command()
                    .try_get_matches_from(invalid)
                    .is_err(),
                "spec must reject invalid args: {invalid:?}"
            );
        }
        assert!(
            crate::cli::spec::command()
                .try_get_matches_from(["herdr", "guest", "invite", "llm-opt", "--name", "alice"])
                .is_ok(),
            "spec must accept positional AGENT with --name"
        );
    }

    #[test]
    fn invite_parses_share_sites_flag_and_defaults_off() {
        let default_params = invite_params(&args(&["llm-opt", "--name", "alice"])).unwrap();
        assert!(!default_params.share_sites);

        let enabled =
            invite_params(&args(&["llm-opt", "--name", "alice", "--share-sites"])).unwrap();
        assert!(enabled.share_sites);

        let folder_enabled = invite_params(&args(&[
            "--folder",
            "Reviews",
            "--name",
            "bob",
            "--share-sites",
        ]))
        .unwrap();
        assert!(folder_enabled.share_sites);

        let matches = crate::cli::spec::command()
            .try_get_matches_from([
                "herdr",
                "guest",
                "invite",
                "llm-opt",
                "--name",
                "alice",
                "--share-sites",
            ])
            .expect("spec must accept --share-sites");
        let ("guest", guest_matches) = matches.subcommand().unwrap() else {
            panic!("expected guest subcommand");
        };
        let ("invite", invite_matches) = guest_matches.subcommand().unwrap() else {
            panic!("expected invite subcommand");
        };
        assert!(invite_matches.get_flag("share-sites"));
    }
}
