//! Which processes in a hibernation candidate's session are helpers (MCP
//! servers, language servers, eval kernels) rather than work.
//!
//! A helper is recognised by what the process runs, never by arbitrary words
//! of its command line: the executable's name and, for interpreters, package
//! runners and container engines (`node`, `python`, `uv`, `npx`, `docker
//! run`, ...), the script, module, package or image they run. A
//! `helper_commands` entry names a process when its
//! `-`/`_`/`.`-separated parts appear as whole parts of one of those names:
//! `mcp` names `mcp-server-git` and `github-mcp-server`, not `node
//! ~/src/mcp-tools/build.js` or `pytest tests/test_mcp.py`.

/// What a process runs, as far as helper matching is concerned.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct ProcessIdentity {
    /// The executable, and the script, module or package it runs.
    names: Vec<String>,
    /// The first argument after what it runs (`omp __omp_worker_...`): what
    /// a fork of the agent's own program was started to do.
    role: Option<String>,
}

impl ProcessIdentity {
    pub(super) fn of(command: &str) -> Self {
        let words: Vec<&str> = command.split_whitespace().collect();
        let mut identity = Self::default();
        identity.read(&words, 0);
        identity
    }

    /// Whether one of `helpers` names this process. `agent_fork` is a
    /// process running the agent's own executable, whose role names it too.
    pub(super) fn is_helper(&self, helpers: &[String], agent_fork: bool) -> bool {
        let role = self.role.as_deref().filter(|_| agent_fork);
        helpers
            .iter()
            .filter(|helper| !helper.is_empty())
            .any(|helper| {
                self.names
                    .iter()
                    .map(String::as_str)
                    .chain(role)
                    .any(|name| names_entry(name, helper))
            })
    }

    fn read(&mut self, words: &[&str], depth: usize) {
        let Some((program, args)) = words.split_first() else {
            return;
        };
        let program = program_name(program);
        self.names.push(program.to_string());
        let (target, after) = if depth < 4 {
            launched_target(&program.to_ascii_lowercase(), args)
        } else {
            (None, args)
        };
        match target {
            Some(Target::Command(command)) => return self.read(command, depth + 1),
            Some(Target::Script(script)) => self.push_script(script),
            Some(Target::Module(module)) => self.names.push(module.to_string()),
            Some(Target::Package(package)) => self.push_package(package),
            Some(Target::Image(image)) => self.push_image(image),
            None => {}
        }
        self.role = after
            .iter()
            .find(|word| !word.starts_with('-'))
            .map(|word| word.to_string());
    }

    /// A script's name; for a generic entry file (`index.js`, `main.py`,
    /// omp's `runner-<hash>.py`) also its package directory.
    fn push_script(&mut self, script: &str) {
        let path = script.split(['?', '#']).next().unwrap_or_default();
        let parts: Vec<&str> = path
            .split(['/', '\\'])
            .filter(|part| !part.is_empty() && *part != ".")
            .collect();
        let Some((file, dirs)) = parts.split_last() else {
            return;
        };
        let stem = strip_script_extension(file);
        self.names.push(stem.to_string());
        if is_generic_entry(stem) {
            if let Some(dir) = dirs.iter().rev().find(|dir| !is_build_dir(dir)) {
                self.names.push((*dir).to_string());
            }
        }
    }

    /// A container image's repository path without its registry host, tag or
    /// digest: `ghcr.io/github/github-mcp-server:v1` gives `github` and
    /// `github-mcp-server`, Docker Hub's `mcp/fetch` gives `mcp` and `fetch`.
    fn push_image(&mut self, image: &str) {
        let image = image.split('@').next().unwrap_or(image);
        let mut components: Vec<&str> = image.split('/').collect();
        if let Some(last) = components.last_mut() {
            *last = last.split(':').next().unwrap_or(last);
        }
        // A first component naming a host (`ghcr.io`, `localhost:5000`) is
        // the registry, not the image.
        if components.len() > 1
            && components
                .first()
                .is_some_and(|first| first.contains(['.', ':']) || *first == "localhost")
        {
            components.remove(0);
        }
        self.names.extend(
            components
                .into_iter()
                .filter(|component| !component.is_empty())
                .map(str::to_string),
        );
    }

    /// A package spec's name without its version or extras; a scoped npm
    /// package (`@scope/name`) gives its scope and its name.
    fn push_package(&mut self, package: &str) {
        if let Some(scoped) = package.strip_prefix('@') {
            let Some((scope, name)) = scoped.split_once('/') else {
                return;
            };
            self.names.push(format!("@{scope}"));
            self.names.push(strip_package_version(name).to_string());
        } else if package.contains(['/', '\\']) || package.contains(':') {
            self.push_script(package);
        } else {
            self.names.push(strip_package_version(package).to_string());
        }
    }
}

/// What an interpreter or launcher runs.
enum Target<'a> {
    /// A script file or URL.
    Script(&'a str),
    /// A module run with `-m`.
    Module(&'a str),
    /// A package a runner fetches and starts.
    Package(&'a str),
    /// Another command line (`uv run`, `env`).
    Command(&'a [&'a str]),
    /// A container image a container engine runs.
    Image(&'a str),
}

/// The target `program` runs from `args`, and the words after it. `None`
/// when `program` is not an interpreter or launcher, or runs inline code.
fn launched_target<'a>(program: &str, args: &'a [&'a str]) -> (Option<Target<'a>>, &'a [&'a str]) {
    let none = (None, args);
    match program {
        _ if is_python(program) => {
            let mut index = 0;
            while let Some(word) = args.get(index) {
                match *word {
                    "-c" => return none,
                    "-m" => {
                        return match args.get(index + 1) {
                            Some(module) => (Some(Target::Module(module)), rest(args, index + 2)),
                            None => none,
                        }
                    }
                    "-W" | "-X" | "-Q" => index += 2,
                    module if module.starts_with("-m") && module.len() > 2 => {
                        return (Some(Target::Module(&module[2..])), rest(args, index + 1));
                    }
                    option if option.starts_with('-') => index += 1,
                    script => return (Some(Target::Script(script)), rest(args, index + 1)),
                }
            }
            none
        }
        "node" | "nodejs" | "tsx" | "ts-node" => script_after_options(
            args,
            &["-e", "--eval", "-p", "--print"],
            &[
                "-r",
                "--require",
                "--import",
                "--loader",
                "--experimental-loader",
                "-C",
                "--conditions",
                "--env-file",
            ],
        ),
        "bun" => {
            let value_options = ["--cwd", "-c", "--config", "-r", "--preload", "--env-file"];
            let Some(index) = first_positional(args, &value_options) else {
                return none;
            };
            match args[index] {
                "x" => package_after_options(rest(args, index + 1), &[]),
                "run" => {
                    script_after_options(rest(args, index + 1), &["-e", "--eval"], &value_options)
                }
                "-e" | "--eval" => none,
                script => (Some(Target::Script(script)), rest(args, index + 1)),
            }
        }
        "deno" => {
            let value_options = ["-c", "--config", "--import-map", "--env-file"];
            let Some(index) = first_positional(args, &value_options) else {
                return none;
            };
            match args[index] {
                "run" | "serve" | "task" => {
                    script_after_options(rest(args, index + 1), &[], &value_options)
                }
                "eval" | "repl" => none,
                script => (Some(Target::Script(script)), rest(args, index + 1)),
            }
        }
        "ruby" | "perl" | "php" => script_after_options(args, &["-e", "-E", "-r"], &["-I"]),
        "java" => {
            let mut index = 0;
            while let Some(word) = args.get(index) {
                match *word {
                    "-jar" => {
                        return match args.get(index + 1) {
                            Some(jar) => (Some(Target::Script(jar)), rest(args, index + 2)),
                            None => none,
                        }
                    }
                    "-m" | "--module" => {
                        return match args.get(index + 1) {
                            Some(module) => (Some(Target::Module(module)), rest(args, index + 2)),
                            None => none,
                        }
                    }
                    "-cp" | "-classpath" | "--class-path" | "-p" | "--module-path" => index += 2,
                    option if option.starts_with('-') => index += 1,
                    class => return (Some(Target::Module(class)), rest(args, index + 1)),
                }
            }
            none
        }
        "npx" | "pnpx" | "bunx" | "uvx" => package_after_options(
            args,
            &["--with", "--python", "--index", "--node-options", "--cache"],
        ),
        "pipx" | "npm" | "pnpm" | "yarn" => {
            let Some(index) = first_positional(args, &[]) else {
                return none;
            };
            match args[index] {
                "run" if program == "pipx" => package_after_options(rest(args, index + 1), &[]),
                "exec" | "dlx" | "x" => package_after_options(rest(args, index + 1), &[]),
                _ => none,
            }
        }
        "uv" => {
            let value_options = [
                "--with",
                "-p",
                "--python",
                "--project",
                "--directory",
                "--from",
                "--env-file",
                "--group",
                "--extra",
                "--index",
            ];
            let Some(index) = first_positional(args, &value_options) else {
                return none;
            };
            match args[index] {
                "run" => {
                    let command = rest(args, index + 1);
                    match first_positional(command, &value_options) {
                        Some(start) => (Some(Target::Command(&command[start..])), &[]),
                        None => none,
                    }
                }
                "tool" if args.get(index + 1) == Some(&"run") => {
                    package_after_options(rest(args, index + 2), &value_options)
                }
                _ => none,
            }
        }
        "docker" | "podman" => {
            let Some(index) = first_positional(args, CONTAINER_ENGINE_VALUE_OPTIONS) else {
                return none;
            };
            let run_args = match (args[index], args.get(index + 1).copied()) {
                ("run", _) => rest(args, index + 1),
                ("container", Some("run")) => rest(args, index + 2),
                _ => return none,
            };
            match first_positional(run_args, CONTAINER_RUN_VALUE_OPTIONS) {
                Some(image) => (
                    Some(Target::Image(run_args[image])),
                    rest(run_args, image + 1),
                ),
                None => none,
            }
        }
        "env" => match args
            .iter()
            .position(|word| !word.starts_with('-') && !word.contains('='))
        {
            Some(start) => (Some(Target::Command(&args[start..])), &[]),
            None => none,
        },
        _ => none,
    }
}

/// `docker`/`podman` options before the subcommand that take a value.
const CONTAINER_ENGINE_VALUE_OPTIONS: &[&str] = &[
    "-H",
    "--host",
    "-c",
    "--context",
    "--config",
    "-l",
    "--log-level",
    "--connection",
    "--url",
    "--root",
    "--runroot",
];

/// `docker run`/`podman run` options that take a value unless given as
/// `--option=value`; every other option is a flag.
const CONTAINER_RUN_VALUE_OPTIONS: &[&str] = &[
    "-a",
    "--attach",
    "--add-host",
    "--annotation",
    "--blkio-weight",
    "--cap-add",
    "--cap-drop",
    "--cgroup-parent",
    "--cgroupns",
    "--cidfile",
    "--cpu-period",
    "--cpu-quota",
    "--cpu-shares",
    "-c",
    "--cpus",
    "--cpuset-cpus",
    "--cpuset-mems",
    "--device",
    "--dns",
    "--dns-option",
    "--dns-search",
    "--entrypoint",
    "-e",
    "--env",
    "--env-file",
    "--expose",
    "--gpus",
    "--group-add",
    "--health-cmd",
    "--health-interval",
    "--health-retries",
    "--health-start-period",
    "--health-timeout",
    "-h",
    "--hostname",
    "--ip",
    "--ip6",
    "--ipc",
    "--isolation",
    "-l",
    "--label",
    "--label-file",
    "--link",
    "--log-driver",
    "--log-opt",
    "--mac-address",
    "-m",
    "--memory",
    "--memory-reservation",
    "--memory-swap",
    "--mount",
    "--name",
    "--net",
    "--network",
    "--network-alias",
    "--pid",
    "--platform",
    "-p",
    "--publish",
    "--pull",
    "--restart",
    "--runtime",
    "--security-opt",
    "--shm-size",
    "--stop-signal",
    "--stop-timeout",
    "--tmpfs",
    "-u",
    "--user",
    "--ulimit",
    "--userns",
    "--uts",
    "-v",
    "--volume",
    "--volumes-from",
    "-w",
    "--workdir",
];

fn rest<'a>(args: &'a [&'a str], from: usize) -> &'a [&'a str] {
    args.get(from..).unwrap_or_default()
}

/// The index of the first word that is not an option or an option's value.
fn first_positional(args: &[&str], value_options: &[&str]) -> Option<usize> {
    let mut index = 0;
    while let Some(word) = args.get(index) {
        if *word == "--" {
            return (index + 1 < args.len()).then_some(index + 1);
        }
        if !word.starts_with('-') {
            return Some(index);
        }
        index += if value_options.contains(word) { 2 } else { 1 };
    }
    None
}

fn script_after_options<'a>(
    args: &'a [&'a str],
    inline_options: &[&str],
    value_options: &[&str],
) -> (Option<Target<'a>>, &'a [&'a str]) {
    if args
        .iter()
        .take_while(|word| word.starts_with('-'))
        .any(|word| inline_options.contains(word))
    {
        return (None, args);
    }
    match first_positional(args, value_options) {
        Some(index) => (Some(Target::Script(args[index])), rest(args, index + 1)),
        None => (None, args),
    }
}

fn package_after_options<'a>(
    args: &'a [&'a str],
    value_options: &[&str],
) -> (Option<Target<'a>>, &'a [&'a str]) {
    let mut index = 0;
    while let Some(word) = args.get(index) {
        match *word {
            // The package named explicitly, before the command it provides.
            "-p" | "--package" | "--from" => {
                return match args.get(index + 1) {
                    Some(package) => (Some(Target::Package(package)), rest(args, index + 2)),
                    None => (None, args),
                };
            }
            "--" => index += 1,
            option if option.starts_with('-') => {
                index += if value_options.contains(&option) {
                    2
                } else {
                    1
                };
            }
            package => return (Some(Target::Package(package)), rest(args, index + 1)),
        }
    }
    (None, args)
}

fn is_python(program: &str) -> bool {
    ["python", "pythonw", "pypy"].iter().any(|prefix| {
        program
            .strip_prefix(prefix)
            .is_some_and(|version| version.chars().all(|c| c.is_ascii_digit() || c == '.'))
    })
}

/// The executable's file name without a Windows launcher extension.
fn program_name(program: &str) -> &str {
    let name = program.rsplit(['/', '\\']).next().unwrap_or(program);
    strip_suffix_ignore_case(name, &[".exe", ".cmd", ".bat", ".ps1"])
}

fn strip_script_extension(file: &str) -> &str {
    strip_suffix_ignore_case(
        file,
        &[
            ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".py", ".pyz", ".jar", ".rb", ".pl",
            ".php", ".sh", ".exe", ".cmd",
        ],
    )
}

fn strip_suffix_ignore_case<'a>(name: &'a str, suffixes: &[&str]) -> &'a str {
    suffixes
        .iter()
        .find_map(|suffix| {
            let split = name.len().checked_sub(suffix.len())?;
            (split > 0
                && name.is_char_boundary(split)
                && name[split..].eq_ignore_ascii_case(suffix))
            .then(|| &name[..split])
        })
        .unwrap_or(name)
}

/// `name@1.2`, `name==1.2`, `name[extra]` and similar: just `name`.
fn strip_package_version(package: &str) -> &str {
    package
        .split(['@', '=', '[', '<', '>', '~', '!'])
        .next()
        .unwrap_or(package)
}

/// An entry file whose name says nothing about the package it starts.
fn is_generic_entry(stem: &str) -> bool {
    parts(stem).next().is_some_and(|first| {
        [
            "index", "main", "cli", "server", "app", "run", "runner", "entry", "start", "mod",
        ]
        .iter()
        .any(|generic| first.eq_ignore_ascii_case(generic))
    })
}

/// A directory that holds a package's built files, not its name.
fn is_build_dir(dir: &str) -> bool {
    [
        "dist", "build", "lib", "src", "bin", "out", "esm", "cjs", ".bin",
    ]
    .iter()
    .any(|build| dir.eq_ignore_ascii_case(build))
}

fn parts(name: &str) -> impl Iterator<Item = &str> {
    name.split(['-', '_', '.']).filter(|part| !part.is_empty())
}

/// Whether `entry`'s parts appear as consecutive whole parts of `name`.
fn names_entry(name: &str, entry: &str) -> bool {
    let entry: Vec<&str> = parts(entry).collect();
    if entry.is_empty() {
        return false;
    }
    let name: Vec<&str> = parts(name).collect();
    name.windows(entry.len()).any(|window| {
        window
            .iter()
            .zip(&entry)
            .all(|(part, wanted)| part.eq_ignore_ascii_case(wanted))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::HibernateConfig;

    fn helper(command: &str) -> bool {
        ProcessIdentity::of(command).is_helper(&HibernateConfig::default().helper_commands, false)
    }

    #[test]
    fn helpers_are_named_by_what_runs_not_by_its_arguments() {
        for command in [
            "node /opt/servers/mcp-server-git/index.js",
            "node /home/u/.npm/_npx/1/node_modules/github-mcp-server/dist/index.js --stdio",
            "npx -y @modelcontextprotocol/server-filesystem /home/u",
            "uvx mcp-server-fetch",
            "uv run --with mcp mcp-server-sqlite --db x.db",
            "/usr/local/bin/mcp-server-time",
            "python3 -m mcp_server_git --repository .",
            "rust-analyzer",
            "/home/u/go/bin/gopls serve",
            "typescript-language-server --stdio",
            "node /usr/lib/node_modules/typescript-language-server/lib/cli.mjs --stdio",
            "/usr/bin/python3 -m ipykernel_launcher -f /tmp/kernel.json",
            "/usr/bin/python3 /home/u/.local/bin/jupyter-lab --no-browser",
            "/home/u/.omp/bin/omp-python-runner --kernel",
            "/usr/bin/python3 -u /tmp/omp-python-runner/runner-1x2y3z.py",
            "C:\\Tools\\gopls.exe serve",
            "docker run -i --rm -e GITHUB_PERSONAL_ACCESS_TOKEN ghcr.io/github/github-mcp-server",
            "docker run -i --rm --env=TOKEN=x -v /home/u:/data --name gh mcp/github",
            "/usr/bin/podman run -i --rm --network host docker.io/mcp/fetch:latest",
            "docker --context remote container run -i --rm mcp/time@sha256:abc",
        ] {
            assert!(helper(command), "{command} is a helper");
        }
        for command in [
            "pytest tests/test_mcp.py",
            "python -m pytest tests/test_mcp.py -k mcp",
            "node /home/u/src/mcp-tools/build.js",
            "uv run pytest tests/test_mcp.py",
            "cargo test --package mcp",
            "grep -r mcp src",
            "cat /tmp/omp-python-runner/runner-1x2y3z.py",
            "npx vitest run mcp",
            "bash -c 'jupyter nbconvert'",
            "omp __omp_worker_js_eval_process",
            "docker run --rm -v /src/mcp:/src node:20 npm test",
            "docker run --rm -e MCP=1 postgres",
            "docker build -t mcp-server .",
            "podman exec mcp-server cargo test",
        ] {
            assert!(!helper(command), "{command} is work");
        }
    }

    #[test]
    fn an_agent_fork_is_named_by_its_role() {
        let helpers = HibernateConfig::default().helper_commands;
        for command in [
            "/usr/local/bin/omp __omp_worker_js_eval_process",
            "bun src/cli.ts __omp_worker_js_eval_process",
        ] {
            let identity = ProcessIdentity::of(command);
            assert!(identity.is_helper(&helpers, true), "{command}");
            assert!(!identity.is_helper(&helpers, false), "{command}");
        }
        assert!(!ProcessIdentity::of("omp --resume=sess-1").is_helper(&helpers, true));
    }
}
