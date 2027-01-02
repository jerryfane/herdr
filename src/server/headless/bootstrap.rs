use super::*;

/// Run the headless server. This is the entry point called from main.rs.
pub fn run_server() -> io::Result<()> {
    // Before any thread starts or child spawns: only this process may notify systemd.
    #[cfg(unix)]
    crate::server::supervision::take_systemd_environment();
    let launcher_warning = crate::platform::leave_launcher_job();
    crate::platform::ignore_server_hangup();
    let args: Vec<String> = std::env::args().collect();
    let handoff_import = args.get(2).map(String::as_str) == Some("--handoff-import");
    let process_context = crate::platform::prepare_server_process(handoff_import);
    init_logging();
    if let Some(warning) = launcher_warning {
        warn!("{warning}");
    }
    match process_context {
        Ok(true) => info!("server using persistent user service context"),
        Ok(false) => {}
        Err(err) => {
            warn!(%err, "could not select persistent user service context; retaining inherited context")
        }
    }
    crate::platform::raise_server_nofile_limit();

    if handoff_import {
        let socket_path = args
            .get(3)
            .map(PathBuf::from)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing handoff socket"))?;
        let token = args
            .get(4)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing handoff token"))?;
        return run_handoff_import_server(&socket_path, token);
    }

    let loaded_config = config::Config::load();
    crate::platform::lock_server_memory(loaded_config.config.server.lock_memory);
    crate::platform::raise_server_priority(loaded_config.config.server.raise_priority);
    #[cfg(windows)]
    if loaded_config.config.server.allow_unelevated_clients {
        crate::platform::allow_unelevated_clients();
    }
    let (api_tx, api_rx) = tokio::sync::mpsc::unbounded_channel();
    let event_hub = api::EventHub::default();
    let server_stop = crate::server::shutdown::ServerStop::default();
    let federation_store = Arc::new(std::sync::Mutex::new(
        crate::api::federation_store::FederationStore::default(),
    ));

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .on_thread_start(crate::platform::prepare_server_thread)
        .build()
        .map_err(io::Error::other)?;
    // Handle stop signals before the API socket makes the server reachable, so
    // a SIGTERM during startup is logged and shuts down cleanly.
    let server_events = server_event_channel();
    {
        let _runtime = rt.enter();
        spawn_quit_signal_monitor(server_stop.clone(), server_events.0.clone());
    }

    // Start the JSON API socket server.
    let _api_server = match api::start_server_with_stop_control(
        api_tx.clone(),
        event_hub.clone(),
        server_stop.clone(),
        &loaded_config.config,
        federation_store.clone(),
    ) {
        Ok(server) => server,
        Err(err) if err.kind() == io::ErrorKind::AddrInUse => {
            eprintln!("error: herdrup server is already running");
            eprintln!("api socket: {}", api::socket_path().display());
            std::process::exit(1);
        }
        Err(err) => return Err(err),
    };

    let result = rt.block_on(async {
        // Create the App (with AppState, event channels, etc.).
        let mut app = app::App::try_new(
            &loaded_config.config,
            app::AppPolicy::PRODUCTION,
            config::config_diagnostic_summary(&loaded_config.diagnostics),
            api_rx,
            event_hub,
        )?;
        app.set_federation_store(federation_store);
        app.set_federation_manager(_api_server.federation_manager());
        app.set_api_server_channels(
            api_tx.clone(),
            Some(_api_server.federation_manager()),
            _api_server.running(),
            server_stop.flag().clone(),
        );
        app.set_direct_input_registry(_api_server.direct_input_registry());
        seed_startup_workspace_if_empty(&mut app);

        // Create the headless server.
        let server = match HeadlessServer::new(
            app,
            &loaded_config.diagnostics,
            Some(api_tx.clone()),
            Some(_api_server),
            server_stop,
            server_events,
        ) {
            Ok(server) => server,
            Err(err) if err.kind() == io::ErrorKind::AddrInUse => {
                eprintln!("error: herdrup server is already running");
                eprintln!("client socket: {}", client_socket_path().display());
                std::process::exit(1);
            }
            Err(err) => return Err(err),
        };

        // Both sockets are bound: this build now serves, so a `restart_later`
        // update for it has finished. Settling any earlier would record
        // success for a start that then fails (or loses to a running server).
        #[cfg(unix)]
        crate::update::state::settle_restart_later_on_start();
        reconcile_stale_gram_notifications_on_startup(None);

        info!(
            api_socket = %api::socket_path().display(),
            client_socket = %client_socket_path().display(),
            "herdr server started"
        );
        print_ready_message(&api::socket_path(), &client_socket_path());
        // A `Type=notify` unit counts as started only now, with both sockets bound.
        #[cfg(unix)]
        crate::server::supervision::notify_ready();
        #[cfg(unix)]
        let server = {
            let mut server = server;
            server.start_guest_link();
            server
        };

        finish_server_startup(server).await
    });

    rt.shutdown_timeout(Duration::from_millis(100));
    crate::logging::shutdown("server");
    result
}

fn seed_startup_workspace_if_empty(app: &mut app::App) {
    let Some(cwd) = take_startup_cwd() else {
        return;
    };

    if !app.state.workspaces.is_empty() {
        info!(
            cwd = %cwd.display(),
            "restored session already has workspaces; ignoring startup cwd"
        );
        return;
    }

    match app.create_workspace_with_options(cwd.clone(), true) {
        Ok(_) => {
            info!(cwd = %cwd.display(), "created startup workspace");
        }
        Err(err) => {
            warn!(cwd = %cwd.display(), err = %err, "failed to create startup workspace");
            app.state.mode = app::Mode::Navigate;
        }
    }
}

fn take_startup_cwd() -> Option<PathBuf> {
    let cwd = std::env::var_os(crate::server::autodetect::STARTUP_CWD_ENV_VAR)?;
    std::env::remove_var(crate::server::autodetect::STARTUP_CWD_ENV_VAR);
    (!cwd.is_empty()).then(|| PathBuf::from(cwd))
}

#[cfg(unix)]
fn run_handoff_import_server(socket_path: &Path, token: &str) -> io::Result<()> {
    let loaded_config = config::Config::load();
    crate::platform::lock_server_memory(loaded_config.config.server.lock_memory);
    crate::platform::raise_server_priority(loaded_config.config.server.raise_priority);
    let mut stream = crate::server::handoff::connect(socket_path)?;
    // The server that handed off, should this process have to give the unit's main
    // pid back to it.
    let predecessor = crate::platform::unix_stream_peer_pid(&stream);
    let commit_lost = std::cell::Cell::new(false);

    let (api_tx, api_rx) = tokio::sync::mpsc::unbounded_channel();
    let event_hub = api::EventHub::default();
    let server_stop = crate::server::shutdown::ServerStop::default();

    let (rt, mut app, manifest) = receive_and_restore(
        &mut stream,
        token,
        &loaded_config.config,
        config::config_diagnostic_summary(&loaded_config.diagnostics),
        api_rx,
        event_hub.clone(),
    )
    .inspect_err(|err| crate::server::handoff::reject(&mut stream, err))?;

    let federation_store = Arc::new(std::sync::Mutex::new(
        crate::api::federation_store::FederationStore::default(),
    ));
    let result = rt.block_on(async {
        crate::server::handoff::report_restored(&mut stream)?;
        if std::env::var("HERDR_TEST_HANDOFF_IMPORT_FAIL").as_deref() == Ok("after_restored") {
            return Err(io::Error::other(
                "test handoff import failure after restored",
            ));
        }
        wait_for_old_public_sockets_to_close(Duration::from_secs(5))?;

        let api_server = api::start_server_with_stop_control(
            api_tx.clone(),
            event_hub.clone(),
            server_stop.clone(),
            &loaded_config.config,
            federation_store.clone(),
        )?;
        app.set_federation_store(federation_store);
        app.set_federation_manager(api_server.federation_manager());
        app.set_api_server_channels(
            api_tx.clone(),
            Some(api_server.federation_manager()),
            api_server.running(),
            server_stop.flag().clone(),
        );
        app.set_direct_input_registry(api_server.direct_input_registry());
        let mut server = HeadlessServer::new(
            app,
            &loaded_config.diagnostics,
            Some(api_tx.clone()),
            Some(api_server),
            server_stop,
            server_event_channel(),
        )?;
        // Carried across before any client attaches, so the first title sent is
        // the override rather than the configured one it replaced.
        server.api_window_title = manifest.api_window_title;
        // A restart announced before the handoff still commits after it.
        server
            .host_shutdown_intent
            .set(manifest.host_shutdown_intent);
        // Test fault: answer like a build without lost-commit recovery.
        let main_pid_recovery = crate::server::supervision::is_main_pid_successor()
            && std::env::var_os("HERDR_TEST_HANDOFF_NO_MAIN_PID_RECOVERY").is_none();
        crate::server::handoff::report_ready(&mut stream, main_pid_recovery)?;
        let committed =
            if std::env::var("HERDR_TEST_HANDOFF_IMPORT_FAIL").as_deref() == Ok("commit_unread") {
                // Test fault: block until `committed` is queued, then give up without
                // reading it, as import servers did when a signal cut this wait short.
                use std::os::fd::AsRawFd as _;
                let mut byte = 0u8;
                // SAFETY: a valid socket fd and a one-byte buffer this frame owns;
                // MSG_PEEK leaves the byte queued.
                unsafe {
                    libc::recv(
                        stream.as_raw_fd(),
                        (&raw mut byte).cast(),
                        1,
                        libc::MSG_PEEK,
                    )
                };
                Err(io::Error::other(
                    "test: the handoff commit was dropped unread",
                ))
            } else {
                crate::server::handoff::wait_committed(
                    &mut stream,
                    crate::server::handoff::COMMIT_TIMEOUT,
                )
            };
        if let Err(err) = committed {
            warn!(err = %err, "the handoff did not commit; giving the panes up");
            commit_lost.set(true);
            return Err(err);
        }
        server.app.assume_handoff_ownership();
        reconcile_stale_gram_notifications_on_startup(predecessor);
        // Before commit a stop signal still kills this importer so the old
        // server rolls back; once it owns the panes, stop cleanly instead.
        spawn_quit_signal_monitor(server.server_stop.clone(), server.server_event_tx.clone());
        // Only now: the old server stopped its link before handing off.
        server.start_guest_link();
        server.app.unpause_handoff_readers();
        server
            .app
            .terminal_runtimes
            .nudge_child_redraw_after_handoff();
        if let Err(err) = crate::server::handoff::report_owned(&mut stream) {
            warn!(err = %err, "failed to report handoff ownership; continuing as owner");
        }
        info!("handoff import server started");
        print_ready_message(&api::socket_path(), &client_socket_path());
        finish_server_startup(server).await
    });

    rt.shutdown_timeout(Duration::from_millis(100));
    if commit_lost.get() {
        // Serving nothing by now: the server and every runtime were dropped above.
        drop(stream);
        crate::server::supervision::release_main_pid_before_exit_after_lost_commit(predecessor);
    }
    if let Err(err) = &result {
        warn!(err = %err, "handoff import server failed");
    }
    crate::logging::shutdown("server");
    result
}

/// The import server's work before `restored`. Sends the token first, so the old server
/// reads any failure here as a rejection. Returns the async runtime with the app, whose
/// restored panes started their tasks on it.
#[cfg(unix)]
fn receive_and_restore(
    stream: &mut std::os::unix::net::UnixStream,
    token: &str,
    config: &config::Config,
    config_diagnostic: Option<String>,
    api_rx: tokio::sync::mpsc::UnboundedReceiver<api::ApiRequestMessage>,
    event_hub: api::EventHub,
) -> io::Result<(
    tokio::runtime::Runtime,
    app::App,
    crate::server::handoff::HandoffManifest,
)> {
    let (mut manifest, fds) = crate::server::handoff::receive(stream, token)?;
    crate::server::handoff::log_import_result(manifest.panes.len());
    let mut imports = HashMap::new();
    for (pane, fd) in manifest.panes.drain(..).zip(fds) {
        let pane_id = pane.pane_id;
        imports.insert(
            pane_id,
            crate::handoff_runtime::ImportedHandoffRuntime {
                master_fd: fd,
                state: pane,
            },
        );
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .on_thread_start(crate::platform::prepare_server_thread)
        .build()
        .map_err(io::Error::other)?;
    let restored = rt.block_on(async {
        app::App::new_from_handoff(
            config,
            config_diagnostic,
            api_rx,
            event_hub,
            &manifest.snapshot,
            &mut imports,
        )
    });
    match restored {
        Ok(app) => Ok((rt, app, manifest)),
        Err(err) => {
            // A plain drop waits for blocking tasks, which would hold back the reason.
            rt.shutdown_background();
            Err(err)
        }
    }
}

#[cfg(not(unix))]
fn run_handoff_import_server(_socket_path: &Path, _token: &str) -> io::Result<()> {
    Err(io::Error::other("live handoff is only supported on Unix"))
}

async fn finish_server_startup(mut server: HeadlessServer) -> io::Result<()> {
    crate::agent_transcript::topics::restore_scans();
    server.app.run_plugin_startup_hooks();
    server.run().await
}

fn print_ready_message(api_socket: &Path, client_socket: &Path) {
    let message = format!(
        "herdrup server running; you can use any herdr CLI command in another terminal.\n\
         api socket: {}\n\
         client socket: {}\n\
         logs: {}\n\
         did you mean to open the herdrup TUI? run `herdr`; you do not need `herdr server`.\n",
        api_socket.display(),
        client_socket.display(),
        crate::session::data_dir()
            .join("herdr-server.log")
            .display()
    );
    // The launching terminal may already be gone; the server keeps running.
    let _ = io::Write::write_all(&mut io::stderr(), message.as_bytes());
}

/// Initialize logging for the server process.
fn init_logging() {
    crate::logging::init_file_logging("herdr-server.log");
}

fn reconcile_stale_gram_notifications_on_startup(predecessor_pid: Option<u32>) {
    match crate::persist::gram::reconcile_stale_pending_notifications(predecessor_pid) {
        Ok(0) => {}
        Ok(count) => info!(
            count,
            "marked stale pending gram notifications as failed after server restart"
        ),
        Err(err) => warn!(
            err = %err,
            "failed to reconcile stale pending gram notifications on startup"
        ),
    }
}
