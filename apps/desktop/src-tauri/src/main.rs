#![forbid(unsafe_code)]

use anyhow::{Context, Result};
use recon_server::{LiveEvent, RecentWorkspace, ServerOptions, ServerState};
use std::fs::OpenOptions;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use tauri::menu::{Menu, MenuBuilder, MenuItem, SubmenuBuilder};
use tauri::webview::NewWindowResponse;
use tauri::{AppHandle, Manager, WebviewUrl, WebviewWindowBuilder, Wry};

const DEFAULT_WORKSPACE_DIR: &str = "default-workspace";

fn is_writable_dir(dir: &Path) -> bool {
    if !dir.is_dir() || dir == Path::new("/") {
        return false;
    }
    if std::fs::metadata(dir)
        .map(|m| m.permissions().readonly())
        .unwrap_or(true)
    {
        return false;
    }
    let recon_dir = dir.join(".recon");
    let probe_parent = if recon_dir.is_dir() {
        recon_dir.as_path()
    } else {
        dir
    };
    let probe = probe_parent.join(format!(".recon_write_probe_{}", std::process::id()));
    match OpenOptions::new().write(true).create_new(true).open(&probe) {
        Ok(file) => {
            drop(file);
            let _ = std::fs::remove_file(probe);
            true
        }
        Err(_) => false,
    }
}

fn ensure_default_workspace(config_dir: &Path) -> Result<PathBuf> {
    let default_ws = config_dir.join(DEFAULT_WORKSPACE_DIR);
    std::fs::create_dir_all(&default_ws).with_context(|| {
        format!(
            "failed creating default desktop workspace `{}`",
            default_ws.display()
        )
    })?;
    Ok(default_ws)
}

fn resolve_desktop_workspace(
    arg_dir: Option<PathBuf>,
    cwd: Option<PathBuf>,
    config_dir: &Path,
) -> Result<PathBuf> {
    if let Some(arg) = arg_dir
        && arg.is_dir()
    {
        return Ok(arg);
    }

    if let Some(dir) = cwd
        && dir != Path::new("/")
        && dir.join(".recon.toml").is_file()
        && is_writable_dir(&dir)
    {
        return Ok(dir);
    }

    for entry in recon_server::workspaces::load_recent_workspaces(config_dir) {
        let candidate = PathBuf::from(&entry.path);
        if is_writable_dir(&candidate) {
            return Ok(candidate);
        }
    }

    ensure_default_workspace(config_dir)
}

fn parse_cli_workspace_arg() -> Option<PathBuf> {
    let raw = std::env::args_os().nth(1)?;
    let s = raw.to_string_lossy();
    // Ignore macOS LaunchServices process serial number flags like `-psn_0_12345`.
    if s.starts_with("-psn_") {
        return None;
    }
    Some(PathBuf::from(raw))
}

fn open_external_url(url: &str) {
    #[cfg(target_os = "macos")]
    let cmd = "open";
    #[cfg(not(target_os = "macos"))]
    let cmd = "xdg-open";

    let _ = std::process::Command::new(cmd).arg(url).spawn();
}

fn should_allow_in_webview(url: &url::Url, local_port: u16) -> bool {
    if matches!(url.scheme(), "blob" | "data" | "about" | "tauri") {
        return true;
    }
    matches!(url.scheme(), "http" | "https")
        && url.host_str() == Some("127.0.0.1")
        && url.port() == Some(local_port)
}

fn build_desktop_menu(handle: &AppHandle, recent: &[RecentWorkspace]) -> tauri::Result<Menu<Wry>> {
    let open_item = MenuItem::with_id(
        handle,
        "open_workspace",
        "Open Workspace Folder…",
        true,
        Some("CmdOrCtrl+O"),
    )?;

    let mut recent_builder = SubmenuBuilder::new(handle, "Recent Workspaces");
    if recent.is_empty() {
        let empty_item = MenuItem::with_id(
            handle,
            "recent_empty",
            "(No recent workspaces)",
            false,
            None::<&str>,
        )?;
        recent_builder = recent_builder.item(&empty_item);
    } else {
        for entry in recent {
            let id = format!("recent::{}", entry.path);
            let label = format!("{} — {}", entry.name, entry.path);
            let item = MenuItem::with_id(handle, id, label, true, None::<&str>)?;
            recent_builder = recent_builder.item(&item);
        }
    }
    let recent_submenu = recent_builder.build()?;

    let edit_submenu = SubmenuBuilder::new(handle, "Edit")
        .undo()
        .redo()
        .separator()
        .cut()
        .copy()
        .paste()
        .select_all()
        .build()?;

    #[cfg(target_os = "macos")]
    {
        let app_submenu = SubmenuBuilder::new(handle, "Recon")
            .about(None)
            .separator()
            .hide()
            .hide_others()
            .show_all()
            .separator()
            .quit()
            .build()?;

        let file_submenu = SubmenuBuilder::new(handle, "File")
            .item(&open_item)
            .item(&recent_submenu)
            .separator()
            .close_window()
            .build()?;

        let window_submenu = SubmenuBuilder::new(handle, "Window")
            .minimize()
            .separator()
            .close_window()
            .build()?;

        MenuBuilder::new(handle)
            .item(&app_submenu)
            .item(&file_submenu)
            .item(&edit_submenu)
            .item(&window_submenu)
            .build()
    }

    #[cfg(not(target_os = "macos"))]
    {
        let file_submenu = SubmenuBuilder::new(handle, "File")
            .item(&open_item)
            .item(&recent_submenu)
            .separator()
            .quit()
            .build()?;

        let window_submenu = SubmenuBuilder::new(handle, "Window").minimize().build()?;

        MenuBuilder::new(handle)
            .item(&file_submenu)
            .item(&edit_submenu)
            .item(&window_submenu)
            .build()
    }
}

fn spawn_workspace_sync_listener(
    rt_handle: &tokio::runtime::Handle,
    app_handle: AppHandle,
    state: ServerState,
) {
    let mut rx = state.events_tx.subscribe();
    rt_handle.spawn(async move {
        loop {
            match rx.recv().await {
                Ok(LiveEvent::WorkspaceSwitched { name, .. }) => {
                    let app_clone = app_handle.clone();
                    let recent = state.recent_workspaces();
                    let _ = app_handle.run_on_main_thread(move || {
                        if let Some(win) = app_clone.get_webview_window("main") {
                            let _ = win.set_title(&format!("Recon — {name}"));
                        }
                        if let Ok(menu) = build_desktop_menu(&app_clone, &recent) {
                            let _ = app_clone.set_menu(menu);
                        }
                    });
                }
                Ok(_) => {}
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    });
}

fn start_embedded_server(
    rt: &tokio::runtime::Runtime,
    explicit_arg: Option<PathBuf>,
    config_dir: &Path,
    salt: &str,
) -> Result<recon_server::RunningServer> {
    let cwd = std::env::current_dir().ok();
    let workspace_root = resolve_desktop_workspace(explicit_arg.clone(), cwd, config_dir)?;

    let make_options = || ServerOptions {
        folder_picker: Some(std::sync::Arc::new(|| {
            rfd::FileDialog::new()
                .set_title("Open Recon Workspace")
                .pick_folder()
        })),
        config_dir: Some(config_dir.to_path_buf()),
    };

    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    match rt.block_on(recon_server::start_server_with_options(
        loopback,
        workspace_root.clone(),
        salt,
        make_options(),
    )) {
        Ok(running) => Ok(running),
        Err(first_err) if explicit_arg.is_none() => {
            let fallback_ws = ensure_default_workspace(config_dir)?;
            if fallback_ws == workspace_root {
                return Err(first_err).context("failed starting embedded Recon server");
            }
            rt.block_on(recon_server::start_server_with_options(
                loopback,
                fallback_ws,
                salt,
                make_options(),
            ))
            .context("failed starting embedded Recon server (including default workspace fallback)")
        }
        Err(err) => Err(err).context("failed starting embedded Recon server"),
    }
}

fn run() -> Result<()> {
    let explicit_arg = parse_cli_workspace_arg();
    let config_dir = recon_server::workspaces::resolve_config_dir(None);
    let salt = std::env::var("MASKKEEL_SALT").unwrap_or_else(|_| "recon-dev-salt".to_string());

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed building Tokio runtime for Recon Desktop")?;

    let running = start_embedded_server(&rt, explicit_arg, &config_dir, &salt)?;
    let server_state = running.state.clone();
    let local_port = running.addr.port();

    let target_url: url::Url = format!("http://{}", running.addr)
        .parse()
        .context("invalid loopback server URL")?;

    let rt_handle = rt.handle().clone();
    let setup_state = server_state.clone();
    let menu_state = server_state.clone();

    tauri::Builder::default()
        .setup(move |app| {
            let handle = app.handle();
            let recent = setup_state.recent_workspaces();
            let menu = build_desktop_menu(handle, &recent)?;
            app.set_menu(menu)?;

            let title = format!("Recon — {}", setup_state.workspace_name());
            let _win =
                WebviewWindowBuilder::new(app, "main", WebviewUrl::External(target_url.clone()))
                    .title(title)
                    .inner_size(1340.0, 860.0)
                    .min_inner_size(960.0, 620.0)
                    .on_navigation(move |nav_url| {
                        if should_allow_in_webview(nav_url, local_port) {
                            true
                        } else {
                            open_external_url(nav_url.as_str());
                            false
                        }
                    })
                    .on_new_window(move |new_url, _features| {
                        if should_allow_in_webview(&new_url, local_port) {
                            NewWindowResponse::Allow
                        } else {
                            open_external_url(new_url.as_str());
                            NewWindowResponse::Deny
                        }
                    })
                    .build()?;

            spawn_workspace_sync_listener(&rt_handle, handle.clone(), setup_state.clone());
            Ok(())
        })
        .on_menu_event(move |app_handle, event| {
            let id_str = event.id().as_ref().to_string();
            if id_str == "open_workspace" {
                let state = menu_state.clone();
                let app = app_handle.clone();
                std::thread::spawn(move || {
                    if let Some(dir) = state.pick_workspace_folder() {
                        match state.switch_workspace(dir) {
                            Ok(ws) => {
                                if let Some(win) = app.get_webview_window("main") {
                                    let _ = win.set_title(&format!("Recon — {}", ws.config.name));
                                }
                            }
                            Err(err) => {
                                rfd::MessageDialog::new()
                                    .set_level(rfd::MessageLevel::Error)
                                    .set_title("Failed to Open Workspace")
                                    .set_description(err.to_string())
                                    .show();
                            }
                        }
                    }
                });
            } else if let Some(path_str) = id_str.strip_prefix("recent::") {
                let state = menu_state.clone();
                let app = app_handle.clone();
                let target = PathBuf::from(path_str);
                std::thread::spawn(move || {
                    if let Ok(ws) = state.switch_workspace(target)
                        && let Some(win) = app.get_webview_window("main")
                    {
                        let _ = win.set_title(&format!("Recon — {}", ws.config.name));
                    }
                });
            }
        })
        .run(tauri::generate_context!())
        .context("error while running Recon Tauri application")?;

    running.task.abort();
    Ok(())
}

fn main() {
    if let Err(err) = run() {
        let msg = format!("{err:#}");
        eprintln!("Recon Desktop startup error: {msg}");
        rfd::MessageDialog::new()
            .set_level(rfd::MessageLevel::Error)
            .set_title("Recon Failed to Start")
            .set_description(&msg)
            .show();
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(prefix: &str) -> PathBuf {
        let idx = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "recon-desktop-test-{prefix}-{}-{idx}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create test temp dir");
        dir
    }

    #[test]
    fn resolve_workspace_prefers_explicit_arg_over_cwd_and_recent() {
        let root = temp_dir("arg-wins");
        let cfg = root.join("config");
        let arg_ws = root.join("arg-ws");
        let cwd_ws = root.join("cwd-ws");
        let recent_ws = root.join("recent-ws");
        std::fs::create_dir_all(&cfg).expect("mkdir cfg");
        std::fs::create_dir_all(&arg_ws).expect("mkdir arg");
        std::fs::create_dir_all(&cwd_ws).expect("mkdir cwd");
        std::fs::create_dir_all(&recent_ws).expect("mkdir recent");
        std::fs::write(cwd_ws.join(".recon.toml"), "name = \"CWD\"\n").expect("write toml");
        recon_server::workspaces::record_recent_workspace(&cfg, &recent_ws, "Recent")
            .expect("record recent");

        let resolved = resolve_desktop_workspace(Some(arg_ws.clone()), Some(cwd_ws), &cfg)
            .expect("resolve arg");
        assert_eq!(resolved, arg_ws);

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn resolve_workspace_uses_cwd_only_when_recon_toml_exists() {
        let root = temp_dir("cwd-toml");
        let cfg = root.join("config");
        let cwd_with_toml = root.join("project-a");
        let recent_ws = root.join("recent-b");
        std::fs::create_dir_all(&cfg).expect("mkdir cfg");
        std::fs::create_dir_all(&cwd_with_toml).expect("mkdir cwd");
        std::fs::create_dir_all(&recent_ws).expect("mkdir recent");
        std::fs::write(cwd_with_toml.join(".recon.toml"), "name = \"A\"\n").expect("write toml");
        recon_server::workspaces::record_recent_workspace(&cfg, &recent_ws, "Recent B")
            .expect("record recent");

        let resolved = resolve_desktop_workspace(None, Some(cwd_with_toml.clone()), &cfg)
            .expect("resolve cwd");
        assert_eq!(resolved, cwd_with_toml);

        // When cwd lacks `.recon.toml` (like `/` on Finder launch), fall back to most recent workspace.
        let plain_cwd = root.join("random-dir");
        std::fs::create_dir_all(&plain_cwd).expect("mkdir plain");
        let resolved_recent =
            resolve_desktop_workspace(None, Some(plain_cwd), &cfg).expect("resolve recent");
        let canon_recent = std::fs::canonicalize(&recent_ws).expect("canon recent");
        assert_eq!(resolved_recent, canon_recent);

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn resolve_workspace_falls_back_to_default_workspace_under_config_dir() {
        let root = temp_dir("default-fallback");
        let cfg = root.join("config");
        let deleted_recent = root.join("gone-ws");
        std::fs::create_dir_all(&cfg).expect("mkdir cfg");
        recon_server::workspaces::record_recent_workspace(&cfg, &deleted_recent, "Deleted")
            .expect("record missing recent");

        let resolved = resolve_desktop_workspace(None, Some(PathBuf::from("/")), &cfg)
            .expect("resolve fallback");
        assert_eq!(resolved, cfg.join(DEFAULT_WORKSPACE_DIR));
        assert!(resolved.is_dir());

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn external_navigation_guard_keeps_loopback_and_blocks_external_links() {
        let local_root = url::Url::parse("http://127.0.0.1:43120/").expect("url");
        let local_blob = url::Url::parse("blob:http://127.0.0.1:43120/abc").expect("url");
        let ext_https = url::Url::parse("https://github.com/robertguss/recon").expect("url");
        let editor_uri = url::Url::parse("vscode://file/tmp/app.rs:10").expect("url");

        assert!(should_allow_in_webview(&local_root, 43120));
        assert!(should_allow_in_webview(&local_blob, 43120));
        assert!(!should_allow_in_webview(&ext_https, 43120));
        assert!(!should_allow_in_webview(&editor_uri, 43120));
    }
}
