#![forbid(unsafe_code)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use anyhow::{Context, Result};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use tauri::{WebviewUrl, WebviewWindowBuilder};

fn main() -> Result<()> {
    let workspace_root = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let salt = std::env::var("MASKKEEL_SALT").unwrap_or_else(|_| "recon-dev-salt".to_string());

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed building Tokio runtime for Recon Desktop")?;

    let running = rt
        .block_on(recon_server::start_server_with_options(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            workspace_root,
            &salt,
            recon_server::ServerOptions {
                folder_picker: Some(std::sync::Arc::new(|| {
                    rfd::FileDialog::new()
                        .set_title("Open Recon Workspace")
                        .pick_folder()
                })),
                config_dir: None,
            },
        ))
        .context("failed starting embedded Recon server")?;
    let server_state = running.state.clone();

    let target_url: url::Url = format!("http://{}", running.addr)
        .parse()
        .context("invalid loopback server URL")?;

    let menu_state = server_state.clone();
    tauri::Builder::default()
        .setup(move |app| {
            use tauri::menu::{MenuBuilder, MenuItem, SubmenuBuilder};

            let handle = app.handle();
            let open_item = MenuItem::with_id(
                handle,
                "open_workspace",
                "Open Workspace Folder…",
                true,
                Some("CmdOrCtrl+O"),
            )?;

            let mut recent_builder = SubmenuBuilder::new(handle, "Recent Workspaces");
            let recent = server_state.recent_workspaces();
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

            let file_submenu = SubmenuBuilder::new(handle, "File")
                .item(&open_item)
                .item(&recent_submenu)
                .separator()
                .quit()
                .build()?;

            let menu = MenuBuilder::new(handle).item(&file_submenu).build()?;
            app.set_menu(menu)?;

            let _win =
                WebviewWindowBuilder::new(app, "main", WebviewUrl::External(target_url.clone()))
                    .title("Recon — Code & Agent API Console")
                    .inner_size(1340.0, 860.0)
                    .min_inner_size(960.0, 620.0)
                    .build()?;
            Ok(())
        })
        .on_menu_event(move |app_handle, event| {
            use tauri::Manager as _;

            let id_str = event.id().as_ref().to_string();
            if id_str == "open_workspace" {
                let state = menu_state.clone();
                let app = app_handle.clone();
                std::thread::spawn(move || {
                    if let Some(dir) = state.pick_workspace_folder()
                        && let Ok(ws) = state.switch_workspace(dir)
                        && let Some(win) = app.get_webview_window("main")
                    {
                        let _ = win.set_title(&format!("Recon — {}", ws.config.name));
                    }
                });
            } else if let Some(path_str) = id_str.strip_prefix("recent::") {
                let state = menu_state.clone();
                let app = app_handle.clone();
                let target = std::path::PathBuf::from(path_str);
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
