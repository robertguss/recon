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
    let salt =
        std::env::var("MASKKEEL_SALT").unwrap_or_else(|_| "recon-dev-salt".to_string());

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed building Tokio runtime for Recon Desktop")?;

    let running = rt
        .block_on(recon_server::start_server(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            workspace_root,
            &salt,
        ))
        .context("failed starting embedded Recon server")?;

    let target_url: url::Url = format!("http://{}", running.addr)
        .parse()
        .context("invalid loopback server URL")?;

    tauri::Builder::default()
        .setup(move |app| {
            let _win = WebviewWindowBuilder::new(
                app,
                "main",
                WebviewUrl::External(target_url.clone()),
            )
            .title("Recon — Code & Agent API Console")
            .inner_size(1340.0, 860.0)
            .min_inner_size(960.0, 620.0)
            .build()?;
            Ok(())
        })
        .run(tauri::generate_context!())
        .context("error while running Recon Tauri application")?;

    running.task.abort();
    Ok(())
}
