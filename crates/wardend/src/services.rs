//! Per-sandbox listeners: proxy and gateway on an ACL'd named pipe (the
//! AppContainer's only way out; on Linux a Unix socket the sandbox's init forwards
//! its loopback ports to) plus loopback TCP ports (usable by third-party
//! agents once the sandbox has a loopback exemption). A loopback exemption
//! opens every 127.0.0.1 port, so the TCP proxy requires the sandbox's own
//! credential (Proxy-Authorization) and the gateway its own gateway token.
use std::sync::atomic::Ordering;
use std::sync::Arc;

use anyhow::Result;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::json;
use warden_core::event::{Draft, Severity};

use crate::state::{AppRef, Sandbox};

pub fn start(app: &AppRef, sb: &Arc<Sandbox>) -> Result<()> {
    let mut tasks = vec![];
    let std_proxy = std::net::TcpListener::bind("127.0.0.1:0")?;
    let std_gw = std::net::TcpListener::bind("127.0.0.1:0")?;
    std_proxy.set_nonblocking(true)?;
    std_gw.set_nonblocking(true)?;
    sb.proxy_port.store(std_proxy.local_addr()?.port(), Ordering::Relaxed);
    sb.gateway_port.store(std_gw.local_addr()?.port(), Ordering::Relaxed);
    let proxy_l = tokio::net::TcpListener::from_std(std_proxy)?;
    let gw_l = tokio::net::TcpListener::from_std(std_gw)?;

    {
        let (app, sb) = (app.clone(), sb.clone());
        tasks.push(tokio::spawn(async move {
            while let Ok((s, _)) = proxy_l.accept().await {
                let (app, sb) = (app.clone(), sb.clone());
                // C2: the loopback port is reachable by any loopback-exempt
                // sandbox, so it requires this sandbox's proxy credential.
                tokio::spawn(crate::proxy::handle(app, sb, s, "tcp", true));
            }
        }));
    }
    {
        let (app, sb) = (app.clone(), sb.clone());
        tasks.push(tokio::spawn(async move {
            while let Ok((s, _)) = gw_l.accept().await {
                serve_gateway(app.clone(), sb.clone(), s);
            }
        }));
    }
    #[cfg(windows)]
    {
        let sid = sb.meta.read().unwrap().identity.sid.clone();
        let sec = Arc::new(warden_platform::windows::PipeSecurity::for_appcontainer(&sid)?);
        tasks.push(pipe_loop(app.clone(), sb.clone(), sb.proxy_pipe(), sec.clone(), true)?);
        tasks.push(pipe_loop(app.clone(), sb.clone(), sb.gateway_pipe(), sec, false)?);
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        tasks.push(unix_loop(app.clone(), sb.clone(), sb.proxy_pipe(), true)?);
        tasks.push(unix_loop(app.clone(), sb.clone(), sb.gateway_pipe(), false)?);
    }
    sb.tasks.lock().unwrap().extend(tasks);
    Ok(())
}

fn serve_gateway<S>(app: AppRef, sb: Arc<Sandbox>, s: S)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let svc = service_fn(move |req| crate::gateway::handle(app.clone(), sb.clone(), req));
        let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(s), svc).await;
    });
}

/// Linux and macOS: the counterpart of the named pipes. On Linux the sandbox has a network
/// namespace of its own and its init passes connections to 127.0.0.1:<proxy port> and
/// :<gateway port> on to these sockets; on macOS the Seatbelt profile lets the sandbox
/// connect to exactly these two paths, and warden-bridge forwards its ports to them. They
/// sit in a folder only this user can open (0700). Unlike a pipe with an AppContainer ACL,
/// any program of this user could connect too, so the proxy socket asks for the sandbox's
/// own credential just like the TCP port (HTTP_PROXY carries it) and the gateway checks its
/// token as always.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn unix_loop(app: AppRef, sb: Arc<Sandbox>, path: String, is_proxy: bool) -> Result<tokio::task::JoinHandle<()>> {
    use std::os::unix::fs::PermissionsExt;
    let path = std::path::PathBuf::from(path);
    let dir = path.parent().ok_or_else(|| anyhow::anyhow!("bad socket path"))?;
    // macOS: socket_dir checks every folder on the way (plain, this user's, 0700) through a
    // handle that never follows a link, right before the bind; nothing here follows one after.
    #[cfg(target_os = "macos")]
    {
        let checked = warden_platform::macos::socket_dir(&sb.id)?;
        anyhow::ensure!(checked == dir, "socket folder changed: {} is not {}", dir.display(), checked.display());
    }
    #[cfg(target_os = "linux")]
    {
        std::fs::create_dir_all(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    if std::fs::symlink_metadata(&path).is_ok() {
        std::fs::remove_file(&path)?; // a socket left behind by an earlier run
    }
    let l = tokio::net::UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    let shown = path.display().to_string();
    Ok(tokio::spawn(async move {
        loop {
            match l.accept().await {
                Ok((conn, _)) => {
                    if is_proxy {
                        tokio::spawn(crate::proxy::handle(app.clone(), sb.clone(), conn, "unix", true));
                    } else {
                        serve_gateway(app.clone(), sb.clone(), conn);
                    }
                }
                Err(e) => {
                    app.record(Draft::new("sandbox", "monitor.error", "daemon").sandbox(&sb.id).result("error").severity(Severity::High).details(json!({ "socket": shown, "error": e.to_string() })));
                    break;
                }
            }
        }
    }))
}

#[cfg(windows)]
fn pipe_loop(app: AppRef, sb: Arc<Sandbox>, name: String, sec: Arc<warden_platform::windows::PipeSecurity>, is_proxy: bool) -> Result<tokio::task::JoinHandle<()>> {
    use tokio::net::windows::named_pipe::ServerOptions;
    let create = |first: bool| unsafe { ServerOptions::new().first_pipe_instance(first).reject_remote_clients(true).create_with_security_attributes_raw(&name, sec.as_ptr()) };
    let mut server = create(true)?;
    let name2 = name.clone();
    Ok(tokio::spawn(async move {
        loop {
            if server.connect().await.is_err() {
                break;
            }
            let conn = server;
            server = match unsafe { ServerOptions::new().reject_remote_clients(true).create_with_security_attributes_raw(&name2, sec.as_ptr()) } {
                Ok(s) => s,
                Err(e) => {
                    app.record(Draft::new("sandbox", "monitor.error", "daemon").sandbox(&sb.id).result("error").severity(Severity::High).details(json!({ "pipe": name2, "error": e.to_string() })));
                    break;
                }
            };
            if is_proxy {
                // The pipe's ACL admits only this sandbox's AppContainer.
                tokio::spawn(crate::proxy::handle(app.clone(), sb.clone(), conn, "pipe", false));
            } else {
                serve_gateway(app.clone(), sb.clone(), conn);
            }
        }
    }))
}
