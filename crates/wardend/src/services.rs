//! Per-sandbox listeners: proxy and gateway on an ACL'd named pipe (the
//! AppContainer's only way out) plus loopback TCP ports (usable by third-party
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
