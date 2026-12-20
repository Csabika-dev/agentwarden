//! warden-sandbox-init: the first process of every Linux sandbox. AgentWarden starts it;
//! it is not meant to be run by hand. It reads its settings on standard input, creates
//! the namespaces, becomes the sandbox's PID 1, builds the private file system, starts the
//! agent without capabilities under seccomp (and Landlock where the kernel has it), and
//! passes the agent's loopback proxy and gateway connections on to AgentWarden's sockets.
#[cfg(target_os = "linux")]
fn main() {
    warden_platform::linux::init::main()
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("warden-sandbox-init is only used on Linux.");
    std::process::exit(2);
}
