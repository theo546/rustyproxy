#[macro_use]
mod log;

mod agent;
mod config;
mod edge;
mod minecraft;
mod mmap;
mod net;
mod proto;
mod proxy_protocol;
mod splice;
mod udp;
mod uring;
mod xdp;

use std::io;
use std::mem::MaybeUninit;
use std::process::ExitCode;
use std::sync::{Arc, Mutex, PoisonError};

use crate::config::Config;

const USAGE: &str = "usage: rustyproxy [--check] <config.json>";

enum Running {
    Edge(edge::Handle),
    Agent(agent::Handle),
}

fn main() -> ExitCode {
    log::init();
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let (check, path) = match args.as_slice() {
        [flag, path] if flag == "--check" => (true, path),
        [path] if !path.as_encoded_bytes().starts_with(b"-") => (false, path),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    let config = match config::load(path.as_ref()) {
        Ok(config) => config,
        Err(e) => {
            error!("{e}");
            return ExitCode::FAILURE;
        }
    };
    if check {
        return ExitCode::SUCCESS;
    }

    // Blocked before the runtime spawns its threads so that only `sigwait` sees them.
    let signals = block_signals();
    raise_limits();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            error!("runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let started = {
        let _guard = runtime.enter();
        match config {
            Config::Edge(config) => edge::start(&config).map(Running::Edge),
            Config::Agent(config) => agent::start(&config).map(Running::Agent),
        }
    };
    let mut running = match started {
        Ok(running) => running,
        Err(e) => {
            error!("{e}");
            return ExitCode::FAILURE;
        }
    };

    loop {
        let mut signal = 0;
        // SAFETY: `signals` is an initialized set and `signal` a valid out-pointer.
        unsafe { libc::sigwait(&raw const signals, &raw mut signal) };
        if signal != libc::SIGHUP {
            info!("stopping on signal {signal}");
            break;
        }
        let _guard = runtime.enter();
        match (&mut running, config::load(path.as_ref())) {
            (Running::Edge(edge), Ok(Config::Edge(config))) => edge.reload(&config),
            (Running::Agent(agent), Ok(Config::Agent(config))) => agent.reload(&config),
            (_, Err(e)) => error!("reload: {e}"),
            _ => error!("reload: the role only changes on restart"),
        }
    }
    runtime.shutdown_background();
    ExitCode::SUCCESS
}

/// The configuration in use, which a reload replaces.
fn snapshot<T>(current: &Mutex<Arc<T>>) -> Arc<T> {
    current
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// UDP forwarding runs on plain threads; a failure there is fatal.
fn spawn_thread(
    name: &str,
    run: impl FnOnce() -> io::Result<()> + Send + 'static,
) -> io::Result<()> {
    let label = name.to_owned();
    std::thread::Builder::new()
        .name(name.to_owned())
        .spawn(move || {
            if let Err(e) = run() {
                error!("{label}: {e}");
                std::process::exit(1);
            }
        })?;
    Ok(())
}

fn block_signals() -> libc::sigset_t {
    let mut set = MaybeUninit::uninit();
    // SAFETY: sigemptyset initializes the set before anything reads it, and the mask
    // change only affects this thread and the threads it spawns afterwards.
    unsafe {
        libc::sigemptyset(set.as_mut_ptr());
        libc::sigaddset(set.as_mut_ptr(), libc::SIGINT);
        libc::sigaddset(set.as_mut_ptr(), libc::SIGTERM);
        libc::sigaddset(set.as_mut_ptr(), libc::SIGHUP);
        libc::pthread_sigmask(libc::SIG_BLOCK, set.as_ptr(), std::ptr::null_mut());
        set.assume_init()
    }
}

/// Every tunnelled TCP connection needs two sockets and every UDP flow one, so the
/// usual 1024 soft limit is far too low; AF_XDP sockets lock their frames in memory.
/// Hard limits are ours to take.
fn raise_limits() {
    for resource in [libc::RLIMIT_NOFILE, libc::RLIMIT_MEMLOCK] {
        let mut limit = MaybeUninit::<libc::rlimit>::uninit();
        // SAFETY: getrlimit fully initializes `limit` when it returns 0.
        unsafe {
            if libc::getrlimit(resource, limit.as_mut_ptr()) == 0 {
                let mut limit = limit.assume_init();
                limit.rlim_cur = limit.rlim_max;
                libc::setrlimit(resource, &raw const limit);
            }
        }
    }
}
