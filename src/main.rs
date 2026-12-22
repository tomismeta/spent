#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
    spent::os::install_redacted_panic_hook();
    if let Err(e) = spent::os::harden_process() {
        eprintln!("spent: process hardening failed: {e}");
        return ExitCode::from(1);
    }
    let args: Vec<String> = env::args().skip(1).collect();
    ExitCode::from(spent::cli::run_cli(&args))
}
