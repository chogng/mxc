// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    match mxc_sdk::v1::run_psec_pty_executor(std::env::args_os().skip(1)) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(_) => std::process::ExitCode::FAILURE,
    }
}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    std::process::ExitCode::FAILURE
}
