// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The trusted executor joins the ConPTY first. PSEC gives the workload the
//! existing console through the same inherited-stdio launch used by the SDK.

mod terminal;

use super::dispatch::spawn_process_container_with_stdio;
use crate::mxc_common::logger::{Logger, Mode};
use crate::mxc_common::models::{
    ContainmentBackend, ExecutionRequest, ProxyConfig, SandboxOutputMetadata,
};
use crate::mxc_common::mxc_error::{ApiFailure, MxcError, ResponseEnvelope};
use crate::mxc_common::process_util::{create_std_pipes, OwnedHandle};
use crate::mxc_common::sandbox_process::{PtyReaderWithCloser, PtySize, SandboxProcess, StdioMode};
use crate::process_container_common::base_container_runner::BaseContainerRunner;
use crate::process_container_common::job_object::UiJobObject;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::Duration;
use terminal::Terminal;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{SetHandleInformation, HANDLE, HANDLE_FLAGS, HANDLE_FLAG_INHERIT};
use windows::Win32::Storage::FileSystem::{GetFileType, FILE_TYPE_PIPE};
use windows::Win32::System::Console::HPCON;
use windows::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, InitializeProcThreadAttributeList,
    UpdateProcThreadAttribute, EXTENDED_STARTUPINFO_PRESENT, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST,
    PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, STARTF_USESTDHANDLES, STARTUPINFOEXW,
};

pub const HELPER_ARGUMENT: &str = "--mxc-psec-pty";
const HELPER_NAME: &str = "wxc-psec-pty.exe";
const MAX_FRAME: usize = 16 * 1024 * 1024;
const START_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request<R, P> {
    request: R,
    // The normalized model deliberately excludes runtime proxy data and
    // presence flags when serialized for diagnostics.
    network_proxy: P,
    network_specified: bool,
    network_mode_specified: bool,
    runtime_network_proxy_specified: bool,
    ui_specified: bool,
}

#[derive(Serialize, Deserialize)]
struct Started {
    pid: u32,
    warnings: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct Finished {
    exit: Exited,
    warnings: Vec<String>,
    metadata: Option<SandboxOutputMetadata>,
}

#[derive(Clone, Serialize, Deserialize)]
enum Exited {
    Code(i32),
    TimedOut,
    Failed(String),
}

impl Exited {
    fn result(&self) -> io::Result<i32> {
        match self {
            Self::Code(code) => Ok(*code),
            Self::TimedOut => Err(io::ErrorKind::TimedOut.into()),
            Self::Failed(message) => Err(io::Error::other(message.clone())),
        }
    }
}

fn read_frame<T: DeserializeOwned>(reader: &mut File) -> io::Result<T> {
    let mut size = [0; 4];
    reader.read_exact(&mut size)?;
    let size = u32::from_le_bytes(size) as usize;
    if size > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized executor frame",
        ));
    }
    let mut frame = vec![0; size];
    reader.read_exact(&mut frame)?;
    Ok(serde_json::from_slice(&frame)?)
}

fn write_frame(writer: &mut File, frame: &[u8]) -> io::Result<()> {
    if frame.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "oversized executor frame",
        ));
    }
    writer.write_all(&(frame.len() as u32).to_le_bytes())?;
    writer.write_all(frame)
}

pub(super) fn spawn(
    request: &ExecutionRequest,
    size: PtySize,
    executor: Option<&Path>,
) -> Result<Box<dyn SandboxProcess>, MxcError> {
    BaseContainerRunner::require_psec(request)?;
    let executor = match executor {
        Some(path) if path.is_absolute() => path.to_owned(),
        Some(_) => {
            return Err(MxcError::malformed_request(
                "PSEC PTY executor path must be absolute",
            ))
        }
        None => {
            default_executor().map_err(|error| MxcError::backend_unavailable(error.to_string()))?
        }
    };
    let policy = &request.policy;
    let payload = serde_json::to_vec(&Request {
        request,
        network_proxy: &policy.network_proxy,
        network_specified: policy.network_specified,
        network_mode_specified: policy.network_mode_specified,
        runtime_network_proxy_specified: policy.runtime_network_proxy_specified,
        ui_specified: policy.ui_specified,
    })
    .map_err(|_| MxcError::malformed_request("could not serialize the PSEC PTY request"))?;
    if payload.len() > MAX_FRAME {
        return Err(MxcError::malformed_request("oversized PSEC PTY request"));
    }
    start(&executor, size, payload)
}

fn default_executor() -> io::Result<PathBuf> {
    let caller = std::env::current_exe()?;
    let dir = caller
        .parent()
        .ok_or_else(|| io::Error::other("missing SDK application directory"))?;
    let executor = dir.join(HELPER_NAME);
    if executor.is_file() {
        return Ok(executor);
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!(
            "install {HELPER_NAME} from the same MXC SDK build beside {}",
            caller.display()
        ),
    ))
}

fn start(
    executor: &Path,
    size: PtySize,
    payload: Vec<u8>,
) -> Result<Box<dyn SandboxProcess>, MxcError> {
    let launch_error =
        |error: io::Error| MxcError::backend_error(format!("PSEC PTY executor: {error}"));
    let (terminal, console_ends) = Terminal::new(size).map_err(launch_error)?;
    let (request_reader, request_writer) = create_std_pipes(false)
        .map_err(io::Error::other)
        .map_err(launch_error)?;
    let (status_reader, status_writer) = create_std_pipes(true)
        .map_err(io::Error::other)
        .map_err(launch_error)?;
    let request_writer = File::from(
        request_writer
            .try_into_std_owned_handle()
            .map_err(launch_error)?,
    );
    let status_reader = File::from(
        status_reader
            .try_into_std_owned_handle()
            .map_err(launch_error)?,
    );
    let job = UiJobObject::new()
        .map_err(io::Error::other)
        .map_err(launch_error)?;
    launch(
        executor,
        terminal.handle(),
        [request_reader.get(), status_writer.get()],
        &job,
    )
    .map_err(launch_error)?;
    drop((request_reader, status_writer, console_ends));

    let (ready_send, ready) = mpsc::sync_channel(1);
    let (exit_send, exit) = mpsc::sync_channel(1);
    let console = terminal.console();
    std::thread::Builder::new()
        .name("mxc-psec-pty".into())
        .spawn(move || {
            let mut request_writer = request_writer;
            let mut status_reader = status_reader;
            let result = write_frame(&mut request_writer, &payload)
                .and_then(|()| read_frame::<ResponseEnvelope<Started>>(&mut status_reader));
            drop(request_writer);
            let started = matches!(result, Ok(ResponseEnvelope::Result(_)));
            if ready_send.send(result).is_ok() && started {
                let _ = exit_send.send(read_frame(&mut status_reader));
            }
            // Keep closing off the caller thread. Older ConPTY implementations
            // can wait for the caller to drain pending terminal output.
            console.close();
        })
        .map_err(launch_error)?;

    let started = ready
        .recv_timeout(START_TIMEOUT)
        .map_err(|error| {
            MxcError::backend_error(format!(
                "PSEC PTY executor did not acknowledge launch: {error}"
            ))
        })?
        .map_err(launch_error)?;
    let started = match started {
        ResponseEnvelope::Result(started) => started,
        ResponseEnvelope::Error(error) => {
            return Err(MxcError {
                code: error.code,
                message: error.message,
                details: error.details,
                api_failure: error.operation.map(|operation| {
                    Box::new(ApiFailure {
                        operation,
                        native_code: error.native_code,
                    })
                }),
                remediation: error.remediation,
            })
        }
    };
    Ok(Box::new(PsecPty {
        job,
        terminal,
        started,
        exit,
        status: None,
        killed: None,
    }))
}

struct Attributes(LPPROC_THREAD_ATTRIBUTE_LIST);

impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: this guard exists only for an initialized list.
        unsafe { DeleteProcThreadAttributeList(self.0) };
    }
}

fn launch(
    executable: &Path,
    console: HPCON,
    pipes: [HANDLE; 2],
    job: &UiJobObject,
) -> io::Result<()> {
    // An embedding host can inspect its standard handles before dispatching
    // the SDK role. Give it valid handles until the executor binds ConPTY.
    let bootstrap_stdio = File::options().read(true).write(true).open("NUL")?;
    let bootstrap_handle = HANDLE(bootstrap_stdio.as_raw_handle());
    // SAFETY: the File owns this handle through CreateProcessW.
    unsafe { SetHandleInformation(bootstrap_handle, HANDLE_FLAG_INHERIT.0, HANDLE_FLAG_INHERIT)? };
    let handles = [pipes[0], pipes[1], bootstrap_handle];

    let app: Vec<u16> = executable.as_os_str().encode_wide().chain([0]).collect();
    let cwd: Vec<u16> = executable
        .parent()
        .ok_or_else(|| io::Error::other("missing PSEC PTY executor directory"))?
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect();
    let mut command = Vec::from([b'"' as u16]);
    command.extend(executable.as_os_str().encode_wide());
    command.extend(
        format!(
            "\" {HELPER_ARGUMENT} {} {}",
            pipes[0].0 as usize, pipes[1].0 as usize
        )
        .encode_utf16()
        .chain([0]),
    );
    let mut size = 0;
    // SAFETY: the first call queries the required storage. The second uses
    // aligned storage kept alive through CreateProcessW and list deletion.
    let _ = unsafe { InitializeProcThreadAttributeList(None, 3, None, &mut size) };
    let mut storage = vec![0usize; size.div_ceil(size_of::<usize>())];
    let list = LPPROC_THREAD_ATTRIBUTE_LIST(storage.as_mut_ptr().cast());
    unsafe { InitializeProcThreadAttributeList(Some(list), 3, None, &mut size)? };
    let attributes = Attributes(list);
    let job_handle = job.as_handle();
    // SAFETY: the already-open console and inheritable pipe handles remain
    // live through CreateProcessW. The attribute list restricts inheritance.
    unsafe {
        UpdateProcThreadAttribute(
            attributes.0,
            0,
            PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
            Some(console.0 as *const _),
            size_of::<HPCON>(),
            None,
            None,
        )?;
        UpdateProcThreadAttribute(
            attributes.0,
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
            Some(handles.as_ptr().cast()),
            size_of_val(&handles),
            None,
            None,
        )?;
        // Atomic job assignment prevents an orphan if the SDK host exits while
        // starting the executor. The PSEC workload has its own nested job.
        UpdateProcThreadAttribute(
            attributes.0,
            0,
            PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
            Some(std::ptr::from_ref(&job_handle).cast()),
            size_of::<HANDLE>(),
            None,
            None,
        )?;
    }
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = bootstrap_handle;
    startup.StartupInfo.hStdOutput = bootstrap_handle;
    startup.StartupInfo.hStdError = bootstrap_handle;
    startup.lpAttributeList = attributes.0;
    let mut info = PROCESS_INFORMATION::default();
    // SAFETY: the executable, mutable command line, and working directory
    // are NUL-terminated. The workload's command and data are on the pipe.
    unsafe {
        CreateProcessW(
            PCWSTR(app.as_ptr()),
            Some(PWSTR(command.as_mut_ptr())),
            None,
            None,
            true,
            EXTENDED_STARTUPINFO_PRESENT,
            None,
            PCWSTR(cwd.as_ptr()),
            &startup.StartupInfo,
            &mut info,
        )?;
    }
    drop((
        OwnedHandle::new(info.hProcess),
        OwnedHandle::new(info.hThread),
    ));
    Ok(())
}

fn private_pipe(argument: OsString) -> io::Result<File> {
    let value = argument
        .to_str()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|&value| value != 0 && value != usize::MAX)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid executor pipe"))?;
    let handle = HANDLE(value as *mut _);
    // SAFETY: the role receives pipe handles copied by CreateProcessW. Clear
    // inheritance before any PSEC child can be spawned.
    if unsafe { GetFileType(handle) } != FILE_TYPE_PIPE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "executor handle is not a pipe",
        ));
    }
    unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT.0, HANDLE_FLAGS(0))? };
    Ok(File::from(
        OwnedHandle::new(handle).try_into_std_owned_handle()?,
    ))
}

pub(crate) fn run_helper(args: impl IntoIterator<Item = OsString>) -> io::Result<()> {
    let args: Vec<_> = args.into_iter().collect();
    let [flag, request, status] = args.as_slice() else {
        return Err(io::Error::other("invalid PSEC PTY executor arguments"));
    };
    if flag != HELPER_ARGUMENT || request == status {
        return Err(io::Error::other("invalid PSEC PTY executor arguments"));
    }
    let mut reader = private_pipe(request.clone())?;
    let mut writer = private_pipe(status.clone())?;
    let request =
        read_frame::<Request<ExecutionRequest, ProxyConfig>>(&mut reader).map_err(|error| {
            MxcError::malformed_request(format!("invalid PSEC PTY executor request: {error}"))
        });
    drop(reader);
    let (mut child, _console_stdio) = match request.and_then(|request| {
        let stdio = terminal::bind_stdio().map_err(|error| {
            MxcError::backend_error(format!("could not open the executor's console: {error}"))
        })?;
        Ok((spawn_in_console(request)?, stdio))
    }) {
        Ok(started) => started,
        Err(error) => {
            return write_frame(
                &mut writer,
                &serde_json::to_vec(&ResponseEnvelope::<Started>::from_error(&error))?,
            );
        }
    };
    let started = ResponseEnvelope::Result(Started {
        pid: child.id(),
        warnings: child.warnings(),
    });
    write_frame(&mut writer, &serde_json::to_vec(&started)?)?;
    let exit = match child.wait() {
        Ok(code) => Exited::Code(code),
        Err(error) if error.kind() == io::ErrorKind::TimedOut => Exited::TimedOut,
        Err(error) => Exited::Failed(error.to_string()),
    };
    let finished = Finished {
        exit,
        warnings: child.warnings(),
        metadata: child.output_metadata().cloned(),
    };
    write_frame(&mut writer, &serde_json::to_vec(&finished)?)
}

fn spawn_in_console(
    request: Request<ExecutionRequest, ProxyConfig>,
) -> Result<Box<dyn SandboxProcess>, MxcError> {
    let mut normalized = request.request;
    if normalized.containment != ContainmentBackend::ProcessContainer || normalized.dry_run {
        return Err(MxcError::malformed_request(
            "invalid ProcessContainer executor request",
        ));
    }
    normalized.policy.network_proxy = request.network_proxy;
    normalized.policy.network_specified = request.network_specified;
    normalized.policy.network_mode_specified = request.network_mode_specified;
    normalized.policy.runtime_network_proxy_specified = request.runtime_network_proxy_specified;
    normalized.policy.ui_specified = request.ui_specified;
    let mut logger = Logger::new(Mode::Buffer);
    BaseContainerRunner::require_psec(&normalized)?;
    spawn_process_container_with_stdio(&normalized, &mut logger, StdioMode::Inherit)
}

struct PsecPty {
    job: UiJobObject,
    terminal: Terminal,
    started: Started,
    exit: Receiver<io::Result<Finished>>,
    status: Option<Finished>,
    killed: Option<Exited>,
}

// SAFETY: UiJobObject exclusively owns a job HANDLE usable from any thread.
unsafe impl Send for PsecPty {}

impl PsecPty {
    fn executor_error(&self, error: impl std::fmt::Display) -> Finished {
        Finished {
            exit: self
                .killed
                .clone()
                .unwrap_or_else(|| Exited::Failed(format!("PSEC PTY executor: {error}"))),
            warnings: self.started.warnings.clone(),
            metadata: None,
        }
    }
}

impl SandboxProcess for PsecPty {
    fn warnings(&self) -> Vec<String> {
        self.status
            .as_ref()
            .map_or(&self.started.warnings, |status| &status.warnings)
            .clone()
    }
    fn output_metadata(&self) -> Option<&SandboxOutputMetadata> {
        self.status
            .as_ref()
            .and_then(|status| status.metadata.as_ref())
    }
    fn is_pty(&self) -> bool {
        true
    }
    fn pty_clone_reader(&self) -> io::Result<crate::mxc_common::sandbox_process::PtyReader> {
        self.terminal.reader().map(|(reader, _)| reader)
    }
    fn pty_clone_reader_with_closer(&self) -> io::Result<PtyReaderWithCloser> {
        self.terminal.reader()
    }
    fn pty_take_writer(&self) -> io::Result<Box<dyn Write + Send>> {
        self.terminal.writer()
    }
    fn pty_interrupt(&self) -> io::Result<()> {
        self.terminal.interrupt()
    }
    fn pty_resize(&self, size: PtySize) -> io::Result<()> {
        self.terminal.resize(size)
    }
    fn pty_size(&self) -> io::Result<PtySize> {
        Ok(self.terminal.size())
    }
    fn take_stdin(&mut self) -> Option<Box<dyn Write + Send>> {
        None
    }
    fn take_stdout(&mut self) -> Option<Box<dyn Read + Send>> {
        None
    }
    fn take_stderr(&mut self) -> Option<Box<dyn Read + Send>> {
        None
    }
    fn try_wait(&mut self) -> io::Result<Option<i32>> {
        if self.status.is_none() {
            self.status = match self.exit.try_recv() {
                Ok(result) => Some(result.unwrap_or_else(|error| self.executor_error(error))),
                Err(TryRecvError::Empty) => return Ok(None),
                Err(error @ TryRecvError::Disconnected) => Some(self.executor_error(error)),
            };
        }
        self.status.as_ref().unwrap().exit.result().map(Some)
    }
    fn id(&self) -> u32 {
        self.started.pid
    }
    fn kill(&mut self) -> io::Result<()> {
        self.job.terminate(1).map_err(io::Error::other)?;
        self.killed = Some(Exited::Code(1));
        Ok(())
    }
    fn kill_for_timeout(&mut self) -> io::Result<()> {
        self.kill()?;
        self.killed = Some(Exited::TimedOut);
        Ok(())
    }
    fn wait(&mut self) -> io::Result<i32> {
        if self.status.is_none() {
            self.status = Some(match self.exit.recv() {
                Ok(result) => result.unwrap_or_else(|error| self.executor_error(error)),
                Err(error) => self.executor_error(error),
            });
        }
        self.status.as_ref().unwrap().exit.result()
    }
}
