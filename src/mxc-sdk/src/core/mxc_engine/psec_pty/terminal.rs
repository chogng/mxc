// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::mxc_common::process_util::{
    create_local_pipe, InterruptiblePipeReader, OwnedHandle, PipeWriter, SendOwnedHandle,
};
use crate::mxc_common::sandbox_process::{PtyReaderWithCloser, PtySize};
use std::fs::File;
use std::io::{self, Write};
use std::os::windows::io::{AsRawHandle, IntoRawHandle};
use std::sync::{Arc, Mutex};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Console::{
    ClosePseudoConsole, CreatePseudoConsole, GetConsoleMode, ResizePseudoConsole, SetStdHandle,
    CONSOLE_MODE, COORD, HPCON, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};

/// Bind stdio to the console the trusted executor joined at creation.
/// When inheriting the private pipes, a redirected SDK host can leave the
/// executor's default standard handles unset even though it joined ConPTY.
pub(super) fn bind_stdio() -> io::Result<[File; 2]> {
    let input = File::options().read(true).write(true).open("CONIN$")?;
    let output = File::options().read(true).write(true).open("CONOUT$")?;
    let input_handle = HANDLE(input.as_raw_handle());
    let output_handle = HANDLE(output.as_raw_handle());
    // SAFETY: the handles remain owned by the executor until the workload is
    // reaped. SetStdHandle is process-global within this dedicated role.
    unsafe {
        let mut mode = CONSOLE_MODE::default();
        GetConsoleMode(input_handle, &mut mode)?;
        GetConsoleMode(output_handle, &mut mode)?;
        SetStdHandle(STD_INPUT_HANDLE, input_handle)?;
        SetStdHandle(STD_OUTPUT_HANDLE, output_handle)?;
        SetStdHandle(STD_ERROR_HANDLE, output_handle)?;
    }
    Ok([input, output])
}

pub(super) struct Console(Mutex<Option<HPCON>>);

impl Console {
    pub(super) fn close(&self) {
        let handle = self.0.lock().unwrap().take();
        if let Some(handle) = handle {
            // SAFETY: taking the handle grants exclusive ownership of closure.
            unsafe { ClosePseudoConsole(handle) };
        }
    }
}

impl Drop for Console {
    fn drop(&mut self) {
        self.close();
    }
}

pub(super) struct Terminal {
    console: Arc<Console>,
    input: Mutex<Option<PipeWriter>>,
    output: SendOwnedHandle,
    interrupt: Mutex<File>,
    size: Mutex<PtySize>,
}

impl Terminal {
    pub(super) fn new(size: PtySize) -> io::Result<(Self, [OwnedHandle; 2])> {
        let dimensions = coordinates(size)?;
        let (input, writer) = create_local_pipe().map_err(io::Error::other)?;
        let (mut reader, output) = create_local_pipe().map_err(io::Error::other)?;
        let writer = PipeWriter::new(writer);
        let interrupt = File::from(writer.try_clone_owned_handle()?);
        // SAFETY: the input and output handles are valid and retained until
        // CreateProcessW has attached the executor to the console.
        let handle = unsafe { CreatePseudoConsole(dimensions, input.get(), output.get(), 0) }?;
        Ok((
            Self {
                console: Arc::new(Console(Mutex::new(Some(handle)))),
                input: Mutex::new(Some(writer)),
                output: SendOwnedHandle::take(&mut reader),
                interrupt: Mutex::new(interrupt),
                size: Mutex::new(size),
            },
            [input, output],
        ))
    }

    pub(super) fn console(&self) -> Arc<Console> {
        Arc::clone(&self.console)
    }

    pub(super) fn handle(&self) -> HPCON {
        // The executor has yet to start, so the console has no closer.
        self.console.0.lock().unwrap().unwrap()
    }

    pub(super) fn reader(&self) -> io::Result<PtyReaderWithCloser> {
        let handle = self.output.try_clone_owned_handle()?;
        let reader =
            InterruptiblePipeReader::new(OwnedHandle::new(HANDLE(handle.into_raw_handle())));
        let closer = reader.canceller();
        Ok((Box::new(reader), Some(Box::new(closer))))
    }

    pub(super) fn writer(&self) -> io::Result<Box<dyn Write + Send>> {
        self.input
            .lock()
            .unwrap()
            .take()
            .map(|writer| Box::new(writer) as _)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::BrokenPipe, "terminal input already taken")
            })
    }

    pub(super) fn interrupt(&self) -> io::Result<()> {
        self.interrupt.lock().unwrap().write_all(&[3])
    }

    pub(super) fn resize(&self, size: PtySize) -> io::Result<()> {
        let dimensions = coordinates(size)?;
        let console = self.console.0.lock().unwrap();
        let handle =
            console.ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "terminal closed"))?;
        // SAFETY: the lock keeps the console open while resizing.
        unsafe { ResizePseudoConsole(handle, dimensions) }?;
        *self.size.lock().unwrap() = size;
        Ok(())
    }

    pub(super) fn size(&self) -> PtySize {
        *self.size.lock().unwrap()
    }
}

fn coordinates(size: PtySize) -> io::Result<COORD> {
    if size.rows == 0
        || size.cols == 0
        || size.rows > i16::MAX as u16
        || size.cols > i16::MAX as u16
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "terminal dimensions must fit positive Windows coordinates",
        ));
    }
    Ok(COORD {
        X: size.cols as i16,
        Y: size.rows as i16,
    })
}
