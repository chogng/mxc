// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Caller-owned ConPTY for the native PSEC launch path.

use crate::mxc_common::process_util::{
    create_local_pipe, InterruptiblePipeReader, OwnedHandle, PipeWriter, SendOwnedHandle,
};
use crate::mxc_common::sandbox_process::{PtyReaderWithCloser, PtySize};
use std::io;
use std::sync::{mpsc, Mutex};
use windows::Win32::System::Console::{
    ClosePseudoConsole, CreatePseudoConsole, ResizePseudoConsole, COORD, HPCON,
};

pub(super) struct Terminal {
    handle: HPCON,
    // Closing ConPTY can wait for output to drain. A worker reserved before workload
    // launch closes it independently of the thread that owns the process/readers.
    close: Option<mpsc::Sender<()>>,
    input: Mutex<Option<PipeWriter>>,
    output: SendOwnedHandle,
    interrupt: Mutex<std::fs::File>,
    size: Mutex<PtySize>,
}

impl Terminal {
    pub(super) fn new(size: PtySize) -> io::Result<Self> {
        let dimensions = coordinates(size)?;
        let (input, writer) = create_local_pipe().map_err(io::Error::other)?;
        let (mut reader, output) = create_local_pipe().map_err(io::Error::other)?;
        // SAFETY: pipe endpoints remain alive through console creation. ConPTY
        // retains its endpoints; only the parent input/output ends remain below.
        let handle = unsafe { CreatePseudoConsole(dimensions, input.get(), output.get(), 0) }?;
        let (close, receive) = mpsc::channel();
        let raw = handle.0;
        if let Err(error) = std::thread::Builder::new()
            .name("mxc-conpty-close".into())
            .spawn(move || {
                let _ = receive.recv();
                // SAFETY: this worker exclusively owns console closure. The sender is
                // dropped only after the last process-side use of the console handle.
                unsafe { ClosePseudoConsole(HPCON(raw)) };
            })
        {
            // No workload exists and no output can block closure on this failure path.
            unsafe { ClosePseudoConsole(handle) };
            return Err(error);
        }
        let writer = PipeWriter::new(writer);
        let interrupt = std::fs::File::from(writer.try_clone_owned_handle()?);
        Ok(Self {
            handle,
            close: Some(close),
            input: Mutex::new(Some(writer)),
            output: SendOwnedHandle::take(&mut reader),
            interrupt: Mutex::new(interrupt),
            size: Mutex::new(size),
        })
    }

    pub(super) fn handle(&self) -> HPCON {
        self.handle
    }

    pub(super) fn reader(&self) -> io::Result<PtyReaderWithCloser> {
        use std::os::windows::io::IntoRawHandle;
        use windows::Win32::Foundation::HANDLE;
        let handle = self.output.try_clone_owned_handle()?;
        let reader =
            InterruptiblePipeReader::new(OwnedHandle::new(HANDLE(handle.into_raw_handle())));
        let closer = reader.canceller();
        Ok((Box::new(reader), Some(Box::new(closer))))
    }

    pub(super) fn writer(&self) -> io::Result<Box<dyn io::Write + Send>> {
        self.input
            .lock()
            .map_err(|_| io::Error::other("terminal input lock poisoned"))?
            .take()
            .map(|writer| Box::new(writer) as _)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::BrokenPipe, "terminal input already taken")
            })
    }

    pub(super) fn interrupt(&self) -> io::Result<()> {
        use std::io::Write;
        self.interrupt
            .lock()
            .map_err(|_| io::Error::other("terminal interrupt lock poisoned"))?
            .write_all(&[3])
    }

    pub(super) fn resize(&self, size: PtySize) -> io::Result<()> {
        let dimensions = coordinates(size)?;
        let mut current = self
            .size
            .lock()
            .map_err(|_| io::Error::other("terminal size lock poisoned"))?;
        if self.close.is_none() {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "terminal closed"));
        }
        // SAFETY: the closer cannot run while the process retains its close sender.
        unsafe { ResizePseudoConsole(self.handle, dimensions) }?;
        *current = size;
        Ok(())
    }
    pub(super) fn size(&self) -> io::Result<PtySize> {
        self.size
            .lock()
            .map(|size| *size)
            .map_err(|_| io::Error::other("terminal size lock poisoned"))
    }
    pub(super) fn close(&mut self) {
        self.close.take();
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

impl Drop for Terminal {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn console_closes_output_and_keeps_control_after_writer_handoff() {
        use std::io::Read;
        let mut terminal = Terminal::new(PtySize::default()).unwrap();
        let writer = terminal.writer().unwrap();
        assert!(terminal.writer().is_err());
        terminal.interrupt().unwrap();
        let size = PtySize {
            rows: 40,
            cols: 120,
            ..PtySize::default()
        };
        terminal.resize(size).unwrap();
        assert_eq!(terminal.size().unwrap(), size);
        let (mut reader, _) = terminal.reader().unwrap();
        let (send, receive) = mpsc::channel();
        let reading = std::thread::spawn(move || {
            let mut output = Vec::new();
            send.send(reader.read_to_end(&mut output)).unwrap();
        });
        terminal.close();
        assert!(terminal.resize(size).is_err());
        drop(writer);
        receive
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap()
            .unwrap();
        reading.join().unwrap();
    }
    #[test]
    fn invalid_dimensions_fail_before_console_creation() {
        for (rows, cols) in [(0, 80), (24, 0), (u16::MAX, 80), (24, u16::MAX)] {
            assert!(Terminal::new(PtySize {
                rows,
                cols,
                ..PtySize::default()
            })
            .is_err());
        }
    }
}
