use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::mpsc::{self, Receiver};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::events::{ManagementEvent, parse_management_line};

/// A single connection to OpenVPN's Unix-domain management socket.
/// The reader runs on a dedicated standard-library thread; commands are written
/// from the owner of this object.
pub struct ManagementClient {
    writer: UnixStream,
    events: Receiver<ManagementEvent>,
    reader_thread: Option<JoinHandle<()>>,
}

impl ManagementClient {
    pub fn connect(socket_path: &Path) -> io::Result<Self> {
        let writer = UnixStream::connect(socket_path)?;
        let reader_stream = writer.try_clone()?;
        let (event_tx, events) = mpsc::channel();

        let reader_thread = thread::Builder::new()
            .name("openrusty-management-reader".to_string())
            .spawn(move || {
                let mut reader = BufReader::new(reader_stream);
                loop {
                    let mut line = String::new();
                    match reader.read_line(&mut line) {
                        Ok(0) => break,
                        Ok(_) => {
                            if let Some(event) = parse_management_line(&line) {
                                if event_tx.send(event).is_err() {
                                    break;
                                }
                            }
                        }
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
            })?;

        Ok(Self {
            writer,
            events,
            reader_thread: Some(reader_thread),
        })
    }

    /// Retry the socket connection while OpenVPN creates its management socket.

    /// Retry the socket connection while OpenVPN creates its management socket.
    pub fn connect_with_retry(socket_path: &Path, timeout: Duration) -> io::Result<Self> {
        let started = Instant::now();

        loop {
            match Self::connect(socket_path) {
                Ok(client) => return Ok(client),

                Err(error) if started.elapsed() >= timeout => {
                    return Err(error);
                }

                Err(_) => {
                    thread::sleep(Duration::from_millis(100));
                }
            }
        }
    }

    fn send_command(&mut self, command: &str) -> io::Result<()> {
        validate_command(command)?;
        self.writer.write_all(command.as_bytes())?;
        self.writer.write_all(b"\n")?;
        self.writer.flush()
    }

    /// Subscribe to real-time state, log, and client byte-count events.
    pub fn subscribe(&mut self) -> io::Result<()> {
        self.send_command("state on")?;
        self.send_command("log on")?;
        self.send_command("bytecount 1")
    }

    /// Start OpenVPN after event subscriptions have been enabled.
    pub fn release_hold(&mut self) -> io::Result<()> {
        self.send_command("hold release")
    }

    /// Ask OpenVPN to terminate gracefully.
    pub fn terminate(&mut self) -> io::Result<()> {
        self.send_command("signal SIGTERM")
    }

    /// Drain all management notifications currently available to the caller.
    pub fn drain_events(&self) -> Vec<ManagementEvent> {
        self.events.try_iter().collect()
    }
}

impl Drop for ManagementClient {
    fn drop(&mut self) {
        let _ = self.writer.shutdown(std::net::Shutdown::Both);
        if let Some(reader_thread) = self.reader_thread.take() {
            let _ = reader_thread.join();
        }
    }
}

fn validate_command(command: &str) -> io::Result<()> {
    if command.contains('\n') || command.contains('\r') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "management command must be a single line",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_single_line_command() {
        assert!(validate_command("state on").is_ok());
    }

    #[test]
    fn rejects_multiline_command() {
        assert_eq!(
            validate_command("state on\nquit").unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
