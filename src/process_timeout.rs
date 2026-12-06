//! Bounded subprocess I/O, adapted from Cockpit Tools (CC BY-NC-SA 4.0).
//! See THIRD_PARTY_NOTICES.md. Desktop lifecycle hooks are not needed by this CLI.

use std::io::{self, Read, Write};
use std::process::{Command, Output, Stdio};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub fn output_with_timeout(command: &mut Command, timeout: Duration) -> io::Result<Output> {
    output_with_input_timeout(command, None, timeout)
}

pub fn output_with_input_timeout(
    command: &mut Command,
    input: Option<&[u8]>,
    timeout: Duration,
) -> io::Result<Output> {
    command
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn()?;
    let writer = input.map(ToOwned::to_owned).and_then(|input| {
        child
            .stdin
            .take()
            .map(|mut pipe| std::thread::spawn(move || pipe.write_all(&input)))
    });
    let stdout = child.stdout.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            pipe.read_to_end(&mut bytes).map(|_| bytes)
        })
    });
    let stderr = child.stderr.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            pipe.read_to_end(&mut bytes).map(|_| bytes)
        })
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            result => {
                let _ = child.kill();
                let _ = child.wait();
                // Descendants may retain pipes: never block on workers after timeout.
                return Err(match result {
                    Err(error) => error,
                    _ => io::Error::new(io::ErrorKind::TimedOut, "process timed out"),
                });
            }
        }
    };
    join_before(writer, deadline)?;
    Ok(Output {
        status,
        stdout: join_before(stdout, deadline)?,
        stderr: join_before(stderr, deadline)?,
    })
}

fn join_before<T: Default>(
    worker: Option<JoinHandle<io::Result<T>>>,
    deadline: Instant,
) -> io::Result<T> {
    let Some(worker) = worker else {
        return Ok(T::default());
    };
    loop {
        if worker.is_finished() {
            return worker
                .join()
                .map_err(|_| io::Error::other("process I/O worker panicked"))?;
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "process pipe drain timed out",
            ));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn drains_output_while_sending_input() {
        let input = vec![b'x'; 200_000];
        let output = output_with_input_timeout(
            &mut Command::new("/bin/cat"),
            Some(&input),
            Duration::from_secs(3),
        )
        .unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, input);
    }

    #[test]
    fn blocked_input_does_not_block_timeout() {
        let start = Instant::now();
        let error = output_with_input_timeout(
            Command::new("/bin/sleep").arg("5"),
            Some(&vec![b'x'; 1_000_000]),
            Duration::from_millis(100),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn inherited_pipe_does_not_block_timeout() {
        let start = Instant::now();
        let error = output_with_timeout(
            Command::new("/bin/sh").args(["-c", "sleep 1 & exit 0"]),
            Duration::from_millis(100),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(1));
    }
}
