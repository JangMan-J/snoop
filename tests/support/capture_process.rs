use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};

pub fn snoop(home: &Path, port: u16, logs: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_snoop"));
    cmd.env("HOME", home)
        .env("LOG_DIR", logs)
        .env("SNOOP_PORT", port.to_string())
        .env("SNOOP_POOL_SIZE", "2")
        .env_remove("SNOOP_TARGETS");
    cmd
}

/// An open capture of cat, synchronized by its first round trip on the pipes.
pub struct CaptureProcess(Child);

impl CaptureProcess {
    pub fn start(home: &Path, port: u16, logs: &Path) -> Self {
        let mut process = Self(
            snoop(home, port, logs)
                .args(["capture", "--targets", "full", "--", "/bin/cat"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let ready = b"ready\n";
        process.0.stdin.as_mut().unwrap().write_all(ready).unwrap();
        let mut echoed = [0; 6];
        process
            .0
            .stdout
            .as_mut()
            .unwrap()
            .read_exact(&mut echoed)
            .unwrap();
        assert_eq!(&echoed, ready);
        process
    }

    pub fn finish(mut self) -> ExitStatus {
        drop(self.0.stdin.take());
        self.0.wait().unwrap()
    }
}

impl Drop for CaptureProcess {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        let _ = self.0.wait();
    }
}
