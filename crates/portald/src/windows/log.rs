//! The service has no output of its own, so its log goes to a file, which
//! starts over when it gets big.

use std::fs::{File, OpenOptions};
use std::io::{Seek, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};

const MAX: u64 = 5 * 1024 * 1024;

#[derive(Clone)]
pub struct LogFile(Arc<Mutex<File>>);

impl LogFile {
    pub fn open(path: &Path) -> std::io::Result<LogFile> {
        let f = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(LogFile(Arc::new(Mutex::new(f))))
    }
}

impl Write for LogFile {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut f = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if f.stream_position()? > MAX {
            f.set_len(0)?;
        }
        f.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).flush()
    }
}
