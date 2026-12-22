//! Stands in for `linux`: accepts the settings, splits nothing.

use anyhow::{Result, bail};
use portal_core::SplitApp;

pub const CGROUP: &str = "";
pub const CGROUP_ROOT: &str = "/var/empty";

pub struct Tracker;

impl Tracker {
    pub fn new() -> Result<Tracker> {
        Ok(Tracker)
    }

    pub fn add(&self, _pid: u32, _manual: bool) -> Result<()> {
        bail!("Split tunneling by app isn't available on macOS.")
    }

    pub fn set_apps(&mut self, _apps: &[SplitApp]) {}

    pub fn stop(&mut self) {}

    pub fn count(&self) -> usize {
        0
    }
}
