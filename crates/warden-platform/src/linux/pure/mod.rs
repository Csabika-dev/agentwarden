//! The parts of the Linux backend that need no Linux kernel: the settings the sandbox's
//! init process receives, the mount plan, the seccomp program, and the parsers for what
//! /proc, cgroupfs and the kernel report. They are plain data in, data out, so they are
//! also compiled and tested on Windows and macOS (see `lib.rs`), not only on Linux CI.
pub mod config;
pub mod journal;
pub mod parse;
pub mod plan;
pub mod seccomp;
pub mod text;
