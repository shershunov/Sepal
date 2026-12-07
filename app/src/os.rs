//! The calls of Windows and the heap allocator. Only this module has `unsafe` code.
#![allow(
    unsafe_code,
    reason = "only the os module calls the Windows API and implements the heap allocator"
)]

pub(crate) mod dialog;
pub(crate) mod file;
pub(crate) mod frame;
pub(crate) mod keyboard;
pub(crate) mod memory;
pub(crate) mod power;
pub(crate) mod process;
pub(crate) mod session;
pub(crate) mod time;
