//! The calls of Windows. Only this module has `unsafe` code.
#![allow(unsafe_code, reason = "only the os module calls the Windows API")]

pub(crate) mod dialog;
pub(crate) mod frame;
pub(crate) mod keyboard;
pub(crate) mod session;
pub(crate) mod time;
