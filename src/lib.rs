#![deny(unsafe_op_in_unsafe_fn)]

mod dispatcher;
pub mod pattern;

pub use dispatcher::{send, Dispatch, Error};
