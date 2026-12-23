//! Compile the implementation in this test crate to exercise crate-private APIs.
#[path = "../src/lib.rs"]
mod implementation;

pub use implementation::*;

mod unit;
