//! Compile the implementation in this test crate to exercise crate-private APIs.
#[path = "../src/h3x.rs"]
mod implementation;

pub use implementation::*;

mod unit;
