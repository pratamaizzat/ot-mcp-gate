//! Pure Hexagonal core for `ot-mcp-gate`.
//!
//! Contains domain models and rules ([`domain`]), boundary port traits
//! ([`ports`]), and the security gate orchestration pipeline ([`application`]).
//! This crate is strictly zero-I/O and independent of transport, UI, or
//! industrial protocol crates.

pub mod application;
pub mod domain;
pub mod ports;
