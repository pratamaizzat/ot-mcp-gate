//! Pure Hexagonal core for `ot-mcp-gate`.
//!
//! Contains domain models and deterministic rules ([`domain`]), boundary port
//! traits ([`ports`]), and the security gate orchestration pipeline
//! ([`application`]). This crate is strictly zero-I/O and independent of
//! transport, UI, or industrial protocol crates.
//!
//! # Safety Boundary
//!
//! `ot-mcp-gate` is a software OT/IT DMZ defense-in-depth proxy only. It is
//! not a Safety Instrumented System (SIS) and must never replace PLC/DCS
//! hardware interlocks or SIL-rated safety controls.

pub mod application;
pub mod domain;
pub mod ports;
