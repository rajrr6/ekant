//! Ekant: self-hosted sandboxes for AI agents.
//!
//! A [`manager::Manager`] owns the live sandboxes and hands work to a
//! [`backend::Backend`]: Firecracker microVMs on Linux with KVM, or Docker
//! containers for development. [`api::router`] puts an HTTP API in front.

pub mod api;
pub mod backend;
pub mod bench;
pub mod cluster;
pub mod egress;
pub mod manager;
pub mod mcp;
pub mod ui;
