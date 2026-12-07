#![forbid(unsafe_code)]
//! Cordon GPUI desktop companion library.
//!
//! Provides the 5-Gate Sandbox Policy Inspector, 6-Profile Quick Launcher,
//! L3-L7 Egress Allow/Deny Rule Evaluator with JSON Audit Export, and live
//! `:8095` Control Plane client.

pub mod control_plane;
pub mod model;
pub mod ui;
