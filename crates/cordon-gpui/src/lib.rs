#![forbid(unsafe_code)]
//! Cordon GPUI desktop companion library.
//!
//! Provides the 5-Gate Sandbox Policy Inspector, 6-Profile Quick Launcher,
//! L3-L7 Egress Allow/Deny Rule Evaluator with JSON Audit Export, live
//! `:8095` Control Plane client, Interactive Terminal, and MicroVM Manager.

pub mod control_plane;
pub mod microvm;
pub mod model;
pub mod terminal;
pub mod ui;
pub mod ui_tabs;
