# Software Bill of Materials (SBOM): cordon

| Field | Value |
| --- | --- |
| Project | `cordon` |
| Portfolio | `foss` |
| Layer | `L0_foundations` |
| Version | `2.0.0` |
| Project License | `AGPL-3.0-only` |
| GA Status | GA Ready |
| Upstream Repository | https://github.com/py-centric/cordon |
| Generated At | `2026-12-25T17:53:18Z` |
| Scanners | `trivy 0.77.0 + syft 1.57.2` (trivy+syft) |
| CVE Scan Status | `offline-scanned` |
| Machine-Readable Exports | `sbom.cdx.json` (CycloneDX 1.5 merged), `sbom.spdx.json` (SPDX 2.3) |

## Summary

| Metric | Count |
| --- | ---: |
| Total Components | 885 |
| Direct Dependencies | 28 |
| Transitive Dependencies | 857 |
| Permissive Licenses | 371 |
| Weak Copyleft Licenses | 0 |
| Strong Copyleft Licenses | 0 |
| Unknown / Unasserted Licenses | 514 |

## Ecosystem Breakdown

| Ecosystem | Components |
| --- | ---: |
| `cargo` | 798 |
| `github-actions` | 5 |
| `other` | 15 |
| `pub` | 67 |

## Dependency Inventory

| Name | Version | Ecosystem | Scope | License | Tier | Source |
| --- | --- | --- | --- | --- | --- | --- |
| `anyhow` | `1.0.104` | `cargo` | `direct` | `MIT OR Apache-2.0` | `permissive` | `trivy+syft` |
| `anyhow` | `1.0.105` | `cargo` | `direct` | `MIT OR Apache-2.0` | `permissive` | `trivy+syft` |
| `axum` | `0.8.9` | `cargo` | `direct` | `MIT` | `permissive` | `trivy+syft` |
| `base64` | `0.22.1` | `cargo` | `direct` | `MIT OR Apache-2.0` | `permissive` | `trivy+syft` |
| `base64` | `0.23.1` | `cargo` | `direct` | `MIT OR Apache-2.0` | `permissive` | `trivy+syft` |
| `chrono` | `0.4.45` | `cargo` | `direct` | `MIT OR Apache-2.0` | `permissive` | `trivy+syft` |
| `clap` | `4.6.10` | `cargo` | `direct` | `MIT OR Apache-2.0` | `permissive` | `trivy+syft` |
| `clap` | `4.6.7` | `cargo` | `direct` | `MIT OR Apache-2.0` | `permissive` | `trivy+syft` |
| `clap_complete` | `4.6.11` | `cargo` | `direct` | `MIT OR Apache-2.0` | `permissive` | `trivy+syft` |
| `crossterm` | `0.28.1` | `cargo` | `direct` | `MIT` | `permissive` | `trivy+syft` |
| `http-body-util` | `0.1.5` | `cargo` | `direct` | `MIT` | `permissive` | `trivy+syft` |
| `hyper` | `1.12.0` | `cargo` | `direct` | `MIT` | `permissive` | `trivy+syft` |
| `hyper` | `1.13.0` | `cargo` | `direct` | `MIT` | `permissive` | `trivy+syft` |
| `hyper-util` | `0.1.21` | `cargo` | `direct` | `MIT` | `permissive` | `trivy+syft` |
| `nix` | `0.32.0` | `cargo` | `direct` | `MIT` | `permissive` | `trivy+syft` |
| `ratatui` | `0.29.0` | `cargo` | `direct` | `MIT` | `permissive` | `trivy+syft` |
| `regex` | `1.13.1` | `cargo` | `direct` | `MIT OR Apache-2.0` | `permissive` | `trivy+syft` |
| `regex` | `1.13.2` | `cargo` | `direct` | `MIT OR Apache-2.0` | `permissive` | `trivy+syft` |
| `serde` | `1.0.229` | `cargo` | `direct` | `MIT OR Apache-2.0` | `permissive` | `trivy+syft` |
| `serde` | `1.0.230` | `cargo` | `direct` | `MIT OR Apache-2.0` | `permissive` | `trivy+syft` |
| `serde_json` | `1.0.157` | `cargo` | `direct` | `MIT OR Apache-2.0` | `permissive` | `trivy+syft` |
| `thiserror` | `2.0.21` | `cargo` | `direct` | `MIT OR Apache-2.0` | `permissive` | `trivy+syft` |
| `thiserror` | `1.0.69` | `cargo` | `direct` | `MIT OR Apache-2.0` | `permissive` | `trivy+syft` |
| `tokio` | `1.53.3` | `cargo` | `direct` | `MIT` | `permissive` | `trivy+syft` |
| `tokio` | `1.54.1` | `cargo` | `direct` | `MIT` | `permissive` | `trivy+syft` |
| `tracing` | `0.1.44` | `cargo` | `direct` | `MIT` | `permissive` | `trivy+syft` |
| `uuid` | `1.26.1` | `cargo` | `direct` | `Apache-2.0 OR MIT` | `permissive` | `trivy+syft` |
| `uuid` | `1.29.3` | `cargo` | `direct` | `Apache-2.0 OR MIT` | `permissive` | `trivy+syft` |
| `accesskit` | `0.24.1` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `accesskit_atspi_common` | `0.19.1` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `accesskit_consumer` | `0.38.0` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `accesskit_macos` | `0.26.3` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `accesskit_unix` | `0.22.1` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `accesskit_windows` | `0.34.0` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `addr2line` | `0.27.1` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `adler2` | `2.0.1` | `cargo` | `transitive` | `0BSD OR MIT OR Apache-2.0` | `permissive` | `trivy+syft` |
| `aes` | `0.8.4` | `cargo` | `transitive` | `MIT OR Apache-2.0` | `permissive` | `trivy+syft` |
| `ahash` | `0.8.15` | `cargo` | `transitive` | `MIT OR Apache-2.0` | `permissive` | `trivy+syft` |
| `aho-corasick` | `1.1.5` | `cargo` | `transitive` | `Unlicense OR MIT` | `permissive` | `trivy+syft` |
| `aligned` | `0.4.3` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `aligned-vec` | `0.6.4` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `alloca` | `0.4.0` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `allocator-api2` | `0.2.21` | `cargo` | `transitive` | `MIT OR Apache-2.0` | `permissive` | `trivy+syft` |
| `allocator-api2` | `0.2.22` | `cargo` | `transitive` | `MIT OR Apache-2.0` | `permissive` | `trivy+syft` |
| `android_system_properties` | `0.1.6` | `cargo` | `transitive` | `MIT OR Apache-2.0` | `permissive` | `trivy+syft` |
| `anes` | `0.1.6` | `cargo` | `transitive` | `MIT OR Apache-2.0` | `permissive` | `trivy+syft` |
| `anstream` | `1.0.0` | `cargo` | `transitive` | `MIT OR Apache-2.0` | `permissive` | `trivy+syft` |
| `anstyle` | `1.0.14` | `cargo` | `transitive` | `MIT OR Apache-2.0` | `permissive` | `trivy+syft` |
| `anstyle` | `1.0.15` | `cargo` | `transitive` | `MIT OR Apache-2.0` | `permissive` | `trivy+syft` |
| `anstyle-parse` | `1.0.0` | `cargo` | `transitive` | `MIT OR Apache-2.0` | `permissive` | `trivy+syft` |
| `anstyle-query` | `1.1.5` | `cargo` | `transitive` | `MIT OR Apache-2.0` | `permissive` | `trivy+syft` |
| `anstyle-wincon` | `3.0.11` | `cargo` | `transitive` | `MIT OR Apache-2.0` | `permissive` | `trivy+syft` |
| `arbitrary` | `1.5.0` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `arg_enum_proc_macro` | `0.3.4` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `arrayref` | `0.3.9` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `arrayvec` | `0.7.9` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `as-raw-xcb-connection` | `1.0.1` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `as-slice` | `0.2.1` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `ash` | `0.38.0+1.3.281` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `ashpd` | `0.13.13` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `async-broadcast` | `0.7.2` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `async-channel` | `2.5.0` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `async-executor` | `1.14.1` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `async-fs` | `2.2.0` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `async-io` | `2.6.0` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `async-lock` | `3.5.0` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `async-net` | `2.0.0` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `async-process` | `2.5.0` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `async-recursion` | `1.2.0` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `async-signal` | `0.2.14` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `async-task` | `4.7.1` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `async-trait` | `0.1.92` | `cargo` | `transitive` | `MIT OR Apache-2.0` | `permissive` | `trivy+syft` |
| `atomic` | `0.5.3` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `atomic-waker` | `1.1.2` | `cargo` | `transitive` | `Apache-2.0 OR MIT` | `permissive` | `trivy+syft` |
| `atspi` | `0.29.0` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `atspi-common` | `0.13.0` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `atspi-proxies` | `0.13.0` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `autocfg` | `1.5.1` | `cargo` | `transitive` | `Apache-2.0 OR MIT` | `permissive` | `trivy+syft` |
| `av-scenechange` | `0.14.1` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `av1-grain` | `0.2.5` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `avif-serialize` | `0.8.9` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `aws-lc-rs` | `1.19.0` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `aws-lc-sys` | `0.47.0` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `axum-core` | `0.5.6` | `cargo` | `transitive` | `MIT` | `permissive` | `trivy+syft` |
| `backtrace` | `0.3.77` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `bench_metrics` | `0.1.0` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `bit-set` | `0.11.1` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `bit-vec` | `0.10.2` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `bit_field` | `0.10.4` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `bitflags` | `2.13.2` | `cargo` | `transitive` | `MIT OR Apache-2.0` | `permissive` | `trivy+syft` |
| `bitstream-io` | `4.10.0` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `block-buffer` | `0.10.4` | `cargo` | `transitive` | `MIT OR Apache-2.0` | `permissive` | `trivy+syft` |
| `block-padding` | `0.3.3` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `block2` | `0.5.1` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `block2` | `0.6.2` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `blocking` | `1.7.0` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `borsh` | `1.8.1` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `borsh-derive` | `1.8.1` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `built` | `0.8.1` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `bumpalo` | `3.20.3` | `cargo` | `transitive` | `MIT OR Apache-2.0` | `permissive` | `trivy+syft` |
| `bumpalo` | `3.20.4` | `cargo` | `transitive` | `MIT OR Apache-2.0` | `permissive` | `trivy+syft` |
| `bytemuck` | `1.25.2` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `bytemuck_derive` | `1.12.1` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `byteorder` | `1.5.0` | `cargo` | `transitive` | `Unlicense OR MIT` | `permissive` | `trivy+syft` |
| `byteorder-lite` | `0.1.0` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `bytes` | `1.12.1` | `cargo` | `transitive` | `MIT` | `permissive` | `trivy+syft` |
| `bytes` | `1.12.2` | `cargo` | `transitive` | `MIT` | `permissive` | `trivy+syft` |
| `c-enum` | `0.2.3` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `calloop` | `0.14.5` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `calloop-wayland-source` | `0.4.1` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `cassowary` | `0.3.0` | `cargo` | `transitive` | `MIT / Apache-2.0` | `permissive` | `trivy+syft` |
| `cast` | `0.3.0` | `cargo` | `transitive` | `MIT OR Apache-2.0` | `permissive` | `trivy+syft` |
| `castaway` | `0.2.4` | `cargo` | `transitive` | `MIT` | `permissive` | `trivy+syft` |
| `cbc` | `0.1.2` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `cbindgen` | `0.28.0` | `cargo` | `transitive` | `NOASSERTION` | `unknown` | `trivy+syft` |
| `cc` | `1.12.0` | `cargo` | `transitive` | `MIT OR Apache-2.0` | `permissive` | `trivy+syft` |
| `cc` | `1.7.0` | `cargo` | `transitive` | `MIT OR Apache-2.0` | `permissive` | `trivy+syft` |
| `cfg-if` | `1.0.5` | `cargo` | `transitive` | `MIT OR Apache-2.0` | `permissive` | `trivy+syft` |
| `cfg_aliases` | `0.2.2` | `cargo` | `transitive` | `MIT` | `permissive` | `trivy+syft` |
| `chacha20` | `0.10.2` | `cargo` | `transitive` | `MIT OR Apache-2.0` | `permissive` | `trivy+syft` |

Showing 120 of 885 components. See `sbom.cdx.json` and `sbom.spdx.json` for the complete list.
