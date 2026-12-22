// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Full Rust `wificond` binary entrypoint (SM8735 NEON + HW CRC32C optimized).

fn main() {
    wificond_rs::run_daemon();
}
