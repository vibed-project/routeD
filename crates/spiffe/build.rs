// SPDX-License-Identifier: Apache-2.0
//! Build script: compiles `proto/workload.proto` with the pure-Rust `protox`
//! (no system `protoc` in the toolchain container).
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let fds = protox::compile(["proto/workload.proto"], ["proto"])?;
    tonic_prost_build::compile_fds(fds)?;
    Ok(())
}
