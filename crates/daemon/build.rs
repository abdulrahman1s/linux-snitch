use libbpf_cargo::SkeletonBuilder;
use std::{env, path::PathBuf};

fn main() {
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("set by Cargo")).join("snitch.skel.rs");
    SkeletonBuilder::new()
        .source("bpf/snitch.bpf.c")
        .clang_args(["-Wall", "-Wno-unused-function", "-mcpu=v3"])
        .build_and_generate(out)
        .expect("compile the eBPF program with clang");
    println!("cargo::rerun-if-changed=bpf");
}
