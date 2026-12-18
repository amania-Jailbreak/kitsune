//! Host checker: original inert fixtures only, with optional actual module
//! inspection as bytes. Never maps or executes any input ELF.
//! SPDX-License-Identifier: MIT OR Apache-2.0

#[path = "../src/kmod/elf.rs"]
mod elf;
#[path = "../src/kmod/linux_preflight.rs"]
mod linux_preflight;
use linux_preflight::{inspect, Reject};

fn main() {
    let paths: Vec<_> = std::env::args_os().skip(1).collect();
    assert!((4..=5).contains(&paths.len()));
    let inputs = paths.iter().map(|p| std::fs::read(p).unwrap()).collect::<Vec<_>>();
    let fixture_known = |name: &str| name == "original_helper";
    let fixture_crc = |name: &str| match name {
        "original_helper" => Some(0x1234), "module_layout" => Some(0x9876), _ => None,
    };
    let good = inspect(&inputs[0], fixture_known, fixture_crc).unwrap();
    assert_eq!(good.imports, 1);
    assert_eq!(good.relocations, 3);
    assert!(!good.has_blockers());
    let unknown = inspect(&inputs[0], |_| false, |_| None).unwrap();
    assert_eq!((unknown.unresolved, unknown.unsupported_versions), (1, 2));
    assert_eq!(unknown.example_unresolved, Some("original_helper"));
    assert!(unknown.has_blockers());
    let corrupt_policy = inspect(&inputs[0], fixture_known, |_| Some(0)).unwrap();
    assert_eq!(corrupt_policy.wrong_versions, 2);
    assert!(corrupt_policy.has_blockers());
    assert_eq!(inspect(&inputs[1], fixture_known, fixture_crc), Err(Reject::Vermagic));
    assert_eq!(inspect(&inputs[2], fixture_known, fixture_crc), Err(Reject::Layout));
    let metadata = inspect(&inputs[3], fixture_known, fixture_crc).unwrap();
    assert!(metadata.altinstructions && metadata.jump_labels && metadata.module_parameters
        && metadata.has_blockers());
    assert!(inspect(&inputs[0][..40], fixture_known, fixture_crc).is_err());
    println!("original pinned-profile static fixtures: PASS");
    if let Some(real) = inputs.get(4) {
        // Read the actual current exported *names*, not address values or code.
        let exports = include_str!("../src/kmod/kpi.rs");
        let list = exports.lines().filter_map(|line| line.trim()
            .strip_prefix(r#"KpiSymbol { name: ""#).and_then(|s| s.split('"').next()))
            .collect::<Vec<_>>();
        let verified = inspect(real, |name| list.contains(&name), |_| None).unwrap();
        assert_eq!((verified.imports, verified.unresolved, verified.unsupported_versions), (77, 73, 78));
        assert!(verified.altinstructions && verified.jump_labels && verified.tracing
            && verified.module_parameters && verified.has_blockers());
        println!("real pinned Debian 8139too: REFUSED: {verified:?}");
    }
}
