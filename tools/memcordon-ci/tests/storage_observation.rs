use memcordon_ci::storage_observation::snapshot;
use std::time::Instant;

#[test]
fn expired_observations_are_bounded_nonfatal_and_inventory_is_optional() {
    let root = tempfile::tempdir().unwrap();
    let deadline = Instant::now();
    let expired = snapshot(root.path(), None, true, deadline);
    assert_eq!(expired["format"], "memcordon.storage-observation");
    assert_eq!(expired["version"], 1);
    assert_eq!(expired["inventory_work_limit_ms"], 100);
    assert_eq!(expired["inventory_requested"], true);
    assert_eq!(expired["workspace"]["status"], "cutoff");
    assert_eq!(expired["roles"][0]["inventory"]["time_truncated"], true);
    assert_eq!(expired["roles"][0]["inventory"]["entries"], 0);

    let brief = snapshot(root.path(), None, false, deadline);
    assert_eq!(brief["inventory_requested"], false);
    assert!(brief["roles"][0]["inventory"].is_null());
}
