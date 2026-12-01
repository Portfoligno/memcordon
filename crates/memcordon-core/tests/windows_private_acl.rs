use memcordon_core::{
    WINDOWS_WORLD_SID, windows_private_acl_restricting_trustees, windows_sid_is_world,
};

fn sids(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

#[test]
fn world_is_never_a_private_acl_restricting_trustee() {
    let cases: [&[&str]; 5] = [
        &["S-1-1-0", "S-1-5-12"],
        &["S-1-5-12", "S-1-1-0"],
        &["S-1-1-0", "S-1-5-33"],
        &["S-1-5-21-1-2-3-1001", "S-1-1-0", "S-1-5-5-0-1", "S-1-5-11"],
        &["WD", "S-1-5-12", "wd"],
    ];
    for case in cases {
        let trustees = windows_private_acl_restricting_trustees(&sids(case)).unwrap();
        assert!(!trustees.is_empty());
        assert!(trustees.iter().all(|sid| !windows_sid_is_world(sid)));
        assert!(!trustees.iter().any(|sid| sid == WINDOWS_WORLD_SID));
        let expected: Vec<String> = sids(case)
            .into_iter()
            .filter(|sid| !windows_sid_is_world(sid))
            .collect();
        assert_eq!(trustees, expected);
    }
}

#[test]
fn restricted_code_profiles_are_preserved_exactly() {
    for case in [&["S-1-5-12"][..], &["S-1-5-33"], &["S-1-5-11", "S-1-5-12"]] {
        assert_eq!(
            windows_private_acl_restricting_trustees(&sids(case)).unwrap(),
            sids(case)
        );
    }
    assert!(
        windows_private_acl_restricting_trustees(&[])
            .unwrap()
            .is_empty()
    );
}

#[test]
fn world_only_restriction_fails_closed() {
    for case in [&["S-1-1-0"][..], &["S-1-1-0", "WD"]] {
        assert!(windows_private_acl_restricting_trustees(&sids(case)).is_err());
    }
}

#[test]
fn world_detection_is_exact() {
    assert!(windows_sid_is_world("S-1-1-0"));
    assert!(windows_sid_is_world("WD"));
    for other in ["S-1-1-00", "S-1-1-0-0", "S-1-5-12", "S-1-1", "", "WDX"] {
        assert!(!windows_sid_is_world(other));
    }
}
