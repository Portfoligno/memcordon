//! Private Windows object DACL trustees derived from a target token.
//!
//! A restricted token's restricting SIDs are exact token evidence. They are
//! not, by themselves, an authorization to grant every listed SID access to a
//! provider-private object. In particular, World (`Everyone`, `S-1-1-0`) can be
//! present in a restricted caller's `SidsToRestrict` for process startup, but
//! must never become a private desktop, pipe, section, process, or thread ACE.

/// The well-known World (`Everyone`) SID.
pub const WINDOWS_WORLD_SID: &str = "S-1-1-0";

/// Select the restricting SIDs that may be granted in a private object DACL.
///
/// World is always removed. Windows `AccessCheck` grants a restricted token
/// only when both its normal SIDs and its restricting SIDs are allowed; another
/// granted restricting SID such as Restricted Code (`S-1-5-12`) satisfies the
/// restricting pass without granting World. If a restricted token would have
/// no remaining restricting trustee, the policy fails closed.
pub fn windows_private_acl_restricting_trustees(
    restricting_sids: &[String],
) -> Result<Vec<String>, &'static str> {
    let trustees: Vec<String> = restricting_sids
        .iter()
        .filter(|sid| !windows_sid_is_world(sid))
        .cloned()
        .collect();
    if trustees.is_empty() && !restricting_sids.is_empty() {
        return Err("restricted target has no non-World restricting trustee for private DACLs");
    }
    Ok(trustees)
}

/// Whether a string SID denotes World, accepting the SDDL alias as well.
pub fn windows_sid_is_world(sid: &str) -> bool {
    sid == WINDOWS_WORLD_SID || sid.eq_ignore_ascii_case("WD")
}
