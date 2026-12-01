//! Default-object policy for the trusted fixture's own newly restricted token.
use std::io;
use std::mem::{offset_of, size_of};

use memcordon_core::WindowsCallerTokenEnvelopeV1;
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, HANDLE, LUID};
use windows_sys::Win32::Security::{
    ACL, GetTokenInformation, SID_AND_ATTRIBUTES, SetTokenInformation, TOKEN_DEFAULT_DACL,
    TOKEN_GROUPS, TOKEN_STATISTICS, TokenDefaultDacl, TokenPrimary, TokenRestrictedSids,
    TokenStatistics,
};
use windows_sys::Win32::System::SystemServices::{SE_GROUP_ENABLED, SE_GROUP_USE_FOR_DENY_ONLY};

use super::fixture_default_dacl::{self as policy, MAX_ACL_BYTES, RESTRICTED_CODE_SID};

const TOKEN_QUERY_BOUND: usize = 64 * 1024;
const WORLD_SID: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];

struct Query {
    words: Vec<usize>,
    length: usize,
}

struct NativeFailure {
    operation: &'static str,
    class: i32,
    cause: io::Error,
}

impl std::fmt::Display for NativeFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "fixture default-DACL operation={}; class={}; kind={:?}; raw-os-error={:?}",
            self.operation,
            self.class,
            self.cause.kind(),
            self.cause.raw_os_error()
        )
    }
}

impl std::fmt::Debug for NativeFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, formatter)
    }
}

impl std::error::Error for NativeFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cause)
    }
}

fn native_failure(operation: &'static str, class: i32, cause: io::Error) -> io::Error {
    io::Error::new(
        cause.kind(),
        NativeFailure {
            operation,
            class,
            cause,
        },
    )
}

fn query(token: HANDLE, class: i32) -> io::Result<Query> {
    let mut required = 0;
    // SAFETY: sizing query only writes the returned length.
    let sized =
        unsafe { GetTokenInformation(token, class, std::ptr::null_mut(), 0, &mut required) };
    if sized != 0 {
        return Err(io::Error::other(format!(
            "fixture default-DACL sizing unexpectedly succeeded: class={class}; required={required}"
        )));
    }
    let cause = io::Error::last_os_error();
    if cause.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
        return Err(native_failure("GetTokenInformation-size", class, cause));
    }
    if required == 0 || required as usize > TOKEN_QUERY_BOUND {
        return Err(io::Error::other("fixture token query exceeds finite bound"));
    }
    let mut words = vec![0usize; (required as usize).div_ceil(size_of::<usize>())];
    let mut actual = required;
    // SAFETY: aligned storage covers the exact advertised native capacity.
    if unsafe {
        GetTokenInformation(
            token,
            class,
            words.as_mut_ptr().cast(),
            required,
            &mut actual,
        )
    } == 0
    {
        return Err(native_failure(
            "GetTokenInformation-read",
            class,
            io::Error::last_os_error(),
        ));
    }
    if actual == 0 || actual > required {
        return Err(io::Error::other(
            "fixture token query returned an invalid extent",
        ));
    }
    Ok(Query {
        words,
        length: actual as usize,
    })
}

fn pointer_range(query: &Query, pointer: *const u8, length: usize) -> io::Result<usize> {
    let offset = (pointer as usize)
        .checked_sub(query.words.as_ptr() as usize)
        .ok_or_else(|| io::Error::other("fixture token pointer precedes native query"))?;
    if offset
        .checked_add(length)
        .is_none_or(|end| end > query.length)
    {
        return Err(io::Error::other(
            "fixture token pointer exceeds returned native extent",
        ));
    }
    Ok(offset)
}

fn default_acl(token: HANDLE) -> io::Result<Option<Vec<u8>>> {
    let captured = query(token, TokenDefaultDacl)?;
    if captured.length < size_of::<TOKEN_DEFAULT_DACL>() {
        return Err(io::Error::other("fixture default-DACL header is truncated"));
    }
    // SAFETY: the fixed header is inside the checked aligned query buffer.
    let header = unsafe {
        captured
            .words
            .as_ptr()
            .cast::<TOKEN_DEFAULT_DACL>()
            .read_unaligned()
    };
    if header.DefaultDacl.is_null() {
        return Ok(None);
    }
    pointer_range(&captured, header.DefaultDacl.cast(), size_of::<ACL>())?;
    // SAFETY: the complete ACL header was admitted inside the live query.
    let acl = unsafe { header.DefaultDacl.read_unaligned() };
    let length = usize::from(acl.AclSize);
    if !(size_of::<ACL>()..=MAX_ACL_BYTES).contains(&length) {
        return Err(io::Error::other(
            "fixture default-DACL exceeds supported finite extent",
        ));
    }
    pointer_range(&captured, header.DefaultDacl.cast(), length)?;
    // SAFETY: the entire admitted ACL remains owned by captured for this copy.
    Ok(Some(
        unsafe { std::slice::from_raw_parts(header.DefaultDacl.cast::<u8>(), length) }.to_vec(),
    ))
}

fn require_restricted_code(token: HANDLE) -> io::Result<()> {
    require_restricting_sids(token, &[RESTRICTED_CODE_SID])
}

// Expected SIDs are in canonical binary order.
fn require_restricting_sids(token: HANDLE, expected: &[&[u8]]) -> io::Result<()> {
    let captured = query(token, TokenRestrictedSids)?;
    let offset = offset_of!(TOKEN_GROUPS, Groups);
    if captured.length < offset + expected.len() * size_of::<SID_AND_ATTRIBUTES>() {
        return Err(io::Error::other(
            "fixture restricting SID inventory is truncated",
        ));
    }
    // SAFETY: the fixed count is within the checked allocation.
    let count = unsafe { captured.words.as_ptr().cast::<u32>().read_unaligned() } as usize;
    if count != expected.len() {
        return Err(io::Error::other(
            "fixture restricting SID count differs from the expected profile",
        ));
    }
    let mut observed = Vec::with_capacity(count);
    for index in 0..count {
        // SAFETY: the complete entry array is within the returned extent.
        let group = unsafe {
            captured
                .words
                .as_ptr()
                .cast::<u8>()
                .add(offset)
                .cast::<SID_AND_ATTRIBUTES>()
                .add(index)
                .read_unaligned()
        };
        if group.Attributes & SE_GROUP_ENABLED as u32 == 0
            || group.Attributes & SE_GROUP_USE_FOR_DENY_ONLY as u32 != 0
        {
            return Err(io::Error::other("fixture restricting SID is not enabled"));
        }
        pointer_range(&captured, group.Sid.cast(), RESTRICTED_CODE_SID.len())?;
        // SAFETY: both expected SIDs have one subauthority and this prefix is
        // within the live query. Exact comparison also checks that SID header.
        observed.push(unsafe {
            std::slice::from_raw_parts(group.Sid.cast::<u8>(), RESTRICTED_CODE_SID.len())
        });
    }
    observed.sort_unstable();
    if observed != expected {
        return Err(io::Error::other(
            "fixture restricting SIDs differ from the expected profile",
        ));
    }
    Ok(())
}

fn luid(value: LUID) -> u64 {
    (u64::from(value.HighPart as u32) << 32) | u64::from(value.LowPart)
}

#[derive(Debug, Eq, PartialEq)]
struct StableToken {
    envelope: WindowsCallerTokenEnvelopeV1,
    token_id: u64,
    expiration: i64,
    group_count: u32,
    privilege_count: u32,
}

#[derive(Debug, Eq, PartialEq)]
pub(super) struct Snapshot {
    stable: StableToken,
    modified_id: u64,
    default_acl: Option<Vec<u8>>,
}

impl Snapshot {
    pub(super) fn envelope(&self) -> &WindowsCallerTokenEnvelopeV1 {
        &self.stable.envelope
    }

    pub(super) fn stable_eq(&self, other: &Self) -> bool {
        self.stable == other.stable && self.default_acl == other.default_acl
    }

    /// A newly created primary token can have a distinct token object id.
    /// Its effective envelope and default ACL must still match the held input.
    pub(super) fn same_input(&self, other: &Self) -> bool {
        self.stable.envelope == other.stable.envelope
            && self.stable.expiration == other.stable.expiration
            && self.stable.group_count == other.stable.group_count
            && self.stable.privilege_count == other.stable.privilege_count
            && self.default_acl == other.default_acl
    }
    pub(super) fn default_acl(&self) -> Option<&[u8]> {
        self.default_acl.as_deref()
    }
    pub(super) fn measurement(&self) -> serde_json::Value {
        use sha2::Digest;
        let default_acl_sha256 = self
            .default_acl
            .as_deref()
            .map(|bytes| -> [u8; 32] { sha2::Sha256::digest(bytes).into() });
        serde_json::json!({"envelope":self.stable.envelope,"token_id":self.stable.token_id,
            "expiration":self.stable.expiration,"group_count":self.stable.group_count,"privilege_count":self.stable.privilege_count,
            "modified_id":self.modified_id,"default_acl_bytes":self.default_acl.as_ref().map(Vec::len),
            "default_acl_sha256":default_acl_sha256})
    }
    pub(super) fn input_summary(
        &self,
    ) -> Result<memcordon_core::NativeTokenSummaryV1, &'static str> {
        memcordon_core::NativeTokenSummaryV1::from_envelope(&self.stable.envelope).map(|summary| {
            summary.with_counts(self.stable.group_count, self.stable.privilege_count)
        })
    }
}

pub(super) fn snapshot(token: HANDLE) -> io::Result<Snapshot> {
    let envelope =
        memcordon_windows_launch_core::query_token_envelope(token).map_err(io::Error::other)?;
    let captured = query(token, TokenStatistics)?;
    if captured.length < size_of::<TOKEN_STATISTICS>() {
        return Err(io::Error::other("fixture token statistics are truncated"));
    }
    // SAFETY: the complete statistics are covered by the checked query extent.
    let statistics = unsafe {
        captured
            .words
            .as_ptr()
            .cast::<TOKEN_STATISTICS>()
            .read_unaligned()
    };
    if statistics.TokenType != TokenPrimary
        || envelope.token_type != TokenPrimary as u32
        || envelope.authentication_id != luid(statistics.AuthenticationId)
    {
        return Err(io::Error::other(
            "fixture requires an actual matching primary token",
        ));
    }
    // Primary-token ImpersonationLevel is undefined and is intentionally not
    // observed; the canonical envelope already handles its applicable role.
    Ok(Snapshot {
        stable: StableToken {
            envelope,
            token_id: luid(statistics.TokenId),
            expiration: statistics.ExpirationTime,
            group_count: statistics.GroupCount,
            privilege_count: statistics.PrivilegeCount,
        },
        modified_id: luid(statistics.ModifiedId),
        default_acl: default_acl(token)?,
    })
}

pub(super) fn prepare(source: HANDLE, restricted: HANDLE) -> io::Result<()> {
    prepare_planned(source, restricted, |_, before| {
        require_restricted_code(restricted)?;
        policy::plan(before.default_acl())
    })
}

pub(super) fn prepare_detached_owner_probe(source: HANDLE, restricted: HANDLE) -> io::Result<()> {
    prepare_planned(source, restricted, |_, before| {
        require_restricting_sids(restricted, &[WORLD_SID, RESTRICTED_CODE_SID])?;
        policy::plan(before.default_acl())
    })
}

/// `user` is the measured binary user SID from the qualified compiler source.
pub(super) fn prepare_reduced(source: HANDLE, derived: HANDLE, user: &[u8]) -> io::Result<()> {
    prepare_planned(source, derived, |source_before, before| {
        if before.envelope().user_sid != source_before.envelope().user_sid {
            return Err(io::Error::other(
                "fixture source and reduced token users differ",
            ));
        }
        policy::plan_principal(before.default_acl(), user)
    })
}

/// Change only a private derived token, then verify both token objects.
fn prepare_planned(
    source: HANDLE,
    derived: HANDLE,
    planner: impl FnOnce(&Snapshot, &Snapshot) -> io::Result<Vec<u8>>,
) -> io::Result<()> {
    if source == derived {
        return Err(io::Error::other(
            "fixture source and derived tokens must be distinct",
        ));
    }
    let source_before = snapshot(source)?;
    let before = snapshot(derived)?;
    if source_before.stable.token_id == before.stable.token_id {
        return Err(io::Error::other(
            "fixture preparation cannot mutate the original token object",
        ));
    }
    let expected = planner(&source_before, &before)?;
    let changed = before.default_acl.as_deref() != Some(expected.as_slice());
    if changed {
        set_private_default_acl(derived, &expected)?;
    }
    let after = snapshot(derived)?;
    let source_after = snapshot(source)?;
    if before.stable != after.stable
        || after.default_acl.as_deref() != Some(expected.as_slice())
        || (!changed && before.modified_id != after.modified_id)
    {
        return Err(io::Error::other(
            "fixture default-DACL readback or unchanged security differs",
        ));
    }
    if source_before != source_after {
        return Err(io::Error::other(
            "original fixture source token changed during private preparation",
        ));
    }
    Ok(())
}

/// The caller owns an unshared, freshly derived token and checked ACL bytes.
fn set_private_default_acl(token: HANDLE, expected: &[u8]) -> io::Result<()> {
    // Native ACL storage must be aligned and live through synchronous copy.
    let mut storage = vec![0usize; expected.len().div_ceil(size_of::<usize>())];
    // SAFETY: the planner's bytes fit the aligned backing allocation.
    unsafe {
        std::ptr::copy_nonoverlapping(
            expected.as_ptr(),
            storage.as_mut_ptr().cast::<u8>(),
            expected.len(),
        )
    };
    let selected = TOKEN_DEFAULT_DACL {
        DefaultDacl: storage.as_mut_ptr().cast(),
    };
    // SAFETY: the checked native ACL and header remain live until return.
    if unsafe {
        SetTokenInformation(
            token,
            TokenDefaultDacl,
            (&selected as *const TOKEN_DEFAULT_DACL).cast(),
            size_of::<TOKEN_DEFAULT_DACL>() as u32,
        )
    } == 0
    {
        return Err(native_failure(
            "SetTokenInformation-private-fixture",
            TokenDefaultDacl,
            io::Error::last_os_error(),
        ));
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../../tests/private/fixture_default_dacl_native.rs"]
mod native_tests;
