//! Narrow C boundary for a verifier that already has an authenticated session
//! and an external issuer trust service. No credential, seed or signing API.
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;
use serde_json::{json, Value};
use siros_mdoc::SessionTranscript;
use siros_openid4vp::{cbor::Value as Cbor, ids::ClientId};
mod backend;
use backend::Backend;
use siros_zkp_catalogues::{
    date::DateTime,
    presenter::Session,
    system::NymAuthSystem,
    verifier_id::{Intermediary, VerifierId},
    verify::{check_presentation, verify_for_issuer, Tolerance, VerifyInput},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    query: Value,
    metadata: Value,
    transcript: String,
    verifier: String,
    now: i64,
    skew: u32,
    max_age: u32,
}

#[derive(Clone, Copy)]
#[repr(i32)]
enum Error {
    Rejected = -1,
    Session = -2,
    Circuit = -3,
    Fault = -4,
}

fn run(
    request: &[u8],
    presentation: &[u8],
    approved: &[u8],
    archive: &[u8],
) -> Result<Value, Error> {
    let r: Request = serde_json::from_slice(request).map_err(|_| Error::Session)?;
    let now = DateTime::from_unix(r.now).ok_or(Error::Session)?;
    let tolerance = Tolerance::seconds(r.skew, r.max_age);
    let id = ClientId::parse(&r.verifier).map_err(|_| Error::Session)?;
    let session = Session {
        transcript: SessionTranscript::decode(
            STANDARD.decode(&r.transcript).map_err(|_| Error::Session)?,
        )
        .map_err(|_| Error::Session)?,
        verifier_id: VerifierId::x509_san_dns(&id, Intermediary::Absent)
            .map_err(|_| Error::Session)?,
    };
    let checked =
        check_presentation(&r.query, &r.metadata, presentation).map_err(|_| Error::Rejected)?;
    let system = checked.system();
    if !matches!(
        system,
        NymAuthSystem::LongfellowV07
            | NymAuthSystem::LongfellowV07Item
            | NymAuthSystem::LongfellowV07Age
            | NymAuthSystem::LongfellowV07ItemAge
    ) || !tolerance.admits(now, checked.proof_time())
    {
        return Err(Error::Rejected);
    }
    // Inspection gives Go just enough to run the PDP and resolve a local pin.
    // No holder-supplied result crosses the boundary before verification.
    if approved.is_empty() && archive.is_empty() {
        return Ok(
            json!({"system":system.id().as_str(), "issuer":STANDARD.encode(checked.issuer_der())}),
        );
    }
    if approved.is_empty() || approved != checked.issuer_der() {
        return Err(Error::Rejected);
    }
    let verifier = Backend::load(system, archive)?;
    let input = VerifyInput {
        query: &r.query,
        client_metadata: &r.metadata,
        session: &session,
        presentation,
        now,
        tolerance,
        trust_anchors: &[],
    };
    let result = verify_for_issuer(&input, &verifier, approved).map_err(|_| Error::Rejected)?;
    let mut nyms = serde_json::Map::new();
    for (key, value) in result.results {
        match value {
            Cbor::Bytes(bytes) if bytes.len() == 32 && !system.age_only() => {
                nyms.insert(
                    key.as_str().to_owned(),
                    Value::String(STANDARD.encode(bytes)),
                );
            }
            _ => return Err(Error::Rejected),
        }
    }
    Ok(json!({
        "system":result.system.id().as_str(),
        "time":result.proof_time.unix(),
        "reqSet":result.req_set.map(|index| index.as_u64()),
        "age":checked.asserts_age(),
        "pseudonyms":nyms
    }))
}

/// Run the structural precheck (empty approved and archive) or the full proof
/// check. The positive return is the number of JSON bytes written.
/// Negative codes distinguish a refusal, a bad session, a pin fault and a panic.
///
/// # Safety
/// For this synchronous call each nonempty input must point to a readable slice
/// of the specified length, and out to a disjoint writable buffer of capacity cap.
/// No input pointer is stored or returned.
#[no_mangle]
pub unsafe extern "C" fn siros_nym_v2(
    req: *const u8,
    req_len: usize,
    token: *const u8,
    token_len: usize,
    der: *const u8,
    der_len: usize,
    archive: *const u8,
    archive_len: usize,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let attempt = std::panic::catch_unwind(|| {
        // SAFETY: the C caller owns all buffers for the duration of this call.
        let read = |ptr: *const u8, len: usize| {
            if len == 0 {
                Ok(&[][..])
            } else if ptr.is_null() || len > 2 * 1024 * 1024 {
                Err(Error::Fault)
            } else {
                Ok(unsafe { std::slice::from_raw_parts(ptr, len) })
            }
        };
        let value = run(
            read(req, req_len)?,
            read(token, token_len)?,
            read(der, der_len)?,
            read(archive, archive_len)?,
        )?;
        let data = serde_json::to_vec(&value).map_err(|_| Error::Fault)?;
        if out.is_null() || cap < data.len() {
            return Err(Error::Fault);
        }
        let count = i32::try_from(data.len()).map_err(|_| Error::Fault)?;
        unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), out, data.len()) };
        Ok(count)
    });
    attempt
        .unwrap_or(Err(Error::Fault))
        .unwrap_or_else(|e| e as i32)
}
