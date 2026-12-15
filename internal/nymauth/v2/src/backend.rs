//! Map the catalogue's session and request to Longfellow's public inputs.
use crate::Error;
use longfellow_zk::mdoc::v2::nym;
use siros_zkp_catalogues::{
    catalogue::Config,
    date::Date,
    prover::{ProofFailure, ProofVerifier, Statement},
    system::NymAuthSystem,
    verifier_id::{aes_block, ProverInput, PseudonymValue},
};
use siros_zkp_req::ZkProof;

pub struct Backend {
    system: NymAuthSystem,
    archive: Vec<u8>,
}

impl Backend {
    pub fn load(system: NymAuthSystem, bytes: &[u8]) -> Result<Self, Error> {
        let pin = system.circuit_artifact();
        pin.compressed.check(bytes).map_err(|_| Error::Circuit)?;
        let archive = zstd::bulk::decompress(bytes, pin.content.len).map_err(|_| Error::Circuit)?;
        pin.content.check(&archive).map_err(|_| Error::Circuit)?;
        Ok(Self { system, archive })
    }

    fn check(
        &self,
        s: &Statement<NymAuthSystem>,
        pseudonym: Option<&PseudonymValue>,
        proof: &ZkProof,
    ) -> Result<(), ProofFailure> {
        use ProofFailure::PublicInput;
        if s.system != self.system || !self.system.runs_on(&s.proof_backend) {
            return Err(PublicInput);
        }
        let key = s.issuer.key().sec1();
        p256::PublicKey::from_sec1_bytes(&key).map_err(|_| PublicInput)?;
        let issuer = key
            .strip_prefix(&[4])
            .and_then(|xy| xy.try_into().ok())
            .ok_or(PublicInput)?;
        let e2 = s
            .challenge_digest
            .as_bytes()
            .try_into()
            .map_err(|_| PublicInput)?;

        // Public slots T, E and C are ASCII digits. Unbounded dates use
        // the two sentinels outside the range of real calendar dates.
        let date = |d: Date| format!("{:04}{:02}{:02}", d.year(), d.month(), d.day());
        let earliest = s.earliest.map(date).unwrap_or_else(|| "00000000".into());
        let cutoff = s.cutoff.map(date).unwrap_or_else(|| "99999999".into());
        if earliest > cutoff {
            return Err(PublicInput);
        }
        let seconds = s.proof_time.unix().rem_euclid(86400);
        let mut bytes = format!(
            "{}{:02}{:02}{:02}{earliest}{cutoff}",
            date(s.proof_time.date()),
            seconds / 3600,
            seconds / 60 % 60,
            seconds % 60
        )
        .into_bytes();
        if bytes.len() != 30 || !bytes.iter().all(u8::is_ascii_digit) {
            return Err(PublicInput);
        }
        match (self.system.age_only(), &s.verifier_input, pseudonym) {
            (true, None, None) if s.earliest.is_some() || s.cutoff.is_some() => {}
            (false, Some(input), Some(value)) => {
                bytes.extend(aes_block(
                    &Config::KnownOffenderMatchingSsc,
                    &ProverInput::ZEROS,
                    input,
                ));
                bytes.extend(value.as_bytes());
            }
            _ => return Err(PublicInput),
        }
        // Each byte is allocated least significant bit first by the circuit.
        let hash = bytes
            .iter()
            .flat_map(|b| (0..8).map(move |bit| b >> bit & 1 != 0))
            .collect();
        nym::verify(
            &self.archive,
            &nym::Public { issuer, e2, hash },
            proof.as_bytes(),
        )
        .map_err(|_| ProofFailure::Invalid)
    }
}

impl ProofVerifier<NymAuthSystem> for Backend {
    fn verify(
        &self,
        s: &Statement<NymAuthSystem>,
        pseudonym: &PseudonymValue,
        proof: &ZkProof,
    ) -> Result<(), ProofFailure> {
        self.check(s, Some(pseudonym), proof)
    }

    fn verify_age(
        &self,
        s: &Statement<NymAuthSystem>,
        proof: &ZkProof,
    ) -> Result<(), ProofFailure> {
        self.check(s, None, proof)
    }
}
