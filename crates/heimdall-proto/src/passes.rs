//! Passes: anonymous tickets that let a room connection in without saying
//! whose it is.
//!
//! A pass is a VOPRF output (RFC 9497, ristretto255 with SHA-512). A
//! logged-in device blinds random inputs, the server evaluates them with
//! the day's key and proves it used that key, and the device unblinds the
//! results. Showing a pass later reveals the input and output, which the
//! server checks against the same key, but the server never saw them before
//! and so cannot tell which account they went to.
//!
//! Each day has its own key, worked out from the server's master secret, and
//! passes from today and yesterday are accepted.

use serde::{Deserialize, Serialize};
use voprf::{
    BlindedElement, EvaluationElement, Group, Proof, Ristretto255, VoprfClient, VoprfServer,
};

type Suite = Ristretto255;

/// Passes one request may ask for.
pub const MAX_PASS_BATCH: usize = 64;

/// Bytes in a pass input.
const INPUT_LEN: usize = 32;

/// Today, as days since 1970 (UTC).
pub fn today() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() / 86_400)
        .unwrap_or(0)
}

/// One day's public pass key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassKey {
    pub day: u64,
    #[serde(with = "crate::b64")]
    pub key: Vec<u8>,
}

/// A pass, shown once to open a room connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pass {
    pub day: u64,
    #[serde(with = "crate::b64")]
    pub input: Vec<u8>,
    #[serde(with = "crate::b64")]
    pub output: Vec<u8>,
}

/// Signed passes: the day, the evaluations, and the proof.
pub type Issued = (u64, Vec<Vec<u8>>, Vec<u8>);

/// The server's side: hands out passes and checks them.
pub struct Issuer {
    master: [u8; 32],
}

impl Issuer {
    pub fn new(master: [u8; 32]) -> Self {
        Issuer { master }
    }

    fn server(&self, day: u64) -> VoprfServer<Suite> {
        let info = format!("heimdall pass day {day}");
        VoprfServer::new_from_seed(&self.master, info.as_bytes())
            .expect("a 32-byte seed always makes a key")
    }

    /// The public keys of the days whose passes are accepted, newest first.
    pub fn keys(&self) -> Vec<PassKey> {
        let day = today();
        [day, day.saturating_sub(1)]
            .into_iter()
            .map(|day| PassKey {
                day,
                key: Suite::serialize_elem(self.server(day).get_public_key()).to_vec(),
            })
            .collect()
    }

    /// Signs blinded inputs with today's key. Returns the day, the
    /// evaluations, and the proof that today's key made them.
    pub fn issue(&self, blinded: &[Vec<u8>]) -> Result<Issued, String> {
        if blinded.is_empty() || blinded.len() > MAX_PASS_BATCH {
            return Err(format!("ask for 1 to {MAX_PASS_BATCH} passes"));
        }
        let elements = blinded
            .iter()
            .map(|b| BlindedElement::<Suite>::deserialize(b))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| "a blinded pass is not valid".to_string())?;
        let day = today();
        let result = self
            .server(day)
            .batch_blind_evaluate(&mut rand::rngs::OsRng, &elements)
            .map_err(|_| "could not sign the passes".to_string())?;
        let evaluated = result
            .messages
            .iter()
            .map(|m| m.serialize().to_vec())
            .collect();
        Ok((day, evaluated, result.proof.serialize().to_vec()))
    }

    /// Whether a pass is one of ours and still current. Whether it was used
    /// before is for the caller to check.
    pub fn check(&self, pass: &Pass) -> bool {
        let day = today();
        if pass.day != day && pass.day.saturating_add(1) != day {
            return false;
        }
        if pass.input.len() != INPUT_LEN {
            return false;
        }
        match self.server(pass.day).evaluate(&pass.input) {
            Ok(output) => constant_time_eq(output.as_slice(), &pass.output),
            Err(_) => false,
        }
    }
}

/// A random challenge for a room connection to sign.
pub fn random_challenge() -> [u8; 32] {
    use rand::RngCore;
    let mut out = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut out);
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The device's side of asking for passes.
pub struct PassRequest {
    inputs: Vec<[u8; INPUT_LEN]>,
    clients: Vec<VoprfClient<Suite>>,
    /// What to send in `PassRequest`.
    pub blinded: Vec<Vec<u8>>,
}

impl PassRequest {
    /// Blinds `count` fresh random inputs.
    pub fn new(count: usize) -> PassRequest {
        use rand::RngCore;
        let mut inputs = Vec::with_capacity(count);
        let mut clients = Vec::with_capacity(count);
        let mut blinded = Vec::with_capacity(count);
        for _ in 0..count.clamp(1, MAX_PASS_BATCH) {
            let mut input = [0u8; INPUT_LEN];
            rand::rngs::OsRng.fill_bytes(&mut input);
            let result = VoprfClient::<Suite>::blind(&input, &mut rand::rngs::OsRng)
                .expect("a 32-byte input is valid");
            inputs.push(input);
            blinded.push(result.message.serialize().to_vec());
            clients.push(result.state);
        }
        PassRequest {
            inputs,
            clients,
            blinded,
        }
    }

    /// Unblinds the server's answer, checking its proof against `key`, the
    /// day's public key. Fails if the server used any other key.
    pub fn finish(
        self,
        day: u64,
        key: &[u8],
        evaluated: &[Vec<u8>],
        proof: &[u8],
    ) -> Result<Vec<Pass>, String> {
        let bad = |what: &str| format!("the server's passes are not valid: {what}");
        if evaluated.len() != self.clients.len() {
            return Err(bad("wrong number"));
        }
        let pk = Suite::deserialize_elem(key).map_err(|_| bad("key"))?;
        let messages = evaluated
            .iter()
            .map(|e| EvaluationElement::<Suite>::deserialize(e))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| bad("evaluation"))?;
        let proof = Proof::<Suite>::deserialize(proof).map_err(|_| bad("proof"))?;
        let outputs =
            VoprfClient::batch_finalize(&self.inputs, &self.clients, &messages, &proof, pk)
                .map_err(|_| bad("proof does not match the day's key"))?;
        outputs
            .zip(&self.inputs)
            .map(|(output, input)| {
                let output = output.map_err(|_| bad("output"))?;
                Ok(Pass {
                    day,
                    input: input.to_vec(),
                    output: output.to_vec(),
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passes_work_once_issued_and_only_from_their_issuer() {
        let issuer = Issuer::new([7; 32]);
        let keys = issuer.keys();
        let request = PassRequest::new(3);
        let (day, evaluated, proof) = issuer.issue(&request.blinded).unwrap();
        assert_eq!(day, keys[0].day);
        let passes = request
            .finish(day, &keys[0].key, &evaluated, &proof)
            .unwrap();
        assert_eq!(passes.len(), 3);
        assert!(passes.iter().all(|p| issuer.check(p)));
        // The inputs the server signed blind are not the ones shown.
        assert!(
            passes
                .iter()
                .all(|p| !request_blinded_contains(&evaluated, &p.input))
        );

        // Tampered, from another server, or out of date: refused.
        let mut forged = passes[0].clone();
        forged.output[0] ^= 1;
        assert!(!issuer.check(&forged));
        assert!(!Issuer::new([8; 32]).check(&passes[0]));
        let mut old = passes[0].clone();
        old.day -= 2;
        assert!(!issuer.check(&old));

        // A server using a different key than the one it published is caught.
        let request = PassRequest::new(1);
        let (day, evaluated, proof) = Issuer::new([9; 32]).issue(&request.blinded).unwrap();
        assert!(
            request
                .finish(day, &keys[0].key, &evaluated, &proof)
                .is_err()
        );
    }

    fn request_blinded_contains(evaluated: &[Vec<u8>], input: &[u8]) -> bool {
        evaluated.iter().any(|e| e.as_slice() == input)
    }
}
