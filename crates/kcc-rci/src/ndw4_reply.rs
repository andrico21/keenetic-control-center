//! Parses untrusted ndw4 reply headers before any expensive work.

use core::ops::RangeInclusive;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::header::HeaderMap;
use serde::Deserialize;

use crate::{
    auth_options::{ARGON2_ITERATIONS, ARGON2_MEMORY_KIB},
    ndw4_failure::Fault,
    ndw4_keys::Parameters,
};

/// Local Argon2 ceilings; each may only lower the protocol maximum.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Caps {
    /// Memory ceiling in KiB.
    pub memory_kib: u32,
    /// Iteration ceiling.
    pub iterations: u32,
}

/// A number or a decimal string, preserving strings verbatim for `AuthMessage`.
#[derive(Deserialize)]
#[serde(untagged)]
enum Cost {
    /// JSON integer.
    Number(u32),
    /// Decimal text, potentially with leading zeroes.
    Text(String),
}

impl Cost {
    /// Returns the validated number and original decimal representation.
    ///
    /// # Errors
    /// Rejects empty, nondecimal, overflowing, or out-of-range values.
    fn parse(self, range: RangeInclusive<u32>) -> Result<(u32, String), Fault> {
        let raw = match self {
            Self::Number(number) => number.to_string(),
            Self::Text(text) => text,
        };
        if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(Fault::Cost);
        }
        let value = raw.parse::<u32>().map_err(|_error| Fault::Cost)?;
        if !range.contains(&value) {
            return Err(Fault::Cost);
        }
        Ok((value, raw))
    }
}

/// Raw fields are optional because a rejection may contain only an error.
#[derive(Deserialize)]
pub(crate) struct Reply {
    /// Long error name.
    error: Option<String>,
    /// Short error name.
    #[serde(rename = "e")]
    short_error: Option<String>,
    /// Base64 salt.
    salt: Option<String>,
    /// Combined nonce.
    nonce: Option<String>,
    /// Iteration cost.
    iter: Option<Cost>,
    /// Memory cost.
    memcost: Option<Cost>,
    /// Base64 server signature.
    signature: Option<String>,
}

impl Reply {
    /// Decodes the bounded header and checks both error fields independently.
    ///
    /// # Errors
    /// Rejects missing/malformed headers and server-declared errors without exposing them.
    pub(crate) fn decode(headers: &HeaderMap) -> Result<Self, Fault> {
        let encoded = headers.get("x-ndm-data").ok_or(Fault::NoData)?;
        if encoded.len() > 8192 {
            return Err(Fault::DataTooLong);
        }
        let bytes = STANDARD
            .decode(encoded.as_bytes())
            .map_err(|_error| Fault::NotBase64)?;
        let reply: Self = serde_json::from_slice(&bytes).map_err(|_error| Fault::NotJson)?;
        if [&reply.error, &reply.short_error]
            .iter()
            .any(|field| field.as_ref().is_some_and(|text| !text.is_empty()))
        {
            return Err(Fault::DeviceError);
        }
        Ok(reply)
    }

    /// Parses the challenge and its exact signed representation.
    ///
    /// # Errors
    /// Rejects malformed challenges and costs exceeding the local Argon2 ceilings.
    pub(crate) fn challenge(
        self,
        login: &str,
        client_nonce: &str,
        caps: Caps,
    ) -> Result<Challenge, Fault> {
        let nonce = self.nonce.ok_or(Fault::Nonce)?;
        if !nonce.starts_with(client_nonce) {
            return Err(Fault::Nonce);
        }
        let salt_text = self.salt.ok_or(Fault::Salt)?;
        let salt: [u8; 16] = STANDARD
            .decode(&salt_text)
            .map_err(|_error| Fault::Salt)?
            .try_into()
            .map_err(|_bytes| Fault::Salt)?;
        let (iterations, iter_raw) = self.iter.ok_or(Fault::Cost)?.parse(ARGON2_ITERATIONS)?;
        let (memory, mem_raw) = self.memcost.ok_or(Fault::Cost)?.parse(ARGON2_MEMORY_KIB)?;
        if memory > caps.memory_kib || iterations > caps.iterations {
            return Err(Fault::CostOverCeiling);
        }
        let message = format!(
            "login1={login},nonce1={client_nonce};iter2={iter_raw},memcost2={mem_raw},nonce2={nonce},salt2={salt_text};login3={login},nonce3={nonce}"
        );
        Ok(Challenge {
            nonce,
            message,
            parameters: Parameters {
                salt,
                iterations,
                memory,
            },
        })
    }

    /// Returns a nonempty signature representation for verification.
    ///
    /// # Errors
    /// Rejects a missing or empty server signature.
    pub(crate) fn signature(self) -> Result<String, Fault> {
        self.signature
            .filter(|value| !value.is_empty())
            .ok_or(Fault::SignatureMissing)
    }
}

/// A validated server challenge.
pub(crate) struct Challenge {
    /// Combined nonce, never logged.
    pub nonce: String,
    /// Exact message to sign, never logged.
    pub message: String,
    /// Bounded KDF input.
    pub parameters: Parameters,
}
