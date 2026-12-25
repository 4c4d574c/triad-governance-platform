use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    hmac,
    rand::{SecureRandom, SystemRandom},
};

/// RFC 6238 time-based one-time passwords: 30 second steps, six digits.
const STEP: u64 = 30;
const DIGITS: u32 = 6;

pub fn generate_secret() -> [u8; 20] {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut secret = [0u8; 20];
    SystemRandom::new()
        .fill(&mut secret)
        .expect("secure random generator unavailable");
    secret
}

fn code_at(secret: &[u8], counter: u64) -> u32 {
    let tag = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, secret),
        &counter.to_be_bytes(),
    );
    let digest = tag.as_ref();
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let binary = u32::from_be_bytes([
        digest[offset],
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]) & 0x7fff_ffff;
    binary % 10u32.pow(DIGITS)
}

/// Accepts the current step and its two neighbours to tolerate clock drift,
/// returning the matched step so callers can reject replayed codes.
pub fn verify_step(secret: &[u8], raw: &str, now_unix: u64) -> Option<u64> {
    let Ok(code) = raw.trim().parse::<u32>() else {
        return None;
    };
    if raw.trim().len() != DIGITS as usize {
        return None;
    }
    let counter = now_unix / STEP;
    (counter.saturating_sub(1)..=counter + 1).find(|step| code_at(secret, *step) == code)
}

pub fn verify(secret: &[u8], raw: &str, now_unix: u64) -> bool {
    verify_step(secret, raw, now_unix).is_some()
}

pub fn current_code(secret: &[u8], now_unix: u64) -> String {
    format!(
        "{:0width$}",
        code_at(secret, now_unix / STEP),
        width = DIGITS as usize
    )
}

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Base32 without padding, the form authenticator apps expect for manual entry.
pub fn base32(secret: &[u8]) -> String {
    let mut out = String::new();
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for byte in secret {
        buffer = (buffer << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buffer >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

/// Loads a 32-byte base64url key for encrypting TOTP secrets at rest.
pub fn key_from_base64(raw: &str) -> Result<LessSafeKey, &'static str> {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    let bytes = URL_SAFE_NO_PAD
        .decode(raw.trim())
        .map_err(|_| "TRIAD_TOTP_KEY must be base64url without padding")?;
    if bytes.len() != 32 {
        return Err("TRIAD_TOTP_KEY must decode to 32 bytes");
    }
    let key = UnboundKey::new(&AES_256_GCM, &bytes).map_err(|_| "invalid TOTP key")?;
    Ok(LessSafeKey::new(key))
}

/// Encrypts a TOTP secret when a key is configured. The stored format is
/// version byte 1, 12-byte nonce, AES-256-GCM ciphertext and tag. A missing key
/// preserves the legacy plaintext format for development and migration.
pub fn seal_secret(secret: &[u8], key: Option<&LessSafeKey>) -> Result<Vec<u8>, &'static str> {
    let Some(key) = key else {
        return Ok(secret.to_vec());
    };
    let mut nonce = [0u8; 12];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| "secure random generator unavailable")?;
    let mut sealed = secret.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::empty(),
        &mut sealed,
    )
    .map_err(|_| "TOTP secret encryption failed")?;
    let mut out = Vec::with_capacity(1 + nonce.len() + sealed.len());
    out.push(1);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// Reads legacy 20-byte plaintext secrets or the versioned encrypted format.
pub fn open_secret(raw: &[u8], key: Option<&LessSafeKey>) -> Result<Vec<u8>, &'static str> {
    if raw.len() == 20 {
        return Ok(raw.to_vec());
    }
    if raw.first() != Some(&1) || raw.len() < 1 + 12 + 16 {
        return Err("invalid encrypted TOTP secret");
    }
    let Some(key) = key else {
        return Err("TOTP encryption key is not configured");
    };
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&raw[1..13]);
    let mut ciphertext = raw[13..].to_vec();
    let plaintext = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::empty(),
            &mut ciphertext,
        )
        .map_err(|_| "TOTP secret decryption failed")?;
    Ok(plaintext.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    #[test]
    fn encrypted_secret_round_trips_and_legacy_plaintext_still_reads() {
        let key = key_from_base64(&URL_SAFE_NO_PAD.encode([7u8; 32])).unwrap();
        let secret = [9u8; 20];
        let sealed = seal_secret(&secret, Some(&key)).unwrap();
        assert_ne!(sealed.as_slice(), secret.as_slice());
        assert_eq!(open_secret(&sealed, Some(&key)).unwrap(), secret);
        assert_eq!(open_secret(&secret, None).unwrap(), secret);
        assert!(open_secret(&sealed, None).is_err());
    }
}
