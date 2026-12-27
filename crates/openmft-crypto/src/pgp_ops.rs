use anyhow::{Context, Result, anyhow};
use pgp::composed::{
    Deserializable, EncryptionCaps, KeyType, Message, MessageBuilder, SecretKeyParamsBuilder,
    SignedPublicKey, SignedSecretKey, SubkeyParamsBuilder,
};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::types::{KeyDetails, Password};
use std::io::{Cursor, Read};
use std::path::Path;

const MAX_PGP_OUTPUT_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB decompression-bomb cap
const MAX_PGP_DECOMPRESS_LAYERS: usize = 4;
const MAX_SIG_FUTURE_SKEW_SECS: i64 = 300; // 5 minutes clock-skew tolerance

pub struct GeneratedPgpKeypair {
    pub fingerprint: String,
    pub public_key_armored: String,
    pub secret_key_armored: String,
}

/// Generate a universally interoperable OpenPGP RSA-2048 keypair (primary signing + encryption subkey).
/// Verified interoperable across GnuPG 2.2/2.4+, BouncyCastle, MOVEit, and GoAnywhere.
pub fn generate_keypair(user_id: &str) -> Result<GeneratedPgpKeypair> {
    let mut enc_sub = SubkeyParamsBuilder::default();
    enc_sub
        .key_type(KeyType::Rsa(2048))
        .can_sign(false)
        .can_encrypt(EncryptionCaps::All)
        .can_authenticate(false);

    let mut key_params = SecretKeyParamsBuilder::default();
    key_params
        .key_type(KeyType::Rsa(2048))
        .can_certify(true)
        .can_sign(true)
        .can_encrypt(EncryptionCaps::None)
        .primary_user_id(user_id.to_string())
        .subkeys(vec![
            enc_sub.build().map_err(|e| anyhow!("enc subkey params: {e}"))?,
        ]);

    let mut rng = rand::rng();
    let params = key_params
        .build()
        .map_err(|e| anyhow!("secret key params: {e}"))?;
    let secret_key = params
        .generate(&mut rng)
        .context("failed to generate OpenPGP secret key")?;
    let public_key = SignedPublicKey::from(secret_key.clone());

    let fingerprint = hex::encode(secret_key.fingerprint().as_bytes());
    let public_key_armored = public_key
        .to_armored_string(Default::default())
        .context("failed to armor public key")?;
    let secret_key_armored = secret_key
        .to_armored_string(Default::default())
        .context("failed to armor secret key")?;

    Ok(GeneratedPgpKeypair {
        fingerprint,
        public_key_armored,
        secret_key_armored,
    })
}

pub fn load_public_key(path: impl AsRef<Path>) -> Result<SignedPublicKey> {
    let data = std::fs::read(path.as_ref())
        .with_context(|| format!("failed to read PGP public key {:?}", path.as_ref()))?;
    parse_public_key(&data)
}

/// Select the most recent valid, non-revoked primary self-signature by creation timestamp (RFC 4880/9580).
/// Excludes any User ID whose latest self-signature is a `CertRevocation`.
fn latest_primary_self_signature(public_key: &SignedPublicKey) -> Option<&pgp::packet::Signature> {
    let direct_iter = public_key.details.direct_signatures.iter().filter(|s| {
        !matches!(
            s.typ(),
            Some(pgp::packet::SignatureType::KeyRevocation)
                | Some(pgp::packet::SignatureType::CertRevocation)
        )
    });
    let user_iter = public_key.details.users.iter().filter_map(|u| {
        let latest = u
            .signatures
            .iter()
            .max_by_key(|s| s.created().map(|t| t.as_secs()).unwrap_or(0))?;
        if matches!(
            latest.typ(),
            Some(pgp::packet::SignatureType::KeyRevocation)
                | Some(pgp::packet::SignatureType::CertRevocation)
        ) {
            None
        } else {
            Some(latest)
        }
    });
    direct_iter
        .chain(user_iter)
        .max_by_key(|s| s.created().map(|t| t.as_secs()).unwrap_or(0))
}

fn is_primary_key_valid(public_key: &SignedPublicKey, now_secs: i64) -> Result<()> {
    if !public_key.details.revocation_signatures.is_empty() {
        return Err(anyhow!("OpenPGP primary key has been revoked"));
    }
    let Some(sig) = latest_primary_self_signature(public_key) else {
        return Err(anyhow!(
            "OpenPGP primary key has no valid positive self-signature"
        ));
    };
    let created_secs = i64::from(public_key.primary_key.created_at().as_secs());
    if let Some(exp) = sig.key_expiration_time()
        && let Some(secs) = exp.as_secs()
        && secs > 0
        && now_secs > created_secs + i64::from(secs)
    {
        return Err(anyhow!("OpenPGP primary key has expired"));
    }
    Ok(())
}

fn primary_key_allows_encrypt(public_key: &SignedPublicKey) -> bool {
    latest_primary_self_signature(public_key).is_some_and(|s| {
        let f = s.key_flags();
        f.encrypt_comms() || f.encrypt_storage()
    })
}

fn primary_key_allows_sign(public_key: &SignedPublicKey) -> bool {
    latest_primary_self_signature(public_key).is_some_and(|s| s.key_flags().sign())
}

pub fn parse_public_key(data: &[u8]) -> Result<SignedPublicKey> {
    let (key, _) = SignedPublicKey::from_reader_single(Cursor::new(data))
        .context("failed to parse OpenPGP public key")?;
    key.verify_bindings()
        .context("OpenPGP public key failed self-signature/binding verification")?;
    is_primary_key_valid(&key, chrono::Utc::now().timestamp())?;
    Ok(key)
}

pub fn load_secret_key(path: impl AsRef<Path>) -> Result<SignedSecretKey> {
    let data = std::fs::read(path.as_ref())
        .with_context(|| format!("failed to read PGP secret key {:?}", path.as_ref()))?;
    parse_secret_key(&data)
}

pub fn parse_secret_key(data: &[u8]) -> Result<SignedSecretKey> {
    let (key, _) = SignedSecretKey::from_reader_single(Cursor::new(data))
        .context("failed to parse OpenPGP secret key")?;
    Ok(key)
}

fn latest_subkey_binding_signature(
    signatures: &[pgp::packet::Signature],
) -> Option<&pgp::packet::Signature> {
    signatures
        .iter()
        .filter(|s| s.typ() != Some(pgp::packet::SignatureType::SubkeyRevocation))
        .max_by_key(|s| s.created().map(|t| t.as_secs()).unwrap_or(0))
}

fn is_subkey_usable(sub: &pgp::composed::SignedPublicSubKey, now: chrono::DateTime<chrono::Utc>) -> bool {
    // Reject any subkey carrying a revocation signature
    if sub
        .signatures
        .iter()
        .any(|s| s.typ() == Some(pgp::packet::SignatureType::SubkeyRevocation))
    {
        return false;
    }
    // Check expiration on the latest binding signature (allows renewed subkeys)
    let created_secs = i64::from(sub.key.created_at().as_secs());
    let now_secs = now.timestamp();
    if let Some(sig) = latest_subkey_binding_signature(&sub.signatures)
        && let Some(exp) = sig.key_expiration_time()
        && let Some(secs) = exp.as_secs()
        && secs > 0
        && now_secs > created_secs + i64::from(secs)
    {
        return false;
    }
    true
}

fn subkey_allows_encrypt(sub: &pgp::composed::SignedPublicSubKey) -> bool {
    latest_subkey_binding_signature(&sub.signatures).is_some_and(|s| {
        let f = s.key_flags();
        f.encrypt_comms() || f.encrypt_storage()
    })
}

fn subkey_allows_sign(sub: &pgp::composed::SignedPublicSubKey) -> bool {
    latest_subkey_binding_signature(&sub.signatures).is_some_and(|s| s.key_flags().sign())
}

fn secret_subkey_allows_sign(
    sub: &pgp::composed::SignedSecretSubKey,
    now_secs: i64,
) -> bool {
    if sub
        .signatures
        .iter()
        .any(|s| s.typ() == Some(pgp::packet::SignatureType::SubkeyRevocation))
    {
        return false;
    }
    let Some(sig) = latest_subkey_binding_signature(&sub.signatures) else {
        return false;
    };
    if !sig.key_flags().sign() {
        return false;
    }
    let created_secs = i64::from(sub.key.created_at().as_secs());
    if let Some(exp) = sig.key_expiration_time()
        && let Some(secs) = exp.as_secs()
        && secs > 0
        && now_secs > created_secs + i64::from(secs)
    {
        return false;
    }
    true
}

fn is_signature_hash_strong(sig: &pgp::packet::Signature) -> bool {
    matches!(
        sig.hash_alg(),
        Some(
            HashAlgorithm::Sha256
                | HashAlgorithm::Sha384
                | HashAlgorithm::Sha512
                | HashAlgorithm::Sha3_256
                | HashAlgorithm::Sha3_512
        )
    )
}

fn is_signature_time_valid(sig: &pgp::packet::Signature, now_secs: i64) -> bool {
    // RFC 4880 §5.2.3.4 / RFC 9580 §5.2.3.11: signature creation time is mandatory
    let Some(created) = sig.created() else {
        return false;
    };
    let created_secs = i64::from(created.as_secs());
    if created_secs > now_secs + MAX_SIG_FUTURE_SKEW_SECS {
        return false;
    }
    if let Some(exp) = sig.signature_expiration_time()
        && let Some(secs) = exp.as_secs()
        && secs > 0
        && now_secs > created_secs + i64::from(secs)
    {
        return false;
    }
    true
}

/// Recursively unwrap up to `MAX_PGP_DECOMPRESS_LAYERS` `CompressedData` layers — including
/// `CompressedData` nested inside `Message::Signed` — and fail closed unless the innermost
/// layer is a `Literal` data packet (rejecting nested `Encrypted` or unknown layers).
fn decompress_to_literal_bounded<'a>(mut msg: Message<'a>) -> Result<Message<'a>> {
    for _ in 0..MAX_PGP_DECOMPRESS_LAYERS {
        if msg
            .literal_data_header()
            .context("failed to inspect OpenPGP message layer")?
            .is_some()
        {
            return Ok(msg);
        }
        let tag = msg
            .packet_header()
            .context("failed to inspect OpenPGP packet header")?
            .tag();
        if tag == pgp::types::Tag::CompressedData {
            msg = msg
                .decompress()
                .context("failed to decompress OpenPGP payload")?;
        } else {
            return Err(anyhow!(
                "OpenPGP message contains unsupported nested packet layer ({tag:?})"
            ));
        }
    }
    if msg
        .literal_data_header()
        .context("failed to inspect OpenPGP message layer after decompression")?
        .is_some()
    {
        Ok(msg)
    } else {
        Err(anyhow!(
            "OpenPGP message exceeded maximum nested compression depth ({MAX_PGP_DECOMPRESS_LAYERS}) or is not literal data"
        ))
    }
}

/// Encrypt bytes to an OpenPGP public key (AES-256 SEIPDv1, compatible with GnuPG & MOVEit/GoAnywhere).
pub fn encrypt_bytes(public_key: &SignedPublicKey, plaintext: &[u8], armor: bool) -> Result<Vec<u8>> {
    let now = chrono::Utc::now();
    is_primary_key_valid(public_key, now.timestamp())?;
    let mut rng = rand::rng();
    let mut builder = MessageBuilder::from_bytes("", plaintext.to_vec())
        .seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256);

    if let Some(sub) = public_key.public_subkeys.iter().find(|sk| {
        sk.algorithm().can_encrypt() && subkey_allows_encrypt(sk) && is_subkey_usable(sk, now)
    }) {
        builder
            .encrypt_to_key(&mut rng, sub)
            .context("failed to encrypt to OpenPGP encryption subkey")?;
    } else if public_key.primary_key.algorithm().can_encrypt()
        && primary_key_allows_encrypt(public_key)
    {
        builder
            .encrypt_to_key(&mut rng, &public_key.primary_key)
            .context("failed to encrypt to OpenPGP primary key")?;
    } else {
        return Err(anyhow!(
            "no valid, non-revoked encryption-capable key found in OpenPGP certificate"
        ));
    }

    if armor {
        let armored = builder
            .to_armored_string(&mut rng, Default::default())
            .context("failed to produce armored PGP ciphertext")?;
        Ok(armored.into_bytes())
    } else {
        builder
            .to_vec(&mut rng)
            .context("failed to produce binary PGP ciphertext")
    }
}

/// Decrypt an OpenPGP message (armored or binary) using the given secret key.
pub fn decrypt_bytes(
    secret_key: &SignedSecretKey,
    passphrase: Option<&str>,
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let (msg, _) = Message::from_reader(Cursor::new(ciphertext))
        .context("failed to parse OpenPGP message")?;
    let pw = Password::from(passphrase.unwrap_or(""));
    let decrypted = msg
        .decrypt(&pw, secret_key)
        .context("failed to decrypt OpenPGP message")?;
    let mut decrypted = decompress_to_literal_bounded(decrypted)?;
    read_message_bounded(&mut decrypted)
}

fn read_message_bounded(msg: &mut Message<'_>) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut limited = msg.take(MAX_PGP_OUTPUT_BYTES + 1);
    limited
        .read_to_end(&mut out)
        .context("failed to extract plaintext from OpenPGP message")?;
    if out.len() as u64 > MAX_PGP_OUTPUT_BYTES {
        return Err(anyhow!(
            "OpenPGP payload exceeded maximum safety limit ({MAX_PGP_OUTPUT_BYTES} bytes)"
        ));
    }
    Ok(out)
}

/// Create a signed OpenPGP message (binary or armored).
pub fn sign_bytes(
    secret_key: &SignedSecretKey,
    passphrase: Option<&str>,
    payload: &[u8],
    armor: bool,
) -> Result<Vec<u8>> {
    let mut rng = rand::rng();
    let pw = Password::from(passphrase.unwrap_or(""));
    let mut builder = MessageBuilder::from_bytes("", payload.to_vec());

    // Only pick a non-revoked, non-expired subkey explicitly flagged with KeyFlags::Sign;
    // otherwise sign with primary key
    let now_secs = chrono::Utc::now().timestamp();
    if let Some(sub) = secret_key
        .secret_subkeys
        .iter()
        .find(|sk| sk.algorithm().can_sign() && secret_subkey_allows_sign(sk, now_secs))
    {
        builder.sign(&sub.key, pw, HashAlgorithm::Sha256);
    } else {
        builder.sign(&secret_key.primary_key, pw, HashAlgorithm::Sha256);
    }

    if armor {
        let armored = builder
            .to_armored_string(&mut rng, Default::default())
            .context("failed to armor signed OpenPGP message")?;
        Ok(armored.into_bytes())
    } else {
        builder
            .to_vec(&mut rng)
            .context("failed to serialize signed OpenPGP message")
    }
}

/// Verify a signed OpenPGP message and return the verified inner payload.
pub fn verify_bytes(public_key: &SignedPublicKey, signed_msg: &[u8]) -> Result<Vec<u8>> {
    let (msg, _) = Message::from_reader(Cursor::new(signed_msg))
        .context("failed to parse signed OpenPGP message")?;
    let mut msg = decompress_to_literal_bounded(msg)?;
    let data = read_message_bounded(&mut msg)?;

    let now = chrono::Utc::now();
    let now_secs = now.timestamp();
    is_primary_key_valid(public_key, now_secs)?;
    // Verify against primary key (if signing-flagged) or any valid signing-flagged subkey,
    // and enforce strong digest algorithm (SHA-256/384/512/SHA3) + creation/expiration validity.
    if primary_key_allows_sign(public_key)
        && let Ok(sig) = msg.verify(&public_key.primary_key)
        && is_signature_hash_strong(sig)
        && is_signature_time_valid(sig, now_secs)
    {
        return Ok(data);
    }
    for sub in &public_key.public_subkeys {
        if sub.algorithm().can_sign()
            && subkey_allows_sign(sub)
            && is_subkey_usable(sub, now)
            && let Ok(sig) = msg.verify(sub)
            && is_signature_hash_strong(sig)
            && is_signature_time_valid(sig, now_secs)
        {
            return Ok(data);
        }
    }
    Err(anyhow!("OpenPGP signature verification failed"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pgp_encrypt_decrypt_and_sign_verify_roundtrip() {
        let kp = generate_keypair("OpenMFT Test <test@openmft.local>").unwrap();
        let pub_key = parse_public_key(kp.public_key_armored.as_bytes()).unwrap();
        let sec_key = parse_secret_key(kp.secret_key_armored.as_bytes()).unwrap();

        let plaintext = b"UNB+UNOA:3+SENDER+RECEIVER+261226:1200+1'UNZ+0+1'";
        let encrypted = encrypt_bytes(&pub_key, plaintext, true).unwrap();
        assert!(std::str::from_utf8(&encrypted)
            .unwrap()
            .contains("BEGIN PGP MESSAGE"));

        let decrypted = decrypt_bytes(&sec_key, None, &encrypted).unwrap();
        assert_eq!(decrypted, plaintext);

        let signed = sign_bytes(&sec_key, None, plaintext, true).unwrap();
        let verified = verify_bytes(&pub_key, &signed).unwrap();
        assert_eq!(verified, plaintext);

        // Unsigned literal OpenPGP message MUST be rejected by verify_bytes
        let mut rng = rand::rng();
        let unsigned = MessageBuilder::from_bytes("", plaintext.to_vec())
            .to_vec(&mut rng)
            .unwrap();
        assert!(
            verify_bytes(&pub_key, &unsigned).is_err(),
            "unsigned OpenPGP literal message must fail signature verification"
        );
    }
}
