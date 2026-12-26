use anyhow::{Context, Result, anyhow};
use pgp::composed::{
    Deserializable, EncryptionCaps, KeyType, Message, MessageBuilder, SecretKeyParamsBuilder,
    SignedPublicKey, SignedSecretKey, SubkeyParamsBuilder,
};
use pgp::crypto::ecc_curve::ECCCurve;
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::types::{KeyDetails, Password};
use std::io::{Cursor, Read};
use std::path::Path;

const MAX_PGP_OUTPUT_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB decompression-bomb cap

pub struct GeneratedPgpKeypair {
    pub fingerprint: String,
    pub public_key_armored: String,
    pub secret_key_armored: String,
}

/// Generate a modern OpenPGP keypair (Ed25519 primary/signing + Curve25519 encryption subkey).
/// Fully interoperable with GnuPG 2.2+ and enterprise MFT tools.
pub fn generate_keypair(user_id: &str) -> Result<GeneratedPgpKeypair> {
    let mut sign_sub = SubkeyParamsBuilder::default();
    sign_sub
        .key_type(KeyType::Ed25519Legacy)
        .can_sign(true)
        .can_encrypt(EncryptionCaps::None)
        .can_authenticate(false);

    let mut enc_sub = SubkeyParamsBuilder::default();
    enc_sub
        .key_type(KeyType::ECDH(ECCCurve::Curve25519Legacy))
        .can_sign(false)
        .can_encrypt(EncryptionCaps::All)
        .can_authenticate(false);

    let mut key_params = SecretKeyParamsBuilder::default();
    key_params
        .key_type(KeyType::Ed25519Legacy)
        .can_certify(true)
        .can_sign(true)
        .can_encrypt(EncryptionCaps::None)
        .primary_user_id(user_id.to_string())
        .subkeys(vec![
            sign_sub.build().map_err(|e| anyhow!("sign subkey params: {e}"))?,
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

pub fn parse_public_key(data: &[u8]) -> Result<SignedPublicKey> {
    let (key, _) = SignedPublicKey::from_reader_single(Cursor::new(data))
        .context("failed to parse OpenPGP public key")?;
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

/// Encrypt bytes to an OpenPGP public key (AES-256 SEIPDv1, compatible with GnuPG & MOVEit/GoAnywhere).
pub fn encrypt_bytes(public_key: &SignedPublicKey, plaintext: &[u8], armor: bool) -> Result<Vec<u8>> {
    let mut rng = rand::rng();
    let mut builder = MessageBuilder::from_bytes("", plaintext.to_vec())
        .seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256);

    if let Some(sub) = public_key
        .public_subkeys
        .iter()
        .find(|sk| sk.algorithm().can_encrypt())
    {
        builder
            .encrypt_to_key(&mut rng, sub)
            .context("failed to encrypt to OpenPGP encryption subkey")?;
    } else if public_key.primary_key.algorithm().can_encrypt() {
        builder
            .encrypt_to_key(&mut rng, &public_key.primary_key)
            .context("failed to encrypt to OpenPGP primary key")?;
    } else {
        return Err(anyhow!("no encryption-capable key found in OpenPGP certificate"));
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
    let mut decrypted = msg
        .decrypt(&pw, secret_key)
        .context("failed to decrypt OpenPGP message")?;
    if decrypted.is_compressed() {
        decrypted = decrypted
            .decompress()
            .context("failed to decompress decrypted OpenPGP payload")?;
    }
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

    if let Some(sub) = secret_key
        .secret_subkeys
        .iter()
        .find(|sk| sk.algorithm().can_sign())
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
    let (mut msg, _) = Message::from_reader(Cursor::new(signed_msg))
        .context("failed to parse signed OpenPGP message")?;
    if msg.is_compressed() {
        msg = msg
            .decompress()
            .context("failed to decompress signed OpenPGP message")?;
    }
    let data = read_message_bounded(&mut msg)?;

    // Try verifying against primary key or any signing subkey
    if msg.verify(&public_key.primary_key).is_ok() {
        return Ok(data);
    }
    for sub in &public_key.public_subkeys {
        if msg.verify(sub).is_ok() {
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
