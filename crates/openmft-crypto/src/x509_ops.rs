use anyhow::{Context, Result, anyhow};
use chrono::{DateTime, Duration, Utc};
use der::{DecodePem, EncodePem};
use pem_rfc7468::LineEnding;
use pkcs8::{DecodePrivateKey, EncodePrivateKey};
use rsa::pkcs1v15;
use rsa::PrivateKey;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::path::Path;
use std::str::FromStr;
use x509_cert::builder::{Builder, CertificateBuilder, profile};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::SubjectPublicKeyInfoOwned;
use x509_cert::time::Validity;
use x509_cert::Certificate;

pub struct GeneratedX509Identity {
    pub cert_pem: String,
    pub key_pem: String,
    pub subject: String,
    pub not_after: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertificateInfo {
    pub subject: String,
    pub issuer: String,
    pub serial_hex: String,
    pub not_before: String,
    pub not_after: String,
    pub days_until_expiry: i64,
    pub expired: bool,
}

/// Generate a self-signed RSA-2048 X.509 certificate suitable for AS2 S/MIME signing & encryption.
pub fn generate_self_signed_rsa_cert(common_name: &str, valid_days: u32) -> Result<GeneratedX509Identity> {
    let mut rng = rand::rng();
    let private_key = PrivateKey::new(&mut rng, 2048).context("RSA-2048 keygen failed")?;
    let signing_key = pkcs1v15::SigningKey::<Sha256>::new(private_key.clone());

    let subject_str = format!("CN={common_name},O=OpenMFT,C=EU");
    let subject = Name::from_str(&subject_str)
        .map_err(|e| anyhow!("invalid X.509 subject '{subject_str}': {e}"))?;

    let mut serial_bytes = [0u8; 16];
    rand::Rng::fill_bytes(&mut rng, &mut serial_bytes);
    serial_bytes[0] &= 0x7F; // positive ASN.1 integer
    if serial_bytes[0] == 0 {
        serial_bytes[0] = 1;
    }
    let serial = SerialNumber::new(&serial_bytes).map_err(|e| anyhow!("serial number: {e}"))?;

    let now = Utc::now();
    let not_after = now + Duration::days(valid_days as i64);
    let validity = Validity::from_now(std::time::Duration::from_secs(
        u64::from(valid_days) * 86_400,
    ))
    .map_err(|e| anyhow!("validity error: {e}"))?;

    let pub_key = private_key.to_public_key();
    let spki = SubjectPublicKeyInfoOwned::from_key(&pub_key)
        .map_err(|e| anyhow!("SPKI encoding error: {e}"))?;

    let cert_profile = profile::cabf::Root::new(false, subject)
        .map_err(|e| anyhow!("root profile init: {e}"))?;

    let builder = CertificateBuilder::new(cert_profile, serial, validity, spki)
        .map_err(|e| anyhow!("certificate builder init: {e}"))?;

    let cert: Certificate = builder
        .build(&signing_key)
        .map_err(|e| anyhow!("certificate signing failed: {e}"))?;

    let cert_pem = cert
        .to_pem(LineEnding::LF)
        .map_err(|e| anyhow!("cert PEM encoding: {e}"))?;
    let key_pem = private_key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| anyhow!("key PEM encoding: {e}"))?
        .to_string();

    Ok(GeneratedX509Identity {
        cert_pem,
        key_pem,
        subject: subject_str,
        not_after,
    })
}

pub fn load_certificate(path: impl AsRef<Path>) -> Result<Certificate> {
    let pem = std::fs::read_to_string(path.as_ref())
        .with_context(|| format!("failed to read cert {:?}", path.as_ref()))?;
    Certificate::from_pem(&pem).map_err(|e| anyhow!("failed to parse X.509 PEM: {e}"))
}

pub fn load_rsa_private_key(path: impl AsRef<Path>) -> Result<PrivateKey> {
    let pem = std::fs::read_to_string(path.as_ref())
        .with_context(|| format!("failed to read private key {:?}", path.as_ref()))?;
    PrivateKey::from_pkcs8_pem(&pem)
        .or_else(|_| rsa::pkcs1::DecodeRsaPrivateKey::from_pkcs1_pem(&pem))
        .map_err(|e| anyhow!("failed to parse RSA private key PEM: {e}"))
}

pub fn inspect_certificate(path: impl AsRef<Path>) -> Result<CertificateInfo> {
    let cert = load_certificate(path)?;
    let tbs = cert.tbs_certificate();
    let nb = tbs.validity().not_before.to_system_time();
    let na = tbs.validity().not_after.to_system_time();
    let nb_dt: DateTime<Utc> = nb.into();
    let na_dt: DateTime<Utc> = na.into();
    let days_until_expiry = (na_dt - Utc::now()).num_days();

    Ok(CertificateInfo {
        subject: tbs.subject().to_string(),
        issuer: tbs.issuer().to_string(),
        serial_hex: hex::encode(tbs.serial_number().as_bytes()),
        not_before: nb_dt.to_rfc3339(),
        not_after: na_dt.to_rfc3339(),
        days_until_expiry,
        expired: days_until_expiry < 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_and_parses_x509_cert() {
        let id = generate_self_signed_rsa_cert("as2.partner.local", 365).unwrap();
        assert!(id.cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(id.key_pem.contains("BEGIN PRIVATE KEY"));

        let cert = Certificate::from_pem(&id.cert_pem).unwrap();
        let key = PrivateKey::from_pkcs8_pem(&id.key_pem).unwrap();
        assert_eq!(cert.tbs_certificate().subject().to_string(), "CN=as2.partner.local,O=OpenMFT,C=EU");
        assert_eq!(rsa::traits::PublicKeyParts::size(&key), 256);
    }
}
