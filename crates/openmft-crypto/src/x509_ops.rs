use anyhow::{Context, Result, anyhow};
use chrono::{DateTime, Duration, Utc};
use const_oid::db::rfc5280::{ID_KP_CLIENT_AUTH, ID_KP_SERVER_AUTH};
use der::{DecodePem, EncodePem};
use pem_rfc7468::LineEnding;
use pkcs8::{DecodePrivateKey, EncodePrivateKey};
use rsa::pkcs1v15;
use rsa::PrivateKey;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use spki::SubjectPublicKeyInfoRef;
use std::net::IpAddr;
use std::path::Path;
use std::str::FromStr;
use x509_cert::builder::profile::{self, BuilderProfile};
use x509_cert::builder::{Builder, CertificateBuilder};
use x509_cert::certificate::TbsCertificate;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages,
    SubjectAltName, SubjectKeyIdentifier,
};
use x509_cert::ext::{Extension, ToExtension};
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

pub struct GeneratedTlsBundle {
    pub ca_cert_pem: String,
    pub cert_pem: String,
    pub key_pem: String,
    pub subject: String,
    pub not_after: DateTime<Utc>,
}

struct TlsLeafProfile {
    issuer: Name,
    subject: Name,
    san: Vec<GeneralName>,
}

impl BuilderProfile for TlsLeafProfile {
    fn get_issuer(&self, _subject: &Name) -> Name {
        self.issuer.clone()
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        spk: SubjectPublicKeyInfoRef<'_>,
        issuer_spk: SubjectPublicKeyInfoRef<'_>,
        tbs: &TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<Extension>> {
        let mut exts = Vec::new();
        let subj = tbs.subject();
        exts.push(
            BasicConstraints {
                ca: false,
                path_len_constraint: None,
            }
            .to_extension(subj, &exts)?,
        );
        exts.push(
            KeyUsage(KeyUsages::DigitalSignature | KeyUsages::KeyEncipherment)
                .to_extension(subj, &exts)?,
        );
        exts.push(
            ExtendedKeyUsage(vec![ID_KP_SERVER_AUTH, ID_KP_CLIENT_AUTH])
                .to_extension(subj, &exts)?,
        );
        exts.push(SubjectKeyIdentifier::try_from(spk)?.to_extension(subj, &exts)?);
        exts.push(AuthorityKeyIdentifier::try_from(issuer_spk)?.to_extension(subj, &exts)?);
        if !self.san.is_empty() {
            exts.push(SubjectAltName(self.san.clone()).to_extension(subj, &exts)?);
        }
        Ok(exts)
    }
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
pub fn generate_self_signed_rsa_cert(
    common_name: &str,
    valid_days: u32,
) -> Result<GeneratedX509Identity> {
    generate_self_signed_tls_cert(common_name, &[common_name], &[], valid_days)
}

const MAX_CERT_VALID_DAYS: u32 = 36_500; // 100 years (safe within ASN.1 GeneralizedTime & chrono)

fn compute_cert_validity(valid_days: u32) -> Result<(DateTime<Utc>, Validity)> {
    if valid_days == 0 || valid_days > MAX_CERT_VALID_DAYS {
        return Err(anyhow!(
            "certificate valid_days ({valid_days}) must be between 1 and {MAX_CERT_VALID_DAYS}"
        ));
    }
    let now = Utc::now();
    let delta = Duration::try_days(i64::from(valid_days))
        .ok_or_else(|| anyhow!("invalid certificate duration: {valid_days} days"))?;
    let not_after = now
        .checked_add_signed(delta)
        .ok_or_else(|| anyhow!("certificate validity timestamp overflow"))?;
    let validity = Validity::from_now(std::time::Duration::from_secs(
        u64::from(valid_days) * 86_400,
    ))
    .map_err(|e| anyhow!("validity: {e}"))?;
    Ok((not_after, validity))
}

/// Generate an RFC 5280-compliant 2-tier PKI (Root CA + signed End-Entity TLS Server Certificate)
/// with `BasicConstraints(ca=false)`, `serverAuth` EKU, and Subject Alternative Names (DNS + IP),
/// accepted strictly by `rustls-webpki` without disabling certificate verification.
pub fn generate_ca_signed_tls_cert(
    common_name: &str,
    san_dns: &[&str],
    san_ips: &[IpAddr],
    valid_days: u32,
) -> Result<GeneratedTlsBundle> {
    let (not_after, validity) = compute_cert_validity(valid_days)?;
    let mut rng = rand::rng();
    let ca_key = PrivateKey::new(&mut rng, 2048).context("CA RSA-2048 keygen failed")?;
    let ca_signer = pkcs1v15::SigningKey::<Sha256>::new(ca_key.clone());
    let ca_subject = Name::from_str(&format!("CN={common_name} Root CA,O=OpenMFT,C=EU"))
        .map_err(|e| anyhow!("CA subject: {e}"))?;

    let random_serial = |rng: &mut rand::rngs::ThreadRng| -> Result<SerialNumber> {
        let mut serial_bytes = [0u8; 16];
        rand::Rng::fill_bytes(rng, &mut serial_bytes);
        serial_bytes[0] &= 0x7F;
        if serial_bytes[0] == 0 {
            serial_bytes[0] = 1;
        }
        SerialNumber::new(&serial_bytes).map_err(|e| anyhow!("serial number: {e}"))
    };

    let ca_pub = ca_key.to_public_key();
    let ca_spki = SubjectPublicKeyInfoOwned::from_key(&ca_pub)
        .map_err(|e| anyhow!("CA SPKI: {e}"))?;
    let ca_profile = profile::cabf::Root::new(false, ca_subject.clone())
        .map_err(|e| anyhow!("CA profile: {e}"))?;
    let ca_cert: Certificate =
        CertificateBuilder::new(ca_profile, random_serial(&mut rng)?, validity, ca_spki)
            .map_err(|e| anyhow!("CA builder: {e}"))?
            .build(&ca_signer)
            .map_err(|e| anyhow!("CA sign: {e}"))?;

    // End-entity leaf certificate signed by CA
    let leaf_key = PrivateKey::new(&mut rng, 2048).context("Leaf RSA-2048 keygen failed")?;
    let leaf_pub = leaf_key.to_public_key();
    let leaf_spki = SubjectPublicKeyInfoOwned::from_key(&leaf_pub)
        .map_err(|e| anyhow!("Leaf SPKI: {e}"))?;

    let leaf_subject_str = format!("CN={common_name},O=OpenMFT,C=EU");
    let leaf_subject = Name::from_str(&leaf_subject_str)
        .map_err(|e| anyhow!("Leaf subject: {e}"))?;

    let mut san = Vec::new();
    for dns in san_dns {
        if let Ok(ia5) = der::asn1::Ia5String::new(dns) {
            san.push(GeneralName::DnsName(ia5));
        }
    }
    for ip in san_ips {
        let octets: Vec<u8> = match ip {
            IpAddr::V4(v4) => v4.octets().to_vec(),
            IpAddr::V6(v6) => v6.octets().to_vec(),
        };
        if let Ok(os) = der::asn1::OctetString::new(octets) {
            san.push(GeneralName::IpAddress(os));
        }
    }

    let leaf_profile = TlsLeafProfile {
        issuer: ca_subject,
        subject: leaf_subject,
        san,
    };
    let leaf_cert: Certificate =
        CertificateBuilder::new(leaf_profile, random_serial(&mut rng)?, validity, leaf_spki)
            .map_err(|e| anyhow!("Leaf builder: {e}"))?
            .build(&ca_signer)
            .map_err(|e| anyhow!("Leaf sign: {e}"))?;

    Ok(GeneratedTlsBundle {
        ca_cert_pem: ca_cert
            .to_pem(LineEnding::LF)
            .map_err(|e| anyhow!("CA PEM: {e}"))?,
        cert_pem: leaf_cert
            .to_pem(LineEnding::LF)
            .map_err(|e| anyhow!("Leaf PEM: {e}"))?,
        key_pem: leaf_key
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|e| anyhow!("Leaf key PEM: {e}"))?
            .to_string(),
        subject: leaf_subject_str,
        not_after,
    })
}

/// Generate a self-signed RSA-2048 X.509 certificate with Subject Alternative Names (DNS + IP).
pub fn generate_self_signed_tls_cert(
    common_name: &str,
    san_dns: &[&str],
    san_ips: &[IpAddr],
    valid_days: u32,
) -> Result<GeneratedX509Identity> {
    let (not_after, validity) = compute_cert_validity(valid_days)?;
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

    let pub_key = private_key.to_public_key();
    let spki = SubjectPublicKeyInfoOwned::from_key(&pub_key)
        .map_err(|e| anyhow!("SPKI encoding error: {e}"))?;

    let cert_profile = profile::cabf::Root::new(false, subject)
        .map_err(|e| anyhow!("root profile init: {e}"))?;

    let mut builder = CertificateBuilder::new(cert_profile, serial, validity, spki)
        .map_err(|e| anyhow!("certificate builder init: {e}"))?;

    let mut general_names = Vec::new();
    for dns in san_dns {
        if let Ok(ia5) = der::asn1::Ia5String::new(dns) {
            general_names.push(GeneralName::DnsName(ia5));
        }
    }
    for ip in san_ips {
        let octets: Vec<u8> = match ip {
            IpAddr::V4(v4) => v4.octets().to_vec(),
            IpAddr::V6(v6) => v6.octets().to_vec(),
        };
        if let Ok(os) = der::asn1::OctetString::new(octets) {
            general_names.push(GeneralName::IpAddress(os));
        }
    }
    if !general_names.is_empty() {
        builder
            .add_extension(&SubjectAltName(general_names))
            .map_err(|e| anyhow!("add SAN extension: {e}"))?;
    }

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
    let now = Utc::now();
    let days_until_expiry = (na_dt - now).num_days();

    Ok(CertificateInfo {
        subject: tbs.subject().to_string(),
        issuer: tbs.issuer().to_string(),
        serial_hex: hex::encode(tbs.serial_number().as_bytes()),
        not_before: nb_dt.to_rfc3339(),
        not_after: na_dt.to_rfc3339(),
        days_until_expiry,
        expired: na_dt <= now,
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
