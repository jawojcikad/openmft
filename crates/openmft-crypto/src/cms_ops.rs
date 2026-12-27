use aes::{Aes128, Aes192, Aes256};
use anyhow::{Result, anyhow};
use chrono::{DateTime, Utc};
use cipher::block_padding::Pkcs7;
use cipher::{BlockModeDecrypt, KeyIvInit};
use cms::builder::{
    ContentEncryptionAlgorithm, EnvelopedDataBuilder, KeyEncryptionInfo,
    KeyTransRecipientInfoBuilder, SignedDataBuilder, SignerInfoBuilder,
};
use cms::cert::{CertificateChoices, IssuerAndSerialNumber};
use cms::content_info::ContentInfo;
use cms::enveloped_data::{EnvelopedData, RecipientIdentifier, RecipientInfo};
use cms::signed_data::{EncapsulatedContentInfo, SignedData, SignerIdentifier};
use const_oid::ObjectIdentifier;
use const_oid::db::rfc5911;
use const_oid::db::rfc5912;
use der::asn1::OctetString;
use der::{Decode, Encode};
use rsa::pkcs1v15::{self, Signature, VerifyingKey};
use rsa::traits::PublicKeyParts;
use rsa::{Pkcs1v15Encrypt, PrivateKey, PublicKey};
use sha2::{Digest, Sha256, Sha384, Sha512};
use signature::Verifier;
use spki::AlgorithmIdentifierOwned;
use x509_cert::Certificate;
use zeroize::Zeroizing;

const OID_AES_128_CBC: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.2");
const OID_AES_192_CBC: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.22");
const OID_AES_256_CBC: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.42");
const OID_CONTENT_TYPE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
const OID_MESSAGE_DIGEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");

/// Create a detached RFC 5652 CMS SignedData (DER) over `payload`, suitable for AS2 `multipart/signed`.
pub fn cms_sign_detached(
    payload: &[u8],
    signer_cert: &Certificate,
    signer_key: &PrivateKey,
) -> Result<Vec<u8>> {
    let econtent = EncapsulatedContentInfo {
        econtent_type: rfc5911::ID_DATA,
        econtent: None,
    };

    let sid = SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
        issuer: signer_cert.tbs_certificate().issuer().clone(),
        serial_number: signer_cert.tbs_certificate().serial_number().clone(),
    });

    let digest_alg = AlgorithmIdentifierOwned {
        oid: rfc5912::ID_SHA_256,
        parameters: None,
    };

    let digest = Sha256::digest(payload).to_vec();
    let signer_info_builder =
        SignerInfoBuilder::new(sid, digest_alg.clone(), &econtent, Some(&digest))
            .map_err(|e| anyhow!("CMS SignerInfoBuilder error: {e}"))?;

    let signing_key = pkcs1v15::SigningKey::<Sha256>::new(signer_key.clone());

    let mut builder = SignedDataBuilder::new(&econtent);
    let content_info = builder
        .add_digest_algorithm(digest_alg)
        .map_err(|e| anyhow!("add_digest_algorithm: {e}"))?
        .add_certificate(CertificateChoices::Certificate(signer_cert.clone()))
        .map_err(|e| anyhow!("add_certificate: {e}"))?
        .add_signer_info::<pkcs1v15::SigningKey<Sha256>, Signature>(signer_info_builder, &signing_key)
        .map_err(|e| anyhow!("add_signer_info: {e}"))?
        .build()
        .map_err(|e| anyhow!("SignedDataBuilder::build: {e}"))?;

    content_info
        .to_der()
        .map_err(|e| anyhow!("CMS SignedData DER encode: {e}"))
}

fn ensure_cert_valid_now(cert: &Certificate) -> Result<()> {
    let tbs = cert.tbs_certificate();
    let nb: DateTime<Utc> = tbs.validity().not_before.to_system_time().into();
    let na: DateTime<Utc> = tbs.validity().not_after.to_system_time().into();
    let now = Utc::now();
    if now < nb {
        return Err(anyhow!("X.509 certificate is not yet valid (not_before={nb})"));
    }
    if now > na {
        return Err(anyhow!("X.509 certificate is expired (not_after={na})"));
    }
    Ok(())
}

/// Verify a detached RFC 5652 CMS SignedData (DER) against `payload` and the expected signer certificate.
pub fn cms_verify_detached(
    payload: &[u8],
    signature_der: &[u8],
    expected_cert: &Certificate,
) -> Result<()> {
    cms_verify_detached_with_replay_digest(payload, signature_der, expected_cert).map(|_| ())
}

/// Verify a detached RFC 5652 CMS SignedData (DER) and return a canonical cryptographic
/// replay-protection digest binding the verified signature bytes and canonical signed payload.
/// Invariant under MIME boundary, preamble/epilogue, Base64 line-wrapping, and outer ASN.1 changes.
pub fn cms_verify_detached_with_replay_digest(
    payload: &[u8],
    signature_der: &[u8],
    expected_cert: &Certificate,
) -> Result<String> {
    ensure_cert_valid_now(expected_cert)?;

    let content_info =
        ContentInfo::from_der(signature_der).map_err(|e| anyhow!("parse CMS ContentInfo: {e}"))?;
    if content_info.content_type != rfc5911::ID_SIGNED_DATA {
        return Err(anyhow!(
            "unexpected CMS content type: {}",
            content_info.content_type
        ));
    }

    let sd_der = content_info
        .content
        .to_der()
        .map_err(|e| anyhow!("extract SignedData DER: {e}"))?;
    let signed_data =
        SignedData::from_der(&sd_der).map_err(|e| anyhow!("parse SignedData: {e}"))?;

    // Enforce RFC 5652 detached S/MIME content-type domain separation: eContentType MUST be id-data
    // and encapsulated eContent MUST be absent (detached signature).
    if signed_data.encap_content_info.econtent_type != rfc5911::ID_DATA {
        return Err(anyhow!(
            "unexpected CMS encapsulated content type: {} (expected id-data)",
            signed_data.encap_content_info.econtent_type
        ));
    }
    if signed_data.encap_content_info.econtent.is_some() {
        return Err(anyhow!(
            "CMS SignedData must be detached (encapsulated eContent must be absent)"
        ));
    }

    let signer_info = signed_data
        .signer_infos
        .0
        .iter()
        .next()
        .ok_or_else(|| anyhow!("CMS SignedData contains no SignerInfo"))?;

    let digest_oid = signer_info.digest_alg.oid;
    let computed_digest: Vec<u8> = if digest_oid == rfc5912::ID_SHA_256 {
        Sha256::digest(payload).to_vec()
    } else if digest_oid == rfc5912::ID_SHA_384 {
        Sha384::digest(payload).to_vec()
    } else if digest_oid == rfc5912::ID_SHA_512 {
        Sha512::digest(payload).to_vec()
    } else {
        return Err(anyhow!(
            "rejected unsupported or weak CMS digest algorithm OID: {digest_oid} (SHA-256/384/512 required)"
        ));
    };

    let rsa_pub = extract_rsa_public_key(expected_cert)?;
    let sig = Signature::try_from(signer_info.signature.as_bytes())
        .map_err(|e| anyhow!("invalid RSA signature bytes: {e}"))?;

    let signed_bytes = if let Some(signed_attrs) = &signer_info.signed_attrs {
        // 1. Verify messageDigest and contentType attributes per RFC 5652 §11.1–11.2:
        //    each MUST appear exactly once and contain exactly one attribute value.
        let mut digest_count = 0usize;
        let mut digest_matched = false;
        let mut content_type_count = 0usize;
        let mut content_type_matched = false;
        for attr in signed_attrs.iter() {
            if attr.oid == OID_MESSAGE_DIGEST {
                digest_count += 1;
                if attr.values.len() != 1 {
                    return Err(anyhow!(
                        "CMS messageDigest attribute must have exactly 1 value (RFC 5652 §11.2)"
                    ));
                }
                if let Some(val) = attr.values.iter().next() {
                    let os = OctetString::from_der(&val.to_der().map_err(|e| anyhow!("{e}"))?)
                        .map_err(|e| anyhow!("parse messageDigest OctetString: {e}"))?;
                    if os.as_bytes() == computed_digest.as_slice() {
                        digest_matched = true;
                    }
                }
            } else if attr.oid == OID_CONTENT_TYPE {
                content_type_count += 1;
                if attr.values.len() != 1 {
                    return Err(anyhow!(
                        "CMS contentType attribute must have exactly 1 value (RFC 5652 §11.1)"
                    ));
                }
                if let Some(val) = attr.values.iter().next() {
                    let oid = ObjectIdentifier::from_der(&val.to_der().map_err(|e| anyhow!("{e}"))?)
                        .map_err(|e| anyhow!("parse contentType OID: {e}"))?;
                    if oid == rfc5911::ID_DATA {
                        content_type_matched = true;
                    }
                }
            }
        }
        if digest_count != 1 || !digest_matched {
            return Err(anyhow!("CMS messageDigest attribute missing, duplicated, or mismatched"));
        }
        if content_type_count != 1 || !content_type_matched {
            return Err(anyhow!(
                "CMS contentType signed attribute missing, duplicated, or not id-data"
            ));
        }

        // 2. Per RFC 5652 §5.4, encode SignedAttributes with EXPLICIT SET OF tag (0x31)
        let mut attrs_der = signed_attrs
            .to_der()
            .map_err(|e| anyhow!("encode signed_attrs DER: {e}"))?;
        if !attrs_der.is_empty() {
            attrs_der[0] = 0x31; // SET OF
        }
        attrs_der
    } else {
        payload.to_vec()
    };

    if digest_oid == rfc5912::ID_SHA_256 {
        VerifyingKey::<Sha256>::new(rsa_pub)
            .verify(&signed_bytes, &sig)
            .map_err(|e| anyhow!("CMS RSA-SHA256 signature verification failed: {e}"))?;
    } else if digest_oid == rfc5912::ID_SHA_384 {
        VerifyingKey::<Sha384>::new(rsa_pub)
            .verify(&signed_bytes, &sig)
            .map_err(|e| anyhow!("CMS RSA-SHA384 signature verification failed: {e}"))?;
    } else {
        VerifyingKey::<Sha512>::new(rsa_pub)
            .verify(&signed_bytes, &sig)
            .map_err(|e| anyhow!("CMS RSA-SHA512 signature verification failed: {e}"))?;
    }

    let mut hasher = Sha256::new();
    hasher.update(b"cms-sig-v1:");
    let sig_raw = signer_info.signature.as_bytes();
    hasher.update((sig_raw.len() as u64).to_be_bytes());
    hasher.update(sig_raw);
    hasher.update((payload.len() as u64).to_be_bytes());
    hasher.update(payload);
    Ok(hex::encode(hasher.finalize()))
}

/// Encrypt `plaintext` into RFC 5652 CMS EnvelopedData (DER) using AES-256-CBC + RSA PKCS#1 v1.5 key transport.
pub fn cms_encrypt(plaintext: &[u8], recipient_cert: &Certificate) -> Result<Vec<u8>> {
    ensure_cert_valid_now(recipient_cert)?;
    let rsa_pub = extract_rsa_public_key(recipient_cert)?;
    let rid = RecipientIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
        issuer: recipient_cert.tbs_certificate().issuer().clone(),
        serial_number: recipient_cert.tbs_certificate().serial_number().clone(),
    });

    let recipient_builder =
        KeyTransRecipientInfoBuilder::new(rid, KeyEncryptionInfo::Rsa(rsa_pub))
            .map_err(|e| anyhow!("KeyTransRecipientInfoBuilder: {e}"))?;

    let mut rng = rand::rng();
    let mut builder = EnvelopedDataBuilder::new(
        None,
        plaintext,
        ContentEncryptionAlgorithm::Aes256Cbc,
        None,
    )
    .map_err(|e| anyhow!("EnvelopedDataBuilder::new: {e}"))?;

    let enveloped = builder
        .add_recipient_info(recipient_builder)
        .map_err(|e| anyhow!("add_recipient_info: {e}"))?
        .build_with_rng(&mut rng)
        .map_err(|e| anyhow!("EnvelopedDataBuilder::build: {e}"))?;

    let content_info = ContentInfo {
        content_type: rfc5911::ID_ENVELOPED_DATA,
        content: der::Any::from_der(
            &enveloped
                .to_der()
                .map_err(|e| anyhow!("encode EnvelopedData: {e}"))?,
        )
        .map_err(|e| anyhow!("wrap EnvelopedData Any: {e}"))?,
    };

    content_info
        .to_der()
        .map_err(|e| anyhow!("encode CMS EnvelopedData ContentInfo: {e}"))
}

const MAX_KTRI_DECRYPT_ATTEMPTS: usize = 4;
const MAX_RECIPIENT_INFOS_SCANNED: usize = 64;
const OID_SUBJECT_KEY_IDENTIFIER: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.14");

fn extract_cert_ski(cert: &Certificate) -> Option<Vec<u8>> {
    if let Some(exts) = cert.tbs_certificate().extensions() {
        for ext in exts {
            if ext.extn_id == OID_SUBJECT_KEY_IDENTIFIER
                && let Ok(os) = OctetString::from_der(ext.extn_value.as_bytes())
            {
                return Some(os.as_bytes().to_vec());
            }
        }
    }
    None
}

fn ktri_matches_cert(rid: &RecipientIdentifier, cert: &Certificate, cert_ski: Option<&[u8]>) -> bool {
    match rid {
        RecipientIdentifier::IssuerAndSerialNumber(ias) => {
            ias.issuer == *cert.tbs_certificate().issuer()
                && ias.serial_number == *cert.tbs_certificate().serial_number()
        }
        RecipientIdentifier::SubjectKeyIdentifier(ski) => {
            cert_ski.is_some_and(|local| local == ski.0.as_bytes())
        }
    }
}

fn try_aes_cbc_decrypt(alg_oid: ObjectIdentifier, cek: &[u8], iv: &[u8], ciphertext: &[u8]) -> Option<Vec<u8>> {
    let mut buf = ciphertext.to_vec();
    if alg_oid == OID_AES_256_CBC {
        cbc::Decryptor::<Aes256>::new_from_slices(cek, iv)
            .ok()
            .and_then(|dec| dec.decrypt_padded::<Pkcs7>(&mut buf).ok().map(|p| p.to_vec()))
    } else if alg_oid == OID_AES_192_CBC {
        cbc::Decryptor::<Aes192>::new_from_slices(cek, iv)
            .ok()
            .and_then(|dec| dec.decrypt_padded::<Pkcs7>(&mut buf).ok().map(|p| p.to_vec()))
    } else {
        cbc::Decryptor::<Aes128>::new_from_slices(cek, iv)
            .ok()
            .and_then(|dec| dec.decrypt_padded::<Pkcs7>(&mut buf).ok().map(|p| p.to_vec()))
    }
}

/// Decrypt RFC 5652 CMS EnvelopedData (DER) using the recipient's RSA private key.
pub fn cms_decrypt(enveloped_der: &[u8], recipient_key: &PrivateKey) -> Result<Vec<u8>> {
    cms_decrypt_inner(enveloped_der, None, recipient_key).map(|(pt, _)| pt)
}

/// Decrypt RFC 5652 CMS EnvelopedData (DER) and return `(plaintext, canonical_enc_replay_digest)`.
pub fn cms_decrypt_with_replay_digest(
    enveloped_der: &[u8],
    recipient_key: &PrivateKey,
) -> Result<(Vec<u8>, String)> {
    cms_decrypt_inner(enveloped_der, None, recipient_key)
}

/// Decrypt RFC 5652 CMS EnvelopedData (DER) matching `recipient_cert`'s `RecipientIdentifier`
/// (`IssuerAndSerialNumber` or `SubjectKeyIdentifier`), returning `(plaintext, canonical_enc_replay_digest)`.
///
/// The canonical replay digest hashes `(alg_oid || effective_cek)` — uniquely identifying the
/// per-message random CEK while remaining completely invariant under AES-CBC IV tampering,
/// ciphertext truncation, KTRI reordering, and Base64/ASN.1 re-encoding.
///
/// Mitigates Bleichenbacher (RFC 3218), Vaudenay CBC padding oracles, and `rsa 0.10` implicit-rejection
/// multi-recipient collisions by matching `RecipientIdentifier`, bounding KTRI attempts, falling back to
/// a random CEK of the expected length, and returning a single opaque decryption error.
pub fn cms_decrypt_for_recipient(
    enveloped_der: &[u8],
    recipient_cert: &Certificate,
    recipient_key: &PrivateKey,
) -> Result<(Vec<u8>, String)> {
    cms_decrypt_inner(enveloped_der, Some(recipient_cert), recipient_key)
}

fn cms_decrypt_inner(
    enveloped_der: &[u8],
    recipient_cert: Option<&Certificate>,
    recipient_key: &PrivateKey,
) -> Result<(Vec<u8>, String)> {
    let content_info =
        ContentInfo::from_der(enveloped_der).map_err(|_| anyhow!("CMS decryption failed"))?;
    if content_info.content_type != rfc5911::ID_ENVELOPED_DATA {
        return Err(anyhow!("CMS decryption failed"));
    }

    let env_der = content_info
        .content
        .to_der()
        .map_err(|_| anyhow!("CMS decryption failed"))?;
    let enveloped = EnvelopedData::from_der(&env_der).map_err(|_| anyhow!("CMS decryption failed"))?;

    let enc_info = &enveloped.encrypted_content;
    let alg_oid = enc_info.content_enc_alg.oid;
    let expected_cek_len = if alg_oid == OID_AES_256_CBC {
        32usize
    } else if alg_oid == OID_AES_192_CBC {
        24usize
    } else if alg_oid == OID_AES_128_CBC {
        16usize
    } else {
        return Err(anyhow!("CMS decryption failed"));
    };

    let ciphertext = enc_info
        .encrypted_content
        .as_ref()
        .ok_or_else(|| anyhow!("CMS decryption failed"))?
        .as_bytes();
    let iv_params = enc_info
        .content_enc_alg
        .parameters
        .as_ref()
        .ok_or_else(|| anyhow!("CMS decryption failed"))?;
    let iv_octet = OctetString::from_der(&iv_params.to_der().map_err(|_| anyhow!("CMS decryption failed"))?)
        .map_err(|_| anyhow!("CMS decryption failed"))?;
    let iv = iv_octet.as_bytes();
    if iv.len() != 16 {
        return Err(anyhow!("CMS decryption failed"));
    }

    // RFC 3218 mitigation: generate a random fallback CEK of exact expected length
    let mut fallback = Zeroizing::new(vec![0u8; expected_cek_len]);
    rand::Rng::fill_bytes(&mut rand::rng(), fallback.as_mut_slice());

    let mut matched_result: Option<(Vec<u8>, Zeroizing<Vec<u8>>)> = None;

    if let Some(cert) = recipient_cert {
        // Match RecipientIdentifier (IssuerAndSerialNumber or SubjectKeyIdentifier) so multi-recipient
        // CMS EnvelopedData decrypts ONLY our KTRI, avoiding rsa 0.10 implicit-rejection collisions.
        let cert_ski = extract_cert_ski(cert);
        let mut matched_ktri = None;
        for ri in enveloped.recip_infos.0.iter().take(MAX_RECIPIENT_INFOS_SCANNED) {
            if let RecipientInfo::Ktri(ktri) = ri
                && ktri_matches_cert(&ktri.rid, cert, cert_ski.as_deref())
            {
                matched_ktri = Some(ktri);
                break;
            }
        }
        let (effective_cek, ktri_ok) = if let Some(ktri) = matched_ktri {
            match recipient_key.decrypt(Pkcs1v15Encrypt, ktri.enc_key.as_bytes()) {
                Ok(k) if k.len() == expected_cek_len => (Zeroizing::new(k), true),
                _ => (fallback, false),
            }
        } else {
            (fallback, false)
        };
        if let Some(pt) = try_aes_cbc_decrypt(alg_oid, &effective_cek, iv, ciphertext)
            && ktri_ok
        {
            matched_result = Some((pt, effective_cek));
        }
    } else {
        // Fallback when caller does not supply recipient_cert: try up to MAX_KTRI_DECRYPT_ATTEMPTS
        // without early-breaking on RSA match, validating CBC decryption on each candidate so
        // rsa 0.10 synthetic implicit-rejection keys cannot shadow a valid subsequent KTRI.
        let mut attempts = 0usize;
        for ri in enveloped.recip_infos.0.iter() {
            if let RecipientInfo::Ktri(ktri) = ri {
                if attempts >= MAX_KTRI_DECRYPT_ATTEMPTS {
                    break;
                }
                attempts += 1;
                if let Ok(decrypted_key) =
                    recipient_key.decrypt(Pkcs1v15Encrypt, ktri.enc_key.as_bytes())
                    && decrypted_key.len() == expected_cek_len
                {
                    let zkey = Zeroizing::new(decrypted_key);
                    if let Some(pt) = try_aes_cbc_decrypt(alg_oid, &zkey, iv, ciphertext)
                        && matched_result.is_none()
                    {
                        matched_result = Some((pt, zkey));
                    }
                }
            }
        }
        if matched_result.is_none() {
            let _ = try_aes_cbc_decrypt(alg_oid, &fallback, iv, ciphertext);
        }
    }

    // Always return a single uniform opaque error regardless of RSA vs CEK-len vs CBC padding failure
    if let Some((pt, effective_cek)) = matched_result {
        // Key replay digest on (alg_oid || effective_cek) — invariant under IV malleability & ASN.1 re-encoding
        let mut hasher = Sha256::new();
        hasher.update(b"cms-enc-v2:");
        let oid_bytes = alg_oid.as_bytes();
        hasher.update((oid_bytes.len() as u64).to_be_bytes());
        hasher.update(oid_bytes);
        hasher.update(effective_cek.as_slice());
        Ok((pt, hex::encode(hasher.finalize())))
    } else {
        Err(anyhow!("CMS decryption failed"))
    }
}

fn extract_rsa_public_key(cert: &Certificate) -> Result<PublicKey> {
    let spki = cert.tbs_certificate().subject_public_key_info();
    let spki_der = spki.to_der().map_err(|e| anyhow!("SPKI to_der: {e}"))?;
    let pk = <PublicKey as pkcs8::DecodePublicKey>::from_public_key_der(&spki_der)
        .map_err(|e| anyhow!("extract RSA public key from X.509 SPKI: {e}"))?;
    if pk.size() < 256 {
        return Err(anyhow!("RSA key size too small (<2048 bits)"));
    }
    Ok(pk)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x509_ops::generate_self_signed_rsa_cert;
    use der::DecodePem;
    use pkcs8::DecodePrivateKey;

    #[test]
    fn cms_sign_verify_and_encrypt_decrypt_roundtrip() {
        let sender = generate_self_signed_rsa_cert("sender.as2.local", 365).unwrap();
        let receiver = generate_self_signed_rsa_cert("receiver.as2.local", 365).unwrap();

        let s_cert = Certificate::from_pem(&sender.cert_pem).unwrap();
        let s_key = PrivateKey::from_pkcs8_pem(&sender.key_pem).unwrap();
        let r_cert = Certificate::from_pem(&receiver.cert_pem).unwrap();
        let r_key = PrivateKey::from_pkcs8_pem(&receiver.key_pem).unwrap();

        let payload = b"Content-Type: application/edi-x12\r\n\r\nISA*00*...~";
        let sig = cms_sign_detached(payload, &s_cert, &s_key).unwrap();
        cms_verify_detached(payload, &sig, &s_cert).unwrap();

        // Tampered payload must fail verification
        assert!(cms_verify_detached(b"tampered", &sig, &s_cert).is_err());

        let enc = cms_encrypt(payload, &r_cert).unwrap();
        let (dec, digest1) = cms_decrypt_for_recipient(&enc, &r_cert, &r_key).unwrap();
        assert_eq!(dec, payload);

        // Multi-recipient CMS EnvelopedData where our recipient is at index 5 (>4) must decrypt cleanly
        let mut rng = rand::rng();
        let mut builder = EnvelopedDataBuilder::new(
            None,
            payload,
            ContentEncryptionAlgorithm::Aes256Cbc,
            None,
        )
        .unwrap();
        for i in 0..5 {
            let other = generate_self_signed_rsa_cert(&format!("other{i}.local"), 365).unwrap();
            let o_cert = Certificate::from_pem(&other.cert_pem).unwrap();
            let o_pub = extract_rsa_public_key(&o_cert).unwrap();
            let o_rid = RecipientIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
                issuer: o_cert.tbs_certificate().issuer().clone(),
                serial_number: o_cert.tbs_certificate().serial_number().clone(),
            });
            builder
                .add_recipient_info(
                    KeyTransRecipientInfoBuilder::new(o_rid, KeyEncryptionInfo::Rsa(o_pub))
                        .unwrap(),
                )
                .unwrap();
        }
        let r_pub = extract_rsa_public_key(&r_cert).unwrap();
        let r_rid = RecipientIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
            issuer: r_cert.tbs_certificate().issuer().clone(),
            serial_number: r_cert.tbs_certificate().serial_number().clone(),
        });
        let multi_env = builder
            .add_recipient_info(
                KeyTransRecipientInfoBuilder::new(r_rid, KeyEncryptionInfo::Rsa(r_pub)).unwrap(),
            )
            .unwrap()
            .build_with_rng(&mut rng)
            .unwrap();
        let multi_ci = ContentInfo {
            content_type: rfc5911::ID_ENVELOPED_DATA,
            content: der::Any::from_der(&multi_env.to_der().unwrap()).unwrap(),
        };
        let multi_der = multi_ci.to_der().unwrap();
        let (multi_dec, digest2) = cms_decrypt_for_recipient(&multi_der, &r_cert, &r_key).unwrap();
        assert_eq!(multi_dec, payload);
        assert_ne!(digest1, digest2, "distinct encryptions have distinct random CEK digests");

        // Corrupted/empty enc_key with matching IssuerAndSerialNumber MUST NEVER succeed via random fallback CEK
        let mut corrupt_ci = ContentInfo::from_der(&enc).unwrap();
        let mut corrupt_env = EnvelopedData::from_der(&corrupt_ci.content.to_der().unwrap()).unwrap();
        let mut ris = corrupt_env.recip_infos.0.into_vec();
        if let Some(RecipientInfo::Ktri(ktri)) = ris.get_mut(0) {
            ktri.enc_key = OctetString::new(Vec::new()).unwrap();
        }
        corrupt_env.recip_infos.0 = der::asn1::SetOfVec::try_from(ris).unwrap();
        corrupt_ci.content = der::Any::from_der(&corrupt_env.to_der().unwrap()).unwrap();
        let corrupt_der = corrupt_ci.to_der().unwrap();
        for _ in 0..512 {
            assert!(
                cms_decrypt_for_recipient(&corrupt_der, &r_cert, &r_key).is_err(),
                "failed KTRI unwrap must never accept random fallback-CEK plaintext"
            );
        }
    }
}
