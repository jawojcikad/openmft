use aes::{Aes128, Aes192, Aes256};
use anyhow::{Context, Result, anyhow};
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
        // 1. Verify messageDigest and contentType attributes per RFC 5652 §11.1–11.2
        let mut digest_matched = false;
        let mut content_type_matched = false;
        for attr in signed_attrs.iter() {
            if attr.oid == OID_MESSAGE_DIGEST
                && let Some(val) = attr.values.iter().next()
            {
                let os = OctetString::from_der(&val.to_der().map_err(|e| anyhow!("{e}"))?)
                    .map_err(|e| anyhow!("parse messageDigest OctetString: {e}"))?;
                if os.as_bytes() == computed_digest.as_slice() {
                    digest_matched = true;
                }
            } else if attr.oid == OID_CONTENT_TYPE
                && let Some(val) = attr.values.iter().next()
            {
                let oid = ObjectIdentifier::from_der(&val.to_der().map_err(|e| anyhow!("{e}"))?)
                    .map_err(|e| anyhow!("parse contentType OID: {e}"))?;
                if oid == signed_data.encap_content_info.econtent_type {
                    content_type_matched = true;
                }
            }
        }
        if !digest_matched {
            return Err(anyhow!("CMS messageDigest attribute does not match payload"));
        }
        if !content_type_matched {
            return Err(anyhow!(
                "CMS contentType signed attribute missing or mismatched"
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

    Ok(())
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

/// Decrypt RFC 5652 CMS EnvelopedData (DER) using the recipient's RSA private key.
pub fn cms_decrypt(enveloped_der: &[u8], recipient_key: &PrivateKey) -> Result<Vec<u8>> {
    let content_info =
        ContentInfo::from_der(enveloped_der).map_err(|e| anyhow!("parse CMS ContentInfo: {e}"))?;
    if content_info.content_type != rfc5911::ID_ENVELOPED_DATA {
        return Err(anyhow!(
            "unexpected CMS content type: {}",
            content_info.content_type
        ));
    }

    let env_der = content_info
        .content
        .to_der()
        .map_err(|e| anyhow!("extract EnvelopedData DER: {e}"))?;
    let enveloped =
        EnvelopedData::from_der(&env_der).map_err(|e| anyhow!("parse EnvelopedData: {e}"))?;

    // Decrypt Content Encryption Key (CEK) from matching KTRI recipient info (zeroized on drop)
    let mut cek: Option<Zeroizing<Vec<u8>>> = None;
    for ri in enveloped.recip_infos.0.iter() {
        if let RecipientInfo::Ktri(ktri) = ri
            && let Ok(decrypted_key) =
                recipient_key.decrypt(Pkcs1v15Encrypt, ktri.enc_key.as_bytes())
        {
            cek = Some(Zeroizing::new(decrypted_key));
            break;
        }
    }
    let cek =
        cek.ok_or_else(|| anyhow!("no RecipientInfo could be decrypted with provided RSA key"))?;

    let enc_info = &enveloped.encrypted_content;
    let ciphertext = enc_info
        .encrypted_content
        .as_ref()
        .ok_or_else(|| anyhow!("EnvelopedData has empty encrypted_content"))?
        .as_bytes();

    let iv_params = enc_info
        .content_enc_alg
        .parameters
        .as_ref()
        .ok_or_else(|| anyhow!("missing IV parameters in contentEncryptionAlgorithm"))?;
    let iv_octet = OctetString::from_der(&iv_params.to_der().map_err(|e| anyhow!("{e}"))?)
        .map_err(|e| anyhow!("parse IV OctetString: {e}"))?;
    let iv = iv_octet.as_bytes();
    if iv.len() != 16 {
        return Err(anyhow!("unexpected AES-CBC IV length: {}", iv.len()));
    }

    let mut buf = ciphertext.to_vec();
    let alg_oid = enc_info.content_enc_alg.oid;
    if alg_oid == OID_AES_256_CBC {
        if cek.len() != 32 {
            return Err(anyhow!("expected 32-byte AES-256 CEK, got {}", cek.len()));
        }
        let dec = cbc::Decryptor::<Aes256>::new_from_slices(&cek, iv)
            .context("AES-256-CBC init failed")?;
        let pt = dec
            .decrypt_padded::<Pkcs7>(&mut buf)
            .map_err(|e| anyhow!("AES-256-CBC decrypt/unpad failed: {e}"))?;
        Ok(pt.to_vec())
    } else if alg_oid == OID_AES_192_CBC {
        if cek.len() != 24 {
            return Err(anyhow!("expected 24-byte AES-192 CEK, got {}", cek.len()));
        }
        let dec = cbc::Decryptor::<Aes192>::new_from_slices(&cek, iv)
            .context("AES-192-CBC init failed")?;
        let pt = dec
            .decrypt_padded::<Pkcs7>(&mut buf)
            .map_err(|e| anyhow!("AES-192-CBC decrypt/unpad failed: {e}"))?;
        Ok(pt.to_vec())
    } else if alg_oid == OID_AES_128_CBC {
        if cek.len() != 16 {
            return Err(anyhow!("expected 16-byte AES-128 CEK, got {}", cek.len()));
        }
        let dec = cbc::Decryptor::<Aes128>::new_from_slices(&cek, iv)
            .context("AES-128-CBC init failed")?;
        let pt = dec
            .decrypt_padded::<Pkcs7>(&mut buf)
            .map_err(|e| anyhow!("AES-128-CBC decrypt/unpad failed: {e}"))?;
        Ok(pt.to_vec())
    } else {
        Err(anyhow!("unsupported CMS content encryption OID: {alg_oid}"))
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
        let dec = cms_decrypt(&enc, &r_key).unwrap();
        assert_eq!(dec, payload);
    }
}
