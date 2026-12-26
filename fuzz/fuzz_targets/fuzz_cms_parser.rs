#![no_main]
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

static TEST_ID: OnceLock<(openmft_crypto::X509Certificate, openmft_crypto::RsaPrivateKey)> =
    OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let (cert, key) = TEST_ID.get_or_init(|| {
        let gen = openmft_crypto::x509_ops::generate_self_signed_rsa_cert("fuzz.local", 365)
            .expect("cert gen");
        let tmp_c = std::env::temp_dir().join("openmft_fuzz_c.pem");
        let tmp_k = std::env::temp_dir().join("openmft_fuzz_k.pem");
        std::fs::write(&tmp_c, &gen.cert_pem).unwrap();
        std::fs::write(&tmp_k, &gen.key_pem).unwrap();
        let c = openmft_crypto::x509_ops::load_certificate(&tmp_c).unwrap();
        let k = openmft_crypto::x509_ops::load_rsa_private_key(&tmp_k).unwrap();
        (c, k)
    });
    let _ = openmft_crypto::cms_ops::cms_decrypt(data, key);
    let _ = openmft_crypto::cms_ops::cms_verify_detached(b"payload", data, cert);
});
