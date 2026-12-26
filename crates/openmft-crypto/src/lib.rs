pub mod cms_ops;
pub mod pgp_ops;
pub mod tls_ops;
pub mod x509_ops;

pub use rsa::PrivateKey as RsaPrivateKey;
pub use x509_cert::Certificate as X509Certificate;

use sha2::{Digest, Sha256};

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

pub fn sha256_base64(data: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(Sha256::digest(data))
}
