#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = openmft_crypto::pgp_ops::parse_public_key(data);
    let _ = openmft_crypto::pgp_ops::parse_secret_key(data);
});
