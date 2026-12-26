#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = openmft_as2::mime::extract_payload_from_mime_entity(data);
    let _ = openmft_as2::mime::parse_mdn(
        "multipart/report; report-type=disposition-notification; boundary=\"b\"",
        data,
        None,
    );
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = openmft_as2::mime::extract_param(s, "filename");
        let _ = openmft_as2::mime::sanitize_header_value(s);
    }
});
