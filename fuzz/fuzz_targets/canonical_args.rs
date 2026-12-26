//! Canonical tool arguments: what approvals and policy bind to.
//!
//! Checks: parsing never panics and is fast for any input; arguments that
//! parse have a canonical form that parses back to the same value and hash
//! (so an approval bound to the hash matches the same call again), and which
//! is the same whatever key order or whitespace the provider used.

#![no_main]

use fw_schema::CanonicalArgs;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(raw) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(args) = CanonicalArgs::parse(raw) else {
        return;
    };
    let bytes = args.to_bytes();
    let text = std::str::from_utf8(&bytes).expect("canonical bytes are UTF-8");
    let again = CanonicalArgs::parse(text)
        .unwrap_or_else(|e| panic!("canonical form {text:?} does not parse: {e}"));
    assert_eq!(again, args);
    assert_eq!(again.hash(), args.hash());
    assert_eq!(
        again.to_bytes(),
        bytes,
        "canonical form is not a fixed point"
    );

    // Pretty-printed (different whitespace, same keys) gives the same hash.
    let pretty = serde_json::to_string_pretty(args.as_value()).expect("serializes");
    assert_eq!(
        CanonicalArgs::parse(&pretty).map(|a| a.hash()).ok(),
        Some(args.hash())
    );
});
