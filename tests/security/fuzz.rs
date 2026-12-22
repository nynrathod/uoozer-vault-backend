use proptest::prelude::*;
use uoozer_vault_backend::core::crypto;
use uoozer_vault_backend::core::sealed as zk;

proptest! {
    #[test]
    fn fake_salt_never_panics_on_arbitrary_email(email in ".{0,500}") {
        let _ = crypto::deterministic_fake_salt(&email, b"pepper");
    }

    #[test]
    fn base64_decode_handles_any_input(s in ".{0,200}") {
        let _ = zk::decode_base64(&s);
    }

}
