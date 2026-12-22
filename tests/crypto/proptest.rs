use proptest::prelude::*;
use uoozer_vault_backend::core::crypto;
use uoozer_vault_backend::core::sealed as zk;

#[test]
fn base64_never_panics_on_random_input() {
    proptest!(|(random_input in ".{0, 100}")| {
        // The server must NEVER panic on weird base64 inputs. It should just error.
        let _ = zk::decode_base64(&random_input);
    });
}

#[test]
fn jwt_signing_never_panics() {
    proptest!(|(_ in 0..100)| {
        let user_id = uuid::Uuid::new_v4();
        let session_id = uuid::Uuid::new_v4();
        let device_id = uuid::Uuid::new_v4();

        let keypair = crypto::JwtKeyPair::generate_dev_keypair("uoozer-vault");
        if let Ok(token) = keypair.sign_access_token(user_id, session_id, device_id, 900) {
            let _ = keypair.verify_access_token(&token);
        }
    });
}
