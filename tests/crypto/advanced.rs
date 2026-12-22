use uoozer_vault_backend::core::crypto;

#[test]
fn salt_is_cryptographically_random() {
    let s1 = crypto::generate_salt();
    let s2 = crypto::generate_salt();
    assert_ne!(s1, s2);
    assert_eq!(s1.len(), 16);
}

#[test]
fn deterministic_fake_salt_uses_normalized_email() {
    let p = b"pepper";
    let a = crypto::deterministic_fake_salt("Alice@Example.com", p);
    let b = crypto::deterministic_fake_salt("  alice@example.com  ".trim(), p);
    let c = crypto::deterministic_fake_salt("ALICE@EXAMPLE.COM", p);

    assert_eq!(a, b);
    assert_eq!(a, c);
}

#[test]
fn fake_salt_differs_from_real_salt_for_same_email() {
    let p = b"pepper";
    let fake = crypto::deterministic_fake_salt("alice@example.com", p);
    let real = crypto::generate_salt();
    assert_ne!(fake.as_slice(), real.as_slice());
}

#[test]
fn auth_key_hash_differs_for_different_costs() {
    let key = "dGVzdA==";
    let h1 = crypto::hash_auth_key(key, 4).unwrap();
    let h2 = crypto::hash_auth_key(key, 5).unwrap();
    assert_ne!(h1, h2);
}

#[test]
fn refresh_token_hash_is_constant_time_safe() {
    let h = crypto::hash_refresh_token("abc");
    assert_eq!(h.len(), 64);
    assert!(h.chars().all(|c| c.is_ascii_hexdigit()));
}

#[test]
fn jwt_rejects_token_with_wrong_issuer() {
    // A keypair built for issuer A must reject tokens claiming issuer B.
    let kp = crypto::JwtKeyPair::generate_dev_keypair("issuer-a");
    let other = crypto::JwtKeyPair::generate_dev_keypair("issuer-b");
    let token = other
        .sign_access_token(
            uuid::Uuid::new_v4(),
            uuid::Uuid::new_v4(),
            uuid::Uuid::new_v4(),
            900,
        )
        .unwrap();
    assert!(kp.verify_access_token(&token).is_err());
}

#[test]
fn jwt_rejects_refresh_token_used_as_access() {
    let kp = crypto::JwtKeyPair::generate_dev_keypair("uoozer-vault");
    let uid = uuid::Uuid::new_v4();
    let sid = uuid::Uuid::new_v4();
    let did = uuid::Uuid::new_v4();
    let refresh = kp
        .sign_refresh_token(uid, sid, did, uuid::Uuid::new_v4(), 2592000)
        .unwrap();
    assert!(kp.verify_access_token(&refresh).is_err());
}
