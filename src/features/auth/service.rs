//! Auth service: signup, login, refresh rotation, logout, password change,
//! profile and avatar handling.

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use crate::app_state::AppState;
use crate::config::Settings;
use crate::core::crypto::{self, JwtKeyPair};
use crate::core::error::AppError;
use crate::core::sealed as zk;
use crate::core::storage::Storage;
use crate::features::audit;

use super::dto::{
    AuthResponse, KeyBundleResponse, LoginRequest, PasswordChangeRequest, PreloginResponse,
    SignupCompleteRequest, SignupInitResponse, UpdateProfileRequest, UserProfileResponse,
};

#[derive(sqlx::FromRow)]
struct LoginUserRow {
    user_id: Uuid,
    full_name: String,
    auth_key_hash: String,
    recovery_auth_key_hash: String,
    disabled_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(sqlx::FromRow)]
struct SessionRow {
    session_id: Uuid,
    user_id: Uuid,
    device_id: Uuid,
    #[sqlx(rename = "refresh_token_hash")]
    stored_hash: String,
    revoked_reason: Option<String>,
    rotated_to: Option<Uuid>,
    full_name: String,
}

#[derive(sqlx::FromRow)]
struct KeyBundleRow {
    wrapped_dek: Vec<u8>,
    wrapped_dek_nonce: Vec<u8>,
    recovery_wrapped_dek: Vec<u8>,
    recovery_wrapped_dek_nonce: Vec<u8>,
}

#[derive(sqlx::FromRow)]
struct PendingSignupRow {
    email: String,
    email_normalized: String,
    salt: Vec<u8>,
    argon2_params: serde_json::Value,
    expires_at: chrono::DateTime<chrono::Utc>,
}

/// Inputs for [`AuthService::issue_session`].
struct NewSession<'a> {
    session_id: Uuid,
    user_id: Uuid,
    device_id: Uuid,
    refresh_jti: Uuid,
    user_agent: Option<&'a str>,
    ip: Option<std::net::IpAddr>,
}

/// A pending signup row, waiting for `signup/complete` to consume it.
#[derive(Debug, Clone)]
struct PendingSignup {
    email: String,
    email_normalized: String,
    salt: Vec<u8>,
    argon2_params: serde_json::Value,
    #[allow(dead_code)]
    expires_at: DateTime<Utc>,
}

/// R2 key under which a user's avatar object is stored.
fn avatar_key(user_id: Uuid) -> String {
    format!("avatars/{user_id}")
}

pub struct AuthService {
    db: PgPool,
    config: std::sync::Arc<Settings>,
    jwt_keys: std::sync::Arc<JwtKeyPair>,
}

impl AuthService {
    pub fn new(state: &AppState) -> Self {
        Self {
            db: state.db.clone(),
            config: state.config.clone(),
            jwt_keys: state.jwt_keys.clone(),
        }
    }

    // ── Prelogin ─────────────────────────────────────────────

    /// Returns the caller's Argon2 salt. Unknown emails get a
    /// deterministic fake salt so prelogin cannot enumerate accounts.
    pub async fn prelogin(&self, email: &str) -> Result<PreloginResponse, AppError> {
        let normalized = email.to_lowercase().trim().to_string();

        let user: Option<(Vec<u8>, serde_json::Value)> = sqlx::query_as(
            "SELECT salt, argon2_params FROM users WHERE email_normalized = $1 AND disabled_at IS NULL",
        )
        .bind(&normalized)
        .fetch_optional(&self.db)
        .await?;

        let (salt, params) = match user {
            Some((s, p)) => (s, p),
            None => {
                let fake_salt = crypto::deterministic_fake_salt(
                    &normalized,
                    self.config.prelogin_pepper.as_bytes(),
                );
                (
                    fake_salt.to_vec(),
                    crypto::argon2_params_json(&self.config.argon2),
                )
            }
        };

        Ok(PreloginResponse {
            salt: zk::encode_base64(&salt),
            argon2_params: params,
        })
    }

    // ── Signup ───────────────────────────────────────────────

    pub async fn signup_init(&self, email: &str) -> Result<SignupInitResponse, AppError> {
        let normalized = email.to_lowercase().trim().to_string();

        let exists: Option<(Uuid,)> =
            sqlx::query_as("SELECT user_id FROM users WHERE email_normalized = $1")
                .bind(&normalized)
                .fetch_optional(&self.db)
                .await?;

        if exists.is_some() {
            return Err(AppError::Conflict("email already registered".to_string()));
        }

        let salt = crypto::generate_salt();
        let params = crypto::argon2_params_json(&self.config.argon2);
        let signup_token = Uuid::new_v4().to_string();

        self.insert_pending_signup(
            &signup_token,
            &PendingSignup {
                email: email.to_string(),
                email_normalized: normalized,
                salt: salt.to_vec(),
                argon2_params: params.clone(),
                expires_at: Utc::now() + chrono::Duration::minutes(10),
            },
        )
        .await?;

        Ok(SignupInitResponse {
            signup_token,
            salt: zk::encode_base64(&salt),
            argon2_params: params,
        })
    }

    pub async fn signup_complete(
        &self,
        req: SignupCompleteRequest,
    ) -> Result<AuthResponse, AppError> {
        let pending =
            self.take_pending_signup(&req.signup_token)
                .await?
                .ok_or(AppError::BadRequest(
                    "invalid or expired signup token".to_string(),
                ))?;

        // Structural zero-knowledge validation before anything touches the DB.
        let identity_pubkey = zk::ed25519_public_key(&req.identity_pubkey, "identity public key")?;
        let device_pubkey = zk::ed25519_public_key(&req.device_pubkey, "device public key")?;
        let wrapped_dek = zk::blob(&req.wrapped_dek, "wrapped DEK")?;
        let wrapped_dek_nonce = zk::nonce_24(&req.wrapped_dek_nonce)?;
        let recovery_wrapped_dek = zk::blob(&req.recovery_wrapped_dek, "recovery wrapped DEK")?;
        let recovery_wrapped_dek_nonce = zk::nonce_24(&req.recovery_wrapped_dek_nonce)?;
        zk::auth_key(&req.auth_key, "auth key")?;
        zk::auth_key(&req.recovery_auth_key, "recovery auth key")?;

        let auth_key_hash = crypto::hash_auth_key(&req.auth_key, self.config.bcrypt.cost)?;
        let recovery_auth_key_hash =
            crypto::hash_auth_key(&req.recovery_auth_key, self.config.bcrypt.cost)?;

        let user_id = Uuid::new_v4();
        let device_id = Uuid::new_v4();
        let session_id = Uuid::new_v4();
        let refresh_jti = Uuid::new_v4();

        let mut tx = self.db.begin().await?;

        sqlx::query(
            "INSERT INTO users (user_id, email, email_normalized, full_name, salt, argon2_params, auth_key_hash, recovery_auth_key_hash, wrapped_dek, wrapped_dek_nonce, recovery_wrapped_dek, recovery_wrapped_dek_nonce, identity_pubkey) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
        )
        .bind(user_id)
        .bind(&pending.email)
        .bind(&pending.email_normalized)
        .bind(&req.full_name)
        .bind(&pending.salt)
        .bind(&pending.argon2_params)
        .bind(&auth_key_hash)
        .bind(&recovery_auth_key_hash)
        .bind(&wrapped_dek)
        .bind(&wrapped_dek_nonce)
        .bind(&recovery_wrapped_dek)
        .bind(&recovery_wrapped_dek_nonce)
        .bind(&identity_pubkey)
        .execute(&mut *tx)
        .await?;

        insert_device(
            &mut tx,
            device_id,
            user_id,
            &device_pubkey,
            &req.device_name,
        )
        .await?;

        let refresh_token = self
            .issue_session(
                &mut tx,
                NewSession {
                    session_id,
                    user_id,
                    device_id,
                    refresh_jti,
                    user_agent: None,
                    ip: None,
                },
            )
            .await?;

        audit::log(
            &mut *tx,
            Some(user_id),
            Some(device_id),
            "signup_complete",
            &serde_json::json!({}),
        )
        .await?;

        tx.commit().await?;

        let access_token = self.jwt_keys.sign_access_token(
            user_id,
            session_id,
            device_id,
            self.config.jwt.access_ttl_seconds,
        )?;

        Ok(AuthResponse {
            access_token,
            refresh_token,
            token_type: "Bearer".to_string(),
            expires_in: self.config.jwt.access_ttl_seconds,
            full_name: req.full_name,
        })
    }

    // ── Login ────────────────────────────────────────────────

    pub async fn login(
        &self,
        req: LoginRequest,
        ip: Option<std::net::IpAddr>,
        user_agent: Option<String>,
    ) -> Result<AuthResponse, AppError> {
        let normalized = req.email.to_lowercase().trim().to_string();

        // Cheap structural checks before any DB work. The exact 32-byte
        // length keeps every auth key inside bcrypt's 72-byte input window,
        // so no two distinct keys can collide on a shared truncated prefix.
        zk::auth_key(&req.auth_key, "auth key")?;
        zk::blob(&req.device_pubkey, "device public key")?;

        let user: Option<LoginUserRow> = sqlx::query_as(
            "SELECT user_id, full_name, auth_key_hash, recovery_auth_key_hash, disabled_at FROM users WHERE email_normalized = $1",
        )
        .bind(&normalized)
        .fetch_optional(&self.db)
        .await?;

        let LoginUserRow {
            user_id,
            full_name,
            auth_key_hash,
            recovery_auth_key_hash,
            disabled_at,
        } = match user {
            Some(u) => u,
            None => {
                // Equalize timing with the real bcrypt path at the same cost.
                let _ = crypto::verify_auth_key(
                    &req.auth_key,
                    &crypto::timing_equalization_hash(self.config.bcrypt.cost),
                );
                return Err(AppError::InvalidCredentials);
            }
        };

        if disabled_at.is_some() {
            return Err(AppError::Forbidden);
        }

        let valid_auth = crypto::verify_auth_key(&req.auth_key, &auth_key_hash);
        let valid_recovery = crypto::verify_auth_key(&req.auth_key, &recovery_auth_key_hash);

        if !valid_auth && !valid_recovery {
            let _ = audit::log(
                &self.db,
                Some(user_id),
                None,
                "login_failed",
                &serde_json::json!({ "reason": "invalid_credentials" }),
            )
            .await;
            return Err(AppError::InvalidCredentials);
        }

        let device_pubkey = zk::ed25519_public_key(&req.device_pubkey, "device public key")?;

        let mut tx = self.db.begin().await?;

        let device_id = ensure_device(
            &mut tx,
            user_id,
            req.device_id,
            &device_pubkey,
            &req.device_name,
        )
        .await?;

        let session_id = Uuid::new_v4();
        let refresh_jti = Uuid::new_v4();

        let refresh_token = self
            .issue_session(
                &mut tx,
                NewSession {
                    session_id,
                    user_id,
                    device_id,
                    refresh_jti,
                    user_agent: user_agent.as_deref(),
                    ip,
                },
            )
            .await?;

        audit::log(
            &mut *tx,
            Some(user_id),
            Some(device_id),
            "login_success",
            &serde_json::json!({}),
        )
        .await?;

        tx.commit().await?;

        let access_token = self.jwt_keys.sign_access_token(
            user_id,
            session_id,
            device_id,
            self.config.jwt.access_ttl_seconds,
        )?;

        Ok(AuthResponse {
            access_token,
            refresh_token,
            token_type: "Bearer".to_string(),
            expires_in: self.config.jwt.access_ttl_seconds,
            full_name,
        })
    }

    // ── Refresh rotation ─────────────────────────────────────

    /// Rotates a refresh token. Presenting an already-rotated token is
    /// treated as theft: the whole chain is revoked and audited.
    pub async fn refresh(&self, refresh_token: &str) -> Result<AuthResponse, AppError> {
        let claims = self.jwt_keys.verify_refresh_token(refresh_token)?;

        let mut tx = self.db.begin().await?;

        let session: Option<SessionRow> = sqlx::query_as(
            "SELECT s.session_id, s.user_id, s.device_id, s.refresh_token_hash, s.revoked_reason, s.rotated_to, u.full_name
             FROM sessions s
             JOIN users u ON s.user_id = u.user_id
             WHERE s.refresh_token_jti = $1
             FOR UPDATE OF s",
        )
        .bind(claims.jti)
        .fetch_optional(&mut *tx)
        .await?;

        let SessionRow {
            session_id,
            user_id,
            device_id,
            stored_hash,
            revoked_reason,
            rotated_to,
            full_name,
        } = session.ok_or(AppError::InvalidRefreshToken)?;

        if revoked_reason.is_some() {
            return Err(AppError::InvalidRefreshToken);
        }

        if let Some(_rotated_to) = rotated_to {
            // Reuse detected: revoke the presented session and every
            // descendant along its rotation chain, then refuse. Revoking only
            // the immediate successor would leave grandchild tokens usable.
            sqlx::query(
                r#"
                WITH RECURSIVE chain AS (
                    SELECT session_id, rotated_to FROM sessions WHERE session_id = $1
                    UNION ALL
                    SELECT s.session_id, s.rotated_to FROM sessions s
                    JOIN chain c ON s.session_id = c.rotated_to
                )
                UPDATE sessions
                SET revoked_at = now(), revoked_reason = 'reuse_detected'
                WHERE session_id IN (SELECT session_id FROM chain) AND revoked_at IS NULL
                "#,
            )
            .bind(session_id)
            .execute(&mut *tx)
            .await?;

            audit::log(
                &mut *tx,
                Some(claims.sub),
                Some(claims.did),
                "refresh_token_reuse",
                &serde_json::json!({ "session_id": session_id.to_string() }),
            )
            .await
            .ok();

            tx.commit().await?;

            return Err(AppError::RefreshTokenReuse);
        }

        let provided_hash = crypto::hash_refresh_token(refresh_token);
        if !crypto::constant_time_eq(&stored_hash, &provided_hash) {
            return Err(AppError::InvalidRefreshToken);
        }

        let new_session_id = Uuid::new_v4();
        let new_refresh_jti = Uuid::new_v4();

        let new_refresh_token = self
            .issue_session(
                &mut tx,
                NewSession {
                    session_id: new_session_id,
                    user_id,
                    device_id,
                    refresh_jti: new_refresh_jti,
                    user_agent: None,
                    ip: None,
                },
            )
            .await?;

        sqlx::query("UPDATE sessions SET rotated_to = $1 WHERE session_id = $2")
            .bind(new_session_id)
            .bind(session_id)
            .execute(&mut *tx)
            .await?;

        tx.commit().await?;

        let access_token = self.jwt_keys.sign_access_token(
            user_id,
            new_session_id,
            device_id,
            self.config.jwt.access_ttl_seconds,
        )?;

        Ok(AuthResponse {
            access_token,
            refresh_token: new_refresh_token,
            token_type: "Bearer".to_string(),
            expires_in: self.config.jwt.access_ttl_seconds,
            full_name,
        })
    }

    // ── Logout / password ───────────────────────────────────

    pub async fn logout(
        &self,
        user_id: Uuid,
        session_id: Uuid,
        device_id: Uuid,
        revoke_device: bool,
        refresh_token: Option<String>,
    ) -> Result<(), AppError> {
        if revoke_device {
            let mut tx = self.db.begin().await?;
            sqlx::query(
                "UPDATE devices SET revoked_at = now() WHERE device_id = $1 AND user_id = $2",
            )
            .bind(device_id)
            .bind(user_id)
            .execute(&mut *tx)
            .await?;

            sqlx::query(
                "UPDATE sessions SET revoked_at = now(), revoked_reason = 'device_revoked' WHERE device_id = $1",
            )
            .bind(device_id)
            .execute(&mut *tx)
            .await?;

            audit::log(
                &mut *tx,
                Some(user_id),
                Some(device_id),
                "device_revoked",
                &serde_json::json!({}),
            )
            .await?;

            tx.commit().await?;
        } else {
            sqlx::query(
                "UPDATE sessions SET revoked_at = now(), revoked_reason = 'logged_out' WHERE session_id = $1",
            )
            .bind(session_id)
            .execute(&self.db)
            .await?;

            if let Some(rt) = refresh_token
                && let Ok(claims) = self.jwt_keys.verify_refresh_token(&rt)
            {
                sqlx::query(
                    "UPDATE sessions SET revoked_at = now(), revoked_reason = 'logged_out' WHERE refresh_token_jti = $1",
                )
                .bind(claims.jti)
                .execute(&self.db)
                .await?;
            }
        }

        Ok(())
    }

    /// Replaces the auth key and wrapped DEK, then revokes every other
    /// session and device — the caller stays logged in on this device only.
    pub async fn change_password(
        &self,
        user_id: Uuid,
        device_id: Uuid,
        session_id: Uuid,
        req: PasswordChangeRequest,
    ) -> Result<(), AppError> {
        let new_wrapped_dek_nonce = zk::nonce_24(&req.new_wrapped_dek_nonce)?;
        let new_wrapped_dek = zk::blob(&req.new_wrapped_dek, "wrapped DEK")?;
        zk::auth_key(&req.new_auth_key, "new auth key")?;
        let new_auth_key_hash = crypto::hash_auth_key(&req.new_auth_key, self.config.bcrypt.cost)?;

        let mut tx = self.db.begin().await?;

        sqlx::query(
            "UPDATE users SET auth_key_hash = $1, wrapped_dek = $2, wrapped_dek_nonce = $3, updated_at = now() WHERE user_id = $4",
        )
        .bind(&new_auth_key_hash)
        .bind(&new_wrapped_dek)
        .bind(&new_wrapped_dek_nonce)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "UPDATE sessions SET revoked_at = now()
             WHERE user_id = $1 AND session_id <> $2 AND revoked_at IS NULL",
        )
        .bind(user_id)
        .bind(session_id)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "UPDATE devices SET revoked_at = now()
             WHERE user_id = $1 AND device_id <> $2 AND revoked_at IS NULL",
        )
        .bind(user_id)
        .bind(device_id)
        .execute(&mut *tx)
        .await?;

        audit::log(
            &mut *tx,
            Some(user_id),
            Some(device_id),
            "password_changed",
            &serde_json::json!({}),
        )
        .await?;

        tx.commit().await?;

        Ok(())
    }

    // ── Keys / profile / avatar ─────────────────────────────

    pub async fn get_keys(&self, user_id: Uuid) -> Result<KeyBundleResponse, AppError> {
        let row: Option<KeyBundleRow> = sqlx::query_as(
            "SELECT wrapped_dek, wrapped_dek_nonce, recovery_wrapped_dek, recovery_wrapped_dek_nonce FROM users WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_optional(&self.db)
        .await?;

        match row {
            Some(KeyBundleRow {
                wrapped_dek,
                wrapped_dek_nonce,
                recovery_wrapped_dek,
                recovery_wrapped_dek_nonce,
            }) => Ok(KeyBundleResponse {
                wrapped_dek: zk::encode_base64(&wrapped_dek),
                wrapped_dek_nonce: zk::encode_base64(&wrapped_dek_nonce),
                recovery_wrapped_dek: zk::encode_base64(&recovery_wrapped_dek),
                recovery_wrapped_dek_nonce: zk::encode_base64(&recovery_wrapped_dek_nonce),
            }),
            None => Err(AppError::NotFound),
        }
    }

    pub async fn update_profile(
        &self,
        user_id: Uuid,
        req: UpdateProfileRequest,
    ) -> Result<(), AppError> {
        if let Some(ref name) = req.full_name
            && (name.trim().is_empty() || name.len() > 100)
        {
            return Err(AppError::Validation("full_name must be 1–100 chars".into()));
        }

        let affected = sqlx::query(
            "UPDATE users
             SET full_name = COALESCE($1, full_name),
                 updated_at = now()
             WHERE user_id = $2 AND disabled_at IS NULL",
        )
        .bind(req.full_name.as_deref())
        .bind(user_id)
        .execute(&self.db)
        .await?
        .rows_affected();

        if affected == 0 {
            return Err(AppError::NotFound);
        }
        Ok(())
    }

    pub async fn get_user_profile(&self, user_id: Uuid) -> Result<UserProfileResponse, AppError> {
        let row: Option<(Uuid, String, String, Option<String>)> = sqlx::query_as(
            "SELECT user_id, email, full_name, avatar_url FROM users WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_optional(&self.db)
        .await?;

        match row {
            Some((id, email, full_name, avatar_url)) => Ok(UserProfileResponse {
                id,
                email,
                full_name,
                avatar_url,
            }),
            None => Err(AppError::NotFound),
        }
    }

    pub async fn update_avatar_url(
        &self,
        user_id: Uuid,
        avatar_url: String,
    ) -> Result<(), AppError> {
        sqlx::query("UPDATE users SET avatar_url = $1, updated_at = now() WHERE user_id = $2")
            .bind(avatar_url)
            .bind(user_id)
            .execute(&self.db)
            .await?;
        Ok(())
    }

    /// Stores the avatar object and points the profile at its R2 key.
    pub async fn put_avatar(
        &self,
        storage: &Storage,
        user_id: Uuid,
        data: Vec<u8>,
    ) -> Result<String, AppError> {
        let key = avatar_key(user_id);
        storage.put_object(&key, data).await?;
        self.update_avatar_url(user_id, key.clone()).await?;
        storage.presign_get(&key).await
    }

    /// Deletes the avatar object and clears the profile field.
    pub async fn delete_avatar(&self, storage: &Storage, user_id: Uuid) -> Result<(), AppError> {
        let key = avatar_key(user_id);
        storage.delete_object(&key).await?;

        sqlx::query("UPDATE users SET avatar_url = NULL, updated_at = now() WHERE user_id = $1")
            .bind(user_id)
            .execute(&self.db)
            .await?;

        Ok(())
    }

    // ── Session issuance ─────────────────────────────────────

    /// Signs a refresh token, stores only its SHA-256 hash, and returns the
    /// raw token. Single source for the session-creation invariant.
    async fn issue_session(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        session: NewSession<'_>,
    ) -> Result<String, AppError> {
        let NewSession {
            session_id,
            user_id,
            device_id,
            refresh_jti,
            user_agent,
            ip,
        } = session;
        let expires_at =
            Utc::now() + chrono::Duration::seconds(self.config.jwt.refresh_ttl_seconds as i64);

        let refresh_token = self.jwt_keys.sign_refresh_token(
            user_id,
            session_id,
            device_id,
            refresh_jti,
            self.config.jwt.refresh_ttl_seconds,
        )?;

        let refresh_hash = crypto::hash_refresh_token(&refresh_token);

        sqlx::query(
            "INSERT INTO sessions (session_id, user_id, device_id, refresh_token_hash, refresh_token_jti, expires_at, user_agent, ip_address) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(session_id)
        .bind(user_id)
        .bind(device_id)
        .bind(&refresh_hash)
        .bind(refresh_jti)
        .bind(expires_at)
        .bind(user_agent)
        .bind(ip)
        .execute(&mut **tx)
        .await?;

        Ok(refresh_token)
    }

    // ── Pending signups ──────────────────────────────────────

    async fn insert_pending_signup(&self, token: &str, p: &PendingSignup) -> Result<(), AppError> {
        sqlx::query(
            "INSERT INTO pending_signups
                (signup_token, email, email_normalized, salt, argon2_params, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(token)
        .bind(&p.email)
        .bind(&p.email_normalized)
        .bind(&p.salt)
        .bind(&p.argon2_params)
        .bind(p.expires_at)
        .execute(&self.db)
        .await?;
        Ok(())
    }

    /// get + expiry-check + remove in ONE atomic database call.
    async fn take_pending_signup(&self, token: &str) -> Result<Option<PendingSignup>, AppError> {
        let row: Option<PendingSignupRow> = sqlx::query_as(
            "DELETE FROM pending_signups
             WHERE signup_token = $1 AND expires_at > now()
             RETURNING email, email_normalized, salt, argon2_params, expires_at",
        )
        .bind(token)
        .fetch_optional(&self.db)
        .await?;
        Ok(row.map(|r| PendingSignup {
            email: r.email,
            email_normalized: r.email_normalized,
            salt: r.salt,
            argon2_params: r.argon2_params,
            expires_at: r.expires_at,
        }))
    }
}

/// Inserts a brand-new device row.
async fn insert_device(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    device_id: Uuid,
    user_id: Uuid,
    device_pubkey: &[u8],
    device_name: &str,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO devices (device_id, user_id, device_name, device_pubkey) VALUES ($1, $2, $3, $4)",
    )
    .bind(device_id)
    .bind(user_id)
    .bind(device_name)
    .bind(device_pubkey)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Resolves the device a login should run on:
/// * a requested id is honored only when it exists, is unrevoked and still
///   carries the same Ed25519 pubkey (a changed key means "new device");
/// * otherwise a fresh device is created.
async fn ensure_device(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
    requested_id: Option<Uuid>,
    device_pubkey: &[u8],
    device_name: &str,
) -> Result<Uuid, AppError> {
    if let Some(existing_id) = requested_id {
        let existing: Option<(Uuid, Vec<u8>)> = sqlx::query_as(
            "SELECT device_id, device_pubkey FROM devices WHERE device_id = $1 AND user_id = $2 AND revoked_at IS NULL",
        )
        .bind(existing_id)
        .bind(user_id)
        .fetch_optional(&mut **tx)
        .await?;

        if let Some((id, pubkey)) = existing
            && pubkey == device_pubkey
        {
            sqlx::query("UPDATE devices SET last_seen_at = now() WHERE device_id = $1")
                .bind(id)
                .execute(&mut **tx)
                .await?;
            return Ok(id);
        }
    }

    let new_id = Uuid::new_v4();
    insert_device(tx, new_id, user_id, device_pubkey, device_name).await?;
    Ok(new_id)
}
