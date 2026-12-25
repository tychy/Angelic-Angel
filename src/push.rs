use crate::autopush;
use crate::config::{AutoPushSession, WebPushKeys};
use crate::error::{Result, AngelicAngelError};

/// Holds the result of a push subscription registration.
#[derive(Clone)]
pub struct PushSubscription {
    pub endpoint: String,
    pub autopush: AutoPushSession,
    pub keys: WebPushKeys,
}

/// Generates a fresh ECDH P-256 key pair and a random auth secret.
///
/// Mirrors Firefox's behavior of always generating new keys on re-subscription
/// rather than reusing old ones (see PushCrypto.sys.mjs: generateKeys()).
pub fn generate_keys() -> Result<WebPushKeys> {
    let (pair, auth_secret) = ece::generate_keypair_and_auth_secret()?;
    let keys = pair.raw_components()?;
    // OpenSSL omits leading zero bytes. Keep the stored P-256 scalar at 32 bytes.
    let scalar = keys.private_key();
    if scalar.is_empty() || scalar.len() > 32 {
        return Err(ece::Error::InvalidKeyLength.into());
    }
    let mut private_key = vec![0; 32];
    private_key[32 - scalar.len()..].copy_from_slice(scalar);

    Ok(WebPushKeys {
        public_key: keys.public_key().to_vec(),
        private_key,
        auth_secret: auth_secret.to_vec(),
    })
}

/// Registers with Mozilla AutoPush and returns a complete push subscription.
pub async fn subscribe() -> Result<PushSubscription> {
    let keys = generate_keys()?;

    let registration = autopush::register_new(&keys)
        .await
        .map_err(|e| AngelicAngelError::AutoPush(format!("AutoPush registration failed: {}", e)))?;

    Ok(PushSubscription {
        endpoint: registration.endpoint,
        autopush: AutoPushSession {
            uaid: registration.uaid,
            channel_id: registration.channel_id,
        },
        keys,
    })
}
