use std::fmt;
use std::sync::Arc;

use jaunt_ca::SubjectPublicKey;
use jaunt_ca::ssh_key::PublicKey;
use jaunt_ca::ssh_key::private::Ed25519Keypair;
use jaunt_ca::ssh_key::rand_core::{OsRng, RngCore};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use zeroize::Zeroizing;

pub const SEED_LEN: usize = 32;
const ED25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

pub(crate) type Seed = Zeroizing<[u8; SEED_LEN]>;

pub(crate) type SeedSource = Arc<dyn Fn() -> Option<Seed> + Send + Sync>;

pub(crate) fn os_seeds() -> SeedSource {
    Arc::new(|| {
        let mut seed = Zeroizing::new([0_u8; SEED_LEN]);
        OsRng.try_fill_bytes(seed.as_mut()).ok()?;
        Some(seed)
    })
}

pub(crate) struct WebKey {
    pkcs8: Zeroizing<Vec<u8>>,
    subject: SubjectPublicKey,
}

impl WebKey {
    pub(crate) fn from_seed(seed: &Seed) -> Option<WebKey> {
        let public = Ed25519Keypair::from_seed(seed).public;
        let spki = [ED25519_SPKI_PREFIX.as_slice(), public.0.as_slice()].concat();
        let subject = SubjectPublicKey::from_spki_der(&spki).ok()?;
        let mut pkcs8 = Zeroizing::new(Vec::with_capacity(ED25519_PKCS8_PREFIX.len() + SEED_LEN));
        pkcs8.extend_from_slice(&ED25519_PKCS8_PREFIX);
        pkcs8.extend_from_slice(seed.as_slice());
        Some(WebKey { pkcs8, subject })
    }

    pub(crate) fn subject(&self) -> &SubjectPublicKey {
        &self.subject
    }

    pub(crate) fn ssh_public(&self) -> PublicKey {
        self.subject.to_ssh_key()
    }

    pub(crate) fn private_der(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.pkcs8.to_vec()))
    }
}

impl fmt::Debug for WebKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebKey")
            .field("private", &"[redacted]")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use jaunt_ca::fingerprint_hex;
    use zeroize::Zeroizing;

    use super::{SEED_LEN, WebKey, os_seeds};

    #[test]
    fn the_key_is_the_ed25519_key_of_its_seed_and_debug_shows_none_of_it() {
        let seed = Zeroizing::new([7_u8; SEED_LEN]);
        let key = WebKey::from_seed(&seed).unwrap();
        let again = WebKey::from_seed(&seed).unwrap();
        assert_eq!(
            fingerprint_hex(&key.ssh_public()),
            fingerprint_hex(&again.ssh_public())
        );
        assert_eq!(key.private_der().secret_der()[16..], [7_u8; SEED_LEN]);
        let shown = format!("{key:?}");
        assert_eq!(shown, "WebKey { private: \"[redacted]\" }");
        let fresh = os_seeds()().unwrap();
        assert_ne!(*fresh, [7_u8; SEED_LEN]);
    }
}
