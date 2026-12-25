//! Phones that may approve requests, and the signatures they give.
//!
//! The owner pairs a phone at the terminal. It then holds a passkey: a P-256
//! key that never leaves its secure hardware or the owner's passkey account,
//! and signs only after a fingerprint, a face or the phone's code. The public
//! half is kept in `phones.json`, sealed with a key derived from the vault key,
//! so no process without the vault key can add a phone.
//!
//! An approval from a phone is a WebAuthn assertion whose challenge is the
//! digest of the whole approval: request id, agent, scope, mode and expiry.
//! The program that serves the page needs no vault key. The engine checks seal
//! and signature when an agent uses the approval.
//!
//! Limits. The phone shows what the page shows. A program that runs as the
//! owner can put its own page in place of Vaultly's and have the owner sign
//! something else. A new master password forgets the phones: they are paired
//! again.

use std::path::{Path, PathBuf};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Result, VaultError};
use crate::policy::{owner_mac, verify_owner_mac, with_policy_lock, write_private_atomic};

/// File name inside the store directory.
pub const PHONES_FILE: &str = "phones.json";
const SEAL_PURPOSE: &str = "paired-phones";
const MAX_PHONES: usize = 5;
const MAX_NAME_CHARS: usize = 40;
/// Longest approval a phone can give, of either kind.
pub const MAX_PHONE_MINUTES: i64 = 60;

/// What stands before the point in the DER form of a P-256 public key.
const P256_SPKI: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
/// Flags of the authenticator data: the person was there, and was verified.
const PRESENT_AND_VERIFIED: u8 = 0b101;

/// One paired phone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Phone {
    pub id: String,
    pub name: String,
    /// The address of the page it was paired with. Its passkey works only there.
    pub origin: String,
    /// Which passkey, as the browser names it.
    pub credential_id: String,
    /// The uncompressed P-256 point.
    public_key: String,
    pub added_at: String,
}

/// What a browser returns after the owner confirmed with a passkey. All
/// fields are base64url without padding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Assertion {
    pub credential_id: String,
    pub client_data: String,
    pub authenticator_data: String,
    pub signature: String,
}

/// The signature that stands in an approval in place of the owner's MAC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PhoneSignature {
    pub phone: String,
    pub assertion: Assertion,
}

/// What a browser returns when it has made a passkey.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NewPasskey {
    pub credential_id: String,
    pub client_data: String,
    pub authenticator_data: String,
    /// DER, as `getPublicKey()` gives it.
    pub public_key: String,
}

fn invalid(text: &str) -> VaultError {
    VaultError::InvalidRequest(text.into())
}

/// Random bytes for challenges and one-time links.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    use rand::RngCore;
    let mut bytes = [0u8; N];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes
}

pub fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn decode(text: &str) -> std::result::Result<Vec<u8>, &'static str> {
    URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| "is not valid base64url")
}

/// The address of the page in the form browsers report it. Passkeys need
/// HTTPS; `localhost` is the exception browsers make.
pub fn page_origin(raw: &str) -> Result<String> {
    let url = reqwest::Url::parse(raw.trim())
        .map_err(|_| invalid("the address must look like https://computer.example.ts.net"))?;
    let host = url.host_str().unwrap_or_default();
    let bare = url.path() == "/" && url.query().is_none() && url.fragment().is_none();
    if !bare || !url.username().is_empty() || url.password().is_some() {
        return Err(invalid(
            "give only the start of the address, such as https://computer.example.ts.net",
        ));
    }
    match (url.scheme(), url.host()) {
        ("https", Some(_)) | ("http", Some(_)) if host == "localhost" => {}
        ("https", _) if url.domain().is_some_and(|name| name.contains('.')) => {}
        ("https", _) => {
            return Err(invalid(
                "phones accept a passkey only for a name such as computer.example.ts.net, not for an IP address",
            ))
        }
        _ => {
            return Err(invalid(
                "the address must start with https://, because phones refuse passkeys without it",
            ))
        }
    }
    Ok(url.origin().ascii_serialization())
}

/// The name a passkey belongs to: the origin's host.
pub fn relying_party(origin: &str) -> String {
    reqwest::Url::parse(origin)
        .ok()
        .and_then(|url| url.host_str().map(str::to_string))
        .unwrap_or_default()
}

/// Check what the browser says it did (`clientDataJSON`) and what the
/// authenticator says about the person.
fn check_ceremony(
    kind: &str,
    origin: &str,
    challenge: &[u8],
    client_data: &[u8],
    authenticator_data: &[u8],
) -> std::result::Result<(), &'static str> {
    let data: serde_json::Value =
        serde_json::from_slice(client_data).map_err(|_| "has unreadable client data")?;
    if data["type"] != kind {
        return Err("is of another kind");
    }
    if data["challenge"] != encode(challenge) {
        return Err("is about something else");
    }
    if data["origin"] != origin || data["crossOrigin"] == true {
        return Err("was made on another page");
    }
    // 32 bytes for the name of the page, one of flags, four of a counter.
    if authenticator_data.len() < 37
        || authenticator_data[..32] != Sha256::digest(relying_party(origin))[..]
    {
        return Err("belongs to another page");
    }
    if authenticator_data[32] & PRESENT_AND_VERIFIED != PRESENT_AND_VERIFIED {
        return Err("was given without a fingerprint, a face or a code");
    }
    Ok(())
}

impl Phone {
    /// Whether `assertion` is this phone's signature of `challenge`.
    pub fn verify(
        &self,
        challenge: &[u8],
        assertion: &Assertion,
    ) -> std::result::Result<(), &'static str> {
        if assertion.credential_id != self.credential_id {
            return Err("is from another passkey");
        }
        let client_data = decode(&assertion.client_data)?;
        let mut signed = decode(&assertion.authenticator_data)?;
        check_ceremony(
            "webauthn.get",
            &self.origin,
            challenge,
            &client_data,
            &signed,
        )?;
        signed.extend_from_slice(&Sha256::digest(&client_data));
        let key = decode(&self.public_key)?;
        ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_ASN1, key)
            .verify(&signed, &decode(&assertion.signature)?)
            .map_err(|_| "is not valid")
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PhoneFile {
    version: u32,
    phones: Vec<Phone>,
    mac: String,
}

/// The `phones.json` file of one store.
#[derive(Debug, Clone)]
pub struct PhoneStore {
    path: PathBuf,
}

impl PhoneStore {
    pub fn new(store_dir: &Path) -> Self {
        PhoneStore {
            path: store_dir.join(PHONES_FILE),
        }
    }

    fn load(&self) -> Result<Option<PhoneFile>> {
        match std::fs::symlink_metadata(&self.path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
            Ok(_) => crate::policy::check_policy_file_safety(&self.path)?,
        }
        let corrupt = |why: String| {
            VaultError::ConfigCorrupt(format!("phones file '{}': {why}", self.path.display()))
        };
        let file: PhoneFile = serde_json::from_slice(&std::fs::read(&self.path)?)
            .map_err(|e| corrupt(e.to_string()))?;
        if file.version != 1 {
            return Err(corrupt(format!("unsupported version {}", file.version)));
        }
        Ok(Some(file))
    }

    /// The phones as the file names them. Its seal is not checked, so this is
    /// for showing them, never for trusting them.
    pub fn listed(&self) -> Result<Vec<Phone>> {
        Ok(self.load()?.map(|file| file.phones).unwrap_or_default())
    }

    /// The phones the owner paired. None when the seal does not fit: the file
    /// was changed by somebody else, or the master password is a new one.
    pub fn sealed(&self, key: &[u8]) -> Result<Vec<Phone>> {
        Ok(match self.load()? {
            Some(file)
                if verify_owner_mac(
                    key,
                    SEAL_PURPOSE,
                    &serde_json::to_vec(&file.phones)?,
                    &file.mac,
                ) =>
            {
                file.phones
            }
            _ => Vec::new(),
        })
    }

    fn update<T>(&self, key: &[u8], f: impl FnOnce(&mut Vec<Phone>) -> Result<T>) -> Result<T> {
        with_policy_lock(&self.path, || {
            // What the owner did not seal does not get a seal now.
            let mut phones = self.sealed(key)?;
            let out = f(&mut phones)?;
            let mac = owner_mac(key, SEAL_PURPOSE, &serde_json::to_vec(&phones)?);
            let mut json = serde_json::to_vec_pretty(&PhoneFile {
                version: 1,
                phones,
                mac,
            })?;
            json.push(b'\n');
            write_private_atomic(&self.path, &json)?;
            Ok(out)
        })
    }

    pub(crate) fn clear(&self) -> Result<()> {
        match std::fs::remove_file(&self.path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }

    pub(crate) fn add(&self, phone: Phone, key: &[u8]) -> Result<()> {
        self.update(key, |phones| {
            if phones.len() >= MAX_PHONES {
                return Err(invalid(
                    "five phones are paired already; remove one with `vaultly phone remove`",
                ));
            }
            phones.push(phone);
            Ok(())
        })
    }

    pub(crate) fn remove(&self, id: &str, key: &[u8]) -> Result<Phone> {
        self.update(key, |phones| {
            let at = phones.iter().position(|phone| phone.id == id);
            at.map(|at| phones.remove(at))
                .ok_or_else(|| VaultError::InvalidRequest(format!("no paired phone '{id}'")))
        })
    }
}

/// Check a new passkey against the `challenge` the page got, and describe the
/// phone. There is no proof of the phone's maker: that the owner opened the
/// one-time link from the terminal is what counts.
pub fn new_phone(
    name: &str,
    origin: &str,
    challenge: &[u8],
    passkey: &NewPasskey,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<Phone> {
    let refused = |why: &str| VaultError::InvalidRequest(format!("the new passkey {why}"));
    let client_data = decode(&passkey.client_data).map_err(refused)?;
    let data = decode(&passkey.authenticator_data).map_err(refused)?;
    check_ceremony("webauthn.create", origin, challenge, &client_data, &data).map_err(refused)?;
    let key = decode(&passkey.public_key).map_err(refused)?;
    let point = key
        .strip_prefix(&P256_SPKI)
        .filter(|point| point.len() == 65 && point[0] == 4)
        .ok_or_else(|| refused("has a kind of key that Vaultly does not know"))?;
    let id = decode(&passkey.credential_id).map_err(refused)?;
    if id.is_empty() || id.len() > 1023 {
        return Err(refused("has no usable id"));
    }
    let name: String = name
        .chars()
        .filter(|c| !crate::approval::misleading_char(*c))
        .take(MAX_NAME_CHARS)
        .collect();
    Ok(Phone {
        id: crate::approval::new_id("phn"),
        name: match name.trim() {
            "" => "Phone".into(),
            name => name.to_string(),
        },
        origin: origin.to_string(),
        credential_id: encode(&id),
        public_key: encode(point),
        added_at: now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
    })
}

/// A phone with a passkey, for tests.
#[cfg(any(test, feature = "fake-phone"))]
pub mod fake {
    use super::*;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

    pub struct FakePhone {
        key: EcdsaKeyPair,
        random: ring::rand::SystemRandom,
        pub origin: String,
        /// Flags of the authenticator data.
        pub flags: u8,
    }

    impl FakePhone {
        pub fn new(origin: &str) -> Self {
            let random = ring::rand::SystemRandom::new();
            let curve = &ECDSA_P256_SHA256_ASN1_SIGNING;
            let made = EcdsaKeyPair::generate_pkcs8(curve, &random).expect("a key");
            let key = EcdsaKeyPair::from_pkcs8(curve, made.as_ref(), &random).expect("a key");
            FakePhone {
                key,
                random,
                origin: origin.into(),
                flags: PRESENT_AND_VERIFIED,
            }
        }

        fn id(&self) -> String {
            encode(&Sha256::digest(self.key.public_key().as_ref())[..16])
        }

        fn ceremony(&self, kind: &str, challenge: &str) -> (Vec<u8>, Vec<u8>) {
            let client = serde_json::json!({
                "type": kind, "challenge": challenge, "origin": self.origin, "crossOrigin": false,
            });
            let mut data = Sha256::digest(relying_party(&self.origin)).to_vec();
            data.extend([self.flags, 0, 0, 0, 0]);
            (client.to_string().into_bytes(), data)
        }

        /// Make a passkey for the base64url `challenge`.
        pub fn create(&self, challenge: &str) -> NewPasskey {
            let (client, data) = self.ceremony("webauthn.create", challenge);
            let mut key = P256_SPKI.to_vec();
            key.extend(self.key.public_key().as_ref());
            NewPasskey {
                credential_id: self.id(),
                client_data: encode(&client),
                authenticator_data: encode(&data),
                public_key: encode(&key),
            }
        }

        /// Sign the base64url `challenge`.
        pub fn sign(&self, challenge: &str) -> Assertion {
            let (client, data) = self.ceremony("webauthn.get", challenge);
            let mut signed = data.clone();
            signed.extend_from_slice(&Sha256::digest(&client));
            let signature = self.key.sign(&self.random, &signed).expect("a signature");
            Assertion {
                credential_id: self.id(),
                client_data: encode(&client),
                authenticator_data: encode(&data),
                signature: encode(signature.as_ref()),
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a failed step fails the test")]
mod tests {
    use super::fake::FakePhone;
    use super::*;

    const PAGE: &str = "https://desk.example.ts.net";

    fn paired(fake: &FakePhone) -> Phone {
        let passkey = fake.create(&encode(b"pair"));
        new_phone("Phone", PAGE, b"pair", &passkey, chrono::Utc::now()).unwrap()
    }

    #[test]
    fn only_the_right_signature_of_the_right_thing_counts() {
        let mut fake = FakePhone::new(PAGE);
        let phone = paired(&fake);
        let good = fake.sign(&encode(b"this"));
        assert_eq!(phone.verify(b"this", &good), Ok(()));
        assert_eq!(phone.verify(b"that", &good), Err("is about something else"));

        // Another key under the same credential id.
        let mut other = FakePhone::new(PAGE).sign(&encode(b"this"));
        assert_eq!(
            phone.verify(b"this", &other),
            Err("is from another passkey")
        );
        other.credential_id = good.credential_id.clone();
        assert_eq!(phone.verify(b"this", &other), Err("is not valid"));

        // Each part is covered by the signature.
        let mut changed = good.clone();
        let mut data = decode(&changed.authenticator_data).unwrap();
        data[36] ^= 1;
        changed.authenticator_data = encode(&data);
        assert_eq!(phone.verify(b"this", &changed), Err("is not valid"));

        for flags in [0b000, 0b001, 0b100] {
            fake.flags = flags;
            let error = phone.verify(b"this", &fake.sign(&encode(b"this")));
            assert!(error.unwrap_err().contains("without a fingerprint"));
        }
        fake.flags = PRESENT_AND_VERIFIED;
        fake.origin = "https://evil.example.ts.net".into();
        let error = phone.verify(b"this", &fake.sign(&encode(b"this")));
        assert_eq!(error, Err("was made on another page"));
        // A new passkey is not an approval.
        fake.origin = PAGE.into();
        let created = fake.create(&encode(b"this"));
        let posing = Assertion {
            credential_id: created.credential_id,
            client_data: created.client_data,
            authenticator_data: created.authenticator_data,
            signature: good.signature,
        };
        assert_eq!(phone.verify(b"this", &posing), Err("is of another kind"));
    }

    #[test]
    fn a_passkey_is_accepted_only_for_its_own_pairing() {
        let fake = FakePhone::new(PAGE);
        let pair = |passkey: &NewPasskey, name: &str| {
            new_phone(name, PAGE, b"pair", passkey, chrono::Utc::now())
        };
        let good = fake.create(&encode(b"pair"));
        assert_eq!(pair(&good, "\u{202e}My\n phone").unwrap().name, "My phone");
        assert_eq!(pair(&good, " ").unwrap().name, "Phone");
        assert!(pair(&fake.create(&encode(b"other")), "x").is_err());
        let mut rsa = good.clone();
        rsa.public_key = encode(&[0x30; 91]);
        assert!(pair(&rsa, "x")
            .unwrap_err()
            .to_string()
            .contains("kind of key"));
    }

    #[test]
    fn the_list_of_phones_needs_the_owners_seal() {
        let dir = tempfile::tempdir().unwrap();
        let store = PhoneStore::new(dir.path());
        assert!(store.listed().unwrap().is_empty());
        let phone = paired(&FakePhone::new(PAGE));
        store.add(phone.clone(), &[1; 32]).unwrap();
        assert_eq!(
            store.sealed(&[1; 32]).unwrap(),
            std::slice::from_ref(&phone)
        );
        // A new master password, and a phone that somebody wrote into the file.
        assert!(store.sealed(&[2; 32]).unwrap().is_empty());
        let path = dir.path().join(PHONES_FILE);
        let text = std::fs::read_to_string(&path).unwrap();
        let planted = paired(&FakePhone::new(PAGE));
        write_private_atomic(
            &path,
            text.replace(&phone.public_key, &planted.public_key)
                .as_bytes(),
        )
        .unwrap();
        assert!(store.sealed(&[1; 32]).unwrap().is_empty());
        // The next pairing does not bless it.
        let next = paired(&FakePhone::new(PAGE));
        store.add(next.clone(), &[1; 32]).unwrap();
        assert_eq!(store.listed().unwrap(), std::slice::from_ref(&next));
        store.remove(&next.id, &[1; 32]).unwrap();
        assert!(store.remove(&next.id, &[1; 32]).is_err());
        for _ in 0..MAX_PHONES {
            store.add(next.clone(), &[1; 32]).unwrap();
        }
        assert!(store.add(next, &[1; 32]).is_err());
    }

    #[test]
    fn an_address_must_be_one_that_phones_accept() {
        for (raw, expected) in [
            ("https://Desk.example.ts.net/", Some(PAGE)),
            (
                "https://desk.example.ts.net:8443",
                Some("https://desk.example.ts.net:8443"),
            ),
            ("http://localhost:8787", Some("http://localhost:8787")),
            ("http://desk.example.ts.net", None),
            ("https://100.64.0.1", None),
            ("https://desk", None),
            ("https://desk.example.ts.net/page", None),
            ("https://user@desk.example.ts.net", None),
            ("desk.example.ts.net", None),
        ] {
            assert_eq!(page_origin(raw).ok().as_deref(), expected, "{raw}");
        }
    }
}
