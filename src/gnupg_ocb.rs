//! Reads messages in GnuPG's own OCB format (LibrePGP "OCB Encrypted Data",
//! packet tag 20), which GnuPG 2.3+ and Kleopatra use between themselves
//! and Sequoia does not read.
//!
//! Only the packet layout is handled here: where each chunk starts, and
//! which nonce and associated data go with it. The cryptography (session
//! key, AES and OCB) is Sequoia's, and so is everything about the decrypted
//! contents: parsing them and checking signatures.
//!
//! The body of the packet (LibrePGP, section 5.16):
//!
//! ```text
//! version (1) | cipher | mode (2 = OCB) | chunk size | nonce (15 bytes)
//! chunk, tag | chunk, tag | ... | final tag
//! ```
//!
//! Every tag covers the header above and the chunk's position, and the
//! final one also the total length, so chunks cannot be changed, moved or
//! removed without being noticed.

use std::io::Read;

use anyhow::{Result, bail};
use openpgp::Error;
use openpgp::Packet;
use openpgp::crypto::SessionKey;
use openpgp::packet::{PKESK, Tag};
use openpgp::parse::{PacketParser, PacketParserResult, Parse};
use openpgp::types::{AEADAlgorithm, SymmetricAlgorithm};
use sequoia_openpgp as openpgp;

const HEADER_LEN: usize = 4;
const NONCE_LEN: usize = 15;
const TAG_LEN: usize = 16;
/// The largest chunk size octet the format allows (2^62 bytes).
const MAX_CHUNK_SIZE_OCTET: u8 = 56;

/// A message in GnuPG's OCB format, still encrypted.
pub struct OcbMessage {
    /// The session key, encrypted for each recipient.
    pub pkesks: Vec<PKESK>,
    body: Vec<u8>,
}

impl OcbMessage {
    /// Reads a message (armored or binary). `None` if it is not in GnuPG's
    /// OCB format, or is not a message at all: that is for Sequoia to say.
    pub fn parse(message: &[u8]) -> Result<Option<OcbMessage>> {
        let mut pkesks = Vec::new();
        let Ok(mut ppr) = PacketParser::from_bytes(message) else {
            return Ok(None);
        };
        while let PacketParserResult::Some(mut pp) = ppr {
            match (&pp.packet, pp.packet.tag()) {
                (Packet::PKESK(pkesk), _) => pkesks.push(pkesk.clone()),
                (_, Tag::PKESK | Tag::SKESK | Tag::Marker) => {}
                (_, Tag::AED) => {
                    let mut body = Vec::new();
                    pp.read_to_end(&mut body)
                        .map_err(|_| malformed("the encrypted part is cut short"))?;
                    let (_, next) = pp
                        .next()
                        .map_err(|_| malformed("the encrypted part is cut short"))?;
                    if let PacketParserResult::Some(_) = next {
                        return Err(malformed("data after the encrypted part"));
                    }
                    return Ok(Some(OcbMessage { pkesks, body }));
                }
                _ => return Ok(None),
            }
            match pp.next() {
                Ok((_, next)) => ppr = next,
                Err(_) => return Ok(None),
            }
        }
        Ok(None)
    }

    /// Decrypts the message into the OpenPGP packets inside it. `cipher` is
    /// the algorithm that came with the session key.
    ///
    /// Returns nothing unless every chunk and the final tag are authentic.
    pub fn open(&self, cipher: Option<SymmetricAlgorithm>, key: &SessionKey) -> Result<Vec<u8>> {
        let Some((header, rest)) = self.body.split_first_chunk::<HEADER_LEN>() else {
            return Err(malformed("the encrypted part is too short"));
        };
        let &[version, cipher_octet, mode, chunk_size_octet] = header;
        if version != 1 || AEADAlgorithm::from(mode) != AEADAlgorithm::OCB {
            bail!("This message uses an encryption format comfyPGP cannot read.");
        }
        if cipher != Some(SymmetricAlgorithm::from(cipher_octet)) {
            return Err(malformed("the session key is for another cipher"));
        }
        if chunk_size_octet > MAX_CHUNK_SIZE_OCTET {
            return Err(malformed("invalid chunk size"));
        }
        // Only used to split data we already have, so a huge size is harmless.
        let chunk_len = usize::try_from(1u64 << (chunk_size_octet + 6)).unwrap_or(usize::MAX);

        let Some((nonce, rest)) = rest.split_first_chunk::<NONCE_LEN>() else {
            return Err(malformed("the encrypted part is too short"));
        };
        let Some((chunks, final_tag)) = rest.split_last_chunk::<TAG_LEN>() else {
            return Err(malformed("the encrypted part is too short"));
        };

        let opener = Opener {
            header: *header,
            nonce: *nonce,
            cipher: SymmetricAlgorithm::from(cipher_octet),
            key,
        };
        let mut plaintext = Vec::with_capacity(chunks.len());
        let mut index = 0;
        for chunk in chunks.chunks(chunk_len.saturating_add(TAG_LEN)) {
            // Every chunk holds at least one byte, besides its tag.
            if chunk.len() <= TAG_LEN {
                return Err(Error::ManipulatedMessage.into());
            }
            opener.open_chunk(index, None, chunk, &mut plaintext)?;
            index += 1;
        }
        // The final tag is an empty chunk that also covers the total length.
        let total = plaintext.len() as u64;
        opener.open_chunk(index, Some(total), final_tag, &mut plaintext)?;
        Ok(plaintext)
    }
}

struct Opener<'a> {
    header: [u8; HEADER_LEN],
    nonce: [u8; NONCE_LEN],
    cipher: SymmetricAlgorithm,
    key: &'a SessionKey,
}

impl Opener<'_> {
    /// Checks the tag of `chunk` (ciphertext and tag) and adds its
    /// plaintext to `out`.
    fn open_chunk(
        &self,
        index: u64,
        total: Option<u64>,
        chunk: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<()> {
        let nonce = chunk_nonce(&self.nonce, index);
        let ad = associated_data(&self.header, index, total);
        let mut context = AEADAlgorithm::OCB
            .context(self.cipher, self.key, &ad, &nonce)?
            .for_decryption()?;
        let start = out.len();
        out.resize(start + chunk.len() - TAG_LEN, 0);
        context
            .decrypt_verify(&mut out[start..], chunk)
            .map_err(|_| Error::ManipulatedMessage.into())
    }
}

/// The message's nonce, with the chunk's position XORed into its last
/// eight bytes.
fn chunk_nonce(nonce: &[u8; NONCE_LEN], index: u64) -> [u8; NONCE_LEN] {
    let mut nonce = *nonce;
    for (byte, i) in nonce[NONCE_LEN - 8..].iter_mut().zip(index.to_be_bytes()) {
        *byte ^= i;
    }
    nonce
}

/// What a tag covers besides its chunk: the packet's tag and header, the
/// chunk's position and, for the final tag, the length of the plaintext.
fn associated_data(header: &[u8; HEADER_LEN], index: u64, total: Option<u64>) -> Vec<u8> {
    let mut ad = vec![0xC0 | u8::from(Tag::AED)];
    ad.extend_from_slice(header);
    ad.extend_from_slice(&index.to_be_bytes());
    if let Some(total) = total {
        ad.extend_from_slice(&total.to_be_bytes());
    }
    ad
}

fn malformed(what: &str) -> anyhow::Error {
    Error::MalformedMessage(what.into()).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decrypt::{self, SignatureCheck};
    use crate::keygen::{self, Algorithm, KeyRequest};
    use openpgp::Cert;
    use openpgp::packet::pkesk::PKESK3;
    use openpgp::serialize::{Serialize, SerializeInto};
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output, Stdio};

    const AES256: SymmetricAlgorithm = SymmetricAlgorithm::AES256;
    /// Header, nonce: where the chunks start.
    const CHUNKS_AT: usize = HEADER_LEN + NONCE_LEN;
    /// The smallest chunks the format allows, 64 bytes, and their tag.
    const SMALL_CHUNK: usize = 64 + TAG_LEN;

    fn session_key(cipher: SymmetricAlgorithm) -> SessionKey {
        SessionKey::new(cipher.key_size().unwrap()).unwrap()
    }

    /// The body of an OCB packet with 64-byte chunks.
    fn seal(cipher: SymmetricAlgorithm, key: &SessionKey, plaintext: &[u8]) -> Vec<u8> {
        let header = [1, cipher.into(), 2, 0];
        let nonce = [0xA5; NONCE_LEN];
        let mut body = [&header[..], &nonce[..]].concat();
        let mut add = |index, total, chunk: &[u8]| {
            let mut out = vec![0; chunk.len() + TAG_LEN];
            AEADAlgorithm::OCB
                .context(
                    cipher,
                    key,
                    &associated_data(&header, index, total),
                    &chunk_nonce(&nonce, index),
                )
                .unwrap()
                .for_encryption()
                .unwrap()
                .encrypt_seal(&mut out, chunk)
                .unwrap();
            body.extend(out);
        };
        let mut index = 0;
        for chunk in plaintext.chunks(64) {
            add(index, None, chunk);
            index += 1;
        }
        add(index, Some(plaintext.len() as u64), b"");
        body
    }

    fn open(body: &[u8], key: &SessionKey) -> Result<Vec<u8>> {
        let message = OcbMessage {
            pkesks: Vec::new(),
            body: body.to_vec(),
        };
        message.open(Some(AES256), key)
    }

    #[track_caller]
    fn assert_manipulated(body: &[u8], key: &SessionKey) {
        let err = open(body, key).unwrap_err();
        assert!(
            matches!(err.downcast_ref(), Some(Error::ManipulatedMessage)),
            "{err:#}"
        );
    }

    /// An OCB packet around `body`, with the right length.
    fn packet(body: &[u8]) -> Vec<u8> {
        let mut out = vec![0xD4, 0xFF];
        out.extend((body.len() as u32).to_be_bytes());
        out.extend(body);
        out
    }

    /// `key` encrypted to `recipient`, as a packet.
    fn pkesk(recipient: &Cert, key: &SessionKey) -> Vec<u8> {
        let subkey = recipient
            .keys()
            .find(|ka| ka.key().pk_algo().for_encryption())
            .unwrap();
        let pkesk = PKESK3::for_recipient(AES256, key, subkey.key()).unwrap();
        Packet::from(PKESK::from(pkesk)).to_vec().unwrap()
    }

    /// The packets of an unsigned message saying `text`.
    fn literal(text: &[u8]) -> Vec<u8> {
        let mut literal = openpgp::packet::Literal::new(openpgp::types::DataFormat::Binary);
        literal.set_body(text.to_vec());
        let mut out = Vec::new();
        Packet::from(literal).serialize(&mut out).unwrap();
        out
    }

    #[test]
    fn opens_messages_of_any_length() {
        for cipher in [
            SymmetricAlgorithm::AES128,
            SymmetricAlgorithm::AES192,
            AES256,
        ] {
            let key = session_key(cipher);
            for len in [0, 1, 15, 16, 63, 64, 65, 127, 128, 129, 1000] {
                let text: Vec<u8> = (0..len).map(|i| i as u8).collect();
                let message = OcbMessage {
                    pkesks: Vec::new(),
                    body: seal(cipher, &key, &text),
                };
                assert_eq!(message.open(Some(cipher), &key).unwrap(), text);
            }
        }
    }

    #[test]
    fn truncated_messages_fail() {
        let key = session_key(AES256);
        let body = seal(AES256, &key, &[b'x'; 200]);
        assert!(open(&body, &key).is_ok());
        for len in 0..body.len() {
            assert!(open(&body[..len], &key).is_err(), "{len}");
        }

        // Whole chunks missing, but the original final tag still there.
        let (chunks, final_tag) = body.split_at(body.len() - TAG_LEN);
        for left in 0..4 {
            let cut = &chunks[..CHUNKS_AT + left * SMALL_CHUNK];
            if cut.len() < chunks.len() {
                assert_manipulated(&[cut, final_tag].concat(), &key);
            }
        }
        // Whole chunks missing from the start.
        let cut = [&body[..CHUNKS_AT], &body[CHUNKS_AT + SMALL_CHUNK..]].concat();
        assert_manipulated(&cut, &key);
    }

    #[test]
    fn reordered_chunks_fail() {
        let key = session_key(AES256);
        let text: Vec<u8> = (0..192).collect();
        let body = seal(AES256, &key, &text);
        let chunk = |i: usize| &body[CHUNKS_AT + i * SMALL_CHUNK..][..SMALL_CHUNK];
        let rebuild = |order: &[usize]| {
            let mut out = body[..CHUNKS_AT].to_vec();
            for &i in order {
                out.extend(chunk(i));
            }
            out.extend(&body[body.len() - TAG_LEN..]);
            out
        };
        assert_eq!(open(&rebuild(&[0, 1, 2]), &key).unwrap(), text);
        for order in [
            &[1, 0, 2][..],
            &[0, 2, 1],
            &[2, 1, 0],
            &[0, 1, 1],
            &[0, 1, 2, 2],
        ] {
            assert_manipulated(&rebuild(order), &key);
        }
    }

    #[test]
    fn tampered_final_tag_fails() {
        let key = session_key(AES256);
        let body = seal(AES256, &key, &[b'x'; 200]);
        for at in body.len() - TAG_LEN..body.len() {
            let mut body = body.clone();
            body[at] ^= 0x01;
            assert_manipulated(&body, &key);
        }
        // A chunk's own tag is no final tag, nor is the tag of a shorter text.
        let end = body.len() - TAG_LEN;
        let chunk_tag = body[end - TAG_LEN..end].to_vec();
        assert_manipulated(&[&body[..end], &chunk_tag].concat(), &key);
        let shorter = seal(AES256, &key, &[b'x'; 199]);
        let other_tag = &shorter[shorter.len() - TAG_LEN..];
        assert_manipulated(&[&body[..end], other_tag].concat(), &key);
    }

    /// Every bit counts: header, nonce, chunks and tags.
    #[test]
    fn any_changed_byte_fails() {
        let key = session_key(AES256);
        let body = seal(AES256, &key, &[b'x'; 100]);
        for at in 0..body.len() {
            for bit in 0..8 {
                let mut body = body.clone();
                body[at] ^= 1 << bit;
                assert!(open(&body, &key).is_err(), "byte {at}, bit {bit}");
            }
        }
        assert_manipulated(&body, &session_key(AES256));
        for octet in 0..=255 {
            let mut body = body.clone();
            body[3] = octet;
            assert_eq!(open(&body, &key).is_ok(), octet == 0, "{octet}");
        }
    }

    /// The same checks through the whole decryption, with no GnuPG needed.
    #[test]
    fn whole_messages() {
        let (me, other) = (comfy_key(), comfy_key());
        let key = session_key(AES256);
        let message = |body: &[u8]| [pkesk(&me, &key), packet(body)].concat();
        let error = |cert: &Cert, message: &[u8]| {
            decrypt::decrypt(cert, None, message, &[])
                .unwrap_err()
                .to_string()
        };
        const INCOMPLETE: &str = "This does not look like a complete PGP message.";

        let body = seal(AES256, &key, &literal(b"hello from kleopatra"));
        let good = message(&body);
        let d = decrypt::decrypt(&me, None, &good, &[]).unwrap();
        assert_eq!(d.plaintext, b"hello from kleopatra");
        assert!(matches!(d.signature, SignatureCheck::NotSigned));

        assert_eq!(
            error(&other, &good),
            "This message was not encrypted for this key."
        );
        for len in 1..good.len() {
            assert!(
                decrypt::decrypt(&me, None, &good[..len], &[]).is_err(),
                "{len}"
            );
        }
        assert_eq!(error(&me, &message(&body[..10])), INCOMPLETE);
        // Nothing may follow the encrypted part, not even another message.
        assert_eq!(
            error(&me, &[good.clone(), literal(b"extra")].concat()),
            INCOMPLETE
        );

        let mut bad = good.clone();
        *bad.last_mut().unwrap() ^= 0x01;
        assert_eq!(
            error(&me, &bad),
            "Could not decrypt: Message has been manipulated"
        );

        // Authentic, but with no message inside.
        assert_eq!(error(&me, &message(&seal(AES256, &key, b""))), INCOMPLETE);
    }

    #[test]
    fn unknown_formats_fail() {
        let key = session_key(AES256);
        let body = seal(AES256, &key, b"hi");
        // Another version, and the EAX mode of early GnuPG 2.3 betas.
        for (at, value) in [(0, 2), (2, 1)] {
            let mut body = body.clone();
            body[at] = value;
            let err = open(&body, &key).unwrap_err().to_string();
            assert!(err.contains("comfyPGP cannot read"), "{err}");
        }
    }

    /// A throwaway GnuPG home with a key made by GnuPG itself, so that
    /// GnuPG encrypts to it in its own OCB format.
    struct Gpg {
        home: PathBuf,
    }

    impl Gpg {
        fn new(name: &str) -> Self {
            let home =
                std::env::temp_dir().join(format!("comfypgp-ocb-{name}-{}", std::process::id()));
            std::fs::create_dir_all(&home).unwrap();
            Gpg { home }
        }

        fn run(&self, args: &[&str], stdin: &[u8]) -> Output {
            let mut child = Command::new("gpg")
                .arg("--homedir")
                .arg(&self.home)
                .args([
                    "--batch",
                    "--pinentry-mode",
                    "loopback",
                    "--trust-model",
                    "always",
                ])
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            // Written from a thread: a long text fills the pipes both ways.
            let mut pipe = child.stdin.take().unwrap();
            let out = std::thread::scope(|s| {
                s.spawn(move || pipe.write_all(stdin).unwrap());
                child.wait_with_output().unwrap()
            });
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            out
        }

        /// Makes a GnuPG key and returns it as comfyPGP would load it.
        fn new_key(&self, passphrase: &str) -> Cert {
            self.run(
                &[
                    "--passphrase",
                    passphrase,
                    "--quick-gen-key",
                    "GnuPG Key",
                    "default",
                    "default",
                    "never",
                ],
                b"",
            );
            let secret = self.run(
                &[
                    "--passphrase",
                    passphrase,
                    "--armor",
                    "--export-secret-keys",
                    "GnuPG Key",
                ],
                b"",
            );
            decrypt::load_secret_key(&secret.stdout).unwrap()
        }

        fn import(&self, cert: &Cert) {
            let path: &Path = &self.home.join("import.pgp");
            std::fs::write(path, cert.as_tsk().to_vec().unwrap()).unwrap();
            self.run(&["--import", path.to_str().unwrap()], b"");
        }

        fn encrypt(&self, extra: &[&str], text: &[u8]) -> Vec<u8> {
            let mut args = vec!["--armor", "--force-ocb", "--encrypt", "-r", "GnuPG Key"];
            args.extend_from_slice(extra);
            let out = self.run(&args, text).stdout;
            assert!(String::from_utf8_lossy(&out).contains("BEGIN PGP MESSAGE"));
            out
        }
    }

    impl Drop for Gpg {
        fn drop(&mut self) {
            let _ = Command::new("gpgconf")
                .arg("--homedir")
                .arg(&self.home)
                .args(["--kill", "gpg-agent"])
                .output();
            let _ = std::fs::remove_dir_all(&self.home);
        }
    }

    fn comfy_key() -> Cert {
        keygen::generate(&KeyRequest {
            name: "Comfy Sender".into(),
            email: String::new(),
            algorithm: Algorithm::Cv25519,
            validity: None,
            passphrase: None,
        })
        .unwrap()
        .cert
    }

    #[test]
    #[ignore]
    fn plain_ocb_message() {
        let gpg = Gpg::new("plain");
        let me = gpg.new_key("");
        let msg = gpg.encrypt(&[], b"ocb from gnupg");
        let d = decrypt::decrypt(&me, None, &msg, &[]).unwrap();
        assert_eq!(d.plaintext, b"ocb from gnupg");
        assert!(matches!(d.signature, SignatureCheck::NotSigned));
    }

    /// Many small chunks, around the points where one more is needed, every
    /// AES size, and a message long enough for GnuPG to split the packet.
    #[test]
    #[ignore]
    fn chunked_ocb_messages() {
        let gpg = Gpg::new("chunks");
        let me = gpg.new_key("");
        let opens = |extra: &[&str], len: usize| {
            let text: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let msg = gpg.encrypt(extra, &text);
            assert!(OcbMessage::parse(&msg).unwrap().is_some());
            let d = decrypt::decrypt(&me, None, &msg, &[]).unwrap();
            assert!(d.plaintext == text, "{extra:?}, {len} bytes");
        };
        for len in 100..=170 {
            opens(&["--chunk-size", "6", "--compress-algo", "none"], len);
        }
        for cipher in ["AES", "AES192", "AES256"] {
            opens(&["--chunk-size", "6", "--cipher-algo", cipher], 1000);
        }
        opens(&["--compress-algo", "none"], 9_000_000);
        opens(&[], 0);
    }

    #[test]
    #[ignore]
    fn ocb_with_passphrase() {
        let gpg = Gpg::new("pass");
        let me = gpg.new_key("secret");
        assert!(decrypt::needs_passphrase(&me));
        let msg = gpg.encrypt(&[], b"locked");
        let err = decrypt::decrypt(&me, Some("nope"), &msg, &[]).unwrap_err();
        assert_eq!(err.to_string(), "Wrong passphrase.");
        let d = decrypt::decrypt(&me, Some("secret"), &msg, &[]).unwrap();
        assert_eq!(d.plaintext, b"locked");
    }

    /// Keys GnuPG protected with a passphrase, and the classic format.
    #[test]
    #[ignore]
    fn classic_message_to_protected_gnupg_key() {
        let gpg = Gpg::new("classic");
        let me = gpg.new_key("secret");
        let public = me.clone().strip_secret_key_material();
        let msg = crate::encrypt::encrypt(&[public], b"classic", true, None).unwrap();
        let err = decrypt::decrypt(&me, Some("nope"), &msg, &[]).unwrap_err();
        assert_eq!(err.to_string(), "Wrong passphrase.");
        let d = decrypt::decrypt(&me, Some("secret"), &msg, &[]).unwrap();
        assert_eq!(d.plaintext, b"classic");
    }

    /// Kleopatra-style keys (made by GnuPG, with a passphrase) can sign.
    /// Sequoia before 2.5 failed to unlock about half of them, depending on
    /// the key's random value, so try several.
    #[test]
    #[ignore]
    fn gnupg_keys_sign() {
        let friend = comfy_key();
        for round in 0..6 {
            let gpg = Gpg::new(&format!("signs{round}"));
            let me = gpg.new_key("secret");
            assert!(crate::encrypt::signing_needs_passphrase(&me));
            let err = crate::encrypt::signer(&me, Some("nope"))
                .map(|_| ())
                .unwrap_err();
            assert_eq!(err.to_string(), "Wrong passphrase.");

            let signer = crate::encrypt::signer(&me, Some("secret")).unwrap();
            let msg = crate::encrypt::encrypt(
                std::slice::from_ref(&friend),
                b"from kleopatra",
                true,
                Some(signer),
            )
            .unwrap();
            let public_me = me.clone().strip_secret_key_material();
            let d = decrypt::decrypt(&friend, None, &msg, &[public_me]).unwrap();
            assert!(
                matches!(d.signature, SignatureCheck::Good { .. }),
                "{:?}",
                d.signature
            );
        }
    }

    /// Changing the passphrase of a Kleopatra-style key.
    #[test]
    #[ignore]
    fn change_passphrase_of_gnupg_key() {
        use sequoia_openpgp::crypto::Password;

        let gpg = Gpg::new("chpass");
        let me = gpg.new_key("old");
        let err = crate::keygen::set_passphrase(&me, Some("nope"), "new").unwrap_err();
        assert_eq!(err.to_string(), "Wrong passphrase.");

        let changed = crate::keygen::set_passphrase(&me, Some("old"), "new").unwrap();
        assert_eq!(changed.fingerprint(), me.fingerprint());
        for ka in changed.keys().secret() {
            let key = ka.key().clone();
            assert!(key.secret().is_encrypted());
            key.decrypt_secret(&Password::from("new")).unwrap();
        }
        let msg = gpg.encrypt(&[], b"after change");
        let d = decrypt::decrypt(&changed, Some("new"), &msg, &[]).unwrap();
        assert_eq!(d.plaintext, b"after change");
    }

    #[test]
    #[ignore]
    fn signed_ocb_message() {
        let gpg = Gpg::new("signed");
        let me = gpg.new_key("");
        let sender = comfy_key();
        gpg.import(&sender);
        let fpr = sender.fingerprint().to_hex();
        let msg = gpg.encrypt(&["--sign", "--local-user", &fpr], b"signed ocb");

        let public = sender.clone().strip_secret_key_material();
        let d = decrypt::decrypt(&me, None, &msg, &[public]).unwrap();
        assert_eq!(d.plaintext, b"signed ocb");
        match d.signature {
            SignatureCheck::Good { signer } => {
                assert_eq!(signer.fingerprint(), sender.fingerprint())
            }
            other => panic!("{other:?}"),
        }

        let d = decrypt::decrypt(&me, None, &msg, &[]).unwrap();
        assert!(
            matches!(
                d.signature,
                SignatureCheck::UnknownSigner { issuer: Some(_) }
            ),
            "{:?}",
            d.signature
        );

        // A different key with the same name must not pass as the sender.
        let impostor = comfy_key().strip_secret_key_material();
        let d = decrypt::decrypt(&me, None, &msg, &[impostor]).unwrap();
        assert!(
            matches!(d.signature, SignatureCheck::UnknownSigner { .. }),
            "{:?}",
            d.signature
        );
    }

    #[test]
    #[ignore]
    fn tampered_ocb_message_fails() {
        let gpg = Gpg::new("tamper");
        let me = gpg.new_key("");
        let armored = gpg.encrypt(&[], &[b'x'; 200]);

        // Flip one bit inside the encrypted data, then re-armor.
        let mut binary = sequoia_openpgp::armor::Reader::from_bytes(
            &armored,
            sequoia_openpgp::armor::ReaderMode::Tolerant(None),
        );
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut binary, &mut bytes).unwrap();
        let at = bytes.len() - 40;
        bytes[at] ^= 0x01;

        assert!(decrypt::decrypt(&me, None, &bytes, &[]).is_err());
    }
}
