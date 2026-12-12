//! Invitations: everything that a new user needs to enrol, in one line that
//! an administrator can give them.
//!
//! The format is `raft5fs-invite:1:` and then, in base64url:
//!
//! - the account's name and its one-time enrolment code;
//! - the filesystem servers' addresses;
//! - the name to check their certificates against, if it is not the
//!   addresses' hosts;
//! - the certificate of the CA that their certificates chain to.
//!
//! The invite holds the CA certificate itself, not a hash. So the user does
//! not need to fetch a certificate and trust it the first time it is seen.
//! The user's client then always trusts the CA in the invite.
//!
//! An invite holds the enrolment code, so it is as secret as the code:
//! anyone who has it can enrol as the user. Send it the same way as the
//! code: on a separate channel, only to the user.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

use crate::wire::{Reader, put, put_u32};

/// Version 1 has no introduction. Version 2 is version 1 and then one,
/// with the inviter's legacy key. Version 3 has the SHA-256 of the
/// inviter's post-quantum key bundle in its place, which is much shorter
/// than the bundle.
const PREFIX: &str = "raft5fs-invite:1:";
const PREFIX_2: &str = "raft5fs-invite:2:";
const PREFIX_3: &str = "raft5fs-invite:3:";

/// What an invitation holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invite {
    pub user: String,
    pub code: String,
    pub servers: Vec<String>,
    pub tls_server_name: Option<String>,
    /// The CA certificate, in DER.
    pub ca: Vec<u8>,
    /// Added by the inviter's own client, not by the servers.
    pub introduction: Option<Introduction>,
}

/// What lets the inviter and the new user trust each other's keys with no
/// safety codes (see `raft5fs_crypto::invitation`). The servers never see
/// it, so it makes an invitation as secret as its code already is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Introduction {
    /// The inviter's account, and its public key.
    pub inviter: String,
    pub inviter_key: InviterKey,
    /// What the new user's client proves its key with.
    pub secret: [u8; 32],
}

/// How an invitation names the inviter's public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InviterKey {
    /// A legacy key: X25519 alone, as it is.
    Legacy([u8; 32]),
    /// The SHA-256 of a key bundle's encoding.
    Digest([u8; 32]),
}

impl Invite {
    /// The invitation as one line.
    pub fn encode(&self) -> String {
        let mut out = Vec::new();
        put(&mut out, self.user.as_bytes());
        put(&mut out, self.code.as_bytes());
        put_u32(&mut out, self.servers.len());
        for server in &self.servers {
            put(&mut out, server.as_bytes());
        }
        put(
            &mut out,
            self.tls_server_name.as_deref().unwrap_or("").as_bytes(),
        );
        put(&mut out, &self.ca);
        let prefix = match &self.introduction {
            None => PREFIX,
            Some(intro) => {
                put(&mut out, intro.inviter.as_bytes());
                let (key, prefix) = match &intro.inviter_key {
                    InviterKey::Legacy(key) => (key, PREFIX_2),
                    InviterKey::Digest(digest) => (digest, PREFIX_3),
                };
                put(&mut out, key);
                put(&mut out, &intro.secret);
                prefix
            }
        };
        format!("{prefix}{}", URL_SAFE_NO_PAD.encode(out))
    }

    /// Reads an invitation in the format that `encode` writes. Whitespace
    /// around it is allowed. Anything else is refused, with the reason.
    pub fn decode(line: &str) -> Result<Self, String> {
        let line = line.trim();
        let found = [PREFIX, PREFIX_2, PREFIX_3]
            .into_iter()
            .enumerate()
            .find_map(|(i, prefix)| Some((line.strip_prefix(prefix)?, i + 1)));
        let (body, version) = match found {
            Some(found) => found,
            None => {
                return Err(if line.starts_with("raft5fs-invite:") {
                    "this invitation is for another version of raft5fs".to_string()
                } else {
                    "not a raft5fs invitation".to_string()
                });
            }
        };
        let bytes = URL_SAFE_NO_PAD
            .decode(body)
            .map_err(|_| "the invitation is garbled".to_string())?;
        let mut r = Reader::new(&bytes, "invitation");
        let user = r.string()?;
        let code = r.string()?;
        let count = r.u32()?;
        if count == 0 || count > 64 {
            return Err("the invitation names no servers".to_string());
        }
        let servers = (0..count).map(|_| r.string()).collect::<Result<_, _>>()?;
        let name = r.string()?;
        let ca = r.bytes()?.to_vec();
        let introduction = if version >= 2 {
            let inviter = r.string()?;
            crate::types::check_username(&inviter).map_err(|e| e.message)?;
            let garbled = r.garbled();
            let key = r.bytes()?.try_into().map_err(|_| garbled)?;
            Some(Introduction {
                inviter,
                inviter_key: match version {
                    2 => InviterKey::Legacy(key),
                    _ => InviterKey::Digest(key),
                },
                secret: r.bytes()?.try_into().map_err(|_| garbled)?,
            })
        } else {
            None
        };
        if !r.is_empty() || ca.is_empty() {
            return Err("the invitation is garbled".to_string());
        }
        crate::types::check_username(&user).map_err(|e| e.message)?;
        Ok(Self {
            user,
            code,
            servers,
            tls_server_name: (!name.is_empty()).then_some(name),
            ca,
            introduction,
        })
    }
}

/// The DER of every certificate in `pem`, in order. Fails if there is none.
pub fn pem_to_ders(pem: &str) -> Result<Vec<Vec<u8>>, String> {
    let end = "-----END CERTIFICATE-----";
    let mut ders = vec![pem_to_der(pem)?];
    let mut rest = pem;
    while let Some(stop) = rest.find(end) {
        rest = &rest[stop + end.len()..];
        if rest.contains("-----BEGIN CERTIFICATE-----") {
            ders.push(pem_to_der(rest)?);
        }
    }
    Ok(ders)
}

/// The DER of the first certificate in `pem`.
pub fn pem_to_der(pem: &str) -> Result<Vec<u8>, String> {
    let begin = "-----BEGIN CERTIFICATE-----";
    let end = "-----END CERTIFICATE-----";
    let start = pem
        .find(begin)
        .ok_or_else(|| "no certificate in it".to_string())?
        + begin.len();
    let stop = pem[start..]
        .find(end)
        .ok_or_else(|| "a certificate with no end".to_string())?
        + start;
    let body: String = pem[start..stop]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    STANDARD
        .decode(body)
        .map_err(|_| "a garbled certificate".to_string())
}

/// `der` as a PEM certificate.
pub fn der_to_pem(der: &[u8]) -> String {
    let body = STANDARD.encode(der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in body.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

#[cfg(test)]
mod tests {
    use super::*;

    fn invite() -> Invite {
        Invite {
            user: "bob".to_string(),
            code: "0123456789abcdef0123456789abcdef".to_string(),
            servers: vec!["https://fs1:27060".into(), "https://fs2:27060".into()],
            tls_server_name: Some("raft5fs".into()),
            ca: vec![0x30, 0x82, 1, 2, 3, 4, 5],
            introduction: None,
        }
    }

    fn introduced() -> Invite {
        Invite {
            introduction: Some(Introduction {
                inviter: "alice".into(),
                inviter_key: InviterKey::Legacy([4; 32]),
                secret: [5; 32],
            }),
            ..invite()
        }
    }

    #[test]
    fn an_invitation_round_trips_on_one_line() {
        for i in [
            invite(),
            Invite {
                tls_server_name: None,
                ..invite()
            },
            introduced(),
            Invite {
                introduction: Some(Introduction {
                    inviter_key: InviterKey::Digest([6; 32]),
                    ..introduced().introduction.unwrap()
                }),
                ..invite()
            },
        ] {
            let line = i.encode();
            assert!(!line.contains(char::is_whitespace));
            assert_eq!(Invite::decode(&format!("  {line}\n")).unwrap(), i);
        }
    }

    #[test]
    fn anything_else_is_refused() {
        let line = invite().encode();
        assert!(Invite::decode("hello").is_err());
        assert!(
            Invite::decode(&line.replace(":1:", ":9:"))
                .unwrap_err()
                .contains("another version")
        );
        // A version 1 body under the version 2 prefix lacks its introduction.
        assert!(Invite::decode(&line.replace(":1:", ":2:")).is_err());
        let intro = introduced().encode();
        assert!(intro.starts_with(PREFIX_2));
        assert!(Invite::decode(&format!("{intro}AAAA")).is_err());
        let bad_inviter = Invite {
            introduction: Some(Introduction {
                inviter: "x\nalice".into(),
                inviter_key: InviterKey::Legacy([4; 32]),
                secret: [5; 32],
            }),
            ..invite()
        };
        assert!(Invite::decode(&bad_inviter.encode()).is_err());
        assert!(Invite::decode(&line[..line.len() - 4]).is_err());
        assert!(Invite::decode(&format!("{line}AAAA")).is_err());
        assert!(Invite::decode(&format!("{line}!")).is_err());
        let bad_name = Invite {
            user: "x\nbob".into(),
            ..invite()
        };
        assert!(Invite::decode(&bad_name.encode()).is_err());
        let no_servers = Invite {
            servers: vec![],
            ..invite()
        };
        assert!(Invite::decode(&no_servers.encode()).is_err());
    }

    #[test]
    fn pem_and_der_convert_both_ways() {
        let der: Vec<u8> = (0..=255).collect();
        let pem = der_to_pem(&der);
        assert_eq!(pem_to_der(&pem).unwrap(), der);
        assert_eq!(pem_to_der(&format!("junk\n{pem}more")).unwrap(), der);
        assert!(pem_to_der("nothing").is_err());
        let two = format!("{pem}between\n{}", der_to_pem(&[9, 8, 7]));
        assert_eq!(pem_to_ders(&two).unwrap(), [der, vec![9, 8, 7]]);
        assert!(pem_to_ders("nothing").is_err());
    }
}
