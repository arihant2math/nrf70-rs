//! Simultaneous Authentication of Equals (IEEE 802.11-2020 12.4), the
//! WPA3-Personal key exchange, as the station runs it over group 19 (NIST
//! P-256), which every SAE access point supports.
//!
//! Frames are passed as the body of an Authentication frame from its
//! transaction sequence number on. Work that depends on the password is
//! constant-time.

use heapless::Vec;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use nrf70_sys::{MAX_SAE_FRAME_LEN, SaeStep};
use p256::elliptic_curve::{
    PrimeField,
    ops::{LinearCombination, Reduce, ReduceNonZero},
    point::{AffineCoordinates, DecompressPoint},
    subtle::{Choice, ConditionallySelectable, ConstantTimeEq},
};
use p256::hash2curve::MapToCurve;
use p256::{AffinePoint, FieldBytes, NistP256, ProjectivePoint, Scalar};
use sha2::Sha256;
use zeroize::Zeroize;

const GROUP: [u8; 2] = 19u16.to_le_bytes();
const COMMIT: u16 = 1;
const CONFIRM: u16 = 2;
const STATUS_SUCCESS: u16 = 0;
const STATUS_ANTI_CLOGGING_TOKEN_REQUIRED: u16 = 76;
const STATUS_HASH_TO_ELEMENT: u16 = 126;
const EID_EXTENSION: u8 = 255;
const EID_EXT_ANTI_CLOGGING_TOKEN: u8 = 93;
/// The sequence number and status, then the group.
const HEADER_LEN: usize = 6;
/// A scalar, then an element's two coordinates.
const COMMIT_LEN: usize = 96;
/// What a commit has room for besides, less an H2E token's container.
const MAX_TOKEN_LEN: usize = MAX_SAE_FRAME_LEN - HEADER_LEN - COMMIT_LEN - 3;
/// How many password element candidates hunting and pecking always tries, and
/// how many a step does.
const HUNT_ROUNDS: u8 = 40;
const HUNT_SLICE: u8 = 8;
/// The prime P-256's field is of.
const PRIME: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];

type HmacSha256 = Hmac<Sha256>;

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC takes a key of any length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// KDF-256 (12.7.1.6.2) of `N` bytes, a whole number of SHA-256 outputs.
fn kdf<const N: usize>(key: &[u8], label: &[u8], context: &[u8]) -> [u8; N] {
    let mut out = [0; N];
    let bits = (N as u16 * 8).to_le_bytes();
    for (i, block) in (1u16..).zip(out.as_chunks_mut().0) {
        *block = hmac(key, &[&i.to_le_bytes(), label, context, &bits]);
    }
    out
}

enum State {
    /// Hunting and pecking for the password element, at this counter.
    Hunt(u8),
    HashToElement,
    Commit,
    Committed,
    Confirm,
    Confirmed,
}

pub(crate) struct Sae {
    password: Vec<u8, 63>,
    ssid: Vec<u8, 32>,
    /// Both stations' addresses, the larger first.
    addresses: [u8; 12],
    h2e: bool,
    state: State,
    /// The password element, and while hunting whether it is found.
    pwe: ProjectivePoint,
    found: Choice,
    rand: Scalar,
    /// Each side's commit scalar and element.
    own: [u8; COMMIT_LEN],
    peer: [u8; COMMIT_LEN],
    token: Vec<u8, MAX_TOKEN_LEN>,
    kck: [u8; 32],
    pmk: [u8; 32],
}

impl Drop for Sae {
    fn drop(&mut self) {
        self.password.as_mut_slice().zeroize();
        self.pwe.zeroize();
        self.rand.zeroize();
        self.kck.zeroize();
        self.pmk.zeroize();
    }
}

impl Sae {
    /// `h2e` selects hash-to-element, which the access point has to have
    /// advertised, over hunting and pecking.
    pub(crate) fn new(
        password: &[u8],
        ssid: &[u8],
        own: [u8; 6],
        peer: [u8; 6],
        h2e: bool,
    ) -> Option<Self> {
        let (max, min) = if own > peer { (own, peer) } else { (peer, own) };
        let mut addresses = [0; 12];
        addresses[..6].copy_from_slice(&max);
        addresses[6..].copy_from_slice(&min);
        Some(Self {
            password: Vec::from_slice(password).ok()?,
            ssid: Vec::from_slice(ssid).ok()?,
            addresses,
            h2e,
            state: if h2e {
                State::HashToElement
            } else {
                State::Hunt(1)
            },
            pwe: ProjectivePoint::IDENTITY,
            found: Choice::from(0),
            rand: Scalar::ZERO,
            own: [0; COMMIT_LEN],
            peer: [0; COMMIT_LEN],
            token: Vec::new(),
            kck: [0; 32],
            pmk: [0; 32],
        })
    }

    /// Does a bounded amount of work, the longest being little more than one
    /// multiplication on the curve. `rx` is a frame the access point sent, or
    /// empty; `None` is a failure, which a wrong password is the usual cause
    /// of. With [`SaeStep::Done`], `out` starts with the PMK.
    pub(crate) fn step(
        &mut self,
        rx: &[u8],
        random: &mut dyn FnMut(&mut [u8]),
        out: &mut [u8; MAX_SAE_FRAME_LEN],
    ) -> Option<SaeStep> {
        match self.state {
            State::Hunt(counter) => {
                let end = counter.saturating_add(HUNT_SLICE);
                for counter in counter..end {
                    self.hunt(counter);
                }
                self.state = match (end > HUNT_ROUNDS, bool::from(self.found)) {
                    (true, true) => State::Commit,
                    (_, false) if end == u8::MAX => return None,
                    _ => State::Hunt(end),
                };
                Some(SaeStep::Busy)
            }
            State::HashToElement => {
                self.hash_to_element();
                self.state = State::Commit;
                Some(SaeStep::Busy)
            }
            State::Commit => {
                self.commit(random);
                self.state = State::Committed;
                Some(SaeStep::Send(self.write_commit(out)))
            }
            State::Committed => {
                let (sequence, status, body) = parse(rx)?;
                if sequence != COMMIT {
                    return Some(SaeStep::Wait);
                }
                if status == STATUS_ANTI_CLOGGING_TOKEN_REQUIRED {
                    self.token = Vec::from_slice(self.token_in(body)?).ok()?;
                    return Some(SaeStep::Send(self.write_commit(out)));
                }
                if status != self.status() {
                    return None;
                }
                self.peer_commit(body)?;
                self.state = State::Confirm;
                Some(SaeStep::Busy)
            }
            State::Confirm => {
                self.derive_keys()?;
                self.state = State::Confirmed;
                let send_confirm = 1u16.to_le_bytes();
                out[..2].copy_from_slice(&CONFIRM.to_le_bytes());
                out[2..4].copy_from_slice(&STATUS_SUCCESS.to_le_bytes());
                out[4..6].copy_from_slice(&send_confirm);
                out[6..38]
                    .copy_from_slice(&hmac(&self.kck, &[&send_confirm, &self.own, &self.peer]));
                Some(SaeStep::Send(38))
            }
            State::Confirmed => {
                let (sequence, status, body) = parse(rx)?;
                if sequence != CONFIRM {
                    return Some(SaeStep::Wait);
                }
                if status != STATUS_SUCCESS || body.len() < 34 {
                    return None;
                }
                let (send_confirm, confirm) = body[..34].split_at(2);
                let expected = hmac(&self.kck, &[send_confirm, &self.peer, &self.own]);
                if !bool::from(expected.ct_eq(confirm)) {
                    return None;
                }
                out[..32].copy_from_slice(&self.pmk);
                Some(SaeStep::Done)
            }
        }
    }

    /// The status a commit carries, which names how its sender derived the
    /// password element.
    fn status(&self) -> u16 {
        if self.h2e {
            STATUS_HASH_TO_ELEMENT
        } else {
            STATUS_SUCCESS
        }
    }

    /// One round of hunting and pecking (12.4.4.2.2). Every round does the
    /// same work, whether or not it or an earlier one found the element.
    fn hunt(&mut self, counter: u8) {
        let mut seed = hmac(&self.addresses, &[&self.password, &[counter]]);
        let mut value: [u8; 32] = kdf(&seed, b"SAE Hunting and Pecking", &PRIME);
        let candidate = AffinePoint::decompress(&value.into(), Choice::from(seed[31] & 1));
        let take = candidate.is_some() & !self.found;
        self.pwe
            .conditional_assign(&candidate.unwrap_or(AffinePoint::IDENTITY).into(), take);
        self.found |= take;
        seed.zeroize();
        value.zeroize();
    }

    /// The password element from the password's two hashes to the curve
    /// (12.4.4.2.3).
    fn hash_to_element(&mut self) {
        let (_, seed) = Hkdf::<Sha256>::extract(Some(&self.ssid), &self.password);
        let point = |info: &[u8]| {
            let mut value = [0u8; 48];
            seed.expand(info, &mut value)
                .expect("48 bytes are within HKDF's limit");
            let u = <NistP256 as MapToCurve>::FieldElement::reduce(&value.into());
            value.zeroize();
            NistP256::map_to_curve(u)
        };
        let pt = point(b"SAE Hash to Element u1 P1") + point(b"SAE Hash to Element u2 P2");
        let val = Scalar::reduce_nonzero(&FieldBytes::from(hmac(&[0; 32], &[&self.addresses])));
        self.pwe = pt * val;
    }

    /// Picks this side's secrets and makes its commit from them.
    fn commit(&mut self, random: &mut dyn FnMut(&mut [u8])) {
        // Both, and their sum, are to be in 2..r.
        let mut secret = || loop {
            let mut bytes = FieldBytes::default();
            random(&mut bytes);
            let scalar = Scalar::from_repr(bytes);
            bytes.zeroize();
            if let Some(scalar) = Option::<Scalar>::from(scalar)
                && scalar != Scalar::ZERO
                && scalar != Scalar::ONE
            {
                return scalar;
            }
        };
        let (mut mask, scalar) = loop {
            self.rand = secret();
            let mask = secret();
            let scalar = self.rand + mask;
            if scalar != Scalar::ZERO && scalar != Scalar::ONE {
                break (mask, scalar);
            }
        };
        let element = (-(self.pwe * mask)).to_affine();
        mask.zeroize();
        self.own[..32].copy_from_slice(&scalar.to_bytes());
        self.own[32..64].copy_from_slice(&element.x());
        self.own[64..].copy_from_slice(&element.y());
    }

    /// Writes the commit, with the anti-clogging token if the access point
    /// asked for one, and returns its length.
    fn write_commit(&self, out: &mut [u8; MAX_SAE_FRAME_LEN]) -> u16 {
        let mut frame = Vec::<u8, MAX_SAE_FRAME_LEN>::new();
        let mut put = |bytes: &[u8]| {
            frame
                .extend_from_slice(bytes)
                .expect("a token leaves room for the commit")
        };
        put(&COMMIT.to_le_bytes());
        put(&self.status().to_le_bytes());
        put(&GROUP);
        if !self.h2e {
            put(&self.token);
        }
        put(&self.own);
        if self.h2e && !self.token.is_empty() {
            put(&[
                EID_EXTENSION,
                self.token.len() as u8 + 1,
                EID_EXT_ANTI_CLOGGING_TOKEN,
            ]);
            put(&self.token);
        }
        out[..frame.len()].copy_from_slice(&frame);
        frame.len() as u16
    }

    /// The token in a request for one, which with H2E comes in a container
    /// element.
    fn token_in<'a>(&self, body: &'a [u8]) -> Option<&'a [u8]> {
        let token = body.strip_prefix(&GROUP)?;
        if !self.h2e {
            return Some(token);
        }
        match token {
            [EID_EXTENSION, len, EID_EXT_ANTI_CLOGGING_TOKEN, token @ ..] => {
                token.get(..usize::from(*len).checked_sub(1)?)
            }
            _ => None,
        }
    }

    fn peer_commit(&mut self, body: &[u8]) -> Option<()> {
        let commit = body.strip_prefix(&GROUP)?;
        // Only an H2E commit can have elements after it.
        let commit = match commit.len() {
            COMMIT_LEN => commit,
            COMMIT_LEN.. if self.h2e => &commit[..COMMIT_LEN],
            _ => return None,
        };
        commit_parts(commit.try_into().ok()?)?;
        // A commit of our own, reflected.
        if commit[..32] == self.own[..32] || commit[32..] == self.own[32..] {
            return None;
        }
        self.peer.copy_from_slice(commit);
        Some(())
    }

    /// The KCK and PMK from the secret the two commits share (12.4.5.4).
    fn derive_keys(&mut self) -> Option<()> {
        let (own, _) = commit_parts(&self.own)?;
        let (peer, element) = commit_parts(&self.peer)?;
        // rand * (peer * PWE + element), in one pass over both scalars.
        let mut k =
            ProjectivePoint::lincomb(&[(self.pwe, self.rand * peer), (element.into(), self.rand)])
                .to_affine();
        if bool::from(k.is_identity()) {
            return None;
        }
        let mut keyseed = hmac(&[0; 32], &[&k.x()]);
        k.zeroize();
        let mut keys: [u8; 64] = kdf(&keyseed, b"SAE KCK and PMK", &(own + peer).to_bytes());
        self.kck.copy_from_slice(&keys[..32]);
        self.pmk.copy_from_slice(&keys[32..]);
        keyseed.zeroize();
        keys.zeroize();
        Some(())
    }
}

/// A frame's transaction sequence number, status and what follows.
fn parse(frame: &[u8]) -> Option<(u16, u16, &[u8])> {
    let (header, body) = frame.split_at_checked(4)?;
    Some((
        u16::from_le_bytes([header[0], header[1]]),
        u16::from_le_bytes([header[2], header[3]]),
        body,
    ))
}

/// A commit's scalar, which is to be in 2..r, and its element, which is to be
/// on the curve.
fn commit_parts(commit: &[u8; COMMIT_LEN]) -> Option<(Scalar, AffinePoint)> {
    let field = |i: usize| FieldBytes::try_from(&commit[32 * i..32 * (i + 1)]).ok();
    let scalar = Option::<Scalar>::from(Scalar::from_repr(field(0)?))?;
    let element =
        Option::<AffinePoint>::from(AffinePoint::from_coordinates(&field(1)?, &field(2)?))?;
    (scalar != Scalar::ZERO && scalar != Scalar::ONE).then_some((scalar, element))
}

#[cfg(test)]
mod tests {
    use super::*;

    // IEEE 802.11-2020 Annex J.10.
    const PASSWORD: &[u8] = b"mekmitasdigoat";
    const RAND: [u8; 32] = [
        0x99, 0x24, 0x65, 0xfd, 0x3d, 0xaa, 0x3c, 0x60, 0xaa, 0x65, 0x65, 0xb7, 0xf6, 0x2a, 0x2a,
        0x7f, 0x2e, 0x12, 0xdd, 0x12, 0xf1, 0x98, 0xfa, 0xf4, 0xfb, 0xed, 0x89, 0xd7, 0xff, 0x1a,
        0xce, 0x94,
    ];
    const MASK: [u8; 32] = [
        0x95, 0x07, 0xa9, 0x0f, 0x77, 0x7a, 0x04, 0x4d, 0x6a, 0x08, 0x30, 0xb9, 0x1e, 0xa3, 0xd5,
        0xdd, 0x70, 0xbe, 0xce, 0x44, 0xe1, 0xac, 0xff, 0xb8, 0x69, 0x83, 0xb5, 0xe1, 0xbf, 0x9f,
        0xb3, 0x22,
    ];
    const OWN_COMMIT: [u8; 98] = [
        0x13, 0x00, 0x2e, 0x2c, 0x0f, 0x0d, 0xb5, 0x24, 0x40, 0xad, 0x14, 0x6d, 0x96, 0x71, 0x14,
        0xce, 0x00, 0x5c, 0xe1, 0xea, 0xb0, 0xaa, 0x2c, 0x2e, 0x5c, 0x28, 0x71, 0xb7, 0x74, 0xf6,
        0xc2, 0x57, 0x5c, 0x65, 0xd5, 0xad, 0x9e, 0x00, 0x82, 0x97, 0x07, 0xaa, 0x36, 0xba, 0x8b,
        0x85, 0x97, 0x38, 0xfc, 0x96, 0x1d, 0x08, 0x24, 0x35, 0x05, 0xf4, 0x7c, 0x03, 0x53, 0x76,
        0xd7, 0xac, 0x4b, 0xc8, 0xd7, 0xb9, 0x50, 0x83, 0xbf, 0x43, 0x82, 0x7d, 0x0f, 0xc3, 0x1e,
        0xd7, 0x78, 0xdd, 0x36, 0x71, 0xfd, 0x21, 0xa4, 0x6d, 0x10, 0x91, 0xd6, 0x4b, 0x6f, 0x9a,
        0x1e, 0x12, 0x72, 0x62, 0x13, 0x25, 0xdb, 0xe1,
    ];
    const PEER_COMMIT: [u8; 98] = [
        0x13, 0x00, 0x59, 0x1b, 0x96, 0xf3, 0x39, 0x7f, 0xb9, 0x45, 0x10, 0x08, 0x48, 0xe7, 0xb5,
        0x50, 0x54, 0x3b, 0x67, 0x20, 0xd8, 0x83, 0x37, 0xee, 0x93, 0xfc, 0x49, 0xfd, 0x6d, 0xf7,
        0xe0, 0x8b, 0x52, 0x23, 0xe7, 0x1b, 0x9b, 0xb0, 0x48, 0xd3, 0x87, 0x3f, 0x20, 0x55, 0x69,
        0x53, 0xa9, 0x6c, 0x91, 0x53, 0x6f, 0xd8, 0xee, 0x6c, 0xa9, 0xb4, 0xa6, 0x8a, 0x14, 0x8b,
        0x05, 0x6a, 0x90, 0x9b, 0xe0, 0x3e, 0x83, 0xae, 0x20, 0x8f, 0x60, 0xf8, 0xef, 0x55, 0x37,
        0x85, 0x80, 0x74, 0xdb, 0x06, 0x68, 0x70, 0x32, 0x39, 0x98, 0x62, 0x99, 0x9b, 0x51, 0x1e,
        0x0a, 0x15, 0x52, 0xa5, 0xfe, 0xa3, 0x17, 0xc2,
    ];
    const KCK: [u8; 32] = [
        0x1e, 0x73, 0x3f, 0x6d, 0x9b, 0xd5, 0x32, 0x56, 0x28, 0x73, 0x04, 0x33, 0x88, 0x31, 0xb0,
        0x9a, 0x39, 0x40, 0x6d, 0x12, 0x10, 0x17, 0x07, 0x3a, 0x5c, 0x30, 0xdb, 0x36, 0xf3, 0x6c,
        0xb8, 0x1a,
    ];
    const PMK: [u8; 32] = [
        0x4e, 0x4d, 0xfa, 0xb1, 0xa2, 0xdd, 0x8a, 0xc1, 0xa9, 0x17, 0x90, 0xf9, 0x53, 0xfa, 0xaa,
        0x45, 0x2a, 0xe5, 0xc6, 0x87, 0x3a, 0xb7, 0x5b, 0x63, 0x60, 0x5b, 0xa6, 0x63, 0xf8, 0xa7,
        0xfe, 0x59,
    ];
    const H2E_PWE: [u8; 64] = [
        0xc9, 0x30, 0x49, 0xb9, 0xe6, 0x40, 0x00, 0xf8, 0x48, 0x20, 0x16, 0x49, 0xe9, 0x99, 0xf2,
        0xb5, 0xc2, 0x2d, 0xea, 0x69, 0xb5, 0x63, 0x2c, 0x9d, 0xf4, 0xd6, 0x33, 0xb8, 0xaa, 0x1f,
        0x6c, 0x1e, 0x73, 0x63, 0x4e, 0x94, 0xb5, 0x3d, 0x82, 0xe7, 0x38, 0x3a, 0x8d, 0x25, 0x81,
        0x99, 0xd9, 0xdc, 0x1a, 0x5e, 0xe8, 0x26, 0x9d, 0x06, 0x03, 0x82, 0xcc, 0xbf, 0x33, 0xe6,
        0x14, 0xff, 0x59, 0xa0,
    ];

    type Frame = Vec<u8, MAX_SAE_FRAME_LEN>;

    fn frame(parts: &[&[u8]]) -> Frame {
        parts.iter().copied().flatten().copied().collect()
    }

    /// Steps until a frame is to be sent, and returns it.
    fn send(sae: &mut Sae, mut rx: &[u8], random: &mut dyn FnMut(&mut [u8])) -> Frame {
        let mut out = [0; MAX_SAE_FRAME_LEN];
        loop {
            match sae.step(rx, random, &mut out) {
                Some(SaeStep::Busy) => rx = &[],
                Some(SaeStep::Send(len)) => return frame(&[&out[..len.into()]]),
                step => panic!("{step:?} instead of a frame to send"),
            }
        }
    }

    fn pseudorandom() -> impl FnMut(&mut [u8]) {
        let mut state = 0u32;
        move |bytes| {
            bytes.fill_with(|| {
                state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                (state >> 24) as u8
            })
        }
    }

    fn station(password: &[u8], own: u8, h2e: bool) -> Sae {
        let address = |last| [2, 0, 0, 0, 0, last];
        Sae::new(password, b"ssid", address(own), address(own ^ 1), h2e).unwrap()
    }

    #[test]
    fn hunting_and_pecking_matches_the_standard() {
        let mut secrets = [RAND, MASK].into_iter();
        let mut random = |bytes: &mut [u8]| bytes.copy_from_slice(&secrets.next().unwrap());
        let mut sae = Sae::new(
            PASSWORD,
            b"byteme",
            [0x4d, 0x3f, 0x2f, 0xff, 0xe3, 0x87],
            [0xa5, 0xd8, 0xaa, 0x95, 0x8e, 0x3c],
            false,
        )
        .unwrap();
        let commit = send(&mut sae, &[], &mut random);
        assert_eq!(commit, frame(&[&[1, 0, 0, 0], &OWN_COMMIT]));
        let confirm = send(
            &mut sae,
            &frame(&[&[1, 0, 0, 0], &PEER_COMMIT]),
            &mut random,
        );
        assert_eq!(confirm.len(), 38);
        assert_eq!(sae.kck, KCK);
        assert_eq!(sae.pmk, PMK);
    }

    #[test]
    fn hash_to_element_matches_the_standard() {
        // The vector's password identifier is hashed after the password.
        let mut sae = Sae::new(
            b"mekmitasdigoatpsk4internet",
            b"byteme",
            [0x00, 0x09, 0x5b, 0x66, 0xec, 0x1e],
            [0x00, 0x0b, 0x6b, 0xd9, 0x02, 0x46],
            true,
        )
        .unwrap();
        sae.hash_to_element();
        let pwe = sae.pwe.to_affine();
        assert_eq!(frame(&[&pwe.x(), &pwe.y()]), H2E_PWE);
    }

    /// Runs an exchange between two stations, which are each other's peer:
    /// SAE has no roles. One is first asked for an anti-clogging token.
    fn exchange(h2e: bool, password: &[u8]) -> Option<[u8; 32]> {
        let mut random = pseudorandom();
        let mut alice = station(b"password", 0, h2e);
        let mut bob = station(password, 1, h2e);
        let commit = send(&mut alice, &[], &mut random);
        let request: &[&[u8]] = if h2e {
            &[&[1, 0, 76, 0, 19, 0, 255, 4, 93], b"abc"]
        } else {
            &[&[1, 0, 76, 0, 19, 0], b"abc"]
        };
        let with_token: &[&[u8]] = if h2e {
            &[&commit, &[255, 4, 93], b"abc"]
        } else {
            &[&commit[..6], b"abc", &commit[6..]]
        };
        assert_eq!(
            send(&mut alice, &frame(request), &mut random),
            frame(with_token)
        );

        let bob_commit = send(&mut bob, &[], &mut random);
        let confirm = send(&mut alice, &bob_commit, &mut random);
        let bob_confirm = send(&mut bob, &commit, &mut random);
        let mut pmk = [0; MAX_SAE_FRAME_LEN];
        let mut bob_pmk = [0; MAX_SAE_FRAME_LEN];
        // A commit sent again is not the confirm being waited for.
        assert_eq!(
            alice.step(&bob_commit, &mut random, &mut pmk),
            Some(SaeStep::Wait)
        );
        match (
            alice.step(&bob_confirm, &mut random, &mut pmk),
            bob.step(&confirm, &mut random, &mut bob_pmk),
        ) {
            (Some(SaeStep::Done), Some(SaeStep::Done)) => {
                assert_eq!(pmk[..32], bob_pmk[..32]);
                pmk[..32].try_into().ok()
            }
            (None, None) => None,
            steps => panic!("the stations disagree: {steps:?}"),
        }
    }

    #[test]
    fn stations_agree_on_a_key_only_with_one_password() {
        for h2e in [false, true] {
            assert!(exchange(h2e, b"password").is_some());
            assert_eq!(exchange(h2e, b"passwords"), None);
        }
        // Each derivation makes its own password element.
        assert_ne!(exchange(false, b"password"), exchange(true, b"password"));
    }

    #[test]
    fn bad_frames_are_refused() {
        let mut random = pseudorandom();
        let peer = frame(&[&[1, 0, 0, 0], &PEER_COMMIT]);
        let mut refused = |commit: &dyn Fn(&mut Frame)| {
            let mut sae = station(b"password", 0, false);
            let mut rx = peer.clone();
            commit(&mut rx);
            send(&mut sae, &[], &mut random);
            sae.step(&rx, &mut random, &mut [0; MAX_SAE_FRAME_LEN])
                .is_none()
        };
        assert!(!refused(&|_| {}));
        // Another group, a scalar of one, an element off the curve, the other
        // derivation's status, and a commit cut short.
        assert!(refused(&|rx| rx[4] = 20));
        assert!(refused(
            &|rx| rx[6..38].copy_from_slice(&Scalar::ONE.to_bytes())
        ));
        assert!(refused(&|rx| rx[101] ^= 1));
        assert!(refused(&|rx| rx[2] = 126));
        assert!(refused(&|rx| rx.truncate(101)));
        assert!(refused(&|rx| rx.truncate(3)));

        // Its own commit, and then a confirm made with another key.
        let mut sae = station(b"password", 0, false);
        let own = send(&mut sae, &[], &mut random);
        let mut out = [0; MAX_SAE_FRAME_LEN];
        assert_eq!(sae.step(&own, &mut random, &mut out), None);
        let mut sae = station(b"password", 0, false);
        send(&mut sae, &[], &mut random);
        send(&mut sae, &peer, &mut random);
        let confirm = frame(&[&[2, 0, 0, 0, 1, 0], &[0; 32]]);
        assert_eq!(sae.step(&confirm, &mut random, &mut out), None);
    }
}
