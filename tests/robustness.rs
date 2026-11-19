//! Fuzz-style robustness test: mutate real packets hundreds of thousands of
//! times with a seeded RNG and check the decoder never panics, and that
//! anything it accepts survives an encode/decode round trip unchanged.
//!
//! Deterministic (fixed seed) so a failure is reproducible. Set
//! DNSR_FUZZ_ITERS to run longer, DNSR_FUZZ_SEED to explore other inputs.

use dnsr::wire::{from_hex, Message};

/// xorshift64*: tiny, seedable, good enough to drive mutations.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
    fn byte(&mut self) -> u8 {
        self.next() as u8
    }
}

fn fixtures() -> Vec<Vec<u8>> {
    let dir = format!("{}/tests/fixtures", env!("CARGO_MANIFEST_DIR"));
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let text = std::fs::read_to_string(e.unwrap().path()).unwrap();
        let hex: String = text.lines().filter(|l| !l.starts_with('#')).collect();
        out.push(from_hex(&hex).unwrap());
    }
    assert!(out.len() >= 10);
    out
}

/// Bytes that hit interesting parser paths: label length limits, pointer
/// and reserved label types, zero, all ones.
const INTERESTING: [u8; 9] = [0x00, 0x01, 0x3F, 0x40, 0x80, 0xBF, 0xC0, 0xFF, 0x0C];

fn mutate(rng: &mut Rng, p: &mut Vec<u8>) {
    let rounds = 1 + rng.below(4);
    for _ in 0..rounds {
        let len = p.len();
        match rng.below(9) {
            0 if len > 0 => {
                let i = rng.below(len);
                p[i] ^= 1 << rng.below(8);
            }
            1 if len > 0 => {
                let i = rng.below(len);
                p[i] = rng.byte();
            }
            2 if len > 0 => {
                let i = rng.below(len);
                p[i] = INTERESTING[rng.below(INTERESTING.len())];
            }
            3 => p.truncate(rng.below(len + 1)),
            4 => {
                let i = rng.below(len + 1);
                let k = 1 + rng.below(8);
                for _ in 0..k {
                    let b = rng.byte();
                    p.insert(i, b);
                }
            }
            5 if len > 0 => {
                let i = rng.below(len);
                let k = 1 + rng.below((len - i).min(16));
                p.drain(i..i + k);
            }
            6 if len > 1 => {
                // Compression pointer to a random offset (often forward or self).
                let i = rng.below(len - 1);
                let target = rng.below(len.max(1)) as u16;
                p[i] = 0xC0 | ((target >> 8) as u8 & 0x3F);
                p[i + 1] = target as u8;
            }
            7 if len >= 12 => {
                // Lie about a section count.
                let field = 4 + 2 * rng.below(4);
                let v = [0u16, 1, 2, 255, 0xFFFF][rng.below(5)].wrapping_add(rng.below(3) as u16);
                p[field..field + 2].copy_from_slice(&v.to_be_bytes());
            }
            8 if len > 0 => {
                // Duplicate a slice somewhere else.
                let i = rng.below(len);
                let k = 1 + rng.below((len - i).min(32));
                let chunk = p[i..i + k].to_vec();
                let at = rng.below(p.len() + 1);
                p.splice(at..at, chunk);
            }
            _ => {}
        }
    }
}

#[test]
fn mutated_packets_never_panic_and_round_trip() {
    let iters: usize = std::env::var("DNSR_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(300_000);
    let seed: u64 = std::env::var("DNSR_FUZZ_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0x5EED_D15C_0DE5_2026);
    let mut rng = Rng(seed);
    let corpus = fixtures();
    let (mut accepted, mut rejected) = (0usize, 0usize);
    for i in 0..iters {
        let mut p = corpus[rng.below(corpus.len())].clone();
        mutate(&mut rng, &mut p);
        match Message::decode(&p) {
            Ok(m) => {
                accepted += 1;
                let wire = m
                    .encode()
                    .unwrap_or_else(|e| panic!("iter {i}: decoded but can't encode: {e}"));
                let back = Message::decode(&wire)
                    .unwrap_or_else(|e| panic!("iter {i}: re-encoded packet fails to decode: {e}"));
                assert_eq!(back, m, "iter {i}: round trip changed the message");
            }
            Err(_) => rejected += 1,
        }
    }
    println!("fuzzed {iters} mutated packets (seed {seed:#x}): {accepted} accepted and round-tripped, {rejected} rejected, 0 panics");
    assert_eq!(accepted + rejected, iters);
    // Sanity: the mutator should produce both outcomes in quantity.
    assert!(accepted > iters / 20 && rejected > iters / 20);
}

#[test]
fn random_garbage_never_panics() {
    let mut rng = Rng(0xDEAD_BEEF_CAFE_F00D);
    for _ in 0..50_000 {
        let len = rng.below(600);
        let p: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
        let _ = Message::decode(&p);
    }
}
