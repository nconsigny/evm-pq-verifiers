// A line tool around the fn-dsa crate (github.com/pornin/rust-fn-dsa), for the vectors and the fuzzing of the
// FN-DSA verifiers. It reads commands on its input, one a line, and answers each on one line:
//
//   kat <logn> <j>              the crate's own test vector j for 2^logn: "sk vk sig" as its test makes them
//                               (context "domain", message "message", raw if j is even, SHA3-256 if odd)
//   keygen <logn> <seed>        "sk vk", the key pair of a seed (any bytes, expanded by SHAKE256)
//   sign <sk> <seed> <msg>      the signature of msg (raw, empty context), its randomness from the seed
//   verify <vk> <sig> <msg>     1 if the crate accepts the signature of msg (raw, empty context), else 0
//   mu <vk> <msg>               mu
//   h2p <logn> <nonce> <mu>     the hashed point, 2 bytes a coefficient, big-endian
use fn_dsa::*;
use fn_dsa_comm::shake::{SHAKE256, SHA3_256};
use std::io::{self, BufRead, Write};

struct Stream(SHAKE256);
impl Stream {
    fn new(seed: &[u8]) -> Self {
        let mut sh = SHAKE256::new();
        sh.inject(seed);
        sh.flip();
        Stream(sh)
    }
}
impl CryptoRng for Stream {}
impl RngCore for Stream {
    fn next_u32(&mut self) -> u32 { unimplemented!(); }
    fn next_u64(&mut self) -> u64 { unimplemented!(); }
    fn fill_bytes(&mut self, dest: &mut [u8]) { self.0.extract(dest); }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> { self.fill_bytes(dest); Ok(()) }
}

struct Fixed<'a> { rnd: &'a [u8], ptr: usize }
impl CryptoRng for Fixed<'_> {}
impl RngCore for Fixed<'_> {
    fn next_u32(&mut self) -> u32 { unimplemented!(); }
    fn next_u64(&mut self) -> u64 { unimplemented!(); }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let n = dest.len();
        dest.copy_from_slice(&self.rnd[self.ptr..self.ptr + n]);
        self.ptr += n;
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> { self.fill_bytes(dest); Ok(()) }
}

fn h(s: &str) -> Vec<u8> { if s == "-" { Vec::new() } else { hex::decode(s).unwrap() } }

fn main() {
    let stdin = io::stdin();
    let out = io::stdout();
    let mut out = out.lock();
    for line in stdin.lock().lines() {
        let line = line.unwrap();
        let a: Vec<&str> = line.split_whitespace().collect();
        if a.is_empty() { continue; }
        match a[0] {
            "kat" => {
                let logn: u32 = a[1].parse().unwrap();
                let j: u32 = a[2].parse().unwrap();
                let seed = [logn as u8, j as u8, (j >> 8) as u8, (j >> 16) as u8, (j >> 24) as u8];
                let mut seed_kgen = [0u8; 32];
                let mut seed_sign = [0u8; 40];
                let mut sh = SHAKE256::new();
                sh.inject(&seed);
                sh.flip();
                sh.extract(&mut seed_kgen);
                sh.extract(&mut seed_sign);
                let mut sk = vec![0u8; sign_key_size(logn)];
                let mut vk = vec![0u8; vrfy_key_size(logn)];
                let mut sig = vec![0u8; signature_size(logn)];
                KeyPairGeneratorStandard::default().keygen(logn, &mut Fixed { rnd: &seed_kgen, ptr: 0 }, &mut sk, &mut vk);
                let mut s = SigningKeyStandard::decode(&sk).unwrap();
                let dom = DomainContext(b"domain");
                let mut rng = Fixed { rnd: &seed_sign, ptr: 0 };
                if (j & 1) == 0 {
                    s.sign(&mut rng, &dom, &HASH_ID_RAW, b"message", &mut sig).unwrap();
                } else {
                    let mut sh = SHA3_256::new();
                    sh.update(&b"message"[..]);
                    let hv = sh.digest();
                    s.sign(&mut rng, &dom, &HASH_ID_SHA3_256, &hv, &mut sig).unwrap();
                }
                writeln!(out, "{} {} {}", hex::encode(&sk), hex::encode(&vk), hex::encode(&sig)).unwrap();
            }
            "keygen" => {
                let logn: u32 = a[1].parse().unwrap();
                let mut sk = vec![0u8; sign_key_size(logn)];
                let mut vk = vec![0u8; vrfy_key_size(logn)];
                KeyPairGeneratorStandard::default().keygen(logn, &mut Stream::new(&h(a[2])), &mut sk, &mut vk);
                writeln!(out, "{} {}", hex::encode(&sk), hex::encode(&vk)).unwrap();
            }
            "sign" => {
                let sk = h(a[1]);
                let mut s = SigningKeyStandard::decode(&sk).unwrap();
                let mut sig = vec![0u8; signature_size(s.get_logn())];
                s.sign(&mut Stream::new(&h(a[2])), &DOMAIN_NONE, &HASH_ID_RAW, &h(a[3]), &mut sig).unwrap();
                writeln!(out, "{}", hex::encode(&sig)).unwrap();
            }
            "verify" => {
                let ok = match VerifyingKeyStandard::decode(&h(a[1])) {
                    Some(vk) => vk.verify(&h(a[2]), &DOMAIN_NONE, &HASH_ID_RAW, &h(a[3])),
                    None => false,
                };
                writeln!(out, "{}", if ok { 1 } else { 0 }).unwrap();
            }
            "mu" => {
                let hvk = hashed_vrfykey_from_vrfykey(&h(a[1]));
                let mu = compute_mu(&hvk, &DOMAIN_NONE, &HASH_ID_RAW, &h(a[2]));
                writeln!(out, "{}", hex::encode(&mu)).unwrap();
            }
            "h2p" => {
                let logn: u32 = a[1].parse().unwrap();
                let mut c = vec![0u16; 1 << logn];
                fn_dsa_comm::hash_to_point(&h(a[2]), &h(a[3]), &mut c);
                let b: Vec<u8> = c.iter().flat_map(|x| x.to_be_bytes()).collect();
                writeln!(out, "{}", hex::encode(&b)).unwrap();
            }
            _ => { writeln!(out, "?").unwrap(); }
        }
        out.flush().unwrap();
    }
}
