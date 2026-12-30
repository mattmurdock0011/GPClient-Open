//! Pure-Rust RFC 4303 ESP (Encapsulating Security Payload) packet codec for
//! Palo Alto GlobalProtect UDP-encapsulated IPsec tunnels (AES-128/256-CBC + HMAC-SHA1/SHA256-96).

use std::sync::Mutex;

use aes::cipher::{block_padding::NoPadding, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::Sha256;
use zeroize::Zeroize;

type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;
type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;
type HmacSha1 = Hmac<Sha1>;
type HmacSha256 = Hmac<Sha256>;

const IV_LEN: usize = 16;

impl EspHmacAlgo {
    /// RFC 2404 (`HMAC-SHA-1-96` = 12 bytes) and RFC 4868 (`HMAC-SHA-256-128` = 16 bytes).
    pub const fn icv_len(self) -> usize {
        match self {
            EspHmacAlgo::Sha1 => 12,
            EspHmacAlgo::Sha256 => 16,
        }
    }

    pub const fn min_key_len(self) -> usize {
        match self {
            EspHmacAlgo::Sha1 => 20,
            EspHmacAlgo::Sha256 => 32,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EspEncAlgo {
    Aes128Cbc,
    Aes256Cbc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EspHmacAlgo {
    Sha1,
    Sha256,
}

#[allow(dead_code)]
#[derive(Clone)]
pub struct EspParams {
    pub udp_port: u16,
    pub c2s_spi: u32,
    pub s2c_spi: u32,
    pub enc_algo: EspEncAlgo,
    pub hmac_algo: EspHmacAlgo,
    pub enc_key: Vec<u8>,
    pub hmac_key: Vec<u8>,
    pub gw_address: Option<String>,
}

impl std::fmt::Debug for EspParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EspParams")
            .field("udp_port", &self.udp_port)
            .field("c2s_spi", &self.c2s_spi)
            .field("s2c_spi", &self.s2c_spi)
            .field("enc_algo", &self.enc_algo)
            .field("hmac_algo", &self.hmac_algo)
            .field("enc_key_len", &self.enc_key.len())
            .field("hmac_key_len", &self.hmac_key.len())
            .field("gw_address", &self.gw_address)
            .finish()
    }
}

impl Drop for EspParams {
    fn drop(&mut self) {
        self.enc_key.zeroize();
        self.hmac_key.zeroize();
    }
}

/// RFC 4303 Appendix A 64-packet sliding anti-replay window.
#[derive(Debug, Default)]
struct ReplayWindow {
    last_seq: u32,
    bitmap: u64,
}

impl ReplayWindow {
    /// Checks whether `seq` is fresh without mutating state (must be called before HMAC verify).
    fn check(&self, seq: u32) -> bool {
        if seq == 0 {
            return false;
        }
        if seq > self.last_seq {
            return true;
        }
        let diff = self.last_seq - seq;
        if diff >= 64 {
            return false;
        }
        (self.bitmap & (1u64 << diff)) == 0
    }

    /// Commits `seq` into the anti-replay window (must ONLY be called AFTER HMAC verification).
    fn update(&mut self, seq: u32) {
        if seq > self.last_seq {
            let diff = seq - self.last_seq;
            if diff >= 64 {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << diff) | 1;
            }
            self.last_seq = seq;
        } else {
            let diff = self.last_seq - seq;
            if diff < 64 {
                self.bitmap |= 1u64 << diff;
            }
        }
    }
}

#[allow(dead_code)]
pub struct EspSession {
    params: EspParams,
    out_seq: u32,
    replay: Mutex<ReplayWindow>,
}

#[allow(dead_code)]
impl EspSession {
    pub fn new(params: EspParams) -> Result<Self, String> {
        if params.c2s_spi == 0 || params.s2c_spi == 0 {
            return Err("ESP SPI must be non-zero (RFC 4303).".to_string());
        }
        let expected_key_len = match params.enc_algo {
            EspEncAlgo::Aes128Cbc => 16,
            EspEncAlgo::Aes256Cbc => 32,
        };
        if params.enc_key.len() != expected_key_len {
            return Err("ESP encryption key has invalid length.".to_string());
        }
        if params.hmac_key.len() < params.hmac_algo.min_key_len() {
            return Err("ESP HMAC key is missing or too short.".to_string());
        }
        Ok(Self {
            params,
            out_seq: 0,
            replay: Mutex::new(ReplayWindow::default()),
        })
    }

    pub fn params(&self) -> &EspParams {
        &self.params
    }

    fn generate_random_iv() -> Result<[u8; IV_LEN], String> {
        let mut iv = [0u8; IV_LEN];
        getrandom::fill(&mut iv).map_err(|e| format!("CSPRNG IV generation failed: {e}"))?;
        Ok(iv)
    }

    /// Encapsulates a raw IPv4 packet (next_hdr = 4) into a GlobalProtect UDP-ESP datagram.
    pub fn encrypt_ipv4(&mut self, ipv4_pkt: &[u8]) -> Result<Vec<u8>, String> {
        if self.out_seq == u32::MAX {
            return Err("ESP outbound sequence number exhausted; tunnel rekey required.".to_string());
        }
        self.out_seq += 1;
        let iv = Self::generate_random_iv()?;
        self.encrypt_with_iv(ipv4_pkt, 4, self.out_seq, iv)
    }

    /// Encapsulates an ESP keepalive probe (RFC 4303 next_hdr = 59 No Next Header).
    pub fn build_keepalive_packet(&mut self) -> Result<Vec<u8>, String> {
        if self.out_seq == u32::MAX {
            return Err("ESP outbound sequence number exhausted; tunnel rekey required.".to_string());
        }
        self.out_seq += 1;
        let iv = Self::generate_random_iv()?;
        self.encrypt_with_iv(&[], 59, self.out_seq, iv)
    }

    pub(crate) fn encrypt_with_iv(
        &self,
        payload: &[u8],
        next_header: u8,
        seq: u32,
        iv: [u8; IV_LEN],
    ) -> Result<Vec<u8>, String> {
        // RFC 4303 padding: (payload + pad + pad_len(1) + next_hdr(1)) must be multiple of 16
        let unpadded = payload.len() + 2;
        let pad_len = (16 - (unpadded % 16)) % 16;
        let plain_len = unpadded + pad_len;

        let icv_len = self.params.hmac_algo.icv_len();
        let mut buf = vec![0u8; 8 + IV_LEN + plain_len + icv_len];
        buf[0..4].copy_from_slice(&self.params.c2s_spi.to_be_bytes());
        buf[4..8].copy_from_slice(&seq.to_be_bytes());
        buf[8..8 + IV_LEN].copy_from_slice(&iv);

        let pt_start = 8 + IV_LEN;
        let pt_end = pt_start + plain_len;
        buf[pt_start..pt_start + payload.len()].copy_from_slice(payload);
        for i in 0..pad_len {
            buf[pt_start + payload.len() + i] = (i + 1) as u8;
        }
        buf[pt_end - 2] = pad_len as u8;
        buf[pt_end - 1] = next_header;

        match self.params.enc_algo {
            EspEncAlgo::Aes128Cbc => {
                let enc = Aes128CbcEnc::new_from_slices(&self.params.enc_key[..16], &iv)
                    .map_err(|_| "Failed to initialize AES-128-CBC".to_string())?;
                enc.encrypt_padded_mut::<NoPadding>(&mut buf[pt_start..pt_end], plain_len)
                    .map_err(|_| "ESP AES-128 encryption failed".to_string())?;
            }
            EspEncAlgo::Aes256Cbc => {
                let enc = Aes256CbcEnc::new_from_slices(&self.params.enc_key[..32], &iv)
                    .map_err(|_| "Failed to initialize AES-256-CBC".to_string())?;
                enc.encrypt_padded_mut::<NoPadding>(&mut buf[pt_start..pt_end], plain_len)
                    .map_err(|_| "ESP AES-256 encryption failed".to_string())?;
            }
        }

        let icv = compute_icv(self.params.hmac_algo, &self.params.hmac_key, &buf[..pt_end])?;
        buf[pt_end..pt_end + icv_len].copy_from_slice(&icv);
        Ok(buf)
    }

    /// Authenticates and decrypts an inbound UDP-ESP packet, returning `(next_header, payload)`.
    pub fn decrypt_packet(&self, datagram: &[u8]) -> Result<(u8, Vec<u8>), String> {
        let icv_len = self.params.hmac_algo.icv_len();
        let min_len = 8 + IV_LEN + 16 + icv_len;
        if datagram.len() < min_len {
            return Err("ESP packet is too short".to_string());
        }
        let spi = u32::from_be_bytes([datagram[0], datagram[1], datagram[2], datagram[3]]);
        if spi != self.params.s2c_spi {
            return Err("ESP SPI mismatch".to_string());
        }
        let seq = u32::from_be_bytes([datagram[4], datagram[5], datagram[6], datagram[7]]);
        if !self.replay.lock().unwrap_or_else(|e| e.into_inner()).check(seq) {
            return Err("ESP anti-replay check rejected duplicate or stale sequence number".to_string());
        }

        let ct_end = datagram.len() - icv_len;
        let ct_start = 8 + IV_LEN;
        if !(ct_end - ct_start).is_multiple_of(16) {
            return Err("Invalid ESP ciphertext block length".to_string());
        }

        verify_icv(
            self.params.hmac_algo,
            &self.params.hmac_key,
            &datagram[..ct_end],
            &datagram[ct_end..],
        )?;

        // RFC 4303 §3.4.3: Advance anti-replay window ONLY after HMAC authentication succeeds.
        {
            let mut win = self.replay.lock().unwrap_or_else(|e| e.into_inner());
            if !win.check(seq) {
                return Err("ESP anti-replay check rejected duplicate sequence number".to_string());
            }
            win.update(seq);
        }

        let iv = &datagram[8..ct_start];
        let mut plain = zeroize::Zeroizing::new(datagram[ct_start..ct_end].to_vec());

        match self.params.enc_algo {
            EspEncAlgo::Aes128Cbc => {
                let dec = Aes128CbcDec::new_from_slices(&self.params.enc_key[..16], iv)
                    .map_err(|_| "Failed to initialize AES-128-CBC decoder".to_string())?;
                dec.decrypt_padded_mut::<NoPadding>(&mut plain)
                    .map_err(|_| "ESP AES-128 decryption failed".to_string())?;
            }
            EspEncAlgo::Aes256Cbc => {
                let dec = Aes256CbcDec::new_from_slices(&self.params.enc_key[..32], iv)
                    .map_err(|_| "Failed to initialize AES-256-CBC decoder".to_string())?;
                dec.decrypt_padded_mut::<NoPadding>(&mut plain)
                    .map_err(|_| "ESP AES-256 decryption failed".to_string())?;
            }
        }

        let pad_len = plain[plain.len() - 2] as usize;
        let next_hdr = plain[plain.len() - 1];
        if pad_len + 2 > plain.len() {
            return Err("Invalid ESP padding length".to_string());
        }
        let payload_len = plain.len() - pad_len - 2;
        // RFC 4303 §2.4: verify sequential default padding bytes (1, 2, ..., pad_len)
        for i in 0..pad_len {
            if plain[payload_len + i] != (i + 1) as u8 {
                return Err("Invalid ESP padding bytes".to_string());
            }
        }
        let out = plain[..payload_len].to_vec();
        // Ensure plaintext staging buffer is zeroized (handled automatically on drop).
        plain.zeroize();
        Ok((next_hdr, out))
    }
}

fn compute_icv(algo: EspHmacAlgo, key: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    let icv_len = algo.icv_len();
    match algo {
        EspHmacAlgo::Sha1 => {
            let mut mac = <HmacSha1 as Mac>::new_from_slice(key)
                .map_err(|_| "Invalid HMAC-SHA1 key".to_string())?;
            mac.update(data);
            let res = mac.finalize().into_bytes();
            Ok(res[..icv_len].to_vec())
        }
        EspHmacAlgo::Sha256 => {
            let mut mac = <HmacSha256 as Mac>::new_from_slice(key)
                .map_err(|_| "Invalid HMAC-SHA256 key".to_string())?;
            mac.update(data);
            let res = mac.finalize().into_bytes();
            Ok(res[..icv_len].to_vec())
        }
    }
}

fn verify_icv(algo: EspHmacAlgo, key: &[u8], data: &[u8], tag: &[u8]) -> Result<(), String> {
    if tag.len() != algo.icv_len() {
        return Err("ESP HMAC authentication failed".to_string());
    }
    match algo {
        EspHmacAlgo::Sha1 => {
            let mut mac = <HmacSha1 as Mac>::new_from_slice(key)
                .map_err(|_| "Invalid HMAC-SHA1 key".to_string())?;
            mac.update(data);
            mac.verify_truncated_left(tag)
                .map_err(|_| "ESP HMAC authentication failed".to_string())
        }
        EspHmacAlgo::Sha256 => {
            let mut mac = <HmacSha256 as Mac>::new_from_slice(key)
                .map_err(|_| "Invalid HMAC-SHA256 key".to_string())?;
            mac.update(data);
            mac.verify_truncated_left(tag)
                .map_err(|_| "ESP HMAC authentication failed".to_string())
        }
    }
}

pub fn decode_hex(raw: &str) -> Option<Vec<u8>> {
    let trimmed = raw.trim();
    let clean = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if clean.is_empty() || !clean.is_ascii() || !clean.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for chunk in clean.as_bytes().as_chunks::<2>().0 {
        let pair = std::str::from_utf8(chunk).ok()?;
        let byte = u8::from_str_radix(pair, 16).ok()?;
        out.push(byte);
    }
    Some(out)
}

pub fn parse_hex_u32(raw: &str) -> Option<u32> {
    let clean = raw.trim();
    if let Some(hex) = clean.strip_prefix("0x").or_else(|| clean.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        u32::from_str_radix(clean, 16).ok().or_else(|| clean.parse::<u32>().ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_rfc4303_esp_aes256_hmac_sha256_and_rejects_tamper() {
        let key = vec![0x42u8; 32];
        let akey = vec![0x99u8; 32];
        let mut sender = EspSession::new(EspParams {
            udp_port: 4501,
            c2s_spi: 0x11223344,
            s2c_spi: 0x55667788,
            enc_algo: EspEncAlgo::Aes256Cbc,
            hmac_algo: EspHmacAlgo::Sha256,
            enc_key: key.clone(),
            hmac_key: akey.clone(),
            gw_address: None,
        })
        .unwrap();

        let receiver = EspSession::new(EspParams {
            udp_port: 4501,
            c2s_spi: 0x55667788,
            s2c_spi: 0x11223344,
            enc_algo: EspEncAlgo::Aes256Cbc,
            hmac_algo: EspHmacAlgo::Sha256,
            enc_key: key,
            hmac_key: akey,
            gw_address: None,
        })
        .unwrap();

        let sample_ipv4 = vec![0x45, 0x00, 0x00, 0x1c, 0x12, 0x34, 0x40, 0x00, 64, 17, 0, 0, 10, 0, 0, 2, 10, 0, 0, 1, 1, 2, 3, 4, 5, 6, 7, 8];
        let wire = sender.encrypt_ipv4(&sample_ipv4).unwrap();
        let (next_hdr, decoded) = receiver.decrypt_packet(&wire).unwrap();
        assert_eq!(next_hdr, 4);
        assert_eq!(decoded, sample_ipv4);

        // Tamper 1 bit -> HMAC check must fail
        let mut bad = wire.clone();
        bad[20] ^= 0x01;
        assert!(receiver.decrypt_packet(&bad).is_err());

        // Keepalive probe (next_hdr = 59)
        let ka = sender.build_keepalive_packet().unwrap();
        let (ka_nh, ka_pl) = receiver.decrypt_packet(&ka).unwrap();
        assert_eq!(ka_nh, 59);
        assert!(ka_pl.is_empty());

        // Anti-replay: replaying the exact same valid packet must fail
        assert!(receiver.decrypt_packet(&wire).is_err());
        assert!(receiver.decrypt_packet(&ka).is_err());

        // Out-of-order packets within 64-packet window succeed, duplicates still rejected
        let iv = [0x11u8; IV_LEN];
        let pkt_10 = sender.encrypt_with_iv(&sample_ipv4, 4, 10, iv).unwrap();
        let pkt_7 = sender.encrypt_with_iv(&sample_ipv4, 4, 7, iv).unwrap();
        assert!(receiver.decrypt_packet(&pkt_10).is_ok());
        assert!(receiver.decrypt_packet(&pkt_7).is_ok());
        assert!(receiver.decrypt_packet(&pkt_7).is_err());

        // Forged high-seq packet must fail HMAC AND must NOT advance the replay window
        let mut forged_999 = sender.encrypt_with_iv(&sample_ipv4, 4, 999, iv).unwrap();
        let last_idx = forged_999.len() - 1;
        forged_999[last_idx] ^= 0xFF;
        assert!(receiver.decrypt_packet(&forged_999).is_err());
        let pkt_11 = sender.encrypt_with_iv(&sample_ipv4, 4, 11, iv).unwrap();
        assert!(receiver.decrypt_packet(&pkt_11).is_ok());

        // Packet older than 64-packet window and seq == 0 must be rejected
        let pkt_100 = sender.encrypt_with_iv(&sample_ipv4, 4, 100, iv).unwrap();
        assert!(receiver.decrypt_packet(&pkt_100).is_ok());
        let pkt_30 = sender.encrypt_with_iv(&sample_ipv4, 4, 30, iv).unwrap();
        assert!(receiver.decrypt_packet(&pkt_30).is_err());
        let pkt_0 = sender.encrypt_with_iv(&sample_ipv4, 4, 0, iv).unwrap();
        assert!(receiver.decrypt_packet(&pkt_0).is_err());

        // RFC 4868 HMAC-SHA-256-128 uses 16-byte ICV; RFC 2404 HMAC-SHA-1-96 uses 12-byte ICV
        assert_eq!(EspHmacAlgo::Sha256.icv_len(), 16);
        assert_eq!(EspHmacAlgo::Sha1.icv_len(), 12);
        // Non-ASCII multi-byte UTF-8 must return None instead of panicking on char boundaries
        assert_eq!(decode_hex("aéa"), None);
        assert_eq!(decode_hex("0xdeadbeef"), Some(vec![0xde, 0xad, 0xbe, 0xef]));
    }

    #[test]
    fn round_trips_rfc4303_esp_aes128_hmac_sha1_96() {
        let key = vec![0x24u8; 16];
        let akey = vec![0x77u8; 20];
        let mut sender = EspSession::new(EspParams {
            udp_port: 4501,
            c2s_spi: 0x01020304,
            s2c_spi: 0x05060708,
            enc_algo: EspEncAlgo::Aes128Cbc,
            hmac_algo: EspHmacAlgo::Sha1,
            enc_key: key.clone(),
            hmac_key: akey.clone(),
            gw_address: None,
        })
        .unwrap();
        let receiver = EspSession::new(EspParams {
            udp_port: 4501,
            c2s_spi: 0x05060708,
            s2c_spi: 0x01020304,
            enc_algo: EspEncAlgo::Aes128Cbc,
            hmac_algo: EspHmacAlgo::Sha1,
            enc_key: key,
            hmac_key: akey,
            gw_address: None,
        })
        .unwrap();
        let sample = vec![0x45u8; 20];
        let wire = sender.encrypt_ipv4(&sample).unwrap();
        let (nh, pt) = receiver.decrypt_packet(&wire).unwrap();
        assert_eq!(nh, 4);
        assert_eq!(pt, sample);
    }
}
