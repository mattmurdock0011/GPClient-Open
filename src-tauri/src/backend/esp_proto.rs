//! Pure-Rust RFC 4303 ESP (Encapsulating Security Payload) packet codec for
//! Palo Alto GlobalProtect UDP-encapsulated IPsec tunnels (AES-128/256-CBC + HMAC-SHA1/SHA256-96).

use aes::cipher::{block_padding::NoPadding, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::Sha256;

type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;
type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;
type HmacSha1 = Hmac<Sha1>;
type HmacSha256 = Hmac<Sha256>;

const ICV_LEN: usize = 12;
const IV_LEN: usize = 16;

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
#[derive(Debug, Clone)]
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

#[allow(dead_code)]
pub struct EspSession {
    params: EspParams,
    out_seq: u32,
}

#[allow(dead_code)]
impl EspSession {
    pub fn new(params: EspParams) -> Result<Self, String> {
        let expected_key_len = match params.enc_algo {
            EspEncAlgo::Aes128Cbc => 16,
            EspEncAlgo::Aes256Cbc => 32,
        };
        if params.enc_key.len() < expected_key_len {
            return Err("ESP encryption key is missing or too short.".to_string());
        }
        if params.hmac_key.is_empty() {
            return Err("ESP HMAC key is missing.".to_string());
        }
        Ok(Self { params, out_seq: 0 })
    }

    pub fn params(&self) -> &EspParams {
        &self.params
    }

    /// Encapsulates a raw IPv4 packet (next_hdr = 4) into a GlobalProtect UDP-ESP datagram.
    pub fn encrypt_ipv4(&mut self, ipv4_pkt: &[u8]) -> Result<Vec<u8>, String> {
        self.out_seq = self.out_seq.wrapping_add(1);
        let iv = *uuid::Uuid::new_v4().as_bytes();
        self.encrypt_with_iv(ipv4_pkt, 4, self.out_seq, iv)
    }

    /// Encapsulates an ESP keepalive probe (RFC 4303 next_hdr = 59 No Next Header).
    pub fn build_keepalive_packet(&mut self) -> Result<Vec<u8>, String> {
        self.out_seq = self.out_seq.wrapping_add(1);
        let iv = *uuid::Uuid::new_v4().as_bytes();
        self.encrypt_with_iv(&[], 59, self.out_seq, iv)
    }

    pub fn encrypt_with_iv(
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

        let mut buf = vec![0u8; 8 + IV_LEN + plain_len + ICV_LEN];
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
        buf[pt_end..pt_end + ICV_LEN].copy_from_slice(&icv);
        Ok(buf)
    }

    /// Authenticates and decrypts an inbound UDP-ESP packet, returning `(next_header, payload)`.
    pub fn decrypt_packet(&self, datagram: &[u8]) -> Result<(u8, Vec<u8>), String> {
        let min_len = 8 + IV_LEN + 16 + ICV_LEN;
        if datagram.len() < min_len {
            return Err("ESP packet is too short".to_string());
        }
        let spi = u32::from_be_bytes([datagram[0], datagram[1], datagram[2], datagram[3]]);
        if spi != self.params.s2c_spi {
            return Err("ESP SPI mismatch".to_string());
        }

        let ct_end = datagram.len() - ICV_LEN;
        let ct_start = 8 + IV_LEN;
        if (ct_end - ct_start) % 16 != 0 {
            return Err("Invalid ESP ciphertext block length".to_string());
        }

        let expected_icv = compute_icv(self.params.hmac_algo, &self.params.hmac_key, &datagram[..ct_end])?;
        if !ct_eq(&expected_icv, &datagram[ct_end..]) {
            return Err("ESP HMAC authentication failed".to_string());
        }

        let iv = &datagram[8..ct_start];
        let mut plain = datagram[ct_start..ct_end].to_vec();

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
        plain.truncate(payload_len);
        Ok((next_hdr, plain))
    }
}

fn compute_icv(algo: EspHmacAlgo, key: &[u8], data: &[u8]) -> Result<[u8; ICV_LEN], String> {
    let mut out = [0u8; ICV_LEN];
    match algo {
        EspHmacAlgo::Sha1 => {
            let mut mac = <HmacSha1 as Mac>::new_from_slice(key)
                .map_err(|_| "Invalid HMAC-SHA1 key".to_string())?;
            mac.update(data);
            let res = mac.finalize().into_bytes();
            out.copy_from_slice(&res[..ICV_LEN]);
        }
        EspHmacAlgo::Sha256 => {
            let mut mac = <HmacSha256 as Mac>::new_from_slice(key)
                .map_err(|_| "Invalid HMAC-SHA256 key".to_string())?;
            mac.update(data);
            let res = mac.finalize().into_bytes();
            out.copy_from_slice(&res[..ICV_LEN]);
        }
    }
    Ok(out)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn decode_hex(raw: &str) -> Option<Vec<u8>> {
    let clean = raw.trim().trim_start_matches("0x").trim_start_matches("0X");
    if clean.is_empty() || clean.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for i in (0..clean.len()).step_by(2) {
        let byte = u8::from_str_radix(&clean[i..i + 2], 16).ok()?;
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
    }
}
