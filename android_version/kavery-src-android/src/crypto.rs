//! secp256k1 (ECDSA) — ключи, подписи, восстановление адреса из подписи.
//!
//! Адрес = `0x` + последние 20 байт SHA-256 от несжатой SEC1-точки публичного ключа.
//! Подписи детерминированные (RFC 6979) и «recoverable»: hex(r‖s‖v) — 65 байт,
//! где последний байт — recovery id, позволяющий восстановить публичный ключ
//! подписавшего (и тем самым адрес) из подписи.

use k256::ecdsa::signature::Verifier;
use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{ChainError, ChainResult};

/// Хэш SHA-256 в hex.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Подписать сообщение: hex(r‖s‖v) — recoverable-подпись (65 байт).
pub fn sign_message(secret: &SigningKey, msg: &[u8]) -> String {
    let (sig, rid) = secret
        .sign_recoverable(msg)
        .expect("подпись по RFC 6979 не может упасть");
    let mut bytes = sig.to_bytes().to_vec();
    bytes.push(rid.to_byte());
    hex::encode(bytes)
}

/// Разобрать hex-подпись в (Signature, RecoveryId).
fn parse_sig(sig_hex: &str) -> ChainResult<(Signature, RecoveryId)> {
    let bytes = hex::decode(sig_hex.trim())
        .map_err(|e| ChainError::Crypto(format!("подпись не hex: {e}")))?;
    if bytes.len() != 65 {
        return Err(ChainError::Crypto(format!(
            "подпись должна быть 65 байт (r‖s‖v), получено {}",
            bytes.len()
        )));
    }
    let rid = RecoveryId::try_from(bytes[64])
        .map_err(|e| ChainError::Crypto(format!("неверный recovery id: {e}")))?;
    let sig = Signature::from_slice(&bytes[..64])
        .map_err(|e| ChainError::Crypto(format!("неверная подпись: {e}")))?;
    Ok((sig, rid))
}

/// Проверить hex-подпись сообщения по SEC1-публичному ключу (65 байт).
pub fn verify_signature(pubkey_sec1_hex: &str, msg: &[u8], sig_hex: &str) -> ChainResult<bool> {
    let vk = verifying_key_from_hex(pubkey_sec1_hex)?;
    let (sig, _) = parse_sig(sig_hex)?;
    Ok(vk.verify(msg, &sig).is_ok())
}

/// Восстановить адрес подписавшего из сообщения и подписи.
pub fn recover_address(msg: &[u8], sig_hex: &str) -> ChainResult<String> {
    Ok(address_from_vk(&recover_vk(msg, sig_hex)?))
}

/// Восстановить ПОЛНЫЙ публичный ключ (несжатый SEC1, 65 байт hex) из
/// сообщения и recoverable-подписи. Нужно индексу «адрес → публичный ключ»
/// чата (v1.4.0): чтобы написать кому-то, отправителю нужен публичный ключ
/// адресата, а в цепи хранятся только адреса-хэши. Ключ, восстановленный из
/// подписи, по построению принадлежит подписавшему — подделать нельзя.
pub fn recover_pubkey_hex(msg: &[u8], sig_hex: &str) -> ChainResult<String> {
    let vk = recover_vk(msg, sig_hex)?;
    Ok(hex::encode(vk.to_encoded_point(false).as_bytes()))
}

fn recover_vk(msg: &[u8], sig_hex: &str) -> ChainResult<VerifyingKey> {
    let (sig, rid) = parse_sig(sig_hex)?;
    VerifyingKey::recover_from_msg(msg, &sig, rid)
        .map_err(|e| ChainError::Crypto(format!("не удалось восстановить ключ: {e}")))
}

/// Адрес из публичного ключа в hex.
pub fn address_from_pubkey_hex(pubkey_sec1_hex: &str) -> ChainResult<String> {
    let vk = verifying_key_from_hex(pubkey_sec1_hex)?;
    Ok(address_from_vk(&vk))
}

fn address_from_vk(vk: &VerifyingKey) -> String {
    let point = vk.to_encoded_point(false);
    let h = Sha256::digest(point.as_bytes());
    format!("0x{}", hex::encode(&h[12..32]))
}

fn verifying_key_from_hex(pubkey_sec1_hex: &str) -> ChainResult<VerifyingKey> {
    let bytes = hex::decode(pubkey_sec1_hex.trim())
        .map_err(|e| ChainError::Crypto(format!("публичный ключ не hex: {e}")))?;
    VerifyingKey::from_sec1_bytes(&bytes)
        .map_err(|e| ChainError::Crypto(format!("неверный публичный ключ: {e}")))
}

/// Пара ключей валидатора/пользователя.
#[derive(Clone)]
pub struct KeyPair {
    pub secret: SigningKey,
}

/// Файл ключа (JSON) — удобно хранить и передавать между узлами.
#[derive(Serialize, Deserialize, Debug)]
pub struct KeyFile {
    pub private_key: String,
    pub public_key: String,
    pub address: String,
}

impl KeyPair {
    /// Случайная пара ключей (OsRng).
    pub fn random() -> Self {
        Self {
            secret: SigningKey::random(&mut rand_core::OsRng),
        }
    }

    /// Из 32-байтного скаляра в hex. Допускаем префикс «0x» — ключи
    /// из файлов кошелька и вставленные из буфера часто идут с ним.
    pub fn from_hex(secret_hex: &str) -> ChainResult<Self> {
        let s = secret_hex.trim();
        let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
        let bytes = hex::decode(s)
            .map_err(|e| ChainError::Crypto(format!("ключ не hex: {e}")))?;
        let secret = SigningKey::from_slice(&bytes)
            .map_err(|e| ChainError::Crypto(format!("неверный ключ: {e}")))?;
        Ok(Self { secret })
    }

    /// Адрес этого ключа.
    pub fn address(&self) -> String {
        address_from_vk(self.secret.verifying_key())
    }

    /// Публичный ключ (несжатый SEC1) в hex.
    pub fn public_hex(&self) -> String {
        hex::encode(self.secret.verifying_key().to_encoded_point(false).as_bytes())
    }

    /// Подписать сообщение.
    pub fn sign(&self, msg: &[u8]) -> String {
        sign_message(&self.secret, msg)
    }

    /// Сохранить в JSON-файл.
    pub fn to_key_file(&self) -> KeyFile {
        KeyFile {
            private_key: hex::encode(self.secret.to_bytes()),
            public_key: self.public_hex(),
            address: self.address(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_roundtrip() {
        let kp = KeyPair::random();
        let msg = b"hello chain";
        let sig = kp.sign(msg);
        assert!(verify_signature(&kp.public_hex(), msg, &sig).unwrap());
        assert!(!verify_signature(&kp.public_hex(), b"tampered", &sig).unwrap());
    }

    #[test]
    fn recovery_matches_address() {
        let kp = KeyPair::random();
        let msg = b"block header payload";
        let sig = kp.sign(msg);
        assert_eq!(recover_address(msg, &sig).unwrap(), kp.address());
    }

    #[test]
    fn recover_pubkey_matches_public_hex() {
        let kp = KeyPair::random();
        let msg = b"chat pubkey discovery";
        let sig = kp.sign(msg);
        let pk = recover_pubkey_hex(msg, &sig).unwrap();
        assert_eq!(pk, kp.public_hex());
        assert_eq!(address_from_pubkey_hex(&pk).unwrap(), kp.address());
        // чужая подпись не выдаст наш ключ
        let other = KeyPair::random();
        assert_ne!(recover_pubkey_hex(msg, &other.sign(msg)).unwrap(), kp.public_hex());
    }

    #[test]
    fn address_format() {
        let kp = KeyPair::random();
        let addr = kp.address();
        assert!(addr.starts_with("0x"));
        assert_eq!(addr.len(), 42);
    }

    #[test]
    fn deterministic_signature() {
        let kp = KeyPair::from_hex(
            "1111111111111111111111111111111111111111111111111111111111111111",
        )
        .unwrap();
        assert_eq!(kp.sign(b"same message"), kp.sign(b"same message"));
    }

    #[test]
    fn reject_garbage() {
        let kp = KeyPair::random();
        assert!(verify_signature(&kp.public_hex(), b"m", "zz").is_err());
        assert!(KeyPair::from_hex("00").is_err());
    }
}
