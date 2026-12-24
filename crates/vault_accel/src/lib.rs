use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use sha2::{Digest, Sha256};
use std::slice;

pub const MAGIC: &[u8; 10] = b"OINTVAULT1";
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;
pub const KEY_LEN: usize = 32;

#[no_mangle]
pub extern "C" fn vault_accel_version() -> u32 {
    1
}

#[no_mangle]
pub extern "C" fn vault_sha256(
    data_ptr: *const u8,
    data_len: usize,
    out_buf: *mut u8,
) -> i32 {
    if data_ptr.is_null() && data_len > 0 {
        return -1;
    }
    if out_buf.is_null() {
        return -2;
    }
    let data = if data_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(data_ptr, data_len) }
    };
    let mut hasher = Sha256::new();
    hasher.update(data);
    let result = hasher.finalize();
    unsafe {
        std::ptr::copy_nonoverlapping(result.as_ptr(), out_buf, 32);
    }
    0
}

#[no_mangle]
pub extern "C" fn vault_sha256_hex(
    data_ptr: *const u8,
    data_len: usize,
    out_hex: *mut u8,
) -> i32 {
    if data_ptr.is_null() && data_len > 0 {
        return -1;
    }
    if out_hex.is_null() {
        return -2;
    }
    let data = if data_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(data_ptr, data_len) }
    };
    let mut hasher = Sha256::new();
    hasher.update(data);
    let result = hasher.finalize();
    const HEX_CHARS: &[u8; 16] = b"0123456789abcdef";
    unsafe {
        for (i, byte) in result.iter().enumerate() {
            *out_hex.add(i * 2) = HEX_CHARS[(byte >> 4) as usize];
            *out_hex.add(i * 2 + 1) = HEX_CHARS[(byte & 0x0f) as usize];
        }
    }
    0
}

#[no_mangle]
pub extern "C" fn vault_encrypt_aes256_gcm(
    key_ptr: *const u8,
    nonce_ptr: *const u8,
    pt_ptr: *const u8,
    pt_len: usize,
    out_ptr: *mut u8,
    out_len: *mut usize,
) -> i32 {
    if key_ptr.is_null() || nonce_ptr.is_null() || out_ptr.is_null() || out_len.is_null() {
        return -1;
    }
    let required_len = pt_len + TAG_LEN;
    let available_len = unsafe { *out_len };
    if available_len < required_len {
        unsafe { *out_len = required_len };
        return -2; // buffer too small
    }

    let key_bytes = unsafe { slice::from_raw_parts(key_ptr, KEY_LEN) };
    let nonce_bytes = unsafe { slice::from_raw_parts(nonce_ptr, NONCE_LEN) };
    let pt_bytes = if pt_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(pt_ptr, pt_len) }
    };

    let cipher = match Aes256Gcm::new_from_slice(key_bytes) {
        Ok(c) => c,
        Err(_) => return -3,
    };
    let nonce = Nonce::from_slice(nonce_bytes);

    let ciphertext = match cipher.encrypt(nonce, pt_bytes) {
        Ok(ct) => ct,
        Err(_) => return -4,
    };

    unsafe {
        std::ptr::copy_nonoverlapping(ciphertext.as_ptr(), out_ptr, ciphertext.len());
        *out_len = ciphertext.len();
    }
    0
}

#[no_mangle]
pub extern "C" fn vault_decrypt_aes256_gcm(
    key_ptr: *const u8,
    nonce_ptr: *const u8,
    ct_ptr: *const u8,
    ct_len: usize,
    out_ptr: *mut u8,
    out_len: *mut usize,
) -> i32 {
    if key_ptr.is_null() || nonce_ptr.is_null() || out_ptr.is_null() || out_len.is_null() {
        return -1;
    }
    if ct_len < TAG_LEN {
        return -5; // invalid ciphertext length
    }
    let expected_pt_len = ct_len - TAG_LEN;
    let available_len = unsafe { *out_len };
    if available_len < expected_pt_len {
        unsafe { *out_len = expected_pt_len };
        return -2; // buffer too small
    }

    let key_bytes = unsafe { slice::from_raw_parts(key_ptr, KEY_LEN) };
    let nonce_bytes = unsafe { slice::from_raw_parts(nonce_ptr, NONCE_LEN) };
    let ct_bytes = unsafe { slice::from_raw_parts(ct_ptr, ct_len) };

    let cipher = match Aes256Gcm::new_from_slice(key_bytes) {
        Ok(c) => c,
        Err(_) => return -3,
    };
    let nonce = Nonce::from_slice(nonce_bytes);

    let plaintext = match cipher.decrypt(nonce, ct_bytes) {
        Ok(pt) => pt,
        Err(_) => return -6, // tag mismatch / corrupted
    };

    unsafe {
        if !plaintext.is_empty() {
            std::ptr::copy_nonoverlapping(plaintext.as_ptr(), out_ptr, plaintext.len());
        }
        *out_len = plaintext.len();
    }
    0
}

#[no_mangle]
pub extern "C" fn vault_decrypt_blob(
    key_ptr: *const u8,
    blob_ptr: *const u8,
    blob_len: usize,
    out_ptr: *mut u8,
    out_len: *mut usize,
) -> i32 {
    let min_len = MAGIC.len() + NONCE_LEN + TAG_LEN;
    if blob_len < min_len || blob_ptr.is_null() {
        return -10;
    }
    let blob = unsafe { slice::from_raw_parts(blob_ptr, blob_len) };
    if &blob[..MAGIC.len()] != MAGIC {
        return -11; // invalid magic
    }
    let nonce_ptr = unsafe { blob_ptr.add(MAGIC.len()) };
    let ct_ptr = unsafe { blob_ptr.add(MAGIC.len() + NONCE_LEN) };
    let ct_len = blob_len - MAGIC.len() - NONCE_LEN;

    vault_decrypt_aes256_gcm(key_ptr, nonce_ptr, ct_ptr, ct_len, out_ptr, out_len)
}
