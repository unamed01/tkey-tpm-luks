// Copyright 2026 Unamed01
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]
//doesn't turn it off on main or raw clippy
#![cfg_attr(test, allow(unused_imports))]
#![cfg_attr(test, allow(unused_variables))]
#![cfg_attr(test, allow(unused_mut))]
#![cfg_attr(test, allow(dead_code))]

// this takes generates nonce sends nonce over the wire then takes in signature note this should and  is
// intentionally outside of measured PCR values this is fine since cdi =
// blake2s(uds + blake2s(app_bytes)) so if this app ever changes even correct passphrase cant unlock
// disk.
use chacha20::cipher::StreamCipher;
use chacha20::rand_core::SeedableRng;
use chacha20::{ChaCha20, ChaCha20Rng, KeyIvInit};
use core::arch::global_asm;
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use rustkey::io::{read_into, write_u8};
use rustkey::led::{LED_GREEN, LED_OFF, LED_PURPLE, LED_YELLOW, set};
use rustkey::timer::sleep;
use rustkey::touch::request;
use rustkey::{blake2s, done, random, read_cdi};
use x25519_dalek::{EphemeralSecret, PublicKey};
use zeroize::Zeroize;

#[cfg(test)]
use crate::test::{PUB_KEY_BYTES, SIG};

// Entry point: zero all registers, init stack, zero BSS, call main.
// Taken directly from the rusTkey README.
#[cfg(not(test))]
global_asm!(
    ".section \".text.init\"",
    ".global _start",
    "_start:",
    "li x1, 0",
    "li x2, 0",
    "li x3, 0",
    "li x4, 0",
    "li x5, 0",
    "li x6, 0",
    "li x7, 0",
    "li x8, 0",
    "li x9, 0",
    "li x10,0",
    "li x11,0",
    "li x12,0",
    "li x13,0",
    "li x14,0",
    "li x15,0",
    "li x16,0",
    "li x17,0",
    "li x18,0",
    "li x19,0",
    "li x20,0",
    "li x21,0",
    "li x22,0",
    "li x23,0",
    "li x24,0",
    "li x25,0",
    "li x26,0",
    "li x27,0",
    "li x28,0",
    "li x29,0",
    "li x30,0",
    "li x31,0",
    "la sp, _stack_start",
    "la a0, _sbss",
    "la a1, _ebss",
    "bge a0, a1, end_init_bss",
    "loop_init_bss:",
    "sw zero, 0(a0)",
    "addi a0, a0, 4",
    "blt a0, a1, loop_init_bss",
    "end_init_bss:",
    "call main",
    options(raw)
);

#[repr(u8)]
enum HostMessage {
    DecryptionSuccess = 0x99,
    _DecryptionError = 0x98,
    TpmSigned = 0x97,
    _TpmRefusedToSign = 0x90,
}

#[repr(u8)]
enum ClientMessage {
    GoodSig = 0x20,
    GoodPass = 0x21,
    Ready4pass = 0x22,
}

#[repr(u8)]
#[cfg_attr(test, derive(Debug))]
enum ClientError {
    Blake2 = 0x10,
    _PassLen = 0x11,
    MalformedSig = 0x12,
    InvalidSig = 0x13,
    BadPubkey = 0x14,
    _IOError = 0x15,
    ChaChaInit = 0x16,
    _UnknownError,
    //same thing as InvalidSig since we don't trust host any further if TPM let us know that it
    //can't give us signed nonce than if it actually gave us invalid signed nonce, therefore both
    //are treated the same.
    TpmRefusedToSign,
}

#[panic_handler]
#[cfg(not(test))]
fn panic(_: &core::panic::PanicInfo) -> ! {
    rustkey::abort()
}

#[unsafe(no_mangle)]
#[cfg(not(test))]
extern "C" fn main() -> ! {
    let mut nonce = [0u8; 32];
    random(&mut nonce, b"");
    write_u8_slice(&nonce);
    let mut encryption_nonce = [0u8; 12];
    random(&mut encryption_nonce, b"");
    write_u8_slice(&encryption_nonce);
    let mut seed = [0u8; 32];
    random(&mut seed, b"");
    let mut rng = ChaCha20Rng::from_seed(seed);
    seed.zeroize();
    let tkey_secret = EphemeralSecret::random_from_rng(&mut rng);
    let tkey_public = PublicKey::from(&tkey_secret);
    write_u8_slice(tkey_public.as_bytes());
    let mut host_public_bytes = [0u8; 32];
    read_into(&mut host_public_bytes);
    let host_public = PublicKey::from(host_public_bytes);
    let ss = tkey_secret.diffie_hellman(&host_public);
    let mut kdfd_ss = [0u8; 32];
    blake2s(&mut kdfd_ss, &[0u8; 32], ss.as_bytes())
        .map_err(|_| write_u8(ClientError::Blake2 as u8))
        .unwrap();
    let mut cipher = ChaCha20::new_from_slices(&kdfd_ss, &encryption_nonce)
        .map_err(|_| write_u8(ClientError::ChaChaInit as u8))
        .unwrap();
    kdfd_ss.zeroize();
    let mut challange = [0u8; 108];
    challange[0..32].copy_from_slice(&nonce);
    challange[32..64].copy_from_slice(&host_public_bytes);
    challange[64..96].copy_from_slice(tkey_public.as_bytes());
    challange[96..108].copy_from_slice(&encryption_nonce);
    match verify_sig(challange) {
        Ok(_) => set(LED_GREEN),
        //this is shouldn't happen unless user renerolled to new PCR values before updating client app
        //should be way more caitious when you see purple vs yellow host might be trying to give a bad signature or replay an old one
        Err(ClientError::InvalidSig) => {
            write_u8(ClientError::InvalidSig as u8);
            if !request(30, LED_PURPLE) {
                panic!()
            }
            set(LED_PURPLE);
        }
        // allows updates which change relevant PCR values and decryption on another clean system after tampering was detected
        // while trying its best to prevent social engineering attacks against a untrustworthy system
        // yellow LED is choosen to make it easily distinguishable from a panic which flashes red
        Err(ClientError::TpmRefusedToSign) => {
            //send the byte same, no point in  treating either one differently
            write_u8(ClientError::InvalidSig as u8);
            if !request(30, LED_YELLOW) {
                panic!()
            }
            set(LED_YELLOW);
        }
        Err(e) => {
            write_u8(e as u8);
            panic!()
        }
    }
    let mut attempts = 0;
    loop {
        if attempts >= 3 {
            rustkey::abort()
        }
        attempts += 1;
        //signal to host were ready for passphrase
        write_u8(ClientMessage::Ready4pass as u8);
        let mut encrypted_host_hash = [0u8; 32];
        read_into(&mut encrypted_host_hash);
        let mut host_hash = [0u8; 32];
        cipher.apply_keystream_b2b(&encrypted_host_hash, &mut host_hash);
        let mut keyfile = [0u8; 32];
        let mut cdi = read_cdi();
        if blake2s(&mut keyfile, &cdi, &host_hash).is_err() {
            cdi.zeroize();
            host_hash.zeroize();
            keyfile.zeroize();
            write_u8(ClientError::Blake2 as u8);
            sleep(3);
            continue;
        }
        host_hash.zeroize();
        let mut encrypted_keyfile = [0u8; 32];
        cipher.apply_keystream_b2b(&keyfile, &mut encrypted_keyfile);
        keyfile.zeroize();
        write_u8(ClientMessage::GoodPass as u8);
        write_u8_slice(&encrypted_keyfile);
        encrypted_keyfile.zeroize();
        cdi.zeroize();
        let mut success = [0u8; 1];
        read_into(&mut success);
        if success[0] == HostMessage::DecryptionSuccess as u8 {
            break;
        }
        sleep(3);
    }
    set(LED_GREEN);
    sleep(6);
    set(LED_OFF);
    done()
}

fn verify_sig(challange: [u8; 108]) -> Result<(), ClientError> {
    //shouldnt fail since we've checked pubkey at compile time
    let key_bytes: &[u8; 91] = include_bytes!("../../tpm_pubkey_raw.bin");

    #[cfg(test)]
    let key_bytes: &[u8] = PUB_KEY_BYTES.get();

    let tpm_pubkey =
        VerifyingKey::from_sec1_bytes(&key_bytes[26..91]).map_err(|_| ClientError::BadPubkey)?;
    let mut status = [0u8; 1];

    #[cfg(not(test))]
    read_into(&mut status);

    #[cfg(test)]
    let status = [HostMessage::TpmSigned as u8];

    if status[0] == HostMessage::TpmSigned as u8 {
        let mut sig = [0u8; 64];

        #[cfg(not(test))]
        read_into(&mut sig);

        #[cfg(test)]
        let sig = SIG.get();

        let sig = Signature::try_from(&sig[..]).map_err(|_| ClientError::MalformedSig)?;
        tpm_pubkey
            .verify(&challange, &sig)
            .map_err(|_| ClientError::InvalidSig)?;

        #[cfg(not(test))]
        write_u8(ClientMessage::GoodSig as u8);

        Ok(())
    } else {
        Err(ClientError::TpmRefusedToSign)
    }
}

//helper func to write any byte slice onto host
#[cfg(not(test))]
fn write_u8_slice(slice: &[u8]) {
    for b in slice.iter() {
        write_u8(*b);
    }
}

#[cfg(test)]
mod test {
    use core::{cell::Cell, primitive};

    use chacha20::cipher::common::TryKeyInit;
    use p256::{
        ecdsa::{Signature, SigningKey, signature::Signer},
        elliptic_curve::sec1::ToSec1Point,
    };

    use crate::{ClientError, verify_sig};
    use std::thread::LocalKey;

    //challange content is irelevant here.
    const CHALLANGE: [u8; 108] = [0u8; 108];

    thread_local! {
        pub static SIG: Cell<[u8;64]> = Cell::new([0u8;64]);
        pub static PUB_KEY_BYTES: Cell<&[u8]> = Cell::new(&[0u8;91]);
    }
    #[test]
    fn verify_with_bad_sig() {
        let mut key_bytes = [0u8; 32];
        getrandom::fill(&mut key_bytes).unwrap();
        let privkey = p256::SecretKey::new_from_slice(&key_bytes).unwrap();
        let mut signing_key = SigningKey::from(privkey.clone());
        let publickey_bytes = privkey.public_key().to_sec1_point(false);
        let mut full_publickey_bytes = vec![0u8; 26];
        full_publickey_bytes.extend_from_slice(publickey_bytes.as_bytes());
        PUB_KEY_BYTES.set(Box::leak(full_publickey_bytes.into_boxed_slice()));
        let sig: Signature = signing_key.sign(&CHALLANGE);
        let r = sig.r();
        let s = sig.s();
        let mut sig_bytes = [0u8; 64];
        sig_bytes[0..32].copy_from_slice(&r.to_bytes());
        sig_bytes[32..64].copy_from_slice(&s.to_bytes());
        sig_bytes[44] = !sig_bytes[44];
        SIG.set(sig_bytes);
        assert!(matches!(
            verify_sig(CHALLANGE),
            Err(ClientError::InvalidSig)
        ))
    }
    #[test]
    fn verify_with_good_sig() {
        let mut key_bytes = [0u8; 32];
        getrandom::fill(&mut key_bytes).unwrap();
        let privkey = p256::SecretKey::new_from_slice(&key_bytes).unwrap();
        let mut signing_key = SigningKey::from(privkey.clone());
        let publickey_bytes = privkey.public_key().to_sec1_point(false);
        let mut full_publickey_bytes = vec![0u8; 26];
        full_publickey_bytes.extend_from_slice(publickey_bytes.as_bytes());
        PUB_KEY_BYTES.set(Box::leak(full_publickey_bytes.into_boxed_slice()));
        let sig: Signature = signing_key.sign(&CHALLANGE);
        let r = sig.r();
        let s = sig.s();
        let mut sig_bytes = [0u8; 64];
        sig_bytes[0..32].copy_from_slice(&r.to_bytes());
        sig_bytes[32..64].copy_from_slice(&s.to_bytes());
        SIG.set(sig_bytes);
        verify_sig(CHALLANGE).unwrap()
    }
}
