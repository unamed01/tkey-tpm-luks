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

// qubes_enroll.rs
//enrollment for qubesOS tested with qubes version 4.3.1
//check README.md for setup help you should still audit the code before doing so though
//uses qrexec to talk to dom0 which owns tpm this will talk to verify bin.
//enrollment should be done inside an airgapped dispVM.
use chacha20::cipher::stream::StreamCipher;
use host::{ClientError, ClientMessage, HostErr, HostMessage, Tkey, check_status, load_app};
use std::error::Error;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{ChildStdin, ChildStdout};
use std::{
    io::Read,
    process::{Command, Stdio},
};
use zeroize::{Zeroize, Zeroizing};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    if let Err(e) = run() {
        eprintln!("ERR: {e}\n");
        eprintln!("\nfailed to enroll, please try again.");
        eprintln!("open a issue, if this issue persists.");
        println!("press enter to exit.");
        let mut str = String::new();
        std::io::stdin().read_line(&mut str)?;
        std::process::exit(1);
    };
    println!("\nsuccessfully enrolled keyslot with tkey reboot and everything should work!");
    println!("press enter to exit.");
    let mut str = String::new();
    std::io::stdin().read_line(&mut str)?;
    Ok(())
}
fn run() -> Result<(), Box<dyn Error>> {
    let argv: Vec<String> = std::env::args().collect();
    let kill_slot = argv.iter().position(|k| k == "--kill-slot");
    let will_kill_slot = kill_slot.is_some();
    let currently_enrolled = argv.iter().any(|s| s == "--enrolled");
    let slot_to_kill: Option<u8> = if will_kill_slot {
        let arg_num = kill_slot.unwrap();
        if argv.len() < arg_num + 1 {
            Err("must provide a slot to kill as a number. (check cryptsetup luksDump LUKS_DISK)")?
        }
        let num = match argv[arg_num + 1].parse() {
            Ok(s) => s,
            Err(_) => Err("ERR:didn't get a integer from argv")?,
        };
        if num >= 32 {
            Err("not a valid luks2 keyslot, number > 32.")?;
        }
        println!("will kill slot number: {num}!\n");
        Some(num)
    } else {
        None
    };
    //makes it easier rather than having to copy multiple files pretty nice QOL but its not perfect
    let bin = include_bytes!("../../../client/clientApp");
    if bin.len() < 1000 {
        Err("did you recompile before passing onto dispVM?")?
    }
    let mut qrexec = Command::new("/usr/bin/qrexec-client-vm")
        .args(["dom0", "qubes.TPMProxy"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut stdin = qrexec.stdin.take().expect("failed to take qrexec stdin");
    let mut stdout = qrexec.stdout.take().expect("failed to take qrexec stdout");
    let kdf = if currently_enrolled {
        stdin.write_all(&[0])?;
        stdin.flush()?;
        get_current_keyfile(&mut stdin, &mut stdout)?
    } else {
        stdin.write_all(&[99])?;
        stdin.flush()?;
        true
    };
    let mut tkey = Tkey::new()?;
    load_app(&mut tkey, bin)?;
    let mut nonce = [0u8; 32];
    tkey.read_exact(&mut nonce)?;
    let (mut cipher, challange) = host::get_chacha20_cipher(&mut tkey, nonce, true)?;
    stdin.write_all(&challange)?;
    stdin.flush()?;
    let mut b = [0u8];
    stdout.read_exact(&mut b)?;
    match HostMessage::try_from(b[0]) {
        Ok(HostMessage::TpmSigned) => {
            let mut sig_bytes = [0u8; 64];
            stdout.read_exact(&mut sig_bytes)?;
            tkey.write_all(&[HostMessage::TpmSigned as u8])?;
            tkey.write_all(&sig_bytes)?;
        }
        Err(HostErr::TpmRefusedToSign) => {
            if will_kill_slot {
                Err(
                    "refusing to continue, current binary isn't enrolled with TPM. run qubes_enrollpt2",
                )?;
            }
            println!("tpm refused to sign..");
            tkey.write_all(&[HostErr::TpmRefusedToSign as u8])?;
        }
        _ => Err(ClientError::OutOfsync)?,
    }
    // this makes sure tpm signature is fine (will wait until it is if its not)
    match check_status(&mut tkey) {
        Ok(ClientMessage::GoodSig) => println!(
            "tkey successfully authenticated with tpm (ALWAYS make sure tkey light is green before proceeding with passphrase.)"
        ),
        Ok(_) => Err("tkey and host are out of sync (but sig is fine?) must restart app.")?,
        Err(ClientError::InvalidSig) => {
            println!("sig is invalid (only expected if already rebooted on a update.)")
        }
        Err(e) => Err(e)?,
    }
    match check_status(&mut tkey) {
        Ok(ClientMessage::Ready4pass) => {}
        Err(e) => Err(e)?,
        _ => Err(ClientError::OutOfsync)?,
    };
    pass_enroll(&mut tkey, &mut cipher)?;
    let mut encrypted_keyfile: Zeroizing<[u8; 32]> = [0u8; 32].into();
    tkey.read_exact(&mut *encrypted_keyfile)?;
    let mut keyfile: Zeroizing<[u8; 32]> = [0u8; 32].into();
    cipher.apply_keystream_b2b(&*encrypted_keyfile, &mut *keyfile);
    if currently_enrolled {
        stdin.write_all(&*keyfile)?;
        stdin.flush()?;
    } else {
        let current_passphrase: Zeroizing<String> =
            rpassword::prompt_password("input current luks Password>")?.into();
        stdin.write_all(&[current_passphrase.len() as u8])?;
        stdin.write_all(current_passphrase.as_bytes())?;
        stdin.write_all(&*keyfile)?;
        stdin.flush()?;
    }
    let mut b = [0u8; 1];
    stdout.read_exact(&mut b)?;
    match HostMessage::try_from(b[0]) {
        Ok(HostMessage::DecryptionSuccess) => {}
        Err(e) => Err(e)?,
        _ => Err(HostErr::UnknownError)?,
    }
    if !will_kill_slot {
        //0x91 is pretty arbritrary but means do nothing
        stdin.write_all(&[0x91u8])?;
        stdin.flush()?;
    } else {
        stdin.write_all(&[slot_to_kill.unwrap()])?;
        stdin.flush()?;
    }
    let code = qrexec.wait()?;
    if code.success() {
        println!("success!!");
        tkey.write_all(&[HostMessage::DecryptionSuccess as u8])?;
        Ok(())
    } else {
        Err("failed to  enroll, dom0 indicated an error. was password correct?".into())
    }
}
fn pass_enroll(
    tkey: &mut Tkey,
    cipher: &mut host::ChaCha20Cipher,
) -> Result<(), Box<dyn std::error::Error>> {
    let password = host::get_password_twice_and_check(
        "enrolling passphrase now,you'll need to type this in exactly everytime to unlock your disk. (wont be echoed)",
    )?;
    let mut pass_len = password.len();
    if pass_len > u8::MAX as usize || pass_len < 8 {
        pass_len.zeroize();
        pass_enroll(tkey, cipher)?;
        return Ok(());
    }
    let argon2 = host::get_argon2();
    let mut hashed_pass = [0u8; 32];
    if let Err(e) = argon2.hash_password_into(password.as_bytes(), host::SALT, &mut hashed_pass) {
        eprintln!("ERR: failed to hash passphrase");
        eprintln!("this shouldn't happen, please report this issue.");
        eprintln!("{e}");
        Err(format!("{e}"))?;
    }
    cipher.apply_keystream(&mut hashed_pass);
    tkey.write_all(&hashed_pass)?;
    hashed_pass.zeroize();
    match check_status(tkey) {
        Ok(ClientMessage::GoodPass) => {
            println!("keyfile received sending onto cryptsetup for decryption");
            Ok(())
        }
        Err(e) => Err(e)?,
        _ => Err(ClientError::OutOfsync)?,
    }
}
fn get_current_keyfile(
    stdin: &mut ChildStdin,
    stdout: &mut ChildStdout,
) -> Result<(), Box<dyn Error>> {
    let client_path = Path::new("/home/user/QubesIncoming/dom0/client.kdfd");
    let legacy_client_path = Path::new("/home/user/QubesIncoming/dom0/client");
    let (client_bin_bytes, kdf) = if client_path.exists() {
        //true because we shouldn't fallback to old logic (non kdfd) to still allow unlock
        (fs::read(client_path)?, true)
    } else if legacy_client_path.exists() {
        (fs::read(legacy_client_path)?, false)
    } else {
        Err("no client bin found.")?
    };
    let mut tkey = Tkey::new()?;
    load_app(&mut tkey, &client_bin_bytes)?;
    let mut nonce = [0u8; 32];
    tkey.read_exact(&mut nonce)?;
    let (mut cipher, _challange) = host::get_chacha20_cipher(&mut tkey, nonce, kdf)?;
    tkey.write_all(&[HostErr::TpmRefusedToSign as u8])?;
    let mut b = [0u8; 2];
    tkey.read_exact(&mut b)?;
    match ClientMessage::try_from(b[0]) {
        Err(ClientError::InvalidSig) => {}
        Err(e) => Err(e)?,
        _ => Err(ClientError::OutOfsync)?,
    }
    match ClientMessage::try_from(b[1]) {
        Ok(ClientMessage::Ready4pass) => {}
        Err(e) => Err(e)?,
        _ => Err(ClientError::OutOfsync)?,
    }
    let password: Zeroizing<String> =
        rpassword::prompt_password("enter currently enrolled password >")?.into();
    if password.len() < 8 {
        Err(ClientError::PassLen)?
    }
    let argon2 = host::get_argon2();
    let mut hashed_pass = [0u8; 32];
    if let Err(e) = argon2.hash_password_into(password.as_bytes(), host::SALT, &mut hashed_pass) {
        eprintln!("ERR: failed to hash passphrase");
        eprintln!("this shouldn't happen, please report this issue.");
        eprintln!("ERR:{e}");
        Err(format!("{e}"))?;
    }
    let mut encrypted_buf = [0u8; 32];
    cipher.apply_keystream_b2b(&hashed_pass, &mut encrypted_buf);
    tkey.write_all(&encrypted_buf)?;
    let mut b = [0u8; 1];
    tkey.read_exact(&mut b)?;
    match ClientMessage::try_from(b[0]) {
        Ok(ClientMessage::GoodPass) => {}
        Err(e) => Err(e)?,
        _ => Err(ClientError::OutOfsync)?,
    }
    let mut keyfile = [0u8; 32];
    tkey.read_exact(&mut keyfile)?;
    cipher.apply_keystream(&mut keyfile);
    stdin.write_all(&keyfile)?;
    stdin.flush()?;
    keyfile.zeroize();
    let mut b = [0u8; 1];
    stdout.read_exact(&mut b)?;
    match HostMessage::try_from(b[0]) {
        Ok(HostMessage::DecryptionSuccess) => {}
        Err(e) => Err(e)?,
        _ => Err(ClientError::OutOfsync)?,
    }
    loop {
        println!("\nplease UNPLUG Tkey and replug it back in to continue.");
        println!("press enter once you've done so.");
        let mut string = String::new();
        std::io::stdin().read_line(&mut string)?;
        if Path::new("/dev/ttyACM0").exists() || Path::new("/dev/ttyACM1").exists() {
            return Ok(());
        }
    }
}
