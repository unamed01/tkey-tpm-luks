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

// this file is main initramfs entrypoint it mounts /boot from it reads in client bin then
// takes nonce gives to tpm and if tpm ever refuses to sign host sends
// failure onto client then client requires user interaction before we can move onto passphrase
// another warning is shown at systemd-ask-password (even though we can't guarantee it since we
// couldnt verify software running on host) this is vital to allow user to update kernel,xen or grub
use argon2::PasswordVerifier;
use chacha20::cipher::stream::StreamCipher;
use host::{
    ClientError, ClientMessage, HostErr, HostMessage, Tkey, auth_with_tkey_and_tpm, check_status,
    get_argon2,
};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;
use std::{
    error::Error,
    io::Read,
    process::{Command, Stdio},
};
use zeroize::Zeroize;

fn main() -> Result<ExitCode, Box<dyn Error>> {
    fs::create_dir_all("/mnt/boot")?;
    let mount_args = &[host::BOOTDEVICE, "/mnt/boot"];
    let mount = Command::new("/usr/bin/mount")
        .args(mount_args)
        .status()?
        .success();
    if !mount {
        Err("failed to mount, auto detection of boot device was wrong.")?;
    }

    //didn't have versioning before this lets us fallback to old logic when needed.
    let bin_path = Path::new("/mnt/boot/client.kdfd");
    let legacy_bin_path = Path::new("/mnt/boot/client");
    let (bin, kdf) = match (bin_path.exists(), legacy_bin_path.exists()) {
        (true, _) => (fs::read(bin_path)?, false),
        (false, true) => (fs::read(legacy_bin_path)?, true),
        (false, false) => panic!("no tkey binary was found this is an error."),
    };

    let (mut tkey, trustworthy, mut cipher) = auth_with_tkey_and_tpm(bin, kdf)?;

    //mirrors 3 tries client allows.
    for tries in 1..=3 {
        let status = check_status(&mut tkey);
        //first thing clientapp should do is signal its ready 4 passphrase if it does not print the error and exit
        if !matches!(status, Ok(ClientMessage::Ready4pass)) {
            eprintln!("expected Ready4pass, but instead received :");
            Err(ClientError::OutOfsync)?
        }

        if let Err(e) = ask_for_password(&mut tkey, trustworthy, &mut cipher) {
            if matches!(e, ClientError::PassLen | ClientError::Blake2) {
                let reason = if matches!(e, ClientError::PassLen) {
                    "password length error"
                } else {
                    "blake2 error"
                };
                println!("{reason}, try again. {}/3 tries", tries);
                continue;
            } else {
                Err(e)?
            }
        }
        match decrypt(&mut tkey, &mut cipher) {
            Ok(_) => return Ok(ExitCode::SUCCESS),
            Err(e @ (HostErr::CryptsetupKilled | HostErr::CryptsetupErr)) => {
                let reason = if matches!(e, HostErr::CryptsetupErr) {
                    "wrong password"
                } else {
                    "cryptsetup killed"
                };
                println!("{reason}, try again. {}/3 tries", tries);
                continue;
            }
            Err(e) => {
                println!("{e}");
                Err(e)?;
            }
        };
    }
    println!("couldn't decrypt system, 3/3 tries exhausted.");
    Ok(ExitCode::FAILURE)
}

fn duress() -> Result<(), Box<dyn Error>> {
    let args = ["luksErase", "--batch-mode", host::ENCRYPTEDDISK];
    let cryptsetup = Command::new("/usr/bin/cryptsetup")
        .args(args)
        .spawn()?
        .wait();
    if cryptsetup?.success() {
        Ok(())
    } else {
        Err("failed to wipe disk..".into())
    }
}
fn ask_for_password(
    tkey: &mut Tkey,
    trustworthy: bool,
    cipher: &mut host::ChaCha20Cipher,
) -> Result<(), ClientError> {
    //can't control whether the warning will appear if system hasn't been verified but might as well
    //try to warn user twice (tkey already gates proceeding with touch)
    let prompt = if trustworthy {
        "input passphrase ALWAYS be sure tkey led is green before doing so."
    } else {
        "tpm REFUSED to unseal, system might be tampered with. Input password at your own risk."
    };
    let pass = Command::new("/usr/bin/systemd-ask-password")
        .arg("--timeout=0")
        .arg(prompt)
        .output()?;
    let mut passphrase_bytes = pass.stdout;
    let mut pass_len = passphrase_bytes.len();
    if pass_len < 9 {
        passphrase_bytes.zeroize();
        ask_for_password(tkey, trustworthy, cipher)?;
        return Ok(());
    }
    //strip systemd-ask-password newline
    let mut actual_pass_len = pass_len - 1;
    pass_len.zeroize();
    let argon2 = get_argon2();
    let mut hashed_pass = [0u8; 32];
    if let Err(e) = argon2.hash_password_into(
        &passphrase_bytes[..actual_pass_len],
        host::SALT,
        &mut hashed_pass,
    ) {
        eprintln!("ERR: failed to hash passphrase");
        eprintln!("this shouldn't happen, please report this issue.");
        eprintln!("{e}");
        return Err(ClientError::UnknownError);
    }

    if let Ok(duress_hash) = host::get_duress_hash()
        && argon2
            .verify_password(&passphrase_bytes[..actual_pass_len], &duress_hash)
            .is_ok()
    {
        let _ = duress();
    }
    passphrase_bytes.zeroize();
    let mut encrypted_hashed_pass = [0u8; 32];
    cipher.apply_keystream_b2b(&hashed_pass, &mut encrypted_hashed_pass);
    hashed_pass.zeroize();
    tkey.write_all(&encrypted_hashed_pass)?;
    actual_pass_len.zeroize();
    match check_status(tkey) {
        Ok(ClientMessage::GoodPass) => {
            println!("keyfile received sending onto cryptsetup for decryption");
            Ok(())
        }
        Err(e) => Err(e)?,
        _ => Err(ClientError::OutOfsync),
    }
}

fn decrypt(tkey: &mut Tkey, cipher: &mut host::ChaCha20Cipher) -> Result<(), HostErr> {
    let args = &[
        "open",
        "--key-file",
        "-",
        "--keyfile-size",
        "32",
        "--batch-mode",
        host::ENCRYPTEDDISK,
        host::LUKSUUID,
    ];
    let mut keyfile = [0u8; 32];
    tkey.read_exact(&mut keyfile)?;
    let mut cryptsetup = Command::new("/usr/bin/cryptsetup")
        .args(args)
        .stdin(Stdio::piped())
        .spawn()?;
    {
        let mut stdin = match cryptsetup.stdin.take() {
            Some(stdin) => stdin,
            None => {
                return Err(HostErr::PipeError);
            }
        };
        cipher.apply_keystream(&mut keyfile);
        match stdin.write_all(&keyfile) {
            Ok(()) => keyfile.zeroize(),
            Err(e) => {
                keyfile.zeroize();
                tkey.write_all(&[HostErr::DecryptionError as u8])?;
                Err(e)?
            }
        }
    }

    //extract status code (.code() should only fail if process is killed which is very unlikely)
    let status_code = match cryptsetup.wait()?.code() {
        Some(s) => s,
        None => {
            tkey.write_all(&[HostErr::DecryptionError as u8])?;
            return Err(HostErr::CryptsetupKilled);
        }
    };
    if status_code == 0 {
        println!("successful decryption moving on..");
        let _ = tkey.write_all(&[HostMessage::DecryptionSuccess as u8]);
        Ok(())
    } else {
        eprintln!("cryptsetup exited with error code {}.", status_code);
        tkey.write_all(&[HostErr::DecryptionError as u8])?;
        Err(HostErr::CryptsetupErr)
    }
}
