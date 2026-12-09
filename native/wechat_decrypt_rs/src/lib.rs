//! Linux ctypes ABI. The caller owns the descriptors and the private output
//! transaction. Both descriptors are positioned immediately after page one.
use aes::cipher::{BlockDecryptMut, KeyIvInit};
use hmac::{Hmac, KeyInit, Mac};
use rayon::prelude::*;
use sha2::Sha512;
use std::fs::File;
use std::io::{Read, Seek, Write};
use std::os::fd::BorrowedFd;
use std::panic::catch_unwind;

const PAGE: usize = 4096;
type PageMac = Hmac<Sha512>;
type AesCbc = cbc::Decryptor<aes::Aes256>;

// The Python wrapper supplies exact-size buffers, valid for the entire call.
// Input keys are borrowed. Key schedules and HMAC state zeroize on drop.
#[no_mangle]
pub unsafe extern "C" fn wechat_kdf_v1(
    key: *const [u8; 32],
    salt: *const [u8; 16],
    out: *mut [u8; 32],
) -> i32 {
    catch_unwind(|| pbkdf2::pbkdf2_hmac::<Sha512>(&*key, &*salt, 256000, &mut *out))
        .map(|_| 0)
        .unwrap_or(-1)
}

fn decrypt(page: &mut [u8], number: u32, key: &[u8; 32], mac: &PageMac) -> Result<(), ()> {
    let mut tag = mac.clone();
    tag.update(&page[..4032]);
    tag.update(&number.to_le_bytes());
    tag.verify_slice(&page[4032..]).map_err(|_| ())?;
    let cipher = AesCbc::new(key.into(), (&page[4016..4032]).into());
    cipher
        .decrypt_padded_mut::<aes::cipher::block_padding::NoPadding>(&mut page[..4016])
        .map_err(|_| ())?;
    Ok(())
}

// The production instantiation compiles out all clock reads.
fn timed<const PROFILE: bool, T>(ns: &mut u64, op: impl FnOnce() -> T) -> T {
    if PROFILE {
        let start = std::time::Instant::now();
        let result = op();
        *ns += start.elapsed().as_nanos() as u64;
        result
    } else {
        op()
    }
}

fn decrypt_block(data: &mut [u8], done: u32, key: &[u8; 32], mac: &PageMac) -> Result<(), ()> {
    data.par_chunks_mut(PAGE)
        .with_min_len(8)
        .enumerate()
        .try_for_each(|(i, page)| decrypt(page, done + i as u32 + 1, key, mac))
}

fn stream<const PROFILE: bool, const PIPE: bool>(
    mut src: File,
    mut dst: File,
    key: &[u8; 32],
    mac_key: &[u8; 32],
    logical: u32,
    ns: &mut [u64; 3],
) -> Result<u32, ()> {
    let size = src.metadata().map_err(|_| ())?.len();
    if size % PAGE as u64 != 0 || src.stream_position().map_err(|_| ())? != PAGE as u64 {
        return Err(());
    }
    let physical = u32::try_from(size / PAGE as u64).map_err(|_| ())?;
    let pages = if logical == 0 { physical } else { logical };
    if pages == 0 || pages > physical {
        return Err(());
    }
    let mac = PageMac::new_from_slice(mac_key).map_err(|_| ())?;
    let mut buf = vec![0; (physical - 1).min(1024) as usize * PAGE];
    let mut done = 1;
    if PIPE {
        // While Rayon authenticates the current block, the other buffer can
        // flush its previous plaintext and receive the next ciphertext block.
        let mut other = vec![0; buf.len()];
        let mut previous_bytes = 0;
        src.read_exact(&mut buf).map_err(|_| ())?;
        while done < physical {
            let count = (physical - done).min(1024);
            let next = (physical - done - count).min(1024) as usize * PAGE;
            let bytes = pages.saturating_sub(done).min(count) as usize * PAGE;
            let (crypto, io) = rayon::join(
                || {
                    if buf[bytes..count as usize * PAGE].iter().any(|&v| v != 0) {
                        return Err(());
                    }
                    decrypt_block(&mut buf[..bytes], done, key, &mac)
                },
                || {
                    dst.write_all(&other[..previous_bytes])?;
                    src.read_exact(&mut other[..next])
                },
            );
            crypto?;
            io.map_err(|_| ())?;
            std::mem::swap(&mut buf, &mut other);
            previous_bytes = bytes;
            done += count;
        }
        dst.write_all(&other[..previous_bytes]).map_err(|_| ())?;
    }
    while done < physical {
        let count = (physical - done).min(1024);
        let block = &mut buf[..count as usize * PAGE];
        timed::<PROFILE, _>(&mut ns[0], || src.read_exact(block)).map_err(|_| ())?;
        let data_pages = pages.saturating_sub(done).min(count);
        let (data, padding) = block.split_at_mut(data_pages as usize * PAGE);
        if padding.iter().any(|&byte| byte != 0) {
            return Err(());
        }
        timed::<PROFILE, _>(&mut ns[1], || decrypt_block(data, done, key, &mac))?;
        timed::<PROFILE, _>(&mut ns[2], || dst.write_all(data)).map_err(|_| ())?;
        done += count;
    }
    if src.read(&mut [0]).map_err(|_| ())? != 0 {
        return Err(());
    }
    Ok(pages)
}

#[no_mangle]
pub unsafe extern "C" fn wechat_stream_v1(
    src: i32,
    dst: i32,
    key: *const [u8; 32],
    mac: *const [u8; 32],
    logical: u32,
) -> i64 {
    stream_fds::<false, false>(src, dst, key, mac, logical, &mut [0; 3])
}

#[cfg(feature = "bench")]
#[no_mangle]
pub unsafe extern "C" fn wechat_stream_profile_v1(
    src: i32,
    dst: i32,
    key: *const [u8; 32],
    mac: *const [u8; 32],
    logical: u32,
    ns: *mut [u64; 3],
) -> i64 {
    *ns = [0; 3];
    stream_fds::<true, false>(src, dst, key, mac, logical, &mut *ns)
}

#[cfg(feature = "bench")]
#[no_mangle]
pub unsafe extern "C" fn wechat_stream_pipe_v1(
    src: i32,
    dst: i32,
    key: *const [u8; 32],
    mac: *const [u8; 32],
    logical: u32,
) -> i64 {
    stream_fds::<false, true>(src, dst, key, mac, logical, &mut [0; 3])
}

unsafe fn stream_fds<const PROFILE: bool, const PIPE: bool>(
    src: i32,
    dst: i32,
    key: *const [u8; 32],
    mac: *const [u8; 32],
    logical: u32,
    ns: &mut [u64; 3],
) -> i64 {
    catch_unwind(std::panic::AssertUnwindSafe(|| {
        let duplicate = |fd| {
            BorrowedFd::borrow_raw(fd)
                .try_clone_to_owned()
                .map(File::from)
                .map_err(|_| ())
        };
        stream::<PROFILE, PIPE>(duplicate(src)?, duplicate(dst)?, &*key, &*mac, logical, ns)
    }))
    .ok()
    .and_then(Result::ok)
    .map(i64::from)
    .unwrap_or(-1)
}

// SQLite's rolling checksum packs two wrapping u32 accumulators into a u64.
// The caller verifies 8-byte alignment of the length before dispatch.
#[no_mangle]
pub unsafe extern "C" fn wal_checksum_v1(
    data: *const u8,
    len: usize,
    big: bool,
    mut a: u32,
    mut b: u32,
) -> u64 {
    let words = std::slice::from_raw_parts(data, len);
    let decode = |bytes: [u8; 4]| {
        if big {
            u32::from_be_bytes(bytes)
        } else {
            u32::from_le_bytes(bytes)
        }
    };
    for pair in words.chunks_exact(8) {
        a = a
            .wrapping_add(decode(pair[..4].try_into().unwrap()))
            .wrapping_add(b);
        b = b
            .wrapping_add(decode(pair[4..].try_into().unwrap()))
            .wrapping_add(a);
    }
    (u64::from(a) << 32) | u64::from(b)
}

// Active WAL replay. The caller supplies up to 256 consecutive
// complete frames, freshly read on each pass. Preserve the 80 reserve bytes.
#[no_mangle]
pub unsafe extern "C" fn wechat_wal_batch_v1(
    frames: *mut u8,
    count: usize,
    key: *const [u8; 32],
    mac: *const [u8; 32],
    apply: bool,
) -> i32 {
    if count == 0 || count > 256 {
        return -1;
    }
    catch_unwind(|| {
        let key = &*key;
        let mac = PageMac::new_from_slice(&*mac).map_err(|_| ())?;
        std::slice::from_raw_parts_mut(frames, count * (24 + PAGE))
            .par_chunks_mut(24 + PAGE)
            .with_min_len(8)
            .try_for_each(|frame| {
                let number = u32::from_be_bytes(frame[..4].try_into().unwrap());
                if number == 0 {
                    return Err(());
                }
                let page = &mut frame[24..];
                let prefix = if number == 1 { 16 } else { 0 };
                let mut tag = mac.clone();
                tag.update(&page[prefix..4032]);
                tag.update(&number.to_le_bytes());
                tag.verify_slice(&page[4032..]).map_err(|_| ())?;
                if apply {
                    AesCbc::new(key.into(), (&page[4016..4032]).into())
                        .decrypt_padded_mut::<aes::cipher::block_padding::NoPadding>(
                            &mut page[prefix..4016],
                        )
                        .map_err(|_| ())?;
                    if number == 1 {
                        page[..16].copy_from_slice(b"SQLite format 3\0");
                    }
                }
                Ok(())
            })
    })
    .ok()
    .and_then(Result::ok)
    .map(|_| 0)
    .unwrap_or(-1)
}
