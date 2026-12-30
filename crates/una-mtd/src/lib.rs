// SPDX-License-Identifier: MPL-2.0
//! Linux NAND MTD geometry inspection, health verification, `MEMERASE` block erase,
//! page-aligned programming (skipping erased `0xff` pages), and `0xff`-padded partition hashing.
#![cfg_attr(not(target_os = "linux"), forbid(unsafe_code))]
#![deny(unsafe_op_in_unsafe_fn)]

use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::Path,
};

/// Streaming I/O buffer size (64 KiB).
pub const IO_CHUNK_BYTES: usize = 64 * 1024;

/// Linux `<mtd/mtd-abi.h>`: `#define MEMERASE _IOW('M', 2, struct erase_info_user)`.
pub const MEMERASE: u64 = 0x4008_4d02;

/// Linux `struct erase_info_user` passed to the `MEMERASE` ioctl.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EraseInfoUser {
    pub start: u32,
    pub length: u32,
}

/// Geometry and health attributes read from `/sys/class/mtd/mtd<N>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtdGeometry {
    pub name: String,
    pub label: String,
    pub kind: String,
    pub size: u64,
    pub erase_size: u64,
    pub write_size: u64,
    pub bad_blocks: u64,
    pub ecc_failures: u64,
}

impl MtdGeometry {
    /// Checks that this MTD device reports zero bad blocks and zero ECC failures.
    pub fn check_health(&self) -> io::Result<()> {
        if self.bad_blocks != 0 || self.ecc_failures != 0 {
            return Err(invalid(format!(
                "unhealthy NAND on {}: bad_blocks={} ecc_failures={}",
                self.name, self.bad_blocks, self.ecc_failures
            )));
        }
        Ok(())
    }

    /// Validates that the device is a healthy, properly aligned NAND partition matching any
    /// required `write_size` and `erase_size`.
    pub fn validate_nand(
        &self,
        expected_write_size: Option<u64>,
        expected_erase_size: Option<u64>,
    ) -> io::Result<()> {
        if self.kind != "nand" {
            return Err(invalid(format!(
                "{} type is {:?}, expected \"nand\"",
                self.name, self.kind
            )));
        }
        if self.size == 0 || self.erase_size == 0 || self.write_size == 0 {
            return Err(invalid(format!("{} has zero geometry", self.name)));
        }
        if !self.size.is_multiple_of(self.erase_size)
            || !self.erase_size.is_multiple_of(self.write_size)
        {
            return Err(invalid(format!(
                "{} geometry misaligned: size={} erase={} write={}",
                self.name, self.size, self.erase_size, self.write_size
            )));
        }
        if let Some(want_write) = expected_write_size {
            if self.write_size != want_write {
                return Err(invalid(format!(
                    "{} unqualified write size: got {}, expected {want_write}",
                    self.name, self.write_size
                )));
            }
        }
        if let Some(want_erase) = expected_erase_size {
            if self.erase_size != want_erase {
                return Err(invalid(format!(
                    "{} unqualified erase size: got {}, expected {want_erase}",
                    self.name, self.erase_size
                )));
            }
        }
        self.check_health()
    }
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

/// Extracts `mtd<N>` from a device path such as `/dev/mtd1`, rejecting any other file name.
pub fn parse_mtd_name(path: &Path) -> io::Result<&str> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| invalid(format!("invalid MTD device path {}", path.display())))?;
    match name.strip_prefix("mtd") {
        Some(digits) if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) => {
            Ok(name)
        }
        _ => Err(invalid(format!(
            "{} is not an mtd<N> device",
            path.display()
        ))),
    }
}

fn read_sysfs_string(sysfs_root: &Path, mtd_name: &str, field: &str) -> io::Result<String> {
    let p = sysfs_root.join(mtd_name).join(field);
    fs::read_to_string(&p)
        .map_err(|e| io::Error::new(e.kind(), format!("read {}: {e}", p.display())))
        .map(|s| s.trim().to_owned())
}

fn read_sysfs_u64(sysfs_root: &Path, mtd_name: &str, field: &str) -> io::Result<u64> {
    read_sysfs_string(sysfs_root, mtd_name, field)?
        .parse()
        .map_err(|e| {
            invalid(format!(
                "parse {}/{mtd_name}/{field}: {e}",
                sysfs_root.display()
            ))
        })
}

/// Reads MTD geometry and health fields from a custom sysfs root (such as `/sys/class/mtd`
/// or a mock directory in unit tests).
pub fn read_geometry_from_sysfs(sysfs_root: &Path, mtd_name: &str) -> io::Result<MtdGeometry> {
    let validated = parse_mtd_name(Path::new(mtd_name))?;
    Ok(MtdGeometry {
        name: validated.to_owned(),
        label: read_sysfs_string(sysfs_root, validated, "name").unwrap_or_default(),
        kind: read_sysfs_string(sysfs_root, validated, "type")?,
        size: read_sysfs_u64(sysfs_root, validated, "size")?,
        erase_size: read_sysfs_u64(sysfs_root, validated, "erasesize")?,
        write_size: read_sysfs_u64(sysfs_root, validated, "writesize")?,
        bad_blocks: read_sysfs_u64(sysfs_root, validated, "bad_blocks")?,
        ecc_failures: read_sysfs_u64(sysfs_root, validated, "ecc_failures")?,
    })
}

/// Reads MTD geometry and health fields from `/sys/class/mtd/<mtd_name>`.
pub fn read_geometry(mtd_name: &str) -> io::Result<MtdGeometry> {
    read_geometry_from_sysfs(Path::new("/sys/class/mtd"), mtd_name)
}

/// Checks `bad_blocks == 0` and `ecc_failures == 0` under a custom sysfs root.
pub fn check_mtd_health_in(sysfs_root: &Path, mtd_name: &str) -> io::Result<()> {
    let validated = parse_mtd_name(Path::new(mtd_name))?;
    let bad_blocks = read_sysfs_u64(sysfs_root, validated, "bad_blocks")?;
    let ecc_failures = read_sysfs_u64(sysfs_root, validated, "ecc_failures")?;
    if bad_blocks != 0 || ecc_failures != 0 {
        return Err(invalid(format!(
            "unhealthy NAND on {validated}: bad_blocks={bad_blocks} ecc_failures={ecc_failures}"
        )));
    }
    Ok(())
}

/// Checks `bad_blocks == 0` and `ecc_failures == 0` under `/sys/class/mtd/<mtd_name>`.
pub fn check_mtd_health(mtd_name: &str) -> io::Result<()> {
    check_mtd_health_in(Path::new("/sys/class/mtd"), mtd_name)
}

/// Returns `true` if every byte in `page` is `0xff` (NAND erased state).
pub fn is_erased_page(page: &[u8]) -> bool {
    page.iter().all(|&b| b == 0xff)
}

/// Fills `page` from `src`, looping across short reads without exceeding `remaining` bytes.
/// Any unfilled tail bytes are padded with `0xff`. Returns the number of bytes read from `src`.
pub fn fill_page<R: Read>(src: &mut R, page: &mut [u8], remaining: u64) -> io::Result<usize> {
    page.fill(0xff);
    let want = usize::try_from(remaining)
        .unwrap_or(usize::MAX)
        .min(page.len());
    let mut got = 0;
    while got < want {
        let n = src.read(&mut page[got..want])?;
        if n == 0 {
            break;
        }
        got += n;
    }
    Ok(got)
}

/// Streams `image_bytes` from `src` in `write_size`-byte pages, skipping all-`0xff` pages.
/// Invokes `emit(byte_offset, page)` for each non-erased page and returns the number of pages
/// emitted.
pub fn stream_pages<R: Read>(
    src: &mut R,
    image_bytes: u64,
    write_size: usize,
    mut emit: impl FnMut(u64, &[u8]) -> io::Result<()>,
) -> io::Result<u64> {
    if write_size == 0 {
        return Err(invalid("write_size must be positive"));
    }
    let write_size_u64 = write_size as u64;
    let mut page = vec![0xffu8; write_size];
    let mut total = 0u64;
    let mut index = 0u64;
    let mut written = 0u64;
    while total < image_bytes {
        let remaining = image_bytes
            .checked_sub(total)
            .ok_or_else(|| invalid("image byte counter underflow"))?;
        let got = fill_page(src, &mut page, remaining)?;
        if got == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("image ended after {total} of {image_bytes} bytes"),
            ));
        }
        total = total
            .checked_add(got as u64)
            .ok_or_else(|| invalid("image byte counter overflow"))?;
        if !is_erased_page(&page) {
            let offset = index
                .checked_mul(write_size_u64)
                .ok_or_else(|| invalid("page offset overflow"))?;
            emit(offset, &page)?;
            written += 1;
        }
        index += 1;
    }
    Ok(written)
}

/// Computes the lowercase hex SHA-256 digest of `src` up to `limit` bytes (or until EOF when
/// `limit` is `None`). Returns `(sha256_hex, bytes_read)`.
pub fn hash_reader<R: Read>(src: &mut R, limit: Option<u64>) -> io::Result<(String, u64)> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; IO_CHUNK_BYTES];
    let mut total = 0u64;
    loop {
        let want = match limit {
            Some(max) => {
                let remaining = max.saturating_sub(total);
                if remaining == 0 {
                    break;
                }
                usize::try_from(remaining)
                    .unwrap_or(buf.len())
                    .min(buf.len())
            }
            None => buf.len(),
        };
        let n = src.read(&mut buf[..want])?;
        if n == 0 {
            if let Some(max) = limit {
                if total < max {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!("input ended after {total} of {max} bytes"),
                    ));
                }
            }
            break;
        }
        hasher.update(&buf[..n]);
        total = total
            .checked_add(n as u64)
            .ok_or_else(|| invalid("hashed byte counter overflow"))?;
    }
    Ok((format!("{:x}", hasher.finalize()), total))
}

/// Computes the lowercase hex SHA-256 digest of a file on disk, optionally bounded to `limit` bytes.
pub fn hash_file(path: &Path, limit: Option<u64>) -> io::Result<(String, u64)> {
    let mut file = File::open(path)
        .map_err(|e| io::Error::new(e.kind(), format!("open {}: {e}", path.display())))?;
    hash_reader(&mut file, limit)
}

/// Copies exactly `bytes` from `src` to `dst`, returning the lowercase hex SHA-256 digest.
pub fn dump_stream<R: Read, W: Write>(src: &mut R, dst: &mut W, bytes: u64) -> io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; IO_CHUNK_BYTES];
    let mut remaining = bytes;
    while remaining > 0 {
        let want = usize::try_from(remaining)
            .unwrap_or(buf.len())
            .min(buf.len());
        let n = src.read(&mut buf[..want])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "input ended after {} of {bytes} bytes",
                    bytes.saturating_sub(remaining)
                ),
            ));
        }
        dst.write_all(&buf[..n])?;
        hasher.update(&buf[..n]);
        remaining = remaining
            .checked_sub(n as u64)
            .ok_or_else(|| invalid("dump byte counter underflow"))?;
    }
    dst.flush()?;
    Ok(format!("{:x}", hasher.finalize()))
}

fn update_erased_padding(hasher: &mut Sha256, mut pad_bytes: u64) {
    let ff_chunk = [0xffu8; IO_CHUNK_BYTES];
    while pad_bytes > 0 {
        let n = usize::try_from(pad_bytes)
            .unwrap_or(ff_chunk.len())
            .min(ff_chunk.len());
        hasher.update(&ff_chunk[..n]);
        pad_bytes -= n as u64;
    }
}

/// Computes the expected full-partition SHA-256 digest for `image_bytes` programmed onto an erased
/// NAND partition of `partition_size` bytes.
///
/// Any trailing bytes from `image_bytes.len()` to `partition_size` remain `0xff` after `MEMERASE`,
/// so hashing `image_bytes` padded with `0xff` matches a full-partition readback even when an
/// image or backup is smaller than `partition_size`.
pub fn expected_partition_sha256(image_bytes: &[u8], partition_size: u64) -> io::Result<String> {
    let image_len = image_bytes.len() as u64;
    let pad = partition_size.checked_sub(image_len).ok_or_else(|| {
        invalid(format!(
            "image size {image_len} exceeds partition size {partition_size}"
        ))
    })?;
    let mut hasher = Sha256::new();
    hasher.update(image_bytes);
    update_erased_padding(&mut hasher, pad);
    Ok(format!("{:x}", hasher.finalize()))
}

/// Streaming variant of [`expected_partition_sha256`] for large images/backups on disk.
///
/// Reads exactly `image_bytes` from `src` and hashes them followed by `0xff` padding up to
/// `partition_size`.
pub fn expected_partition_sha256_reader<R: Read>(
    src: &mut R,
    image_bytes: u64,
    partition_size: u64,
) -> io::Result<String> {
    let pad = partition_size.checked_sub(image_bytes).ok_or_else(|| {
        invalid(format!(
            "image size {image_bytes} exceeds partition size {partition_size}"
        ))
    })?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; IO_CHUNK_BYTES];
    let mut remaining = image_bytes;
    while remaining > 0 {
        let want = usize::try_from(remaining)
            .unwrap_or(buf.len())
            .min(buf.len());
        let n = src.read(&mut buf[..want])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "image ended after {} of {image_bytes} bytes",
                    image_bytes.saturating_sub(remaining)
                ),
            ));
        }
        hasher.update(&buf[..n]);
        remaining -= n as u64;
    }
    update_erased_padding(&mut hasher, pad);
    Ok(format!("{:x}", hasher.finalize()))
}

/// Linux-specific MTD character device validation, `MEMERASE` ioctl, and verified programming.
#[cfg(target_os = "linux")]
pub mod linux {
    use super::*;
    use std::{
        fs::OpenOptions,
        io::{Seek, SeekFrom},
        os::unix::{
            fs::FileTypeExt,
            io::{AsRawFd, RawFd},
        },
    };

    /// Summary returned after an erase, page-aligned write, and full-partition readback pass.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ProgramStats {
        pub blocks_erased: u64,
        pub pages_written: u64,
        pub readback_sha256: String,
    }

    /// Verifies that `device_path` is an `mtd<N>` character device backed by a healthy, aligned
    /// NAND partition matching any requested write/erase sizes.
    pub fn validate_char_device(
        device_path: &Path,
        expected_write_size: Option<u64>,
        expected_erase_size: Option<u64>,
    ) -> io::Result<MtdGeometry> {
        let name = parse_mtd_name(device_path)?;
        let meta = fs::metadata(device_path).map_err(|e| {
            io::Error::new(e.kind(), format!("stat {}: {e}", device_path.display()))
        })?;
        if !meta.file_type().is_char_device() {
            return Err(invalid(format!(
                "{} is not a character device",
                device_path.display()
            )));
        }
        let geom = read_geometry(name)?;
        geom.validate_nand(expected_write_size, expected_erase_size)?;
        Ok(geom)
    }

    /// Issues a single Linux `MEMERASE` ioctl for one erase block on an open MTD file descriptor.
    pub fn memerase_block(fd: RawFd, start: u32, length: u32) -> io::Result<()> {
        let info = EraseInfoUser { start, length };
        // SAFETY: `fd` is supplied by the caller for an open Linux MTD char device and `info`
        // points to a valid `#[repr(C)]` `erase_info_user` struct for the duration of the ioctl.
        let rc = unsafe { libc::ioctl(fd, MEMERASE as _, &info as *const EraseInfoUser) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Erases all blocks of an MTD partition via `MEMERASE`, returning the number of erased blocks.
    pub fn erase_partition(file: &File, size: u64, erase_size: u64) -> io::Result<u64> {
        if size == 0 || erase_size == 0 || !size.is_multiple_of(erase_size) {
            return Err(invalid(format!(
                "invalid erase geometry: size={size} erase_size={erase_size}"
            )));
        }
        let erase_len = u32::try_from(erase_size)
            .map_err(|_| invalid(format!("erase size {erase_size} exceeds u32")))?;
        let mut blocks_erased = 0u64;
        let mut offset = 0u64;
        while offset < size {
            let start = u32::try_from(offset)
                .map_err(|_| invalid(format!("erase offset {offset:#x} exceeds u32")))?;
            memerase_block(file.as_raw_fd(), start, erase_len).map_err(|err| {
                io::Error::new(err.kind(), format!("MEMERASE at {offset:#x}: {err}"))
            })?;
            blocks_erased += 1;
            offset = offset
                .checked_add(erase_size)
                .ok_or_else(|| invalid("erase offset overflow"))?;
        }
        Ok(blocks_erased)
    }

    /// Commits pending kernel filesystem/device buffers (`sync(2)`).
    ///
    /// Linux `mtdchar` devices do not implement `.fsync` and return `EINVAL` on `fsync(2)`.
    pub fn sync_filesystems() {
        // SAFETY: `libc::sync` takes no arguments and has no memory-safety preconditions.
        unsafe { libc::sync() };
    }

    /// Erases the entire partition on `device_path`, streams `image_bytes` from `image` in
    /// page-aligned writes (skipping erased `0xff` pages), syncs, and verifies the full-partition
    /// readback SHA-256 and post-write MTD health.
    pub fn erase_and_program<R: Read>(
        device_path: &Path,
        geom: &MtdGeometry,
        image: &mut R,
        image_bytes: u64,
        expected_partition_hash: &str,
    ) -> io::Result<ProgramStats> {
        if image_bytes == 0 || image_bytes > geom.size {
            return Err(invalid(format!(
                "image size {image_bytes} does not fit {} capacity {}",
                geom.name, geom.size
            )));
        }
        let page_len = usize::try_from(geom.write_size)
            .map_err(|_| invalid(format!("write size {} exceeds usize", geom.write_size)))?;

        let mut nand = OpenOptions::new()
            .read(true)
            .write(true)
            .open(device_path)
            .map_err(|e| {
                io::Error::new(e.kind(), format!("open {}: {e}", device_path.display()))
            })?;

        let blocks_erased = erase_partition(&nand, geom.size, geom.erase_size)?;
        let pages_written = stream_pages(image, image_bytes, page_len, |off, page| {
            nand.seek(SeekFrom::Start(off))?;
            nand.write_all(page).map_err(|e| {
                io::Error::new(e.kind(), format!("write {} at {off:#x}: {e}", geom.name))
            })
        })?;

        sync_filesystems();

        nand.seek(SeekFrom::Start(0))?;
        let (readback_sha256, _) = hash_reader(&mut nand, Some(geom.size))?;
        check_mtd_health(&geom.name)?;
        if readback_sha256 != expected_partition_hash {
            return Err(invalid(format!(
                "readback SHA-256 mismatch on {}: got {readback_sha256}, expected {expected_partition_hash}",
                geom.name
            )));
        }

        Ok(ProgramStats {
            blocks_erased,
            pages_written,
            readback_sha256,
        })
    }
}
