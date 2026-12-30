// SPDX-License-Identifier: MPL-2.0
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Cursor,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};
use una_mtd::{
    check_mtd_health_in, dump_stream, expected_partition_sha256, expected_partition_sha256_reader,
    hash_reader, is_erased_page, parse_mtd_name, read_geometry_from_sysfs, stream_pages,
    EraseInfoUser, MEMERASE,
};

fn unique_temp_dir(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("una-mtd-test-{}-{label}-{n}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn erase_info_user_abi_layout() {
    assert_eq!(std::mem::size_of::<EraseInfoUser>(), 8);
    assert_eq!(std::mem::align_of::<EraseInfoUser>(), 4);
    assert_eq!(MEMERASE, 0x4008_4d02);
}

#[test]
fn mtd_name_validation() {
    assert_eq!(parse_mtd_name(Path::new("/dev/mtd0")).unwrap(), "mtd0");
    assert_eq!(parse_mtd_name(Path::new("/dev/mtd12")).unwrap(), "mtd12");
    assert!(parse_mtd_name(Path::new("/dev/mtd")).is_err());
    assert!(parse_mtd_name(Path::new("/dev/mtd0a")).is_err());
    assert!(parse_mtd_name(Path::new("/dev/sda1")).is_err());
    assert!(parse_mtd_name(Path::new("/dev/mtdblock1")).is_err());
}

#[test]
fn expected_partition_sha256_pads_truncated_images_with_0xff_and_checks_bounds() {
    let image = b"firmware-header-payload";
    let part_size: u64 = 4096;

    // Construct exact full partition image manually: image bytes followed by 0xff padding.
    let mut full = vec![0xffu8; part_size as usize];
    full[..image.len()].copy_from_slice(image);
    let direct_full_hash = format!("{:x}", Sha256::digest(&full));

    // Slice helper matches full readback hash
    let computed = expected_partition_sha256(image, part_size).unwrap();
    assert_eq!(computed, direct_full_hash);

    // Reader helper matches slice helper
    let mut cursor = Cursor::new(image.as_slice());
    let streamed =
        expected_partition_sha256_reader(&mut cursor, image.len() as u64, part_size).unwrap();
    assert_eq!(streamed, direct_full_hash);

    // Exact-size image (0 padding) works
    let exact = expected_partition_sha256(&full, part_size).unwrap();
    assert_eq!(exact, direct_full_hash);

    // Empty image hashes all-0xff partition
    let all_ff_hash = format!("{:x}", Sha256::digest(vec![0xffu8; 256]));
    assert_eq!(expected_partition_sha256(&[], 256).unwrap(), all_ff_hash);

    // Image larger than partition is rejected via checked_sub (never wraps or truncates)
    assert!(expected_partition_sha256(&full, part_size - 1).is_err());
    let mut cursor2 = Cursor::new(full.as_slice());
    assert!(expected_partition_sha256_reader(&mut cursor2, part_size + 1, part_size).is_err());

    // Short reader stream is rejected with UnexpectedEof
    let mut short = Cursor::new(&image[..4]);
    assert!(expected_partition_sha256_reader(&mut short, image.len() as u64, part_size).is_err());
}

#[test]
fn erased_page_detection_and_stream_pages_skipping() {
    assert!(is_erased_page(&[0xff; 2048]));
    assert!(!is_erased_page(&[0xff, 0xfe, 0xff]));

    // Page 0: data, Page 1: all 0xff (skipped), Page 2: partial data (padded with 0xff)
    let mut img = vec![0x11u8; 16];
    img.extend_from_slice(&[0xffu8; 16]);
    img.extend_from_slice(&[0x22u8; 5]);

    let mut emitted = Vec::new();
    let mut cursor = Cursor::new(&img);
    let pages = stream_pages(&mut cursor, img.len() as u64, 16, |off, page| {
        emitted.push((off, page.to_vec()));
        Ok(())
    })
    .unwrap();

    assert_eq!(pages, 2);
    assert_eq!(emitted.len(), 2);
    assert_eq!(emitted[0], (0, vec![0x11u8; 16]));
    let mut expected_page2 = vec![0xffu8; 16];
    expected_page2[..5].fill(0x22);
    assert_eq!(emitted[1], (32, expected_page2));

    // Zero write_size rejected
    let mut cursor2 = Cursor::new(&img);
    assert!(stream_pages(&mut cursor2, img.len() as u64, 0, |_, _| Ok(())).is_err());

    // Short stream rejected
    let mut cursor3 = Cursor::new(&img[..10]);
    assert!(stream_pages(&mut cursor3, 32, 16, |_, _| Ok(())).is_err());
}

#[test]
fn sysfs_geometry_parsing_and_health_validation() {
    let root = unique_temp_dir("sysfs");
    let mtd1 = root.join("mtd1");
    fs::create_dir_all(&mtd1).unwrap();
    fs::write(mtd1.join("name"), "ramfs\n").unwrap();
    fs::write(mtd1.join("type"), "nand\n").unwrap();
    fs::write(mtd1.join("size"), "33554432\n").unwrap();
    fs::write(mtd1.join("erasesize"), "131072\n").unwrap();
    fs::write(mtd1.join("writesize"), "2048\n").unwrap();
    fs::write(mtd1.join("bad_blocks"), "0\n").unwrap();
    fs::write(mtd1.join("ecc_failures"), "0\n").unwrap();

    let geom = read_geometry_from_sysfs(&root, "mtd1").unwrap();
    assert_eq!(geom.name, "mtd1");
    assert_eq!(geom.label, "ramfs");
    assert_eq!(geom.size, 33_554_432);
    assert_eq!(geom.erase_size, 131_072);
    assert_eq!(geom.write_size, 2048);
    geom.validate_nand(Some(2048), Some(131_072)).unwrap();
    check_mtd_health_in(&root, "mtd1").unwrap();

    // Wrong expected write/erase size rejected
    assert!(geom.validate_nand(Some(4096), Some(131_072)).is_err());
    assert!(geom.validate_nand(Some(2048), Some(65_536)).is_err());

    // Bad blocks or ECC failures rejected
    fs::write(mtd1.join("bad_blocks"), "1\n").unwrap();
    assert!(check_mtd_health_in(&root, "mtd1").is_err());
    let unhealthy = read_geometry_from_sysfs(&root, "mtd1").unwrap();
    assert!(unhealthy.validate_nand(None, None).is_err());

    // Misaligned size rejected
    fs::write(mtd1.join("bad_blocks"), "0\n").unwrap();
    fs::write(mtd1.join("size"), "131073\n").unwrap();
    let misaligned = read_geometry_from_sysfs(&root, "mtd1").unwrap();
    assert!(misaligned.validate_nand(None, None).is_err());

    // Non-NAND type rejected
    fs::write(mtd1.join("size"), "33554432\n").unwrap();
    fs::write(mtd1.join("type"), "nor\n").unwrap();
    let nor = read_geometry_from_sysfs(&root, "mtd1").unwrap();
    assert!(nor.validate_nand(None, None).is_err());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn hash_reader_and_dump_stream_work_on_exact_slices() {
    let payload = b"0123456789abcdef";
    let (full_sha, full_len) = hash_reader(&mut Cursor::new(payload), None).unwrap();
    assert_eq!(full_len, 16);
    assert_eq!(full_sha, format!("{:x}", Sha256::digest(payload)));

    let (prefix_sha, prefix_len) = hash_reader(&mut Cursor::new(payload), Some(8)).unwrap();
    assert_eq!(prefix_len, 8);
    assert_eq!(prefix_sha, format!("{:x}", Sha256::digest(&payload[..8])));

    let mut dst = Vec::new();
    let dumped_sha = dump_stream(&mut Cursor::new(payload), &mut dst, 12).unwrap();
    assert_eq!(dst, &payload[..12]);
    assert_eq!(dumped_sha, format!("{:x}", Sha256::digest(&payload[..12])));

    // Truncated stream fails
    let mut dst2 = Vec::new();
    assert!(dump_stream(&mut Cursor::new(payload), &mut dst2, 32).is_err());
}
