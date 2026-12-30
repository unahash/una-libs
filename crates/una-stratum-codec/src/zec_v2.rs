// SPDX-License-Identifier: MPL-2.0
//! Plaintext frame header for UNA's Zcash V2 extension.
//! Transport code must authenticate the header before using the payload length.
pub const EXTENSION: u16 = 0x5a45;
pub const MAX_PAYLOAD_BYTES: usize = 16 * 1024;
pub const HEADER_BYTES: usize = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidHeader;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub extension: u16,
    pub kind: u8,
    pub payload_bytes: usize,
}

impl Header {
    pub fn decode(bytes: [u8; HEADER_BYTES]) -> Result<Self, InvalidHeader> {
        let header = Self {
            extension: u16::from_le_bytes([bytes[0], bytes[1]]),
            kind: bytes[2],
            payload_bytes: u32::from_le_bytes([bytes[3], bytes[4], bytes[5], 0]) as usize,
        };
        header.validate()?;
        Ok(header)
    }

    pub fn encode(self) -> Result<[u8; HEADER_BYTES], InvalidHeader> {
        self.validate()?;
        let [first, second] = self.extension.to_le_bytes();
        let [low, middle, high, _] = (self.payload_bytes as u32).to_le_bytes();
        Ok([first, second, self.kind, low, middle, high])
    }

    fn validate(&self) -> Result<(), InvalidHeader> {
        if self.extension & 0x8000 != 0 || !(1..=MAX_PAYLOAD_BYTES).contains(&self.payload_bytes) {
            return Err(InvalidHeader);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uses_little_endian_wire_size_and_rejects_unsupported_headers() {
        let bytes = [0x45, 0x5a, 4, 0, 64, 0];
        let header = Header::decode(bytes).unwrap();
        assert_eq!(header.payload_bytes, MAX_PAYLOAD_BYTES);
        assert_eq!(header.encode(), Ok(bytes));
        for invalid in [
            [0x45, 0xda, 4, 1, 0, 0],
            [0x45, 0x5a, 4, 0, 0, 0],
            [0x45, 0x5a, 4, 1, 64, 0],
            [0x45, 0x5a, 4, 0, 0, 1],
        ] {
            assert_eq!(Header::decode(invalid), Err(InvalidHeader));
        }
    }
}
