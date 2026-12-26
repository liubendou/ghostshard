use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::kdf;

/// Magic header prefix identifying a multi-envelope chunked GhostShard payload (`GSF1`).
pub const CHUNK_FRAME_MAGIC: &[u8; 4] = b"GSF1";

/// Maximum chunk payload bytes per envelope (768 B leaves full headroom for simultaneous
/// 1,184 B ML-KEM-768 EK advertisements inside every 2,208 B constant-size envelope!).
pub const DEFAULT_CHUNK_DATA_BYTES: usize = 768;

/// Maximum assembled payload size supported by the V1.5 chunking layer (256 KiB).
pub const MAX_TRANSFER_BYTES: usize = 256 * 1024;

/// Maximum UTF-8 filename length carried in a chunk header.
pub const MAX_FILENAME_BYTES: usize = 64;

const MAX_INFLIGHT_TRANSFERS: usize = 16;
const CHUNK_FIXED_HEADER_BYTES: usize = 4 + 1 + 16 + 2 + 2 + 4 + 32 + 2; // 63 bytes

/// Media content type encoded inside a chunked GhostShard transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ContentKind {
    /// UTF-8 plain text (arbitrary length up to 256 KiB).
    Text,
    /// PNG image attachment.
    ImagePng,
    /// WebP image attachment.
    ImageWebp,
    /// JPEG image attachment.
    ImageJpeg,
    /// Arbitrary binary attachment.
    Binary,
}

impl ContentKind {
    const fn to_wire(self) -> u8 {
        match self {
            Self::Text => 0x01,
            Self::ImagePng => 0x02,
            Self::ImageWebp => 0x03,
            Self::ImageJpeg => 0x04,
            Self::Binary => 0x05,
        }
    }

    const fn from_wire(code: u8) -> Option<Self> {
        match code {
            0x01 => Some(Self::Text),
            0x02 => Some(Self::ImagePng),
            0x03 => Some(Self::ImageWebp),
            0x04 => Some(Self::ImageJpeg),
            0x05 => Some(Self::Binary),
            _ => None,
        }
    }

    /// Returns the MIME type string for UI/client rendering.
    pub const fn mime_type(self) -> &'static str {
        match self {
            Self::Text => "text/plain; charset=utf-8",
            Self::ImagePng => "image/png",
            Self::ImageWebp => "image/webp",
            Self::ImageJpeg => "image/jpeg",
            Self::Binary => "application/octet-stream",
        }
    }
}

/// Fully reassembled and integrity-verified application payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssembledPayload {
    /// Unique 16-byte transfer identifier (all zeros for legacy unframed plain text).
    pub transfer_id: [u8; 16],
    /// Declared payload content type.
    pub kind: ContentKind,
    /// Optional sanitized filename (for images / files).
    pub filename: Option<String>,
    /// Verified raw payload bytes.
    pub bytes: Vec<u8>,
    /// Number of constant-size GhostShard envelopes that carried this payload.
    pub total_chunks: u16,
}

/// Progress or completion outcome returned by [`ChunkReassembler::ingest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReassemblyOutcome {
    /// More chunks are still needed before the transfer completes.
    Partial {
        /// Transfer identifier.
        transfer_id: [u8; 16],
        /// Number of distinct chunks received so far.
        received_chunks: u16,
        /// Total chunks expected.
        total_chunks: u16,
    },
    /// All chunks arrived and passed full-payload BLAKE3 integrity verification.
    Complete(AssembledPayload),
}

/// Splits an arbitrary text, image, or binary payload (`<= 256 KiB`) into fixed-overhead
/// envelope payloads (`<= 895 B` each) that fit alongside automatic ML-KEM-768 PQ ratcheting.
pub fn split_payload_into_envelopes(
    kind: ContentKind,
    payload: &[u8],
    filename: Option<&str>,
) -> Result<Vec<Vec<u8>>, CoreError> {
    if payload.len() > MAX_TRANSFER_BYTES {
        return Err(CoreError::PayloadTooLarge {
            actual: payload.len(),
            max: MAX_TRANSFER_BYTES,
        });
    }

    let clean_name: Vec<u8> = filename
        .map(|s| {
            let trimmed = s.trim();
            // Strip any path separators so untrusted filenames can never traverse directories.
            let base = trimmed.rsplit(['/', '\\']).next().unwrap_or_default();
            let mut out = base.as_bytes().to_vec();
            if out.len() > MAX_FILENAME_BYTES {
                out.truncate(MAX_FILENAME_BYTES);
                while !out.is_empty() && std::str::from_utf8(&out).is_err() {
                    out.pop();
                }
            }
            out
        })
        .unwrap_or_default();

    let mut transfer_id = [0u8; 16];
    getrandom::fill(&mut transfer_id)
        .map_err(|_| CoreError::CryptoFailure("os csprng unavailable for transfer_id"))?;

    let full_digest = kdf::hash32(payload);
    let total_len_u32 = u32::try_from(payload.len())
        .map_err(|_| CoreError::InvalidParameters("payload length exceeds u32"))?;
    let name_len_u16 = u16::try_from(clean_name.len())
        .map_err(|_| CoreError::InvalidParameters("filename exceeds u16"))?;

    let raw_chunks: Vec<&[u8]> = if payload.is_empty() {
        vec![&[]]
    } else {
        payload.chunks(DEFAULT_CHUNK_DATA_BYTES).collect()
    };
    let total_chunks = u16::try_from(raw_chunks.len())
        .map_err(|_| CoreError::InvalidParameters("chunk count exceeds u16"))?;

    let mut frames = Vec::with_capacity(raw_chunks.len());
    for (idx, slice) in raw_chunks.into_iter().enumerate() {
        let chunk_idx = u16::try_from(idx)
            .map_err(|_| CoreError::InvalidParameters("chunk index exceeds u16"))?;
        let mut frame =
            Vec::with_capacity(CHUNK_FIXED_HEADER_BYTES + clean_name.len() + slice.len());
        frame.extend_from_slice(CHUNK_FRAME_MAGIC);
        frame.push(kind.to_wire());
        frame.extend_from_slice(&transfer_id);
        frame.extend_from_slice(&chunk_idx.to_be_bytes());
        frame.extend_from_slice(&total_chunks.to_be_bytes());
        frame.extend_from_slice(&total_len_u32.to_be_bytes());
        frame.extend_from_slice(&full_digest);
        frame.extend_from_slice(&name_len_u16.to_be_bytes());
        frame.extend_from_slice(&clean_name);
        frame.extend_from_slice(slice);
        frames.push(frame);
    }

    Ok(frames)
}

struct PendingTransfer {
    kind: ContentKind,
    total_chunks: u16,
    total_len: usize,
    expected_digest: [u8; 32],
    filename: Option<String>,
    chunks: BTreeMap<u16, Vec<u8>>,
}

/// Bounded, out-of-order reassembler turning decrypted GhostShard envelopes back into full
/// long text, images, or binary attachments while remaining 100% compatible with raw plain text.
#[derive(Default)]
pub struct ChunkReassembler {
    transfers: BTreeMap<[u8; 16], PendingTransfer>,
    order: VecDeque<[u8; 16]>,
}

impl ChunkReassembler {
    /// Creates an empty bounded chunk reassembler.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of currently incomplete transfers held in memory.
    pub fn pending_count(&self) -> usize {
        self.transfers.len()
    }

    /// Ingests one decrypted envelope plaintext.
    ///
    /// Legacy unframed UTF-8 messages (not prefixed with `GSF1`) complete immediately as
    /// [`ContentKind::Text`] with `total_chunks = 1`.
    pub fn ingest(&mut self, envelope_plaintext: &[u8]) -> Result<ReassemblyOutcome, CoreError> {
        if !envelope_plaintext.starts_with(CHUNK_FRAME_MAGIC) {
            return Ok(ReassemblyOutcome::Complete(AssembledPayload {
                transfer_id: [0u8; 16],
                kind: ContentKind::Text,
                filename: None,
                bytes: envelope_plaintext.to_vec(),
                total_chunks: 1,
            }));
        }

        if envelope_plaintext.len() < CHUNK_FIXED_HEADER_BYTES {
            return Err(CoreError::AuthenticationFailed);
        }

        let kind =
            ContentKind::from_wire(envelope_plaintext[4]).ok_or(CoreError::AuthenticationFailed)?;
        let mut transfer_id = [0u8; 16];
        transfer_id.copy_from_slice(&envelope_plaintext[5..21]);
        let chunk_idx = u16::from_be_bytes([envelope_plaintext[21], envelope_plaintext[22]]);
        let total_chunks = u16::from_be_bytes([envelope_plaintext[23], envelope_plaintext[24]]);
        let total_len = u32::from_be_bytes([
            envelope_plaintext[25],
            envelope_plaintext[26],
            envelope_plaintext[27],
            envelope_plaintext[28],
        ]) as usize;
        let mut expected_digest = [0u8; 32];
        expected_digest.copy_from_slice(&envelope_plaintext[29..61]);
        let name_len = usize::from(u16::from_be_bytes([
            envelope_plaintext[61],
            envelope_plaintext[62],
        ]));

        if total_chunks == 0
            || chunk_idx >= total_chunks
            || total_len > MAX_TRANSFER_BYTES
            || name_len > MAX_FILENAME_BYTES
            || CHUNK_FIXED_HEADER_BYTES + name_len > envelope_plaintext.len()
        {
            return Err(CoreError::AuthenticationFailed);
        }

        let name_slice =
            &envelope_plaintext[CHUNK_FIXED_HEADER_BYTES..CHUNK_FIXED_HEADER_BYTES + name_len];
        let filename = if name_slice.is_empty() {
            None
        } else {
            let s = std::str::from_utf8(name_slice).map_err(|_| CoreError::AuthenticationFailed)?;
            Some(s.to_string())
        };
        let chunk_data = &envelope_plaintext[CHUNK_FIXED_HEADER_BYTES + name_len..];
        if chunk_data.len() > DEFAULT_CHUNK_DATA_BYTES {
            return Err(CoreError::AuthenticationFailed);
        }

        // Fast path for single-chunk framed transfers.
        if total_chunks == 1 {
            if chunk_data.len() != total_len || kdf::hash32(chunk_data) != expected_digest {
                return Err(CoreError::DigestMismatch);
            }
            return Ok(ReassemblyOutcome::Complete(AssembledPayload {
                transfer_id,
                kind,
                filename,
                bytes: chunk_data.to_vec(),
                total_chunks: 1,
            }));
        }

        if !self.transfers.contains_key(&transfer_id) {
            while self.transfers.len() >= MAX_INFLIGHT_TRANSFERS {
                if let Some(oldest) = self.order.pop_front() {
                    self.transfers.remove(&oldest);
                } else {
                    break;
                }
            }
            self.order.push_back(transfer_id);
            self.transfers.insert(
                transfer_id,
                PendingTransfer {
                    kind,
                    total_chunks,
                    total_len,
                    expected_digest,
                    filename: filename.clone(),
                    chunks: BTreeMap::new(),
                },
            );
        }

        let Some(entry) = self.transfers.get_mut(&transfer_id) else {
            return Err(CoreError::CryptoFailure("transfer entry missing"));
        };
        if entry.kind != kind
            || entry.total_chunks != total_chunks
            || entry.total_len != total_len
            || entry.expected_digest != expected_digest
        {
            return Err(CoreError::DigestMismatch);
        }

        entry
            .chunks
            .entry(chunk_idx)
            .or_insert_with(|| chunk_data.to_vec());
        let received = entry.chunks.len() as u16;
        if received < total_chunks {
            return Ok(ReassemblyOutcome::Partial {
                transfer_id,
                received_chunks: received,
                total_chunks,
            });
        }

        // All chunks present: reassemble and verify full BLAKE3 digest!
        let Some(done) = self.transfers.remove(&transfer_id) else {
            return Err(CoreError::CryptoFailure("completed transfer missing"));
        };
        self.order.retain(|id| id != &transfer_id);

        let mut assembled = Vec::with_capacity(done.total_len);
        for idx in 0..done.total_chunks {
            let Some(part) = done.chunks.get(&idx) else {
                return Err(CoreError::DigestMismatch);
            };
            assembled.extend_from_slice(part);
        }
        if assembled.len() != done.total_len || kdf::hash32(&assembled) != done.expected_digest {
            return Err(CoreError::DigestMismatch);
        }

        Ok(ReassemblyOutcome::Complete(AssembledPayload {
            transfer_id,
            kind: done.kind,
            filename: done.filename,
            bytes: assembled,
            total_chunks: done.total_chunks,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_chunk_out_of_order_reassembly_verifies_blake3_and_sanitizes_filename() {
        let payload: Vec<u8> = (0..5_000u32).map(|i| (i % 251) as u8).collect();
        let frames = split_payload_into_envelopes(
            ContentKind::ImagePng,
            &payload,
            Some("../../evil/cat.png"),
        )
        .unwrap();
        assert_eq!(frames.len(), 7);
        assert!(frames.iter().all(|f| f.len() <= 918));

        let mut reassembler = ChunkReassembler::new();
        // Deliver out-of-order (reverse order!)
        let mut completed = None;
        for frame in frames.into_iter().rev() {
            match reassembler.ingest(&frame).unwrap() {
                ReassemblyOutcome::Partial { .. } => {}
                ReassemblyOutcome::Complete(done) => completed = Some(done),
            }
        }
        let done = completed.expect("must complete once all 7 chunks arrive");
        assert_eq!(done.kind, ContentKind::ImagePng);
        assert_eq!(done.filename.as_deref(), Some("cat.png"));
        assert_eq!(done.bytes, payload);
        assert_eq!(done.total_chunks, 7);
        assert_eq!(reassembler.pending_count(), 0);
    }

    #[test]
    fn unframed_legacy_plain_text_passes_through_seamlessly() {
        let mut reassembler = ChunkReassembler::new();
        let out = reassembler.ingest("你好六本豆".as_bytes()).unwrap();
        match out {
            ReassemblyOutcome::Complete(done) => {
                assert_eq!(done.kind, ContentKind::Text);
                assert_eq!(done.bytes, "你好六本豆".as_bytes());
                assert_eq!(done.total_chunks, 1);
            }
            ReassemblyOutcome::Partial { .. } => panic!("legacy text must complete immediately"),
        }
    }
}
