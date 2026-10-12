//! Transaction v1 (SIMD-0385) span walking.
//!
//! v1 is a **different envelope**, not another value of the v0 version byte:
//! the discriminator moves to offset 0, signatures move to the tail with no
//! length prefix, address lookup tables are gone, and a `u32` config mask sits
//! between the header and the blockhash.
//!
//! Three walkers in this crate split transactions out of entry batches, and all
//! three used to test `byte & 0x80` for "is this v0". `0x81` passes that test,
//! so a v1 transaction was walked as v0 with every later offset garbage. The
//! walk then failed, and the caller in [`crate::batch`] **`break`s** out of the
//! whole batch on a failure — because for an unknown format it genuinely cannot
//! know where the next transaction starts. One v1 transaction therefore
//! discarded itself and every transaction behind it in the same batch.
//!
//! This module exists so the length IS knowable: every field is fixed width or
//! explicitly counted, so a v1 transaction can be spanned exactly and the batch
//! walk continues past it. It is one module rather than three copies because
//! three hand-rolled walkers of the same layout is how they drift.
//!
//! # The discriminator is unambiguous
//!
//! Byte 0 of a legacy or v0 transaction is the first byte of the `shortvec`
//! signature count. `0x81` sets the continuation bit, and a zero continuation
//! byte is an alias encoding that Solana refuses, so the decoded count would be
//! at least `1 | (1 << 7)` = 129 signatures = 8,256 bytes against a packet that
//! cannot hold them. `data[start] == 0x81` is therefore v1 and nothing else.

/// Version byte for v1 messages (decimal 129).
pub(crate) const V1_PREFIX: u8 = 0x81;

/// Bytes between the version byte and the address array: legacy header (3),
/// config mask (4), lifetime specifier (32), num_instructions (1),
/// num_addresses (1). Mirrors `solana_message::v1::FIXED_HEADER_SIZE`.
pub(crate) const FIXED_HEADER_SIZE: usize = 3 + 4 + 32 + 1 + 1;

/// SIMD-0385 "Transaction Constraints". These are the *specified* maxima, not
/// the format's — `num_addresses` is a `u8`, so the encoding implies 255 while
/// the protocol refuses anything over 64.
pub(crate) const MAX_ADDRESSES: usize = 64;
pub(crate) const MAX_INSTRUCTIONS: usize = 64;
pub(crate) const MAX_SIGNATURES: usize = 12;

/// SIMD-0296 raises the transaction size limit to 4 KiB, and only for v1.
pub(crate) const MAX_TRANSACTION_SIZE: usize = 4096;

/// `TransactionConfigMask` bits, from `solana_message::v1::config`.
///
/// **The priority fee occupies TWO bits and both must be set.** A mask with
/// exactly one of them is malformed, not a mask without a priority fee; the
/// canonical reader refuses the transaction for it.
const MASK_PRIORITY_FEE: u32 = 0b11;
const MASK_COMPUTE_UNIT_LIMIT: u32 = 0b100;
const MASK_LOADED_ACCOUNTS_DATA_SIZE: u32 = 0b1000;
const MASK_HEAP_SIZE: u32 = 0b1_0000;
const MASK_KNOWN_BITS: u32 =
    MASK_PRIORITY_FEE | MASK_COMPUTE_UNIT_LIMIT | MASK_LOADED_ACCOUNTS_DATA_SIZE | MASK_HEAP_SIZE;

/// Where the interesting parts of a v1 transaction sit, in the coordinates of
/// the buffer it was found in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct V1Spans {
    /// One past the last byte of this transaction.
    pub end: usize,
    /// Offset of the first 64-byte signature. **In the tail**, unlike v0.
    pub sig_start: usize,
    /// Offset of the contiguous 32-byte address array.
    pub keys_start: usize,
    /// Number of addresses, i.e. the whole account set — v1 loads none.
    pub num_keys: usize,
}

/// Outcome of a span walk, tri-state so both the whole-buffer caller and the
/// streaming one can share it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum V1Walk {
    /// Fully spanned.
    Complete(V1Spans),
    /// Ran off the end of the buffer; more bytes may complete it.
    Incomplete,
    /// Structurally impossible. Distinct from [`Self::Incomplete`] because a
    /// caller may skip past a malformed transaction only if it knows the length,
    /// and here it does not.
    Invalid,
}

/// Bytes the config array spends for `mask`, or `None` if the mask is one the
/// protocol refuses — an unknown bit has an unknown width, so it cannot be
/// stepped over at all.
fn config_values_len(mask: u32) -> Option<usize> {
    if mask & !MASK_KNOWN_BITS != 0 {
        return None;
    }
    let priority = mask & MASK_PRIORITY_FEE;
    if priority != 0 && priority != MASK_PRIORITY_FEE {
        return None;
    }
    Some(
        usize::from(priority == MASK_PRIORITY_FEE) * 8
            + usize::from(mask & MASK_COMPUTE_UNIT_LIMIT != 0) * 4
            + usize::from(mask & MASK_LOADED_ACCOUNTS_DATA_SIZE != 0) * 4
            + usize::from(mask & MASK_HEAP_SIZE != 0) * 4,
    )
}

/// Walk the v1 transaction beginning at `data[start]`.
///
/// The caller must have already checked `data[start] == V1_PREFIX`.
pub(crate) fn walk(data: &[u8], start: usize) -> V1Walk {
    macro_rules! need {
        ($at:expr, $len:expr) => {
            match $at.checked_add($len) {
                Some(end) if end <= data.len() => end,
                Some(_) => return V1Walk::Incomplete,
                None => return V1Walk::Invalid,
            }
        };
    }

    let head = start + 1;
    let after_head = need!(head, FIXED_HEADER_SIZE);

    let num_required_signatures = data[head] as usize;
    let num_readonly_signed = data[head + 1] as usize;
    if num_required_signatures == 0
        || num_required_signatures > MAX_SIGNATURES
        || num_readonly_signed >= num_required_signatures
    {
        return V1Walk::Invalid;
    }

    let mask = u32::from_le_bytes([
        data[head + 3],
        data[head + 4],
        data[head + 5],
        data[head + 6],
    ]);
    let Some(config_len) = config_values_len(mask) else {
        return V1Walk::Invalid;
    };

    // NumInstructions precedes NumAddresses. Getting that pair the wrong way
    // round still produces a plausible walk on small transactions, which is
    // exactly why it is spelled out here.
    let num_instructions = data[head + FIXED_HEADER_SIZE - 2] as usize;
    let num_addresses = data[head + FIXED_HEADER_SIZE - 1] as usize;
    if num_addresses > MAX_ADDRESSES
        || num_instructions > MAX_INSTRUCTIONS
        || num_addresses < num_required_signatures
    {
        return V1Walk::Invalid;
    }

    let keys_start = after_head;
    let mut p = need!(keys_start, num_addresses * 32);
    p = need!(p, config_len);

    let headers_start = p;
    p = need!(headers_start, num_instructions * 4);
    for i in 0..num_instructions {
        let h = headers_start + i * 4;
        if data[h] as usize >= num_addresses {
            return V1Walk::Invalid;
        }
        let num_accounts = data[h + 1] as usize;
        let data_len = u16::from_le_bytes([data[h + 2], data[h + 3]]) as usize;
        p = need!(p, num_accounts);
        p = need!(p, data_len);
    }

    let sig_start = p;
    let end = need!(sig_start, num_required_signatures * 64);

    if end - start > MAX_TRANSACTION_SIZE {
        return V1Walk::Invalid;
    }

    V1Walk::Complete(V1Spans {
        end,
        sig_start,
        keys_start,
        num_keys: num_addresses,
    })
}

/// The `solana_message::v1::Message::validate` rules [`walk`] leaves out: signer and readonly
/// counts against the address array, the fee payer as a program, account indices in range.
/// Duplicate addresses and the heap-size multiple are not checked. `s` must come from a
/// [`V1Walk::Complete`] walk at `start`.
pub(crate) fn validate(data: &[u8], start: usize, s: &V1Spans) -> bool {
    let head = start + 1;
    let num_required_signatures = data[head] as usize;
    let num_readonly_unsigned = data[head + 2] as usize;
    if num_required_signatures + num_readonly_unsigned > s.num_keys {
        return false;
    }
    let mask = u32::from_le_bytes([
        data[head + 3],
        data[head + 4],
        data[head + 5],
        data[head + 6],
    ]);
    let Some(config_len) = config_values_len(mask) else {
        return false;
    };
    let num_instructions = data[head + FIXED_HEADER_SIZE - 2] as usize;
    let headers_start = s.keys_start + s.num_keys * 32 + config_len;
    let mut p = headers_start + num_instructions * 4;
    for i in 0..num_instructions {
        let h = headers_start + i * 4;
        if data[h] == 0 {
            return false;
        }
        let num_accounts = data[h + 1] as usize;
        let data_len = u16::from_le_bytes([data[h + 2], data[h + 3]]) as usize;
        if data[p..p + num_accounts]
            .iter()
            .any(|&a| a as usize >= s.num_keys)
        {
            return false;
        }
        p += num_accounts + data_len;
    }
    p == s.sig_start
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The canonical byte layout, lifted from `solana-message` 4.2.4's own
    /// `versions/v1/message.rs::byte_layout_without_config`, which builds its
    /// expectation by hand from SIMD-0385 and asserts the canonical serializer
    /// matches. `wincode::serialize` emits the MESSAGE, so the `0x81` prefix and
    /// the signature tail are added here, where they live.
    fn canonical() -> Vec<u8> {
        let mut w = vec![V1_PREFIX];
        w.extend_from_slice(&[1, 0, 0]);
        w.extend_from_slice(&0u32.to_le_bytes());
        w.extend_from_slice(&[0xAB; 32]);
        w.push(1); // NumInstructions
        w.push(2); // NumAddresses
        w.extend_from_slice(&[1u8; 32]);
        w.extend_from_slice(&[2u8; 32]);
        w.push(1); // program_id_index
        w.push(1); // num_accounts
        w.extend_from_slice(&2u16.to_le_bytes());
        w.push(0);
        w.extend_from_slice(&[0xDE, 0xAD]);
        w.extend_from_slice(&[7u8; 64]);
        w
    }

    /// Same source, `byte_layout_with_config`: mask 7 = priority fee (bits 0
    /// and 1) + compute-unit limit (bit 2), so the config block is 12 bytes.
    fn canonical_with_config() -> Vec<u8> {
        let mut w = vec![V1_PREFIX];
        w.extend_from_slice(&[1, 0, 0]);
        w.extend_from_slice(&7u32.to_le_bytes());
        w.extend_from_slice(&[0xBB; 32]);
        w.push(1);
        w.push(2);
        w.extend_from_slice(&[1u8; 32]);
        w.extend_from_slice(&[2u8; 32]);
        w.extend_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
        w.extend_from_slice(&0x1122_3344u32.to_le_bytes());
        w.push(1);
        w.push(0);
        w.extend_from_slice(&0u16.to_le_bytes());
        w.extend_from_slice(&[9u8; 64]);
        w
    }

    #[test]
    fn the_canonical_layout_spans_exactly() {
        let w = canonical();
        let V1Walk::Complete(s) = walk(&w, 0) else {
            panic!("canonical v1 must span");
        };
        assert_eq!(
            s.end,
            w.len(),
            "the span must consume the whole transaction"
        );
        assert_eq!(s.keys_start, 1 + FIXED_HEADER_SIZE);
        assert_eq!(s.num_keys, 2);
        assert_eq!(&w[s.sig_start..s.end], &[7u8; 64]);
    }

    /// A wrong config length shifts every later offset, so the span ends in the
    /// middle of the signature and the next transaction starts at garbage.
    #[test]
    fn the_config_block_is_stepped_over() {
        let w = canonical_with_config();
        let V1Walk::Complete(s) = walk(&w, 0) else {
            panic!("canonical v1 with config must span");
        };
        assert_eq!(s.end, w.len());
        assert_eq!(&w[s.sig_start..s.end], &[9u8; 64]);
    }

    /// The property the batch fix rests on: a v1 transaction in the middle of a
    /// buffer is spanned exactly, so the walk resumes at the next one instead of
    /// abandoning the rest of the batch.
    #[test]
    fn a_transaction_after_one_is_still_reachable() {
        let first = canonical();
        let second = canonical_with_config();
        let mut buf = first.clone();
        buf.extend_from_slice(&second);

        let V1Walk::Complete(a) = walk(&buf, 0) else {
            panic!("first must span")
        };
        assert_eq!(a.end, first.len());
        let V1Walk::Complete(b) = walk(&buf, a.end) else {
            panic!("second must span")
        };
        assert_eq!(b.end, buf.len());
    }

    #[test]
    fn a_short_buffer_is_incomplete_not_invalid() {
        let w = canonical();
        for cut in 1..w.len() {
            assert_eq!(
                walk(&w[..cut], 0),
                V1Walk::Incomplete,
                "a {cut}-byte prefix is a short read, not a malformed transaction"
            );
        }
    }

    #[test]
    fn a_refused_mask_is_invalid() {
        for mask in [0b01u32, 0b10, 0b10_0000] {
            let mut w = canonical();
            w[4..8].copy_from_slice(&mask.to_le_bytes());
            assert_eq!(walk(&w, 0), V1Walk::Invalid, "mask {mask:#b}");
        }
    }

    #[test]
    fn config_values_len_matches_the_canonical_masks() {
        assert_eq!(config_values_len(0), Some(0));
        assert_eq!(config_values_len(7), Some(12));
        assert_eq!(config_values_len(0b1_1111), Some(20));
        assert_eq!(config_values_len(0b01), None);
        assert_eq!(config_values_len(0b10), None);
        assert_eq!(config_values_len(0b10_0000), None);
    }

    #[test]
    fn an_index_past_the_address_array_is_invalid() {
        let at = 1 + FIXED_HEADER_SIZE + 64;
        let mut w = canonical();
        assert_eq!(w[at], 1, "located the program_id_index");
        w[at] = 2;
        assert_eq!(walk(&w, 0), V1Walk::Invalid);
    }

    #[test]
    fn a_header_with_no_signer_is_invalid() {
        let mut w = canonical();
        w[1] = 0;
        assert_eq!(walk(&w, 0), V1Walk::Invalid);
    }
}
