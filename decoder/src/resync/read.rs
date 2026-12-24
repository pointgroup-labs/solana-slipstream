//! The strict, pure half of hole resync: the transaction and entry readings, the walk over a
//! run's bytes, and the signature check. Nothing here allocates beyond the caller's span list.

use solana_sdk::signature::Signature;

use crate::txv1;

/// `PACKET_DATA_SIZE`; v1 has its own 4,096 (`txv1::MAX_TRANSACTION_SIZE`).
const MAX_LEGACY_TX_SIZE: usize = 1232;
/// The account-lock cap: a tx over it is refused before execution, so no block carries one.
const MAX_STATIC_KEYS: usize = 64;
/// `num_hashes: u64`, `hash: [u8; 32]`, `num_txs: u64`.
const ENTRY_HEADER_LEN: usize = 48;
const MAX_ENTRY_TXS: u64 = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Read<T> {
    Done(T),
    /// Needs bytes past the end of the buffer.
    More,
    Bad,
}

macro_rules! tri {
    ($e:expr) => {
        match $e {
            Read::Done(v) => v,
            Read::More => return Read::More,
            Read::Bad => return Read::Bad,
        }
    };
}

/// A transaction's spans, in the coordinates of the buffer it was read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TxAt {
    pub(super) start: usize,
    pub(super) end: usize,
    pub(super) sig_start: usize,
    pub(super) keys_start: usize,
    /// Static account keys at `keys_start`.
    pub(super) num_keys: u16,
    /// What signature 0 signs: the message after the signatures (legacy, v0), or everything
    /// before them, version byte included (v1).
    msg_start: usize,
    msg_end: usize,
}

/// Canonical `short_vec` length: at most three bytes, no zero continuation byte, fits a `u16`.
fn compact_u16(data: &[u8], p: &mut usize) -> Read<usize> {
    let mut value = 0usize;
    for nth in 0..3 {
        let Some(&byte) = data.get(*p) else {
            return Read::More;
        };
        *p += 1;
        if byte == 0 && nth > 0 {
            return Read::Bad;
        }
        value |= usize::from(byte & 0x7f) << (7 * nth);
        if byte & 0x80 == 0 {
            return if value > usize::from(u16::MAX) {
                Read::Bad
            } else {
                Read::Done(value)
            };
        }
    }
    Read::Bad
}

/// Step `p` over `n` bytes of a tx that began at `start` and spans at most `max`.
fn skip(data: &[u8], start: usize, p: &mut usize, n: usize, max: usize) -> Read<()> {
    let end = *p + n;
    if end - start > max {
        return Read::Bad;
    }
    if end > data.len() {
        return Read::More;
    }
    *p = end;
    Read::Done(())
}

fn byte(data: &[u8], start: usize, p: &mut usize, max: usize) -> Read<u8> {
    let at = *p;
    tri!(skip(data, start, p, 1, max));
    Read::Done(data[at])
}

/// A legacy, v0 or v1 transaction at `start`, held to Agave's sanitize rules (signature count,
/// readonly counts, program and account indices, lookup tables each used) plus the 64-key lock
/// cap and the wire size. Stricter than the ordered walks, which only need the length.
pub(super) fn read_tx(data: &[u8], start: usize) -> Read<TxAt> {
    if data.get(start) == Some(&txv1::V1_PREFIX) {
        return read_v1(data, start);
    }
    let max = MAX_LEGACY_TX_SIZE;
    let mut p = start;
    let num_sigs = tri!(compact_u16(data, &mut p));
    if num_sigs == 0 || num_sigs > MAX_STATIC_KEYS {
        return Read::Bad;
    }
    let sig_start = p;
    tri!(skip(data, start, &mut p, num_sigs * 64, max));
    let msg_start = p;
    let mut first = tri!(byte(data, start, &mut p, max));
    let is_v0 = first & 0x80 != 0;
    if is_v0 {
        // Only message version 0 lives in this envelope; v1 is told apart at byte 0.
        if first != 0x80 {
            return Read::Bad;
        }
        first = tri!(byte(data, start, &mut p, max));
    }
    let num_required = usize::from(first);
    let num_readonly_signed = usize::from(tri!(byte(data, start, &mut p, max)));
    let num_readonly_unsigned = usize::from(tri!(byte(data, start, &mut p, max)));
    if num_required != num_sigs || num_readonly_signed >= num_required {
        return Read::Bad;
    }
    let num_keys = tri!(compact_u16(data, &mut p));
    if num_keys > MAX_STATIC_KEYS || num_required + num_readonly_unsigned > num_keys {
        return Read::Bad;
    }
    let keys_start = p;
    tri!(skip(data, start, &mut p, num_keys * 32 + 32, max)); // keys, recent blockhash
    let num_instructions = tri!(compact_u16(data, &mut p));
    let mut accounts_bound = 0usize;
    for _ in 0..num_instructions {
        let program = usize::from(tri!(byte(data, start, &mut p, max)));
        if program == 0 || program >= num_keys {
            return Read::Bad;
        }
        let num_accounts = tri!(compact_u16(data, &mut p));
        let at = p;
        tri!(skip(data, start, &mut p, num_accounts, max));
        if let Some(&highest) = data[at..p].iter().max() {
            accounts_bound = accounts_bound.max(usize::from(highest) + 1);
        }
        let data_len = tri!(compact_u16(data, &mut p));
        tri!(skip(data, start, &mut p, data_len, max));
    }
    let mut total_keys = num_keys;
    if is_v0 {
        let num_lookups = tri!(compact_u16(data, &mut p));
        for _ in 0..num_lookups {
            tri!(skip(data, start, &mut p, 32, max));
            let writable = tri!(compact_u16(data, &mut p));
            tri!(skip(data, start, &mut p, writable, max));
            let readonly = tri!(compact_u16(data, &mut p));
            tri!(skip(data, start, &mut p, readonly, max));
            if writable + readonly == 0 {
                return Read::Bad;
            }
            total_keys += writable + readonly;
        }
        if total_keys > 256 {
            return Read::Bad;
        }
    }
    if accounts_bound > total_keys {
        return Read::Bad;
    }
    Read::Done(TxAt {
        start,
        end: p,
        sig_start,
        keys_start,
        num_keys: num_keys as u16,
        msg_start,
        msg_end: p,
    })
}

fn read_v1(data: &[u8], start: usize) -> Read<TxAt> {
    match txv1::walk(data, start) {
        txv1::V1Walk::Complete(s) if txv1::validate(data, start, &s) => Read::Done(TxAt {
            start,
            end: s.end,
            sig_start: s.sig_start,
            keys_start: s.keys_start,
            num_keys: s.num_keys as u16,
            msg_start: start,
            msg_end: s.sig_start,
        }),
        txv1::V1Walk::Complete(_) | txv1::V1Walk::Invalid => Read::Bad,
        // A v1 tx fits 4,096 bytes, so a walk still short with that much present is not one.
        txv1::V1Walk::Incomplete if data.len() - start >= txv1::MAX_TRANSACTION_SIZE => Read::Bad,
        txv1::V1Walk::Incomplete => Read::More,
    }
}

/// An entry header. A real `num_hashes` never nears 2^24, so its bytes 3..8 are zero.
pub(super) fn read_entry_header(data: &[u8], p: usize) -> Read<u64> {
    let head = &data[p..];
    if head.iter().take(8).skip(3).any(|&b| b != 0) {
        return Read::Bad;
    }
    match head.get(40..ENTRY_HEADER_LEN) {
        Some(n) => {
            let num_txs = u64::from_le_bytes(n.try_into().unwrap());
            if num_txs <= MAX_ENTRY_TXS {
                Read::Done(num_txs)
            } else {
                Read::Bad
            }
        }
        // `num_txs` <= 4096 leaves its top six bytes zero.
        None if head.iter().skip(42).any(|&b| b != 0) => Read::Bad,
        None => Read::More,
    }
}

pub(super) fn verify(buf: &[u8], tx: &TxAt) -> bool {
    let sig: [u8; 64] = buf[tx.sig_start..tx.sig_start + 64].try_into().unwrap();
    Signature::from(sig).verify(
        &buf[tx.keys_start..tx.keys_start + 32],
        &buf[tx.msg_start..tx.msg_end],
    )
}

/// After an anchor the tx count left in the current entry is `Unknown` until the first entry
/// header is identified; from then on every item boundary is known. `Padding` is a zero run longer
/// than any item starts with: only the batch's DATA_COMPLETE end may follow it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Walk {
    Unknown,
    Exact { txs_left: u64 },
    Padding,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Stop {
    More,
    /// The batch ended cleanly: its DATA_COMPLETE shred's end, after zero padding if any.
    End,
    /// The next item reads both as a tx and as an entry header.
    Ambiguous,
    Invalid,
}

/// No tx starts with a zero byte, and an entry header has at most this many leading zeros (a
/// zero `num_hashes` and hash). A longer zero run can only be Firedancer's batch padding.
const MAX_ITEM_LEADING_ZEROS: usize = ENTRY_HEADER_LEN;

/// Walk items from `pos`, pushing each complete tx to `out`. A zero tail is consumed once it is
/// known to be padding, so a run never holds more than an item's worth of it.
pub(super) fn walk_items(
    buf: &[u8],
    complete: bool,
    mut pos: usize,
    mut walk: Walk,
    out: &mut Vec<TxAt>,
) -> (usize, Walk, Stop) {
    let stop = loop {
        let in_entry = matches!(walk, Walk::Exact { txs_left } if txs_left > 0);
        let rest = &buf[pos..];
        if rest.is_empty() {
            break if !complete {
                Stop::More
            } else if in_entry {
                Stop::Invalid
            } else {
                Stop::End
            };
        }
        if !in_entry && rest[0] == 0 {
            let zeros = rest.iter().take_while(|&&b| b == 0).count();
            if zeros == rest.len() {
                if complete {
                    break Stop::End;
                }
                if walk == Walk::Padding || zeros > MAX_ITEM_LEADING_ZEROS {
                    pos = buf.len();
                    walk = Walk::Padding;
                }
                break Stop::More;
            }
            if walk == Walk::Padding || zeros > MAX_ITEM_LEADING_ZEROS {
                break Stop::Invalid;
            }
        }
        match walk {
            Walk::Padding => break Stop::Invalid,
            Walk::Exact { txs_left: 0 } => match read_entry_header(buf, pos) {
                Read::Done(num_txs) => {
                    pos += ENTRY_HEADER_LEN;
                    walk = Walk::Exact { txs_left: num_txs };
                }
                Read::More => break Stop::More,
                Read::Bad => break Stop::Invalid,
            },
            Walk::Exact { txs_left } => match read_tx(buf, pos) {
                Read::Done(tx) => {
                    out.push(tx);
                    pos = tx.end;
                    walk = Walk::Exact {
                        txs_left: txs_left - 1,
                    };
                }
                Read::More => break Stop::More,
                Read::Bad => break Stop::Invalid,
            },
            // A header only if the tx reading fails; both readings parsing is the one boundary
            // the bytes cannot settle, so the run stops there.
            Walk::Unknown => match (read_tx(buf, pos), read_entry_header(buf, pos)) {
                (Read::Done(_), Read::Done(_)) => break Stop::Ambiguous,
                (Read::Done(tx), _) => {
                    out.push(tx);
                    pos = tx.end;
                }
                (Read::Bad, Read::Done(num_txs)) => {
                    pos += ENTRY_HEADER_LEN;
                    walk = Walk::Exact { txs_left: num_txs };
                }
                (Read::Bad, Read::Bad) => break Stop::Invalid,
                _ => break Stop::More,
            },
        }
    };
    // Nothing past a DATA_COMPLETE shred belongs to this batch.
    let stop = if complete && stop == Stop::More {
        Stop::Invalid
    } else {
        stop
    };
    (pos, walk, stop)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn legacy(program: u8, accounts: &[u8]) -> Vec<u8> {
        let mut tx = vec![1];
        tx.extend_from_slice(&[7; 64]);
        tx.extend_from_slice(&[1, 0, 1, 2]); // header, two keys
        tx.extend_from_slice(&[2; 64]);
        tx.extend_from_slice(&[3; 32]);
        tx.extend_from_slice(&[1, program, accounts.len() as u8]);
        tx.extend_from_slice(accounts);
        tx.push(0);
        tx
    }

    fn is_bad(tx: &[u8]) -> bool {
        read_tx(tx, 0) == Read::Bad
    }

    #[test]
    fn the_strict_reader_holds_txs_to_agaves_sanitize_rules() {
        let ok = legacy(1, &[0, 1]);
        assert!(matches!(read_tx(&ok, 0), Read::Done(tx) if tx.end == ok.len()));
        assert_eq!(read_tx(&ok[..ok.len() - 1], 0), Read::More);
        assert!(is_bad(&legacy(0, &[0])), "the fee payer as a program");
        assert!(is_bad(&legacy(2, &[0])), "a program past the static keys");
        assert!(is_bad(&legacy(1, &[2])), "an account past every key");
        let mut two_sigs = ok.clone();
        two_sigs[0] = 2;
        assert!(is_bad(&two_sigs), "signature count against the header");
        let mut readonly_payer = ok.clone();
        readonly_payer[66] = 1;
        assert!(is_bad(&readonly_payer), "no writable fee payer");
        // Two keys spelled 0x82 0x00. (An aliased signature count is 0x81 0x00, the v1 prefix.)
        let mut alias = ok.clone();
        alias[68] = 0x82;
        alias.insert(69, 0);
        assert!(is_bad(&alias), "an alias short_vec");
    }

    #[test]
    fn an_unused_lookup_table_and_a_huge_claimed_length_are_refused() {
        let mut v0 = vec![1];
        v0.extend_from_slice(&[7; 64]);
        v0.extend_from_slice(&[0x80, 1, 0, 0, 1]);
        v0.extend_from_slice(&[2; 32]);
        v0.extend_from_slice(&[3; 32]);
        v0.push(0); // no instructions
        v0.push(1); // one lookup
        v0.extend_from_slice(&[4; 32]);
        v0.extend_from_slice(&[0, 0]);
        assert!(is_bad(&v0), "a lookup table loading nothing");
        let len = v0.len();
        v0[len - 2] = 1;
        v0.insert(len - 1, 9);
        assert!(matches!(read_tx(&v0, 0), Read::Done(_)));

        // Data claiming 2,000 bytes cannot be waited on: the tx would pass the wire limit.
        let mut long = legacy(1, &[0]);
        long.pop();
        long.extend_from_slice(&[0xd0, 0x0f]);
        assert!(is_bad(&long));
    }

    #[test]
    fn an_entry_header_needs_small_num_hashes_and_num_txs() {
        let mut header = [0u8; 48];
        header[0] = 0x34;
        header[1] = 0x12;
        header[40] = 3;
        assert_eq!(read_entry_header(&header, 0), Read::Done(3));
        assert_eq!(read_entry_header(&header[..20], 0), Read::More);
        header[4] = 1;
        assert_eq!(read_entry_header(&header, 0), Read::Bad);
        header[4] = 0;
        header[41] = 0x11; // 4,355 txs
        assert_eq!(read_entry_header(&header, 0), Read::Bad);
    }

    fn signed_v1_tx(seed: u8) -> Vec<u8> {
        use solana_sdk::signature::{Keypair, Signer};
        let payer = Keypair::new_from_array([seed; 32]);
        let mut tx = vec![txv1::V1_PREFIX, 1, 0, 1];
        tx.extend_from_slice(&0u32.to_le_bytes()); // no config values
        tx.extend_from_slice(&[5; 32]); // lifetime
        tx.extend_from_slice(&[1, 2]); // one instruction, two addresses
        tx.extend_from_slice(payer.pubkey().as_ref());
        tx.extend_from_slice(&[7; 32]);
        tx.extend_from_slice(&[1, 1, 2, 0]); // program 1, one account, two data bytes
        tx.extend_from_slice(&[0, 0xde, 0xad]);
        let sig = payer.sign_message(&tx);
        tx.extend_from_slice(sig.as_ref());
        tx
    }

    #[test]
    fn a_v1_anchor_verifies_over_everything_before_its_signatures() {
        let tx = signed_v1_tx(9);
        let Read::Done(at) = read_tx(&tx, 0) else {
            panic!("a valid v1 tx");
        };
        assert_eq!(at.end, tx.len());
        assert!(verify(&tx, &at));
        let mut forged = tx.clone();
        forged[10] ^= 1;
        let Read::Done(at) = read_tx(&forged, 0) else {
            panic!("still well formed");
        };
        assert!(!verify(&forged, &at));
        let mut payer_program = tx.clone();
        payer_program[106] = 0;
        assert!(is_bad(&payer_program), "the fee payer as a program");
    }

    #[test]
    fn a_zero_tail_past_any_items_leading_zeros_is_consumed_as_padding() {
        let mut out = Vec::new();
        let short = [0u8; 40];
        assert_eq!(
            walk_items(&short, false, 0, Walk::Unknown, &mut out),
            (0, Walk::Unknown, Stop::More),
            "40 zeros may still be an entry header"
        );
        let long = [0u8; 4_000];
        assert_eq!(
            walk_items(&long, false, 0, Walk::Unknown, &mut out),
            (4_000, Walk::Padding, Stop::More),
            "consumed, not retained"
        );
        assert_eq!(
            walk_items(&long, true, 4_000, Walk::Padding, &mut out).2,
            Stop::End
        );
        assert_eq!(
            walk_items(&[0, 0, 7], false, 0, Walk::Padding, &mut out).2,
            Stop::Invalid,
            "only the batch end follows padding"
        );
        assert!(out.is_empty());
    }
}
