//! Pcap replay functionality for testing slipstream locally.
//!
//! This module allows replaying captured shred packets from a pcap file,
//! useful for testing without a live gateway connection.

use std::path::Path;

use ahash::AHashMap;
use anyhow::{Context, Result};
use bytes::Bytes;
use log::{debug, info, warn};

const SLL2_HEADER_SIZE: usize = 20;
const ETHERNET_HEADER_SIZE: usize = 14;
const IP_HEADER_MIN_SIZE: usize = 20;
const UDP_HEADER_SIZE: usize = 8;

// Gateways that ship jumbo (>MTU) batches rely on the OS IP-fragment
// reassembler. tcpdump captures pre-reassembly raw fragments, so a pcap
// replay that wants to match production behavior must reassemble in
// userspace. Without this, the decoder sees only first-fragment prefixes
// and reports inflated `tx_parse_errors` that wouldn't exist on a live
// socket.

#[derive(Hash, Eq, PartialEq, Clone, Copy)]
struct FragKey {
    src: [u8; 4],
    dst: [u8; 4],
    ip_id: u16,
    protocol: u8,
}

struct IpFragment {
    offset: usize, // byte offset of this fragment's payload within the original datagram
    payload: Vec<u8>,
    more_fragments: bool,
}

struct FragGroup {
    fragments: Vec<IpFragment>,
    // Packet index when this group was first seen. Used to age-evict
    // groups whose terminator never arrived (mirrors the kernel's
    // ipfrag_time timer, but counted in packets rather than seconds
    // because pcap timestamps may be unreliable).
    first_seen: u64,
}

// Cap concurrent in-flight groups to bound memory on adversarial
// captures. When exceeded, drop any group older than EVICT_AGE_PACKETS
// — a terminator that arrives that far behind its first fragment is
// almost certainly from a different datagram with a re-used ip_id.
const MAX_INFLIGHT_GROUPS: usize = 8192;
const EVICT_AGE_PACKETS: u64 = 100_000;

/// Parsed link layer + IP header, with the IP payload separated for
/// reassembly. Returns None for non-IPv4 / non-UDP / malformed packets.
fn parse_ip_packet(data: &[u8]) -> Option<ParsedIp> {
    if data.len() < 50 {
        return None;
    }

    let (ip_start, _link_type) = detect_link_layer(data)?;

    if data.len() < ip_start + IP_HEADER_MIN_SIZE {
        return None;
    }

    let ip_data = &data[ip_start..];

    let ip_version = (ip_data[0] >> 4) & 0x0F;
    if ip_version != 4 {
        return None;
    }

    let ip_header_len = ((ip_data[0] & 0x0F) as usize) * 4;
    if ip_header_len < IP_HEADER_MIN_SIZE || ip_data.len() < ip_header_len {
        return None;
    }

    let total_length = u16::from_be_bytes([ip_data[2], ip_data[3]]) as usize;
    let ip_id = u16::from_be_bytes([ip_data[4], ip_data[5]]);
    let flags_frag = u16::from_be_bytes([ip_data[6], ip_data[7]]);
    let more_fragments = (flags_frag >> 13) & 1 == 1;
    let frag_offset_bytes = ((flags_frag & 0x1FFF) as usize) * 8;
    let protocol = ip_data[9];

    if protocol != 17 {
        return None;
    }

    let src: [u8; 4] = ip_data[12..16].try_into().ok()?;
    let dst: [u8; 4] = ip_data[16..20].try_into().ok()?;

    // The capture may have been snaplen-truncated below the IP total_length.
    // Take what we have; the reassembler validates contiguity downstream.
    let payload_end = total_length.min(ip_data.len());
    if payload_end <= ip_header_len {
        return None;
    }
    let payload = ip_data[ip_header_len..payload_end].to_vec();

    Some(ParsedIp {
        key: FragKey {
            src,
            dst,
            ip_id,
            protocol,
        },
        offset: frag_offset_bytes,
        payload,
        more_fragments,
    })
}

struct ParsedIp {
    key: FragKey,
    offset: usize,
    payload: Vec<u8>,
    more_fragments: bool,
}

/// Extract the UDP payload bytes from a complete (post-reassembly) IP
/// payload. The first 8 bytes are the UDP header. Returns None if the
/// captured payload is shorter than `udp_len` — a live UDP socket only
/// delivers complete datagrams, and emitting a clipped payload here
/// would reintroduce the truncated-tx errors this module exists to
/// avoid.
fn extract_udp_payload(ip_payload: &[u8]) -> Option<Bytes> {
    if ip_payload.len() < UDP_HEADER_SIZE {
        return None;
    }
    let udp_len = u16::from_be_bytes([ip_payload[4], ip_payload[5]]) as usize;
    if udp_len < UDP_HEADER_SIZE || udp_len > ip_payload.len() {
        return None;
    }
    if udp_len == UDP_HEADER_SIZE {
        return None;
    }
    Some(Bytes::copy_from_slice(
        &ip_payload[UDP_HEADER_SIZE..udp_len],
    ))
}

/// Returns `(ip_header_offset, link_type_label)`.
fn detect_link_layer(data: &[u8]) -> Option<(usize, &'static str)> {
    if data.len() < 20 {
        return None;
    }

    if data.len() > SLL2_HEADER_SIZE + IP_HEADER_MIN_SIZE {
        let sll2_protocol = u16::from_be_bytes([data[0], data[1]]);
        if sll2_protocol == 0x0800 {
            let potential_ip = &data[SLL2_HEADER_SIZE..];
            let ip_version = (potential_ip[0] >> 4) & 0x0F;
            if ip_version == 4 {
                return Some((SLL2_HEADER_SIZE, "SLL2"));
            }
        }
    }

    const SLL_HEADER_SIZE: usize = 16;
    if data.len() > SLL_HEADER_SIZE + IP_HEADER_MIN_SIZE {
        let sll_protocol = u16::from_be_bytes([data[14], data[15]]);
        if sll_protocol == 0x0800 {
            let potential_ip = &data[SLL_HEADER_SIZE..];
            let ip_version = (potential_ip[0] >> 4) & 0x0F;
            if ip_version == 4 {
                return Some((SLL_HEADER_SIZE, "SLL"));
            }
        }
    }

    if data.len() > ETHERNET_HEADER_SIZE + IP_HEADER_MIN_SIZE {
        let eth_type = u16::from_be_bytes([data[12], data[13]]);
        if eth_type == 0x0800 {
            let potential_ip = &data[ETHERNET_HEADER_SIZE..];
            let ip_version = (potential_ip[0] >> 4) & 0x0F;
            if ip_version == 4 {
                return Some((ETHERNET_HEADER_SIZE, "Ethernet"));
            }
        }
    }

    let ip_version = (data[0] >> 4) & 0x0F;
    if ip_version == 4 {
        return Some((0, "Raw IP"));
    }

    None
}

/// Validate + concatenate a fragment group into one IP payload. Returns
/// None if the group is non-contiguous, missing the terminal fragment,
/// or missing the first fragment (which carries the UDP header).
/// Exact retransmissions (same offset + same length) are deduped — the
/// kernel reassembler does the same and a contiguity check that didn't
/// would falsely reject any group containing a duplicate fragment.
fn reassemble(mut fragments: Vec<IpFragment>) -> Option<Vec<u8>> {
    fragments.sort_by_key(|f| f.offset);
    fragments.dedup_by(|a, b| a.offset == b.offset && a.payload.len() == b.payload.len());

    if fragments.first()?.offset != 0 {
        return None;
    }
    if fragments.last()?.more_fragments {
        return None;
    }

    let mut expected = 0usize;
    let total: usize = fragments.iter().map(|f| f.payload.len()).sum();
    let mut out = Vec::with_capacity(total);
    for frag in fragments {
        if frag.offset != expected {
            return None;
        }
        expected += frag.payload.len();
        out.extend_from_slice(&frag.payload);
    }
    Some(out)
}

/// Read packets from a pcap/pcapng file, reassemble IP fragments, and
/// return one UDP payload per reassembled datagram.
pub fn read_pcap_packets<P: AsRef<Path>>(path: P) -> Result<Vec<Bytes>> {
    let path = path.as_ref();
    info!("Reading pcap file: {}", path.display());

    let mut capture = pcap::Capture::from_file(path).context("Failed to open pcap file")?;

    let datalink = capture.get_datalink();
    info!(
        "Pcap datalink type: {} ({})",
        datalink.get_name().as_deref().unwrap_or("unknown"),
        datalink
            .get_description()
            .as_deref()
            .unwrap_or("no description")
    );

    let mut out: Vec<Bytes> = Vec::new();
    let mut groups: AHashMap<FragKey, FragGroup> = AHashMap::new();
    let mut total_packets: u64 = 0;
    let mut udp_unfragmented = 0;
    let mut udp_fragment_packets = 0;
    let mut reassembled_ok = 0;
    let mut reassembled_drop = 0;
    let mut evicted_groups: u64 = 0;
    let mut debug_logged = false;

    while let Ok(packet) = capture.next_packet() {
        total_packets += 1;

        if !debug_logged && packet.data.len() >= 40 {
            debug!(
                "First packet (len={}): {:02x?}",
                packet.data.len(),
                &packet.data[..40.min(packet.data.len())]
            );
            debug_logged = true;
        }

        let Some(parsed) = parse_ip_packet(packet.data) else {
            continue;
        };

        if !parsed.more_fragments && parsed.offset == 0 {
            if let Some(payload) = extract_udp_payload(&parsed.payload) {
                out.push(payload);
                udp_unfragmented += 1;
            }
            continue;
        }

        udp_fragment_packets += 1;
        let key = parsed.key;
        let is_terminator = !parsed.more_fragments;
        let group = groups.entry(key).or_insert_with(|| FragGroup {
            fragments: Vec::new(),
            first_seen: total_packets,
        });
        group.fragments.push(IpFragment {
            offset: parsed.offset,
            payload: parsed.payload,
            more_fragments: parsed.more_fragments,
        });

        // Emit on terminator arrival so datagram order tracks the capture
        // and a re-used ip_id (16 bits wraps within long captures) starts
        // a fresh group rather than colliding with an already-completed
        // one. Mirrors what a kernel reassembler does.
        if is_terminator {
            let group = groups.remove(&key).expect("just inserted");
            match reassemble(group.fragments) {
                Some(full_ip_payload) => match extract_udp_payload(&full_ip_payload) {
                    Some(payload) => {
                        out.push(payload);
                        reassembled_ok += 1;
                    }
                    None => reassembled_drop += 1,
                },
                None => reassembled_drop += 1,
            }
        }

        // Bound memory on captures with heavy fragment loss. A group
        // whose terminator hasn't arrived within EVICT_AGE_PACKETS is
        // almost certainly orphaned by a dropped packet or an ip_id
        // re-use; clearing it lets a fresh group reclaim the slot.
        if groups.len() > MAX_INFLIGHT_GROUPS {
            let cutoff = total_packets.saturating_sub(EVICT_AGE_PACKETS);
            let before = groups.len();
            groups.retain(|_, g| g.first_seen >= cutoff);
            evicted_groups += (before - groups.len()) as u64;
        }
    }

    reassembled_drop += evicted_groups;

    // Groups still resident at EOF never saw a terminator — count first-
    // fragment-only stragglers so we can warn that the capture was
    // snaplen-truncated rather than the decoder being broken.
    let first_fragment_only_groups = groups
        .values()
        .filter(|g| g.fragments.len() == 1 && g.fragments[0].offset == 0)
        .count();
    let unterminated_groups = groups.len();
    reassembled_drop += unterminated_groups as u64;

    info!(
        "pcap: total_packets={} udp_unfragmented={} fragment_packets={} \
         reassembled_ok={} reassembled_drop={} evicted={} → {} datagrams",
        total_packets,
        udp_unfragmented,
        udp_fragment_packets,
        reassembled_ok,
        reassembled_drop,
        evicted_groups,
        out.len()
    );

    if first_fragment_only_groups > 0 && first_fragment_only_groups == unterminated_groups {
        warn!(
            "pcap is incomplete: {} datagrams have only their first IP fragment captured \
             (no continuations). tcpdump captured truncated traffic — capture with a larger \
             snaplen (-s 65535) or capture post-reassembly (e.g. via SO_BINDTODEVICE on the \
             real interface, not a tunnel). The decoder is correctly refusing to emit \
             transactions from partial datagrams.",
            first_fragment_only_groups
        );
    }

    if out.is_empty() && total_packets > 0 {
        warn!("No UDP datagrams extracted. The pcap may use an unsupported link layer format.");
        warn!("Try capturing with: tcpdump -i eth0 udp port 20000 -w shreds.pcap");
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_udp_payload_too_short() {
        let data = vec![0u8; 30];
        assert!(parse_ip_packet(&data).is_none());
    }

    #[test]
    fn test_detect_link_layer_empty() {
        let data = vec![0u8; 10];
        assert!(detect_link_layer(&data).is_none());
    }

    fn frag(offset: usize, len: usize, more: bool) -> IpFragment {
        IpFragment {
            offset,
            payload: vec![0xAB; len],
            more_fragments: more,
        }
    }

    #[test]
    fn reassemble_contiguous_three_fragments() {
        let out = reassemble(vec![
            frag(0, 1480, true),
            frag(1480, 1480, true),
            frag(2960, 200, false),
        ])
        .expect("contiguous + terminal MF=0 must reassemble");
        assert_eq!(out.len(), 1480 + 1480 + 200);
    }

    #[test]
    fn reassemble_out_of_order_is_sorted() {
        let out = reassemble(vec![
            frag(2960, 200, false),
            frag(0, 1480, true),
            frag(1480, 1480, true),
        ])
        .expect("out-of-order fragments must sort and reassemble");
        assert_eq!(out.len(), 3160);
    }

    #[test]
    fn reassemble_missing_first_fragment_rejected() {
        assert!(reassemble(vec![frag(1480, 1480, true), frag(2960, 200, false)]).is_none());
    }

    #[test]
    fn reassemble_missing_terminal_fragment_rejected() {
        // All fragments still carry MF=1 → no terminator.
        assert!(reassemble(vec![frag(0, 1480, true), frag(1480, 1480, true)]).is_none());
    }

    #[test]
    fn reassemble_non_contiguous_rejected() {
        assert!(
            reassemble(vec![
                frag(0, 1480, true),
                frag(2960, 200, false), // gap: 1480..2960 missing
            ])
            .is_none()
        );
    }

    #[test]
    fn reassemble_dedupes_exact_retransmit() {
        // Same (offset, len) appearing twice — a retransmitted fragment.
        // Without dedupe, the second copy fails the contiguity check.
        let out = reassemble(vec![
            frag(0, 1480, true),
            frag(1480, 1480, true),
            frag(1480, 1480, true), // duplicate of previous
            frag(2960, 200, false),
        ])
        .expect("exact-retransmit duplicates must dedupe");
        assert_eq!(out.len(), 3160);
    }
}
