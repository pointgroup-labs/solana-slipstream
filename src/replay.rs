//! Pcap replay functionality for testing tx_streamer locally.
//!
//! This module allows replaying captured shred packets from a pcap file,
//! useful for testing without a live gateway connection.

use std::path::Path;

use anyhow::{Context, Result};
use bytes::Bytes;
use log::{debug, info, warn};

/// Linux cooked capture v2 (SLL2) header size
const SLL2_HEADER_SIZE: usize = 20;

/// Standard Ethernet header size
const ETHERNET_HEADER_SIZE: usize = 14;

/// IP header minimum size
const IP_HEADER_MIN_SIZE: usize = 20;

/// UDP header size
const UDP_HEADER_SIZE: usize = 8;

/// Extract UDP payload from a raw packet (handles SLL2, Ethernet, IP, UDP headers)
fn extract_udp_payload(data: &[u8]) -> Option<Bytes> {
    if data.len() < 50 {
        return None;
    }

    // Detect link layer type by looking at the packet structure
    let (ip_start, link_type) = detect_link_layer(data)?;

    debug!(
        "Detected link layer: {}, IP starts at offset {}",
        link_type, ip_start
    );

    if data.len() < ip_start + IP_HEADER_MIN_SIZE {
        return None;
    }

    let ip_data = &data[ip_start..];

    // Check IP version (should be 4 for IPv4)
    let ip_version = (ip_data[0] >> 4) & 0x0F;
    if ip_version != 4 {
        debug!("Not IPv4 (version={}), skipping", ip_version);
        return None;
    }

    // Get IP header length (in 32-bit words)
    let ip_header_len = ((ip_data[0] & 0x0F) as usize) * 4;
    if ip_header_len < IP_HEADER_MIN_SIZE {
        return None;
    }

    // Check protocol (17 = UDP)
    let protocol = ip_data[9];
    if protocol != 17 {
        debug!("Not UDP (protocol={}), skipping", protocol);
        return None;
    }

    // Check IP fragmentation flags
    let flags_frag = u16::from_be_bytes([ip_data[6], ip_data[7]]);
    let more_fragments = (flags_frag >> 13) & 1 == 1;
    let frag_offset = (flags_frag & 0x1FFF) * 8;

    // Skip continuation fragments (no UDP header)
    if frag_offset > 0 {
        return None;
    }

    let udp_start = ip_header_len;
    if ip_data.len() < udp_start + UDP_HEADER_SIZE {
        return None;
    }

    let udp_data = &ip_data[udp_start..];

    // Extract UDP ports for debugging
    let _src_port = u16::from_be_bytes([udp_data[0], udp_data[1]]);
    let dst_port = u16::from_be_bytes([udp_data[2], udp_data[3]]);
    let udp_len = u16::from_be_bytes([udp_data[4], udp_data[5]]) as usize;

    debug!(
        "UDP packet: dst_port={}, len={}, fragmented={}",
        dst_port, udp_len, more_fragments
    );

    // Extract payload (after UDP header)
    let payload_start = UDP_HEADER_SIZE;
    let payload_len = udp_len.saturating_sub(UDP_HEADER_SIZE);

    // For fragmented packets, the full UDP payload is larger than what's in this
    // first fragment. Extract whatever payload we have — it may still contain
    // complete shreds near the start of a batched datagram.
    let available = udp_data.len() - payload_start;
    let extract_len = if more_fragments && available < payload_len {
        available
    } else if udp_data.len() < payload_start + payload_len {
        return None;
    } else {
        payload_len
    };

    let payload = Bytes::copy_from_slice(&udp_data[payload_start..payload_start + extract_len]);

    if payload.is_empty() {
        return None;
    }

    Some(payload)
}

/// Detect the link layer type and return the offset where IP header starts
fn detect_link_layer(data: &[u8]) -> Option<(usize, &'static str)> {
    if data.len() < 20 {
        return None;
    }

    // Check for Linux SLL2 (cooked capture v2) - 20 byte header
    // SLL2 format:
    //   0-1:   Protocol (EtherType) - 0x0800 = IPv4
    //   2-3:   Reserved
    //   4-7:   Interface index
    //   8-9:   ARPHRD_ type
    //   10:    Packet type
    //   11:    Link-layer address length
    //   12-19: Link-layer address (8 bytes)
    if data.len() > SLL2_HEADER_SIZE + IP_HEADER_MIN_SIZE {
        // EtherType is at bytes 0-1 in SLL2
        let sll2_protocol = u16::from_be_bytes([data[0], data[1]]);
        if sll2_protocol == 0x0800 {
            // Verify it looks like an IP header after SLL2
            let potential_ip = &data[SLL2_HEADER_SIZE..];
            let ip_version = (potential_ip[0] >> 4) & 0x0F;
            if ip_version == 4 {
                return Some((SLL2_HEADER_SIZE, "SLL2"));
            }
        }
    }

    // Check for Linux SLL (cooked capture v1) - 16 byte header
    // SLL format:
    //   0-1:   Packet type
    //   2-3:   ARPHRD_ type
    //   4-5:   Link-layer address length
    //   6-13:  Link-layer address (8 bytes)
    //   14-15: Protocol (EtherType)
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

    // Check for standard Ethernet
    // Ethertype at bytes 12-13, 0x0800 = IPv4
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

    // Try raw IP (no link layer)
    let ip_version = (data[0] >> 4) & 0x0F;
    if ip_version == 4 {
        return Some((0, "Raw IP"));
    }

    None
}

/// Read packets from a pcap/pcapng file and extract UDP payloads
pub fn read_pcap_packets<P: AsRef<Path>>(path: P) -> Result<Vec<Bytes>> {
    let path = path.as_ref();
    info!("Reading pcap file: {}", path.display());

    let mut capture = pcap::Capture::from_file(path).context("Failed to open pcap file")?;

    // Log the datalink type
    let datalink = capture.get_datalink();
    info!(
        "Pcap datalink type: {} ({})",
        datalink.get_name().as_deref().unwrap_or("unknown"),
        datalink
            .get_description()
            .as_deref()
            .unwrap_or("no description")
    );

    let mut packets = Vec::new();
    let mut total_packets = 0;
    let mut udp_packets = 0;
    let mut debug_logged = false;

    while let Ok(packet) = capture.next_packet() {
        total_packets += 1;

        // Log first packet's bytes for debugging
        if !debug_logged && packet.data.len() >= 40 {
            debug!(
                "First packet (len={}): {:02x?}",
                packet.data.len(),
                &packet.data[..40.min(packet.data.len())]
            );
            debug_logged = true;
        }

        if let Some(payload) = extract_udp_payload(packet.data) {
            packets.push(payload);
            udp_packets += 1;
        }
    }

    info!(
        "Read {} packets, extracted {} UDP payloads from pcap",
        total_packets, udp_packets
    );

    if packets.is_empty() && total_packets > 0 {
        warn!("No UDP packets extracted. The pcap may use an unsupported link layer format.");
        warn!("Try capturing with: tcpdump -i eth0 udp port 20000 -w shreds.pcap");
    }

    Ok(packets)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_udp_payload_too_short() {
        let data = vec![0u8; 30];
        assert!(extract_udp_payload(&data).is_none());
    }

    #[test]
    fn test_detect_link_layer_empty() {
        let data = vec![0u8; 10];
        assert!(detect_link_layer(&data).is_none());
    }
}
