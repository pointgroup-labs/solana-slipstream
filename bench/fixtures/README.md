# Fixture provenance

`shreds_100.bin` and `shreds_data_complete_100.bin` are the first 100 packets extracted from `bins/serialized_shreds.bin` and `bins/serialized_shreds_data_complete_test.bin` in [`jito-labs/shredstream-proxy`](https://github.com/jito-labs/shredstream-proxy/tree/master/bins) (git-lfs blobs, ~58 MB and ~175 MB respectively, captured mainnet shreds).

Format: borsh-serialized `Vec<Vec<u8>>` — a `u32` count, then `(u32 len, bytes)` per packet.

Size distribution in the source files:
- 1228 bytes — coding shreds
- 1203 bytes — data shreds
- 23 bytes — heartbeat/sentinel packets

`shreds_100.bin` contains a mix of all three. The first ~50 packets are data shreds; coding shreds appear toward the end.

`shreds_fec_complete.bin` is the data + coding shreds of the first 3 *complete* FEC sets (all data and all coding shreds for a `(slot, fec_set_index)`) found in a captured mainnet pcap. Unlike the 100-shred fixtures it contains complete sets, so `decoder/tests/wire_compat.rs` can verify Reed-Solomon wire-parity on a clean checkout with no external pcap. Same len-prefixed format.

License: jito-labs/shredstream-proxy is Apache-2.0. These fixtures are captured wire bytes, not original work — re-distribution under the same license is preserved by attribution here.

`alpenglow_slot_data.bin` is every data shred (320, index order, no coding shreds) of mainnet slot 461817150, captured on 2026-10-26 from a validator's retransmit feed after Alpenglow went live. Shred 0 opens the slot with a `BlockHeader` block marker and the slot carries a `BlockFooter` before its closing tick batch; `decoder/tests/alpenglow_block_markers.rs` walks it. Same len-prefixed format.

`alpenglow_footer_set.bin` is the 32 coding shreds of slot 461817150's footer FEC set (index 256), followed by that set's first data shred — the one carrying the `BlockFooter` marker. `alpenglow_block_markers.rs` rebuilds the footer from the coding shreds alone. Same len-prefixed format.
