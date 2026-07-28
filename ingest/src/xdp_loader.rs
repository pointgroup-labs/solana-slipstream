//! Load, attach and steer the XDP redirect program that feeds AF_XDP ingest.
//!
//! `afxdp.rs` owns the UMEM and the RX rings; something still has to put a BPF
//! program on the interface and tell it which ports to divert and which queues
//! have a socket. That was left to the operator (`ip link set … xdp obj …` plus
//! `bpftool map update`). This does it in-process instead.
//!
//! Doing it here is not only ergonomics. The program in `bpf/` is built with
//! `aya-ebpf`, which emits its map definitions in the legacy `maps` section —
//! libbpf 1.0+ rejects those outright, so `bpftool` and `ip` cannot load it at
//! all. An aya object needs an aya loader; the two come as a pair.
//!
//! It also keeps the crate's no-libbpf property: `aya` is pure Rust, where
//! shelling out to `ip`/`bpftool` would have pulled libbpf back in through the
//! side door.
//!
//! # Why the maps are populated separately from attaching
//!
//! On a box where the shred consumer shares a NIC with a validator, this program
//! sees every frame on the link — gossip, TVU, repair, RPC. The program's own
//! defence is that it passes everything through unless a port is in
//! `SHRED_PORTS` *and* a socket is in `XSKS_MAP`. Keeping attach and populate as
//! separate calls preserves that: attach first, confirm on live traffic that
//! nothing changed, then add ports. Removing a port reverts that traffic to the
//! kernel path with no detach.

use std::io;

use aya::{
    Ebpf,
    maps::{Array, PerCpuArray, XskMap},
    programs::{Xdp, XdpMode},
};

/// Section name of the program in the compiled object.
const PROG_NAME: &str = "xdp_shred_redirect";

/// A loaded program plus handles to its maps.
///
/// Dropping this detaches the program and frees the maps, which is the desired
/// failure mode: if the process dies, the NIC goes back to the plain kernel path
/// rather than redirecting into rings nobody is draining.
pub struct XdpShredRedirect {
    bpf: Ebpf,
    iface: String,
}

impl XdpShredRedirect {
    /// Load the object and attach it to `iface`.
    ///
    /// `iface` must be a physical device. On a bond, attach once per member: a
    /// frame arrives on a slave, and 802.3ad hashes it across them, so attaching
    /// to the bond device alone would see none of it.
    ///
    /// Tries native (driver) mode first and falls back to SKB mode, because
    /// native is the whole point — SKB mode runs after the kernel has already
    /// built an `sk_buff`, which is most of the cost this is meant to avoid.
    pub fn attach(object: &[u8], iface: &str) -> io::Result<Self> {
        let mut bpf = Ebpf::load(object).map_err(to_io)?;

        let prog: &mut Xdp = bpf
            .program_mut(PROG_NAME)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("no program {PROG_NAME} in object")))?
            .try_into()
            .map_err(to_io)?;
        prog.load().map_err(to_io)?;

        match prog.attach(iface, XdpMode::Driver) {
            Ok(_) => log::info!("XDP attached to {iface} in driver mode"),
            Err(e) => {
                log::warn!("XDP driver mode unavailable on {iface} ({e}); falling back to SKB mode, which forfeits most of the benefit");
                prog.attach(iface, XdpMode::Skb).map_err(to_io)?;
            }
        }

        Ok(Self { bpf, iface: iface.to_string() })
    }

    /// Divert this UDP destination port. Until a port is set the program is a
    /// no-op, whatever else is configured.
    pub fn add_port(&mut self, port: u16) -> io::Result<()> {
        self.set_port(port, 1)?;
        log::info!("XDP on {}: diverting udp/{port}", self.iface);
        Ok(())
    }

    /// Stop diverting a port. Takes effect on the next frame; the program stays
    /// attached, so this is the fast way back to the kernel path.
    pub fn remove_port(&mut self, port: u16) -> io::Result<()> {
        self.set_port(port, 0)?;
        log::info!("XDP on {}: udp/{port} back to the kernel path", self.iface);
        Ok(())
    }

    /// The port table is an array indexed by port number, so enabling and
    /// disabling are the same write with a different value — there is no insert
    /// or remove, and therefore no state where a port is half-configured.
    fn set_port(&mut self, port: u16, on: u8) -> io::Result<()> {
        let mut table: Array<_, u8> =
            Array::try_from(self.bpf.map_mut("PORT_TABLE").ok_or_else(no_map("PORT_TABLE"))?)
                .map_err(to_io)?;
        table.set(port as u32, on, 0).map_err(to_io)
    }

    /// Register an XSK socket's file descriptor against the RX queue it is bound
    /// to. Frames on a queue with no entry here are passed through, so this is
    /// what actually switches a queue over.
    pub fn bind_queue(&mut self, queue: u32, xsk_fd: i32) -> io::Result<()> {
        let mut xsks: XskMap<_> =
            XskMap::try_from(self.bpf.map_mut("XSKS_MAP").ok_or_else(no_map("XSKS_MAP"))?)
                .map_err(to_io)?;
        xsks.set(queue, xsk_fd, 0).map_err(to_io)?;
        log::info!("XDP on {}: queue {queue} bound to an XSK socket", self.iface);
        Ok(())
    }

    /// Frames diverted on `queue` since load. Zero while the program is attached
    /// but not yet steering, which is exactly what should be observed during the
    /// no-op phase of a rollout.
    ///
    /// The counter is per-CPU so the data path never shares a cache line across
    /// cores; the total is only assembled here, off the hot path.
    pub fn redirected(&self, queue: u32) -> io::Result<u64> {
        let counts: PerCpuArray<_, u64> =
            PerCpuArray::try_from(self.bpf.map("REDIRECT_COUNT").ok_or_else(no_map("REDIRECT_COUNT"))?)
                .map_err(to_io)?;
        let per_cpu = counts.get(&queue, 0).map_err(to_io)?;
        Ok(per_cpu.iter().sum())
    }
}

fn no_map(name: &'static str) -> impl Fn() -> io::Error {
    move || io::Error::new(io::ErrorKind::NotFound, format!("map {name} missing from object"))
}

fn to_io<E: std::fmt::Display>(e: E) -> io::Error {
    io::Error::other(e.to_string())
}
