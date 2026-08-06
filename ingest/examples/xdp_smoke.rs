//! End-to-end check of the all-Rust XDP path on a throwaway interface.
//!
//! Proves the aya-built object loads with the aya loader, attaches, and that the
//! maps are writable — without going near a NIC that carries real traffic.
use solana_slipstream_ingest::XdpShredRedirect;

fn main() -> std::io::Result<()> {
    env_logger::init();
    let obj = std::fs::read(
        std::env::args()
            .nth(1)
            .expect("usage: xdp_smoke <object> <iface>"),
    )?;
    let iface = std::env::args().nth(2).expect("iface");

    let mut x = XdpShredRedirect::attach_skb(&obj, &iface)?;
    println!("attached to {iface}");

    println!("redirected before any port: {}", x.redirected(0)?);
    x.add_port(7733)?;
    println!(
        "port added; still redirected: {} (no XSK bound yet)",
        x.redirected(0)?
    );
    x.remove_port(7733)?;
    println!("port removed");
    if std::env::var("HOLD").is_ok() {
        std::thread::sleep(std::time::Duration::from_secs(6));
    }
    Ok(())
}
