//! Attach to a real NIC with an EMPTY port table, hold briefly, detach.
//!
//! Safe by construction: with no port set the program passes every frame, so
//! this only answers "does it attach in driver mode and does anything change" —
//! the two questions a dummy interface cannot.
//!
//! Time-bounded and detaching on drop, so a lost session or a panic still ends
//! with the NIC back to plain kernel handling.
use solana_slipstream_ingest::XdpShredRedirect;
use std::time::Duration;

fn main() -> std::io::Result<()> {
    env_logger::init();
    let mut a = std::env::args().skip(1);
    let obj = std::fs::read(a.next().expect("usage: <object> <iface> <secs>"))?;
    let iface = a.next().expect("iface");
    let secs: u64 = a
        .next()
        .unwrap_or_else(|| "30".into())
        .parse()
        .unwrap_or(30);

    let x = XdpShredRedirect::attach(&obj, &iface)?;
    println!("ATTACHED {iface}, port table empty; holding {secs}s");
    std::thread::sleep(Duration::from_secs(secs));
    println!(
        "redirected on q0: {} (must be 0 — no port configured)",
        x.redirected(0)?
    );
    drop(x);
    println!("DETACHED {iface}");
    Ok(())
}
