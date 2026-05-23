fn main() -> Result<(), Box<dyn std::error::Error>> {
    // `.bytes(...)` makes prost generate `bytes::Bytes` instead of `Vec<u8>`
    // for these fields so the streaming hot path stays zero-copy across the
    // listener -> decoder -> gRPC encode boundary.
    tonic_prost_build::configure()
        .bytes("Transaction.signature")
        .bytes("Transaction.data")
        .bytes("Transaction.account_keys")
        .build_server(true)
        .build_client(true)
        .compile_protos(&["protos/tx_streamer.proto"], &["protos/"])?;

    tonic_prost_build::configure()
        .build_server(false)
        .build_client(true)
        .compile_protos(
            &[
                "protos/jito/auth.proto",
                "protos/jito/shredstream.proto",
                "protos/jito/shared.proto",
            ],
            &["protos/jito/"],
        )?;

    println!("cargo:rerun-if-changed=protos/tx_streamer.proto");
    println!("cargo:rerun-if-changed=protos/jito/auth.proto");
    println!("cargo:rerun-if-changed=protos/jito/shredstream.proto");
    println!("cargo:rerun-if-changed=protos/jito/shared.proto");

    Ok(())
}
