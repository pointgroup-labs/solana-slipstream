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
        .compile_protos(&["../../proto/tx_streamer.proto"], &["../../proto/"])?;

    tonic_prost_build::configure()
        .build_server(false)
        .build_client(true)
        .compile_protos(
            &[
                "../../proto/jito/auth.proto",
                "../../proto/jito/shredstream.proto",
                "../../proto/jito/shared.proto",
            ],
            &["../../proto/jito/"],
        )?;

    println!("cargo:rerun-if-changed=../../proto/tx_streamer.proto");
    println!("cargo:rerun-if-changed=../../proto/jito/auth.proto");
    println!("cargo:rerun-if-changed=../../proto/jito/shredstream.proto");
    println!("cargo:rerun-if-changed=../../proto/jito/shared.proto");

    Ok(())
}
