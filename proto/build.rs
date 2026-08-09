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
        .compile_protos(&["protos/slipstream.proto"], &["protos/"])?;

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

    // shreder.xyz binary transaction stream: client-only (slipstream is a pure
    // consumer). `.bytes(...)` keeps the two payload fields as `bytes::Bytes`
    // so the raw `VersionedTransaction` bytes reach the emitter zero-copy,
    // matching the slipstream `Transaction.data` hot path.
    tonic_prost_build::configure()
        .bytes("BinaryTransaction.binary_transaction")
        .bytes("BinaryTransaction.signatures")
        .build_server(false)
        .build_client(true)
        .compile_protos(&["protos/shreder_binary.proto"], &["protos/"])?;

    println!("cargo:rerun-if-changed=protos/slipstream.proto");
    println!("cargo:rerun-if-changed=protos/shreder_binary.proto");
    println!("cargo:rerun-if-changed=protos/jito/auth.proto");
    println!("cargo:rerun-if-changed=protos/jito/shredstream.proto");
    println!("cargo:rerun-if-changed=protos/jito/shared.proto");

    Ok(())
}
