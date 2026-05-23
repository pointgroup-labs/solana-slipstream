//! Build script for compiling protobuf definitions.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Compile tx_streamer.proto for gRPC (both server and client)
    tonic_prost_build::configure()
        .bytes("Transaction.signature")
        .bytes("Transaction.data")
        .bytes("Transaction.account_keys")
        .build_server(true)
        .build_client(true)
        .compile_protos(&["proto/tx_streamer.proto"], &["proto/"])?;

    // Compile Jito protos for shredstream heartbeat client
    tonic_prost_build::configure()
        .build_server(false)
        .build_client(true)
        .compile_protos(
            &[
                "proto/jito/auth.proto",
                "proto/jito/shredstream.proto",
                "proto/jito/shared.proto",
            ],
            &["proto/jito/"],
        )?;

    // Rerun if proto files change
    println!("cargo:rerun-if-changed=proto/tx_streamer.proto");
    println!("cargo:rerun-if-changed=proto/jito/auth.proto");
    println!("cargo:rerun-if-changed=proto/jito/shredstream.proto");
    println!("cargo:rerun-if-changed=proto/jito/shared.proto");

    Ok(())
}
