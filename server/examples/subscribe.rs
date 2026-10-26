//! Minimal gRPC subscriber.
//!
//! ```text
//! cargo run -p solana-slipstream --example subscribe -- http://127.0.0.1:50051 [BASE58_ACCOUNT ...]
//! ```
//!
//! Set `TX_STREAMER_AUTH_TOKEN` when the server has `auth_token` configured.

use solana_slipstream_proto::slipstream::StreamTransactionsRequest;
use solana_slipstream_proto::slipstream::slipstream_service_client::SlipstreamServiceClient;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let endpoint = args
        .next()
        .unwrap_or_else(|| "http://127.0.0.1:50051".to_string());
    let accounts: Vec<String> = args.collect();

    let mut client = SlipstreamServiceClient::connect(endpoint).await?;

    let mut request = tonic::Request::new(StreamTransactionsRequest { accounts });
    if let Ok(token) = std::env::var("TX_STREAMER_AUTH_TOKEN") {
        request
            .metadata_mut()
            .insert("authorization", token.parse()?);
    }

    let mut stream = client.stream_transactions(request).await?.into_inner();
    while let Some(tx) = stream.message().await? {
        println!(
            "slot={} sig={} keys={}",
            tx.slot,
            bs58::encode(&tx.signature).into_string(),
            tx.account_keys.len()
        );
    }
    Ok(())
}
