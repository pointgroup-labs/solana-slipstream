//! The one message `deshred.rs` needs, so the build does not compile protoc from source.

pub mod shredstream {
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct TraceShred {
        #[prost(string, tag = "1")]
        pub region: ::prost::alloc::string::String,
        #[prost(message, optional, tag = "2")]
        pub created_at: ::core::option::Option<::prost_types::Timestamp>,
        #[prost(uint32, tag = "3")]
        pub seq_num: u32,
    }
}
