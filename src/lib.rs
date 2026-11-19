//! dnsr: a recursive DNS resolver written from scratch.
//!
//! * [`wire`]: RFC 1035 message encoding and decoding, with name compression.
//! * [`net`]: one query to one server over UDP, TCP on truncation, and
//!   response matching (the spoofing defence).
//! * [`cache`]: TTL cache with RFC 2308 negative caching.
//! * [`resolver`]: iterative resolution from the root hints.
//! * [`server`]: a small UDP server answering stub queries.

pub mod cache;
pub mod net;
pub mod resolver;
pub mod server;
pub mod wire;

pub use resolver::{Config, Outcome, Resolution, ResolveError, Resolver, Trace};
pub use wire::{Message, Name, RType, Record};
