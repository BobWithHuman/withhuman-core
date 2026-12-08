//! The engine's startup, shared by the personal engine (`withhuman-local`) and the company
//! server: its own PostgreSQL (`store`) and the three services that run on it (`parts`).

pub mod parts;
pub mod store;
