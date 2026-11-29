//! Common 5G data shared by the NFs. So far: flow descriptions ([`flow`]),
//! the packet filters of PCC rules, QoS rules and PDRs; and QoS
//! characteristics ([`qos`]).

pub mod flow;
pub mod qos;
