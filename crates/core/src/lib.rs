//! What the service, the command and the window of linux-snitch share. Nothing in
//! here touches the network, and only the client and the demo open a socket.

pub mod about;
pub mod backup;
pub mod blocklist;
pub mod client;
pub mod demo;
pub mod dns;
pub mod exe_icon;
pub mod format;
pub mod group;
pub mod helpers;
pub mod i18n;
pub mod identity;
pub mod limits;
pub mod listed;
pub mod log;
pub mod net;
pub mod notice;
pub mod pause;
pub mod protocol;
pub mod rules;
pub mod tidy;
