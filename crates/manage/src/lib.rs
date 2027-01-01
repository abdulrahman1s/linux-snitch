//! Alerts, rules, block lists, profiles and settings: everything in linux-snitch that
//! changes what the service does. The views show a [`State`](snitch_core::protocol::State)
//! and send requests through a [`Backend`]; the service then sends a new state.

mod alert;
pub mod ask;
mod backend;
mod backup;
mod dns;
mod editor;
mod groups;
mod limits;
mod lists;
mod logic;
pub mod look;
mod profiles;
mod rules;
mod settings;
mod tidy;
mod ui;

pub use alert::Alerts;
pub use ask::AskCard;
pub use backend::Backend;
pub use dns::DnsView;
pub use lists::ListsView;
pub use profiles::ProfilesView;
pub use rules::RulesView;
pub use settings::SettingsView;
