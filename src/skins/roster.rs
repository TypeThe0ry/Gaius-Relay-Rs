//! Per-route skin rosters and the skin-sharing telemetry.

use std::collections::HashMap;
use std::sync::Mutex;

use serde::Serialize;
use serde_json::{Map, Value};
use tokio::sync::mpsc;

use super::SkinDescriptor;
use crate::metrics::Counter;

pub const MAXIMUM_ROSTER_MEMBERS: usize = 256;

/// One tunnel on a route roster.
#[derive(Debug)]
pub struct Member {
    pub tunnel: u64,
    /// The tunnel's control inbox (text frames, delivered before later server bytes).
    pub inbox: mpsc::Sender<String>,
    pub descriptor: Option<SkinDescriptor>,
}

/// What `join` asks the newcomer to send itself.
#[derive(Debug, PartialEq, Eq)]
pub enum Joined {
    /// The route roster is full; nothing was sent and the tunnel is not a member.
    Full,
    /// The `skin-roster` text frame for the newcomer.
    Roster(String),
}

/// Skin-sharing counters (`relaySkinSharing` in the manifest).
#[derive(Debug, Default)]
pub struct Telemetry {
    pub login_identities: Counter,
    pub status_tunnels: Counter,
    pub published: Counter,
    pub cleared: Counter,
    pub roster_messages: Counter,
    pub delivered: Counter,
    pub send_errors: Counter,
    /// Rejection counts in first-seen order, as a JavaScript object keeps them.
    rejected: Mutex<Vec<(&'static str, u64)>>,
}

impl Telemetry {
    pub fn reject(&self, reason: &'static str) {
        let mut rejected = self.rejected.lock().expect("telemetry lock");
        match rejected.iter_mut().find(|(name, _)| *name == reason) {
            Some((_, count)) => *count = (*count + 1).min(crate::metrics::MAX_SAFE_INTEGER),
            None => rejected.push((reason, 1)),
        }
    }

    pub fn rejected(&self) -> Map<String, Value> {
        self.rejected
            .lock()
            .expect("telemetry lock")
            .iter()
            .map(|(name, count)| ((*name).to_string(), Value::from(*count)))
            .collect()
    }
}

#[derive(Serialize)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
enum Announcement<'a> {
    SkinRoster {
        skin_descriptors: Vec<&'a SkinDescriptor>,
    },
    Skin {
        skin_descriptor: &'a SkinDescriptor,
    },
    SkinClear {
        uuid: &'a str,
        username: &'a str,
    },
}

/// The process-wide rosters, keyed by target route.
#[derive(Debug, Default)]
pub struct Rosters {
    routes: Mutex<HashMap<String, Vec<Member>>>,
    pub telemetry: Telemetry,
}

impl Rosters {
    /// Adds a newcomer whose login identity was observed.
    pub fn join(
        &self,
        route: &str,
        tunnel: u64,
        inbox: mpsc::Sender<String>,
        offer: Option<&SkinDescriptor>,
        username: &str,
        uuid: &str,
    ) -> Joined {
        let telemetry = &self.telemetry;
        telemetry.login_identities.inc();
        let descriptor = match offer {
            Some(offer) if offer.username == username && offer.uuid == uuid => Some(offer.clone()),
            Some(_) => {
                telemetry.reject("identity-mismatch");
                None
            }
            None => None,
        };
        let mut routes = self.routes.lock().expect("roster lock");
        let roster = routes.entry(route.to_string()).or_default();
        if roster.len() >= MAXIMUM_ROSTER_MEMBERS {
            telemetry.reject("roster-full");
            return Joined::Full;
        }
        let members: Vec<&SkinDescriptor> = roster
            .iter()
            .filter_map(|member| member.descriptor.as_ref())
            .collect();
        let count = members.len() as u64;
        let roster_message = serde_json::to_string(&Announcement::SkinRoster {
            skin_descriptors: members,
        })
        .expect("serializable");
        telemetry.roster_messages.inc();
        telemetry.delivered.add(count);
        let announcement = match &descriptor {
            Some(descriptor) => Announcement::Skin {
                skin_descriptor: descriptor,
            },
            None => Announcement::SkinClear { uuid, username },
        };
        let announcement = serde_json::to_string(&announcement).expect("serializable");
        for member in roster.iter() {
            match member.inbox.try_send(announcement.clone()) {
                Ok(()) => {
                    if descriptor.is_some() {
                        telemetry.delivered.inc();
                    }
                }
                Err(_) => telemetry.send_errors.inc(),
            }
        }
        if descriptor.is_some() {
            telemetry.published.inc();
        } else {
            telemetry.cleared.inc();
        }
        roster.push(Member {
            tunnel,
            inbox,
            descriptor,
        });
        Joined::Roster(roster_message)
    }

    /// Removes a tunnel and deletes its roster once empty.
    pub fn leave(&self, route: &str, tunnel: u64) {
        let mut routes = self.routes.lock().expect("roster lock");
        if let Some(roster) = routes.get_mut(route) {
            roster.retain(|member| member.tunnel != tunnel);
            if roster.is_empty() {
                routes.remove(route);
            }
        }
    }

    /// `(rosterRoutes, rosterMembers)`.
    pub fn sizes(&self) -> (usize, usize) {
        let routes = self.routes.lock().expect("roster lock");
        (routes.len(), routes.values().map(Vec::len).sum())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn descriptor(name: &str) -> SkinDescriptor {
        SkinDescriptor {
            uuid: crate::skins::offline_player_uuid(name),
            username: name.into(),
            value: "v".into(),
            signature: String::new(),
        }
    }

    #[test]
    fn join_announces_and_leave_deletes() {
        let rosters = Rosters::default();
        let (first_tx, mut first_rx) = mpsc::channel(8);
        let alex = descriptor("Alex");
        let joined = rosters.join("a:1", 1, first_tx, Some(&alex), "Alex", &alex.uuid);
        assert_eq!(
            joined,
            Joined::Roster(r#"{"type":"skin-roster","skinDescriptors":[]}"#.into())
        );
        let (second_tx, _second_rx) = mpsc::channel(8);
        let Joined::Roster(message) = rosters.join("a:1", 2, second_tx, None, "Bob", "00") else {
            panic!("joined");
        };
        assert!(message.contains("\"username\":\"Alex\""));
        assert_eq!(
            first_rx.try_recv().unwrap(),
            r#"{"type":"skin-clear","uuid":"00","username":"Bob"}"#
        );
        assert_eq!(rosters.sizes(), (1, 2));
        rosters.leave("a:1", 1);
        rosters.leave("a:1", 2);
        assert_eq!(rosters.sizes(), (0, 0));
        assert_eq!(rosters.telemetry.published.get(), 1);
        assert_eq!(rosters.telemetry.cleared.get(), 1);
    }
}
