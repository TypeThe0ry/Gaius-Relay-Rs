//! SRV ordering and candidate selection (`main.js:3097-3170`).

use rand::Rng;

use crate::policy;

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct SrvRecord {
    pub name: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub priority: u16,
    #[serde(default)]
    pub weight: u16,
}

/// RFC 2782 order: ascending priority, weighted random inside a priority
/// (uniform when the total weight is zero).
pub fn order_srv_records(records: &[SrvRecord], rng: &mut impl Rng) -> Vec<SrvRecord> {
    let mut priorities: Vec<u16> = records.iter().map(|record| record.priority).collect();
    priorities.sort_unstable();
    priorities.dedup();
    let mut ordered = Vec::with_capacity(records.len());
    for priority in priorities {
        let mut candidates: Vec<&SrvRecord> = records
            .iter()
            .filter(|record| record.priority == priority)
            .collect();
        while !candidates.is_empty() {
            let total: u32 = candidates
                .iter()
                .map(|record| u32::from(record.weight))
                .sum();
            let index = if total == 0 {
                rng.random_range(0..candidates.len())
            } else {
                let mut selected = rng.random::<f64>() * f64::from(total);
                let mut chosen = candidates.len() - 1;
                for (index, candidate) in candidates.iter().enumerate() {
                    selected -= f64::from(candidate.weight);
                    if selected < 0.0 {
                        chosen = index;
                        break;
                    }
                }
                chosen
            };
            ordered.push(candidates.remove(index).clone());
        }
    }
    ordered
}

/// The candidates for `host:port` given SRV `records`: `Err` with
/// the first refusal when every SRV target is refused.
pub fn srv_candidates(
    host: &str,
    port: u16,
    records: &[SrvRecord],
    policy: &policy::Settings,
    rng: &mut impl Rng,
) -> Result<Vec<(String, u16)>, &'static str> {
    if records.is_empty() {
        return Ok(vec![(host.to_string(), port)]);
    }
    let candidates: Vec<(String, u16)> = order_srv_records(records, rng)
        .into_iter()
        .filter(|record| record.name != ".")
        .take(8)
        .map(|record| (record.name, record.port))
        .collect();
    let refusals: Vec<Option<&'static str>> = candidates
        .iter()
        .map(|(host, port)| policy.destination_refusal(host, *port))
        .collect();
    let mut targets: Vec<(String, u16)> = candidates
        .iter()
        .zip(&refusals)
        .filter(|(_, refusal)| refusal.is_none())
        .map(|(candidate, _)| candidate.clone())
        .collect();
    if !candidates.is_empty() && targets.is_empty() {
        return Err(refusals[0].expect("every candidate was refused"));
    }
    if !targets
        .iter()
        .any(|(candidate_host, candidate_port)| candidate_host == host && *candidate_port == port)
    {
        targets.push((host.to_string(), port));
    }
    Ok(targets)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    use super::*;

    fn record(name: &str, priority: u16, weight: u16) -> SrvRecord {
        SrvRecord {
            name: name.into(),
            port: 25565,
            priority,
            weight,
        }
    }

    fn open_policy() -> policy::Settings {
        policy::Settings {
            allowed_origins: vec![],
            allowed_hosts: vec!["*".into()],
            allowed_ports: None,
            allow_private_targets: true,
            access_token: None,
            allowed_resource_pack_hosts: vec![],
            allowed_resource_pack_ports: None,
        }
    }

    #[test]
    fn refusals_fallback_and_append() {
        let mut rng = StdRng::seed_from_u64(1);
        let mut policy = open_policy();
        policy.allowed_hosts = vec!["mc.example".into()];
        let refused = srv_candidates(
            "mc.example",
            25565,
            &[record("other.example", 0, 0)],
            &policy,
            &mut rng,
        );
        assert_eq!(refused, Err("Destination is not allowed"));
        let open = open_policy();
        let appended = srv_candidates(
            "mc.example",
            25565,
            &[record("a.example", 0, 0)],
            &open,
            &mut rng,
        )
        .unwrap();
        assert_eq!(
            appended,
            vec![("a.example".into(), 25565), ("mc.example".into(), 25565)]
        );
        let fallback = srv_candidates("mc.example", 25565, &[], &open, &mut rng).unwrap();
        assert_eq!(fallback, vec![("mc.example".into(), 25565)]);
        let dot =
            srv_candidates("mc.example", 25565, &[record(".", 0, 0)], &open, &mut rng).unwrap();
        assert_eq!(dot, vec![("mc.example".into(), 25565)]);
    }

    #[test]
    fn weights_lead_proportionally() {
        let mut rng = StdRng::seed_from_u64(7);
        let records = [record("heavy", 0, 3), record("light", 0, 1)];
        let mut heavy = 0;
        for _ in 0..4000 {
            if order_srv_records(&records, &mut rng)[0].name == "heavy" {
                heavy += 1;
            }
        }
        assert!((2800..3200).contains(&heavy), "{heavy}");
    }

    proptest! {
        /// Non-decreasing priority, no "." target, at most 8 SRV entries.
        #[test]
        fn srv_ordering(records in prop::collection::vec((0u16..4, 0u16..5, prop::bool::weighted(0.1)), 0..20), seed in any::<u64>()) {
            let records: Vec<SrvRecord> = records.iter().enumerate()
                .map(|(i, (p, w, dot))| record(if *dot { "." } else { ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "p", "q", "r", "s", "t"][i] }, *p, *w))
                .collect();
            let mut rng = StdRng::seed_from_u64(seed);
            let ordered = order_srv_records(&records, &mut rng);
            prop_assert_eq!(ordered.len(), records.len());
            prop_assert!(ordered.windows(2).all(|pair| pair[0].priority <= pair[1].priority));
            let candidates = srv_candidates("orig", 25565, &records, &open_policy(), &mut rng).unwrap();
            prop_assert!(candidates.iter().all(|(name, _)| name != "."));
            let srv_count = candidates.iter().filter(|(name, _)| name != "orig").count();
            prop_assert!(srv_count <= 8);
        }
    }
}
