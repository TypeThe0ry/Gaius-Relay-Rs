use crate::minecraft::Profile;

const fn str_eq(left: &str, right: &str) -> bool {
    let (left, right) = (left.as_bytes(), right.as_bytes());
    if left.len() != right.len() {
        return false;
    }
    let mut index = 0;
    while index < left.len() {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    true
}

const fn ids_below_0x80(profile: &Profile) -> bool {
    let ids = [
        profile.login.clientbound_encryption_request,
        profile.login.serverbound_hello,
        profile.login.serverbound_login_acknowledged,
        profile.configuration.clientbound_keep_alive,
        profile.configuration.serverbound_keep_alive,
        profile.configuration.serverbound_finish,
        profile.play.clientbound_keep_alive,
        profile.play.clientbound_start_configuration,
        profile.play.clientbound_custom_payload,
        profile.play.serverbound_keep_alive,
        profile.play.serverbound_custom_payload,
        profile.play.serverbound_configuration_acknowledged,
    ];
    let mut index = 0;
    while index < ids.len() {
        if ids[index] >= 0x80 {
            return false;
        }
        index += 1;
    }
    if let Some(id) = profile.play.serverbound_client_tick_end
        && id >= 0x80
    {
        return false;
    }
    if let Some(id) = profile.skin_login_hello
        && id >= 0x80
    {
        return false;
    }
    true
}

/// Whether every id in `ids` differs from the others.
const fn distinct(ids: &[u8]) -> bool {
    let mut index = 0;
    while index < ids.len() {
        let mut other = index + 1;
        while other < ids.len() {
            if ids[index] == ids[other] {
                return false;
            }
            other += 1;
        }
        index += 1;
    }
    true
}

/// Whether the ids the relay acts on are distinct within each phase and
/// direction, so a table typo cannot make it answer or decode the wrong
/// packet. Vanilla ids are unique per phase and direction, so a valid
/// profile always passes. `skin_login_hello` is the hello itself and is not
/// compared.
const fn ids_distinct(profile: &Profile) -> bool {
    let login = &profile.login;
    let configuration = &profile.configuration;
    let play = &profile.play;
    if !distinct(&[
        login.serverbound_hello,
        login.serverbound_login_acknowledged,
    ]) || !distinct(&[
        configuration.serverbound_keep_alive,
        configuration.serverbound_finish,
    ]) || !distinct(&[
        play.clientbound_keep_alive,
        play.clientbound_start_configuration,
        play.clientbound_custom_payload,
    ]) {
        return false;
    }
    let serverbound = [
        play.serverbound_keep_alive,
        play.serverbound_custom_payload,
        play.serverbound_configuration_acknowledged,
    ];
    match play.serverbound_client_tick_end {
        Some(tick) => distinct(&[serverbound[0], serverbound[1], serverbound[2], tick]),
        None => distinct(&serverbound),
    }
}

/// Rejects non-ascending protocols, duplicate names, ids ≥ 0x80 and two
/// relay ids sharing a value within one phase and direction.
/// Asserted at compile time on `versions::ALL`.
pub const fn check_profiles(profiles: &[&Profile]) -> Result<(), &'static str> {
    let mut index = 0;
    while index < profiles.len() {
        if !ids_below_0x80(profiles[index]) {
            return Err("profile ids must be single-byte VarInts (< 0x80)");
        }
        if !ids_distinct(profiles[index]) {
            return Err("profile ids must be distinct within each phase and direction");
        }
        if index > 0 && profiles[index - 1].protocol_version >= profiles[index].protocol_version {
            return Err("profiles must have strictly ascending protocol versions");
        }
        let mut other = 0;
        while other < index {
            if str_eq(profiles[other].name, profiles[index].name) {
                return Err("profile names must be unique");
            }
            other += 1;
        }
        index += 1;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::minecraft::versions::ALL;

    #[test]
    fn accepts_the_shipped_list() {
        assert_eq!(check_profiles(ALL), Ok(()));
    }

    #[test]
    fn rejects_bad_lists() {
        let first = *ALL[0];
        let second = *ALL[1];
        assert!(check_profiles(&[&second, &first]).is_err());
        let mut duplicate = second;
        duplicate.name = first.name;
        assert!(check_profiles(&[&first, &duplicate]).is_err());
        let mut wide = first;
        wide.play.clientbound_keep_alive = 0x80;
        assert!(check_profiles(&[&wide]).is_err());
        let mut wide_tick = second;
        wide_tick.play.serverbound_client_tick_end = Some(0x80);
        assert!(check_profiles(&[&wide_tick]).is_err());
    }

    #[test]
    fn rejects_ids_shared_within_a_phase_and_direction() {
        let distinct = Err("profile ids must be distinct within each phase and direction");
        let base = *ALL[1];
        let mut clash = base;
        clash.play.clientbound_keep_alive = clash.play.clientbound_custom_payload;
        assert_eq!(check_profiles(&[&clash]), distinct);
        let mut clash = base;
        clash.play.serverbound_client_tick_end = Some(clash.play.serverbound_keep_alive);
        assert_eq!(check_profiles(&[&clash]), distinct);
        let mut clash = base;
        clash.configuration.serverbound_finish = clash.configuration.serverbound_keep_alive;
        assert_eq!(check_profiles(&[&clash]), distinct);
        let mut clash = base;
        clash.login.serverbound_login_acknowledged = clash.login.serverbound_hello;
        assert_eq!(check_profiles(&[&clash]), distinct);
        // The same id in different directions or phases is legal.
        let mut legal = base;
        legal.play.serverbound_keep_alive = legal.play.clientbound_keep_alive;
        assert_eq!(check_profiles(&[&legal]), Ok(()));
    }
}
