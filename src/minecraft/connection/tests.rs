use proptest::prelude::*;

use super::*;
use crate::minecraft::test_handshake as handshake;

const MAX: u32 = 16 * 1024 * 1024;

#[derive(Default)]
struct Recorded {
    selected: Vec<u32>,
    opaque: u32,
    encryption: u32,
    keepalives: Vec<bool>,
}

impl Events for Recorded {
    fn profile_selected(&mut self, profile: &'static Profile) {
        self.selected.push(profile.protocol_version);
    }
    fn opaque_transition(&mut self) {
        self.opaque += 1;
    }
    fn encryption_opaque_transition(&mut self) {
        self.encryption += 1;
    }
    fn keepalive_proxied(&mut self, _profile: &'static Profile, play: bool) {
        self.keepalives.push(play);
    }
}

fn profile(protocol: u32) -> &'static Profile {
    versions::ALL
        .iter()
        .find(|p| p.protocol_version == protocol)
        .unwrap()
}

/// A payloadless frame for `id`, with the compression marker when `marker`.
fn control(id: u8, marker: bool) -> Vec<u8> {
    if marker { vec![2, 0, id] } else { vec![1, id] }
}

fn keepalive(id: u8, value: u8) -> Vec<u8> {
    vec![0x0a, 0x00, id, value, 1, 2, 3, 4, 5, 6, 7]
}

fn framed(protocol: u32) -> (Connection, Recorded) {
    let mut connection = Connection::with_observers(true, MAX, false);
    let mut events = Recorded::default();
    connection.on_browser(&handshake(protocol, "localhost", 2), &mut events);
    assert!(connection.is_framed());
    (connection, events)
}

/// Runs a server stream through `on_server` like the pump does.
fn pump_server(
    connection: &mut Connection,
    chunks: &[Vec<u8>],
    events: &mut Recorded,
) -> (Vec<u8>, Vec<[u8; 11]>, usize) {
    let mut rx: Vec<u8> = Vec::new();
    let mut forwarded = Vec::new();
    let mut replies = Vec::new();
    let mut plan = Vec::new();
    for chunk in chunks {
        rx.extend_from_slice(chunk);
        let held = connection.on_server(&rx, &mut plan, events);
        for segment in &plan {
            match segment {
                Segment::Forward(range) => forwarded.extend_from_slice(&rx[range.clone()]),
                Segment::Excise { reply, .. } => replies.push(*reply),
            }
        }
        let keep = rx.len() - held;
        rx.drain(..keep);
    }
    (forwarded, replies, rx.len())
}

#[test]
fn transcript_for_every_profile() {
    for profile in versions::ALL {
        for marker in [false, true] {
            let (mut connection, mut events) = framed(profile.protocol_version);
            assert_eq!(events.selected, vec![profile.protocol_version]);
            assert_eq!(connection.phase(), Phase::Login);
            // A keepalive in LOGIN uses the configuration ids (Q3).
            let (_, replies, _) = pump_server(&mut connection, &[keepalive(4, 9)], &mut events);
            assert_eq!(replies.len(), 1);
            connection.on_browser(
                &control(profile.login.serverbound_login_acknowledged, marker),
                &mut events,
            );
            assert_eq!(connection.phase(), Phase::Configuration);
            connection.on_browser(
                &control(profile.configuration.serverbound_finish, marker),
                &mut events,
            );
            assert_eq!(connection.phase(), Phase::Play);
            assert_eq!(connection.configuration_cycles(), 1);
            match profile.play.serverbound_client_tick_end {
                None => assert_eq!(connection.tick_frame(), None),
                Some(id) => assert_eq!(connection.tick_frame(), Some(&control(id, marker)[..])),
            }
            // PLAY keepalive is answered with the serverbound PLAY id.
            let (forwarded, replies, held) = pump_server(
                &mut connection,
                &[keepalive(profile.play.clientbound_keep_alive, 1)],
                &mut events,
            );
            assert!(forwarded.is_empty() && held == 0);
            assert_eq!(replies[0][2], profile.play.serverbound_keep_alive);
            // A configuration keepalive id in PLAY is forwarded unchanged.
            let ka = keepalive(profile.configuration.clientbound_keep_alive, 1);
            if profile.configuration.clientbound_keep_alive != profile.play.clientbound_keep_alive {
                let (forwarded, replies, _) =
                    pump_server(&mut connection, std::slice::from_ref(&ka), &mut events);
                assert_eq!((forwarded, replies.len()), (ka.clone(), 0));
            }
            // Reconfiguration: server start, browser ack, finish again.
            pump_server(
                &mut connection,
                &[control(
                    profile.play.clientbound_start_configuration,
                    marker,
                )],
                &mut events,
            );
            assert_eq!(connection.phase(), Phase::Reconfiguring);
            assert!(!connection.stall_armed());
            connection.on_browser(
                &control(profile.play.serverbound_configuration_acknowledged, marker),
                &mut events,
            );
            assert_eq!(connection.phase(), Phase::Configuration);
            connection.on_browser(
                &control(profile.configuration.serverbound_finish, marker),
                &mut events,
            );
            assert_eq!(
                (connection.phase(), connection.configuration_cycles()),
                (Phase::Play, 2)
            );
            assert_eq!(
                connection.stall_armed(),
                profile.play.serverbound_client_tick_end.is_some()
            );
            assert_eq!(events.opaque, 0);
        }
    }
}

#[test]
fn online_mode_encryption_turns_opaque() {
    let (mut connection, mut events) = framed(767);
    // Encryption request (login id 1) with a body.
    pump_server(&mut connection, &[vec![3, 0x01, 0x00, 0x00]], &mut events);
    assert!(connection.encryption_pending());
    connection.on_browser(&[0x05, 0x01, 1, 2, 3, 4], &mut events);
    assert!(connection.is_opaque());
    assert_eq!((events.opaque, events.encryption), (1, 1));
    let (forwarded, replies, _) = pump_server(&mut connection, &[keepalive(4, 1)], &mut events);
    assert_eq!((forwarded.len(), replies.len()), (11, 0));
}

#[test]
fn unknown_protocol_and_garbage_stay_opaque() {
    let mut connection = Connection::with_observers(true, MAX, false);
    let mut events = Recorded::default();
    connection.on_browser(&handshake(1, "x", 2), &mut events);
    assert!(connection.is_opaque());
    assert_eq!(events.opaque, 1);
    let mut connection = Connection::with_observers(true, MAX, false);
    connection.on_browser(&[0x03, 0x05, 0x00, 0x00], &mut events);
    assert!(connection.is_opaque());
    let mut connection = Connection::with_observers(true, MAX, false);
    connection.on_browser(&vec![0x00; 5000], &mut events);
    assert!(connection.is_opaque());
    let mut connection = Connection::with_observers(false, MAX, false);
    connection.on_browser(&handshake(767, "x", 2), &mut events);
    assert!(connection.is_opaque() && !connection.is_framed());
}

#[test]
fn invalid_frame_in_either_direction_turns_the_tunnel_opaque() {
    let (mut connection, mut events) = framed(774);
    connection.on_browser(&[0x80, 0x80, 0x80, 0x80, 0x80], &mut events);
    assert!(connection.is_opaque());
    let (mut connection, mut events) = framed(774);
    pump_server(
        &mut connection,
        &[vec![0xff, 0xff, 0xff, 0xff, 0x7f]],
        &mut events,
    );
    assert!(connection.is_opaque());
    assert_eq!(events.opaque, 1);
}

#[test]
fn holds_at_most_ten_candidate_bytes() {
    let (mut connection, mut events) = framed(767);
    let frame = keepalive(4, 3);
    for split in 1..11 {
        let (mut c, mut e) = framed(767);
        let (forwarded, replies, held) = pump_server(&mut c, &[frame[..split].to_vec()], &mut e);
        assert_eq!((forwarded.len(), replies.len(), held), (0, 0, split));
        let (_, replies, held) = pump_server(
            &mut c,
            &[frame[..split].to_vec(), frame[split..].to_vec()],
            &mut e,
        );
        let _ = (replies, held);
    }
    // A frame that starts like a keepalive but is not one is released.
    let (forwarded, replies, held) = pump_server(&mut connection, &[vec![0x0a, 0x01]], &mut events);
    assert_eq!((forwarded.len(), replies.len(), held), (2, 0, 0));
}

#[test]
fn steady_state_forwarding_does_not_allocate() {
    let (mut connection, mut events) = framed(774);
    let p = profile(774);
    connection.on_browser(
        &control(p.login.serverbound_login_acknowledged, true),
        &mut events,
    );
    connection.on_browser(
        &control(p.configuration.serverbound_finish, true),
        &mut events,
    );
    let mut stream = Vec::new();
    for index in 0..10_000u32 {
        match index % 3 {
            0 => stream.extend_from_slice(&keepalive(p.play.clientbound_keep_alive, index as u8)),
            1 => stream.extend_from_slice(&[0x05, 0x00, 0x30, 1, 2, 3]),
            _ => stream.extend_from_slice(&[0x02, 0x00, 0x31]),
        }
    }
    let browser = [0x03, 0x00, 0x33, 0x01];
    let mut plan = Vec::with_capacity(20_000);
    let mut events = ();
    let before = crate::minecraft::connection::tests::allocations();
    for chunk in stream.chunks(4096) {
        connection.on_server(chunk, &mut plan, &mut events);
        connection.on_browser(&browser, &mut events);
    }
    assert_eq!(crate::minecraft::connection::tests::allocations(), before);
}

proptest! {
    /// Browser-bound bytes are the server bytes minus exactly the
    /// answered keepalives, for any chunking; replies keep excision order.
    #[test]
    fn server_to_browser_transparency(
        frames in prop::collection::vec(0u8..6, 0..60),
        cuts in prop::collection::vec(1usize..40, 0..80),
        protocol_index in 0usize..4,
    ) {
        let p = versions::ALL[protocol_index];
        let (mut connection, mut events) = framed(p.protocol_version);
        connection.on_browser(&control(p.login.serverbound_login_acknowledged, true), &mut events);
        connection.on_browser(&control(p.configuration.serverbound_finish, true), &mut events);
        let mut stream = Vec::new();
        let mut expected_forward = Vec::new();
        let mut expected_replies = Vec::new();
        for (index, kind) in frames.iter().enumerate() {
            let frame = match kind {
                0 => keepalive(p.play.clientbound_keep_alive, index as u8),
                1 => keepalive(p.configuration.clientbound_keep_alive, index as u8),
                2 => vec![0x0a, 0x00, p.play.clientbound_keep_alive.wrapping_add(1), 0, 0, 0, 0, 0, 0, 0, 0],
                3 => vec![0x04, 0x00, 0x10, 0xaa, 0xbb],
                4 => { let mut f = vec![0x82, 0x01, 0x00, 0x20]; f.extend(std::iter::repeat_n(7u8, 128)); f }
                _ => vec![0x01, 0x22],
            };
            stream.extend_from_slice(&frame);
            if *kind == 0 {
                let mut reply = [0; 11];
                reply.copy_from_slice(&frame);
                reply[2] = p.play.serverbound_keep_alive;
                expected_replies.push(reply);
            } else {
                expected_forward.extend_from_slice(&frame);
            }
        }
        let mut chunks = Vec::new();
        let mut rest = &stream[..];
        for cut in cuts {
            if rest.is_empty() { break; }
            let take = cut.min(rest.len());
            chunks.push(rest[..take].to_vec());
            rest = &rest[take..];
        }
        if !rest.is_empty() { chunks.push(rest.to_vec()); }
        let (forwarded, replies, held) = pump_server(&mut connection, &chunks, &mut events);
        prop_assert_eq!(held, 0);
        prop_assert_eq!(forwarded, expected_forward);
        prop_assert_eq!(replies, expected_replies);
    }

    /// Once opaque, nothing changes.
    #[test]
    fn opaque_is_absorbing(inputs in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..32), 0..20)) {
        let mut connection = Connection::with_observers(true, MAX, false);
        let mut events = Recorded::default();
        connection.on_browser(&[0x80, 0x80, 0x80, 0x80, 0x80], &mut events);
        prop_assert!(connection.is_opaque());
        let phase = connection.phase();
        let mut plan = Vec::new();
        for input in &inputs {
            connection.on_browser(input, &mut events);
            let held = connection.on_server(input, &mut plan, &mut events);
            prop_assert_eq!(held, 0);
            if !input.is_empty() {
                prop_assert_eq!(&plan, &vec![Segment::Forward(0..input.len())]);
            }
            prop_assert!(connection.is_opaque());
            prop_assert_eq!(connection.phase(), phase);
            prop_assert_eq!(connection.tick_frame(), None);
        }
        prop_assert_eq!(events.opaque, 1);
    }

    /// Phase and configurationCycles follow the transition table.
    #[test]
    fn phase_model(steps in prop::collection::vec((any::<bool>(), 0u8..4, any::<bool>()), 0..60), protocol_index in 0usize..4) {
        let p = versions::ALL[protocol_index];
        let (mut connection, mut events) = framed(p.protocol_version);
        let mut phase = Phase::Login;
        let mut cycles = 0;
        for (browser, which, marker) in steps {
            if browser {
                let id = [p.login.serverbound_login_acknowledged, p.configuration.serverbound_finish,
                    p.play.serverbound_configuration_acknowledged, 0x30][usize::from(which)];
                connection.on_browser(&control(id, marker), &mut events);
                phase = match phase {
                    Phase::Login if id == p.login.serverbound_login_acknowledged => Phase::Configuration,
                    Phase::Configuration if id == p.configuration.serverbound_finish => { cycles += 1; Phase::Play }
                    Phase::Play | Phase::Reconfiguring if id == p.play.serverbound_configuration_acknowledged => Phase::Configuration,
                    other => other,
                };
            } else {
                let id = [p.play.clientbound_start_configuration, 0x31, 0x32, 0x33][usize::from(which)];
                pump_server(&mut connection, &[control(id, marker)], &mut events);
                if phase == Phase::Play && id == p.play.clientbound_start_configuration {
                    phase = Phase::Reconfiguring;
                }
            }
            prop_assert_eq!(connection.phase(), phase);
            prop_assert_eq!(connection.configuration_cycles(), cycles);
        }
    }

    /// Every partition yields the same frames and validity.
    #[test]
    fn scanner_split_point_equivalence(
        bytes in prop::collection::vec(any::<u8>(), 0..300),
        cuts in prop::collection::vec(1usize..20, 0..40),
        extended in any::<bool>(),
    ) {
        let mut whole = Scanner::new(1024);
        let mut split = Scanner::new(1024);
        if extended { whole.set_extended_id(Some(0x18)); split.set_extended_id(Some(0x18)); }
        let expected = crate::minecraft::frame::tests::scan_all(&mut whole, &[&bytes]);
        let mut chunks: Vec<&[u8]> = Vec::new();
        let mut rest = &bytes[..];
        for cut in cuts {
            if rest.is_empty() { break; }
            let take = cut.min(rest.len());
            chunks.push(&rest[..take]);
            rest = &rest[take..];
        }
        if !rest.is_empty() { chunks.push(rest); }
        let actual = crate::minecraft::frame::tests::scan_all(&mut split, &chunks);
        prop_assert_eq!(actual, expected);
    }
}

// A per-thread counting allocator for the allocation test.
mod counting {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;

    thread_local! {
        static COUNT: Cell<u64> = const { Cell::new(0) };
    }

    pub struct Counting;

    // SAFETY: delegates to the system allocator.
    #[allow(unsafe_code)]
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let _ = COUNT.try_with(|count| count.set(count.get() + 1));
            // SAFETY: same contract as the caller's.
            unsafe { System.alloc(layout) }
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            // SAFETY: same contract as the caller's.
            unsafe { System.dealloc(ptr, layout) }
        }
    }

    #[global_allocator]
    static GLOBAL: Counting = Counting;

    pub fn allocations() -> u64 {
        COUNT.with(Cell::get)
    }
}

pub(crate) use counting::allocations;
