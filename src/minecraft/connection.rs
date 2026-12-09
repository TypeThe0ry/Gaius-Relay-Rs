//! Per-tunnel protocol state: framing mode, phase, keepalive excision and the
//! synthetic tick frame.

use std::ops::Range;

use super::channels::{self, Direction, OBSERVERS};
use super::frame::{FrameInfo, Scanner, Step};
use super::handshake::{Sniff, inspect_handshake, is_definitely_not_handshake};
use super::{Profile, packet_id, payloadless, versions};
use crate::trace_event;

/// The bounded handshake copy.
pub const MAXIMUM_HANDSHAKE_BYTES: usize = 4096;

/// The connection phase (`protocolPhase` in the reference).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Login,
    Configuration,
    Play,
    Reconfiguring,
}

impl Phase {
    pub fn as_str(self) -> &'static str {
        match self {
            Phase::Login => "login",
            Phase::Configuration => "configuration",
            Phase::Play => "play",
            Phase::Reconfiguring => "reconfiguring",
        }
    }
}

/// A packet's `(id, frame bytes)`.
pub type LastPacket = (u8, usize);

/// One step of a server-to-browser forwarding plan over a read buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Segment {
    /// Bytes to send to the browser as one message.
    Forward(Range<usize>),
    /// An answered keepalive: removed from the browser stream, `reply` goes upstream.
    Excise {
        range: Range<usize>,
        reply: [u8; 11],
    },
}

/// Telemetry hooks; every method has a no-op default.
pub trait Events {
    fn profile_selected(&mut self, _profile: &'static Profile) {}
    fn opaque_transition(&mut self) {}
    fn encryption_opaque_transition(&mut self) {}
    fn keepalive_proxied(&mut self, _profile: &'static Profile, _play: bool) {}
    /// A frame that spans more than one read (`server`) or message.
    fn coalesced(&mut self, _server: bool, _frame_bytes: usize) {}
    /// A server frame forwarded to the browser; `start` is its offset in the
    /// current read, `None` when it began in an earlier one.
    fn server_frame(&mut self, _start: Option<usize>) {}
}

impl Events for () {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// `GAIUS_PROXY_KEEPALIVES=0`: never framed (Q5).
    Disabled,
    Sniffing,
    Framed,
    Opaque,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TickFrame {
    bytes: [u8; 3],
    len: u8,
}

#[derive(Debug)]
struct Tracker {
    mode: Mode,
    profile: Option<&'static Profile>,
    phase: Phase,
    encryption_pending: bool,
    tick_frame: Option<TickFrame>,
    stall_armed: bool,
    play_started: bool,
    configuration_cycles: u32,
    sniff: Vec<u8>,
    maximum_frame_bytes: u32,
    observers_enabled: bool,
    opaque_counted: bool,
    encryption_counted: bool,
    last_client_play: Option<(u8, usize)>,
    last_server_play: Option<(u8, usize)>,
}

/// The sans-IO connection tracker of one tunnel.
#[derive(Debug)]
pub struct Connection {
    tracker: Tracker,
    browser: Scanner,
    server: Scanner,
}

impl Connection {
    pub fn new(proxy_keepalives: bool, maximum_frame_bytes: u32) -> Self {
        Self::with_observers(
            proxy_keepalives,
            maximum_frame_bytes,
            OBSERVERS.iter().any(|observer| observer.enabled()),
        )
    }

    pub fn with_observers(
        proxy_keepalives: bool,
        maximum_frame_bytes: u32,
        observers_enabled: bool,
    ) -> Self {
        Self {
            tracker: Tracker {
                mode: if proxy_keepalives {
                    Mode::Sniffing
                } else {
                    Mode::Disabled
                },
                profile: None,
                phase: Phase::Login,
                encryption_pending: false,
                tick_frame: None,
                stall_armed: false,
                play_started: false,
                configuration_cycles: 0,
                sniff: Vec::new(),
                maximum_frame_bytes,
                observers_enabled,
                opaque_counted: false,
                encryption_counted: false,
                last_client_play: None,
                last_server_play: None,
            },
            browser: Scanner::new(maximum_frame_bytes),
            server: Scanner::new(maximum_frame_bytes),
        }
    }

    pub fn phase(&self) -> Phase {
        self.tracker.phase
    }

    pub fn profile(&self) -> Option<&'static Profile> {
        self.tracker.profile
    }

    pub fn is_framed(&self) -> bool {
        self.tracker.mode == Mode::Framed
    }

    pub fn is_opaque(&self) -> bool {
        matches!(self.tracker.mode, Mode::Opaque | Mode::Disabled)
    }

    pub fn configuration_cycles(&self) -> u32 {
        self.tracker.configuration_cycles
    }

    pub fn encryption_pending(&self) -> bool {
        self.tracker.encryption_pending
    }

    /// Whether the stall watchdog is armed.
    pub fn stall_armed(&self) -> bool {
        self.tracker.stall_armed
    }

    /// The tick frame to queue while the browser is stalled in Play.
    pub fn tick_frame(&self) -> Option<&[u8]> {
        if !self.tracker.stall_armed || self.tracker.phase != Phase::Play {
            return None;
        }
        self.tracker
            .tick_frame
            .as_ref()
            .map(|tick| &tick.bytes[..usize::from(tick.len)])
    }

    /// The last PLAY packet each way as `(server, client)`, for the close trace.
    pub fn last_play_packets(&self) -> (Option<LastPacket>, Option<LastPacket>) {
        (self.tracker.last_server_play, self.tracker.last_client_play)
    }

    /// Bytes the browser-side scanner carries between messages.
    pub fn handshake_copy_len(&self) -> usize {
        self.tracker.sniff.len()
    }

    /// Inspects one browser binary message. The caller forwards it unchanged.
    pub fn on_browser(&mut self, data: &[u8], events: &mut impl Events) {
        let tracker = &mut self.tracker;
        match tracker.mode {
            Mode::Disabled | Mode::Opaque => return,
            Mode::Sniffing | Mode::Framed => {}
        }
        if tracker.encryption_pending {
            tracker.make_opaque(
                true,
                "disabled keepalive proxy after login encryption response",
                events,
            );
            return;
        }
        let mut remainder = data;
        if tracker.mode == Mode::Sniffing {
            match tracker.sniff(data, events) {
                Some(offset) => remainder = &data[offset..],
                None => return,
            }
        }
        self.scan_browser(remainder, events);
    }

    /// Plans the forwarding of `data` (the whole read buffer, starting with
    /// any bytes held from the previous call). Returns how many trailing bytes
    /// are held back as a keepalive candidate (≤ 10).
    pub fn on_server(
        &mut self,
        data: &[u8],
        plan: &mut Vec<Segment>,
        events: &mut impl Events,
    ) -> usize {
        plan.clear();
        if self.tracker.mode != Mode::Framed {
            if !data.is_empty() {
                plan.push(Segment::Forward(0..data.len()));
            }
            return 0;
        }
        let Connection {
            tracker,
            server,
            browser,
        } = self;
        server.begin_chunk();
        let mut pos = 0;
        let mut forwarded = 0;
        let mut held = 0;
        loop {
            let changed = match server.step(data, &mut pos) {
                Step::Frame(info) => {
                    if let Some(start) = info.start
                        && let Some((reply_id, play)) = tracker.keepalive_candidate(data, &info)
                    {
                        if start + 11 <= data.len() {
                            if start > forwarded {
                                plan.push(Segment::Forward(forwarded..start));
                            }
                            let mut reply = [0u8; 11];
                            reply.copy_from_slice(&data[start..start + 11]);
                            reply[2] = reply_id;
                            plan.push(Segment::Excise {
                                range: start..start + 11,
                                reply,
                            });
                            forwarded = start + 11;
                            let profile = tracker.profile.expect("framed tunnels have a profile");
                            events.keepalive_proxied(profile, play);
                            trace_event!(
                                "proxied {} keepalive profile={}",
                                if play { "play" } else { "configuration" },
                                profile.protocol_version
                            );
                            continue;
                        }
                        held = data.len() - start;
                        if start > forwarded {
                            plan.push(Segment::Forward(forwarded..start));
                        }
                        forwarded = data.len();
                        server.reset_to_boundary();
                        break;
                    }
                    events.server_frame(info.start);
                    if info
                        .start
                        .is_none_or(|start| start + info.frame_len() > data.len())
                    {
                        events.coalesced(true, info.frame_len());
                    }
                    tracker.on_server_frame(&info)
                }
                Step::NeedMore { pending } => {
                    if let Some(info) = pending
                        && let Some(start) = info.start
                        && tracker.keepalive_candidate(data, &info).is_some()
                    {
                        held = data.len() - start;
                        if start > forwarded {
                            plan.push(Segment::Forward(forwarded..start));
                        }
                        forwarded = data.len();
                        server.reset_to_boundary();
                    }
                    break;
                }
                Step::Invalid { .. } => {
                    tracker.make_opaque(
                        false,
                        "disabled keepalive proxy for opaque server traffic",
                        events,
                    );
                    break;
                }
            };
            if changed {
                tracker.sync_extended(browser, server);
            }
        }
        if forwarded < data.len() {
            plan.push(Segment::Forward(forwarded..data.len()));
        }
        held
    }

    fn scan_browser(&mut self, data: &[u8], events: &mut impl Events) {
        let Connection {
            tracker,
            server,
            browser,
        } = self;
        browser.begin_chunk();
        let mut pos = 0;
        loop {
            let changed = match browser.step(data, &mut pos) {
                Step::Frame(info) => {
                    if info
                        .start
                        .is_none_or(|start| start + info.frame_len() > data.len())
                    {
                        events.coalesced(false, info.frame_len());
                    }
                    tracker.on_browser_frame(&info)
                }
                Step::NeedMore { .. } => break,
                Step::Invalid { .. } => {
                    tracker.make_opaque(
                        false,
                        "disabled keepalive proxy for opaque client traffic",
                        events,
                    );
                    break;
                }
            };
            if changed {
                tracker.sync_extended(browser, server);
            }
        }
    }
}

impl Tracker {
    /// Feeds the handshake sniffer; returns the offset in `data` where framed
    /// scanning starts, or `None` while sniffing or after an opaque outcome.
    fn sniff(&mut self, data: &[u8], events: &mut impl Events) -> Option<usize> {
        let prior = self.sniff.len();
        let outcome = if prior + data.len() > MAXIMUM_HANDSHAKE_BYTES {
            if prior == 0 && is_definitely_not_handshake(data) {
                None
            } else {
                Some(Sniff::Opaque)
            }
        } else {
            self.sniff.extend_from_slice(data);
            if is_definitely_not_handshake(&self.sniff) {
                None
            } else {
                Some(inspect_handshake(&self.sniff, self.maximum_frame_bytes))
            }
        };
        match outcome {
            Some(Sniff::Incomplete) => None,
            None => {
                // The reference's "raw" outcome: opaque without a trace line.
                self.sniff = Vec::new();
                self.mode = Mode::Opaque;
                self.count_opaque(false, events);
                None
            }
            Some(Sniff::Opaque) => {
                self.sniff = Vec::new();
                self.mode = Mode::Opaque;
                self.count_opaque(false, events);
                trace_event!(
                    "disabled profile-aware rewrites for opaque or malformed Minecraft traffic"
                );
                None
            }
            Some(Sniff::Complete {
                protocol_version,
                frame_len,
            }) => {
                self.sniff = Vec::new();
                match versions::ALL
                    .iter()
                    .find(|profile| profile.protocol_version == protocol_version)
                {
                    None => {
                        self.mode = Mode::Opaque;
                        self.count_opaque(false, events);
                        trace_event!(
                            "disabled profile-aware rewrites for unsupported Minecraft protocol {protocol_version}"
                        );
                        None
                    }
                    Some(profile) => {
                        self.mode = Mode::Framed;
                        self.profile = Some(profile);
                        events.profile_selected(profile);
                        trace_event!(
                            "enabled framed keepalive proxy for Minecraft {}",
                            profile.name
                        );
                        Some(frame_len - prior)
                    }
                }
            }
        }
    }

    fn count_opaque(&mut self, encryption: bool, events: &mut impl Events) {
        if !self.opaque_counted {
            self.opaque_counted = true;
            events.opaque_transition();
        }
        if encryption && !self.encryption_counted {
            self.encryption_counted = true;
            events.encryption_opaque_transition();
        }
    }

    fn make_opaque(&mut self, encryption: bool, reason: &str, events: &mut impl Events) {
        self.mode = Mode::Opaque;
        self.profile = None;
        self.stall_armed = false;
        if encryption {
            self.encryption_pending = false;
        }
        self.count_opaque(encryption, events);
        trace_event!("{reason}");
    }

    fn sync_extended(&self, browser: &mut Scanner, server: &mut Scanner) {
        let play = self.phase == Phase::Play && self.observers_enabled;
        let profile = self.profile;
        browser.set_extended_id(
            profile
                .filter(|_| play)
                .map(|p| p.play.serverbound_custom_payload),
        );
        server.set_extended_id(
            profile
                .filter(|_| play)
                .map(|p| p.play.clientbound_custom_payload),
        );
    }

    /// `Some((reply id, play))` when `info` is (so far) a compressed 11-byte
    /// keepalive the relay answers in the current phase.
    fn keepalive_candidate(&self, data: &[u8], info: &FrameInfo<'_>) -> Option<(u8, bool)> {
        let profile = self.profile?;
        let start = info.start?;
        if info.header_len != 1 || info.body_len != 10 || data.get(start) != Some(&0x0a) {
            return None;
        }
        if let Some(&marker) = info.prefix.first()
            && marker != 0
        {
            return None;
        }
        let Some(&id) = info.prefix.get(1) else {
            // Not yet known; a keepalive is still possible in either phase set.
            return self
                .keepalive_reply(profile.configuration.clientbound_keep_alive, profile)
                .or_else(|| self.keepalive_reply(profile.play.clientbound_keep_alive, profile));
        };
        self.keepalive_reply(id, profile)
    }

    fn keepalive_reply(&self, id: u8, profile: &Profile) -> Option<(u8, bool)> {
        match self.phase {
            Phase::Login | Phase::Configuration | Phase::Reconfiguring
                if id == profile.configuration.clientbound_keep_alive =>
            {
                Some((profile.configuration.serverbound_keep_alive, false))
            }
            Phase::Play if id == profile.play.clientbound_keep_alive => {
                Some((profile.play.serverbound_keep_alive, true))
            }
            _ => None,
        }
    }

    /// Applies one server frame; returns whether the phase changed.
    fn on_server_frame(&mut self, info: &FrameInfo<'_>) -> bool {
        let Some(profile) = self.profile else {
            return false;
        };
        let body = info.prefix;
        let mut changed = false;
        if self.phase == Phase::Play {
            self.last_server_play = packet_id(body).map(|id| (id, info.frame_len()));
            if payloadless(
                body,
                info.body_len,
                profile.play.clientbound_start_configuration,
            ) {
                self.phase = Phase::Reconfiguring;
                self.stall_armed = false;
                changed = true;
                trace_event!("server started PLAY to CONFIGURATION transition");
            }
        }
        if self.phase == Phase::Login
            && packet_id(body) == Some(profile.login.clientbound_encryption_request)
        {
            self.encryption_pending = true;
        }
        if self.phase == Phase::Play
            && self.observers_enabled
            && packet_id(body) == Some(profile.play.clientbound_custom_payload)
        {
            channels::dispatch(
                OBSERVERS,
                Direction::Clientbound,
                self.phase,
                body,
                info.body_len,
            );
        }
        changed
    }

    /// Applies one browser frame; returns whether the phase changed.
    fn on_browser_frame(&mut self, info: &FrameInfo<'_>) -> bool {
        let Some(profile) = self.profile else {
            return false;
        };
        let body = info.prefix;
        let len = info.body_len;
        let mut changed = false;
        if self.phase == Phase::Login
            && payloadless(body, len, profile.login.serverbound_login_acknowledged)
        {
            self.phase = Phase::Configuration;
            changed = true;
            trace_event!("login acknowledged; entered CONFIGURATION");
        } else if self.phase == Phase::Configuration
            && payloadless(body, len, profile.configuration.serverbound_finish)
        {
            self.configuration_cycles = self.configuration_cycles.saturating_add(1);
            self.phase = Phase::Play;
            changed = true;
            let marker = body.first() == Some(&0);
            self.tick_frame = profile
                .play
                .serverbound_client_tick_end
                .map(|id| TickFrame::payloadless(id, marker));
            if !self.play_started {
                self.play_started = true;
                trace_event!("armed synthetic play tick for initial spawn");
            } else {
                trace_event!(
                    "re-entered PLAY after configuration cycle {}",
                    self.configuration_cycles
                );
            }
            if self.tick_frame.is_some() {
                self.stall_armed = true;
            }
        } else if matches!(self.phase, Phase::Play | Phase::Reconfiguring)
            && payloadless(
                body,
                len,
                profile.play.serverbound_configuration_acknowledged,
            )
        {
            self.phase = Phase::Configuration;
            self.stall_armed = false;
            changed = true;
            trace_event!("client acknowledged PLAY to CONFIGURATION transition");
        }
        if self.phase == Phase::Play {
            if let Some(id) = packet_id(body) {
                self.last_client_play = Some((id, info.frame_len()));
            }
            if let Some(tick) = profile.play.serverbound_client_tick_end
                && payloadless(body, len, tick)
            {
                let mut bytes = [len as u8, 0, 0];
                bytes[1..1 + len].copy_from_slice(&body[..len]);
                self.tick_frame = Some(TickFrame {
                    bytes,
                    len: (1 + len) as u8,
                });
                trace_event!("observed play tick for stall proxy");
            }
            if self.observers_enabled
                && packet_id(body) == Some(profile.play.serverbound_custom_payload)
            {
                channels::dispatch(OBSERVERS, Direction::Serverbound, self.phase, body, len);
            }
        }
        changed
    }
}

impl TickFrame {
    fn payloadless(id: u8, marker: bool) -> Self {
        if marker {
            Self {
                bytes: [2, 0, id],
                len: 3,
            }
        } else {
            Self {
                bytes: [1, id, 0],
                len: 2,
            }
        }
    }
}

#[cfg(test)]
mod tests;
