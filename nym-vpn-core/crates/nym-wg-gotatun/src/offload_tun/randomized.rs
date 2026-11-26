// Copyright 2026 - Nym Technologies SA <contact@nymtech.net>
// SPDX-License-Identifier: GPL-3.0-only

//! Randomised checks of the merging and the splitting.
//!
//! Generated traffic is merged and split back, and has to come out as the
//! packets that went in. The only thing merging may change is the
//! identification of an IPv4 packet, which the splitting side counts up
//! from the first packet's.
//!
//! `NYM_OFFLOAD_TEST_ROUNDS` multiplies the number of rounds, and
//! `NYM_OFFLOAD_TEST_SEED` picks other traffic.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use gotatun::packet::PacketBufPool;
use rand::{Rng, RngCore, SeedableRng, rngs::StdRng};

use super::{
    packets::{Spec, l4_of, seal, sound},
    *,
};

const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_URG: u8 = 0x20;
const TCP_ECE: u8 = 0x40;

/// The two ends the generated traffic runs between.
#[derive(Clone, Copy)]
pub(super) struct Ends {
    pub v4: (Ipv4Addr, Ipv4Addr),
    pub v6: (Ipv6Addr, Ipv6Addr),
}

impl Default for Ends {
    fn default() -> Self {
        Self {
            v4: (Ipv4Addr::new(203, 0, 113, 9), Ipv4Addr::new(10, 2, 0, 5)),
            v6: ("2001:db8::9".parse().unwrap(), "fd00:2::5".parse().unwrap()),
        }
    }
}

/// What is generated.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    /// Packets a router forwards as they are: complete headers, whatever
    /// the flags, sequence numbers and checksums.
    Forwardable,
    /// Also fragments, IP options, extension headers, lengths that do not
    /// add up, truncated packets and noise.
    Anything,
}

struct Stream {
    /// The headers the next packet carries.
    next: Spec,
    /// Payload of a full packet.
    size: usize,
    timestamp: u32,
}

/// A few TCP and UDP streams, IPv4 and IPv6, taking turns in bursts, with
/// everything in them that keeps a packet from being merged.
pub(super) struct Traffic {
    rng: StdRng,
    streams: Vec<Stream>,
    current: usize,
    kind: Kind,
}

impl Traffic {
    /// Traffic of packets no larger than `mtu`.
    pub fn new(seed: u64, kind: Kind, ends: Ends, mtu: usize) -> Self {
        let mut rng = StdRng::seed_from_u64(seed);
        let count = rng.gen_range(1..=6);
        let streams = (0..count)
            .map(|index| {
                let (source, destination): (IpAddr, IpAddr) = if rng.gen_bool(0.5) {
                    (ends.v4.0.into(), ends.v4.1.into())
                } else {
                    (ends.v6.0.into(), ends.v6.1.into())
                };
                let ports = (40000 + index as u16, 443);
                let mut next = if rng.gen_bool(0.3) {
                    Spec::udp(source, destination, ports)
                } else {
                    Spec::tcp(source, destination, ports)
                };

                let timestamp = rng.r#gen();
                if !next.udp && rng.gen_bool(0.8) {
                    next.options = timestamp_option(timestamp);
                }
                let headers = if next.v6() { 40 } else { 20 }
                    + if next.udp { 8 } else { 20 + next.options.len() };
                // Room above a full packet, for the one that is larger.
                let largest = mtu - headers - 20;
                let size = if rng.gen_bool(0.7) {
                    largest
                } else {
                    rng.gen_range(1..=largest)
                };

                // Now and then close to where the counters wrap.
                next.sequence = if rng.gen_bool(0.2) {
                    u32::MAX - rng.gen_range(0..20_000)
                } else {
                    rng.r#gen()
                };
                next.identification = if rng.gen_bool(0.2) {
                    u16::MAX - rng.gen_range(0..40)
                } else {
                    rng.r#gen()
                };
                next.acknowledgement = rng.r#gen();
                next.dont_fragment = rng.gen_bool(0.8);

                Stream {
                    next,
                    size,
                    timestamp,
                }
            })
            .collect();

        Self {
            rng,
            streams,
            current: 0,
            kind,
        }
    }

    /// The next `len` packets.
    pub fn batch(&mut self, len: usize) -> Vec<Vec<u8>> {
        (0..len).map(|_| self.packet()).collect()
    }

    fn packet(&mut self) -> Vec<u8> {
        if self.rng.gen_bool(0.2) {
            self.current = self.rng.gen_range(0..self.streams.len());
        }
        let mut packet = if self.streams[self.current].next.udp {
            self.datagram()
        } else {
            self.segment()
        };
        if self.kind == Kind::Anything && self.rng.gen_bool(0.04) {
            packet = self.mangled(packet);
        }
        packet
    }

    fn segment(&mut self) -> Vec<u8> {
        let rng = &mut self.rng;
        let stream = &mut self.streams[self.current];
        let mut payload = stream.size;
        let mut corrupted = false;
        // What only this packet carries.
        let mut flags = TCP_ACK;
        let mut reserved = 0;
        let mut urgent = 0;
        let mut sequence = None;

        match rng.gen_range(0..1000) {
            // A full segment, next in line.
            0..700 => {}
            700..760 => {
                payload = rng.gen_range(1..=stream.size);
                if rng.gen_bool(0.5) {
                    flags |= TCP_PSH;
                }
            }
            760..790 => flags |= TCP_PSH,
            790..820 => payload = 0,
            820..840 => {
                stream.next.acknowledgement = stream
                    .next
                    .acknowledgement
                    .wrapping_add(rng.gen_range(1..5000));
            }
            840..855 => stream.next.window = rng.r#gen(),
            855..875 => {
                if !stream.next.options.is_empty() {
                    stream.timestamp = stream.timestamp.wrapping_add(1);
                    stream.next.options = timestamp_option(stream.timestamp);
                }
            }
            // A segment went missing.
            875..895 => {
                stream.next.sequence = stream.next.sequence.wrapping_add(stream.size as u32);
            }
            // One comes again.
            895..915 => {
                let back = rng.gen_range(1..=3) * stream.size as u32;
                sequence = Some(stream.next.sequence.wrapping_sub(back));
            }
            915..925 => flags |= TCP_FIN,
            925..930 => {
                flags = TCP_SYN;
                payload = 0;
            }
            930..935 => {
                flags = TCP_RST | TCP_ACK;
                payload = 0;
            }
            935..945 => {
                flags |= TCP_URG;
                urgent = rng.gen_range(1..100);
            }
            945..955 => flags |= if rng.gen_bool(0.5) { TCP_ECE } else { TCP_CWR },
            955..965 => reserved = rng.gen_range(1..16),
            965..970 => urgent = rng.gen_range(1..100),
            970..980 => stream.next.tos = rng.r#gen(),
            980..985 => stream.next.ttl = rng.gen_range(2..=255),
            985..990 => stream.next.dont_fragment ^= true,
            990..995 => stream.next.identification = rng.r#gen(),
            _ => corrupted = true,
        }

        let mut spec = stream.next.clone();
        spec.flags = flags;
        spec.reserved = reserved;
        spec.urgent = urgent;
        spec.payload = vec![0; payload];
        rng.fill_bytes(&mut spec.payload);
        match sequence {
            Some(sequence) => spec.sequence = sequence,
            None => stream.next.sequence = stream.next.sequence.wrapping_add(payload as u32),
        }
        stream.next.identification = stream.next.identification.wrapping_add(1);

        let mut packet = spec.build();
        if corrupted {
            corrupt(rng, &mut packet);
        }
        packet
    }

    fn datagram(&mut self) -> Vec<u8> {
        let rng = &mut self.rng;
        let stream = &mut self.streams[self.current];
        let mut payload = stream.size;
        let mut corrupted = false;
        let mut unchecked = false;

        match rng.gen_range(0..1000) {
            0..800 => {}
            800..860 => payload = rng.gen_range(1..=stream.size),
            860..900 => payload += rng.gen_range(1..=20),
            900..930 => unchecked = true,
            930..960 => corrupted = true,
            960..975 => stream.next.tos = rng.r#gen(),
            975..985 => stream.next.ttl = rng.gen_range(2..=255),
            985..995 => stream.next.dont_fragment ^= true,
            _ => stream.next.identification = rng.r#gen(),
        }

        let mut spec = stream.next.clone();
        spec.payload = vec![0; payload];
        rng.fill_bytes(&mut spec.payload);
        stream.next.identification = stream.next.identification.wrapping_add(1);

        let mut packet = spec.build();
        if unchecked && !spec.v6() {
            packet[20 + UDP_CHECKSUM..][..2].fill(0);
        } else if corrupted || unchecked {
            corrupt(rng, &mut packet);
        }
        packet
    }

    /// Turns a packet into something a tunnel peer could send instead.
    fn mangled(&mut self, mut packet: Vec<u8>) -> Vec<u8> {
        let rng = &mut self.rng;
        let v6 = packet[0] >> 4 == 6;
        let l4 = l4_of(&packet);

        match rng.gen_range(0..10) {
            0 => packet.truncate(rng.gen_range(0..packet.len())),
            1 => {
                packet = vec![0; rng.gen_range(0..120)];
                rng.fill_bytes(&mut packet);
            }
            // A fragment: the first, or a later one.
            2 if !v6 => {
                let fragment: u16 = if rng.gen_bool(0.5) {
                    0x2000
                } else {
                    rng.gen_range(1..0x1fff)
                };
                packet[6..8].copy_from_slice(&fragment.to_be_bytes());
                redo_ipv4_checksum(&mut packet);
            }
            // IP options.
            3 if !v6 => {
                packet.splice(20..20, [1, 1, 1, 1]);
                packet[0] = 0x46;
                let total = packet.len() as u16;
                packet[2..4].copy_from_slice(&total.to_be_bytes());
                redo_ipv4_checksum(&mut packet);
            }
            // An extension header in front of the transport header.
            2 | 3 => {
                let protocol = packet[6];
                packet[6] = 0;
                packet.splice(40..40, [protocol, 0, 1, 4, 0, 0, 0, 0]);
                let payload = (packet.len() - 40) as u16;
                packet[4..6].copy_from_slice(&payload.to_be_bytes());
            }
            // More bytes than the IP header says.
            4 => packet.extend_from_slice(&[0; 7]),
            // Fewer than it says.
            5 => {
                let field = if v6 { 4 } else { 2 };
                let length = get_u16(&packet, field).wrapping_add(rng.gen_range(1..2000));
                put_u16(&mut packet, field, length);
            }
            // A transport header whose length is not the packet's.
            6 => {
                let at = if packet[if v6 { 6 } else { 9 }] == IP_PROTOCOL_UDP {
                    l4 + 4
                } else {
                    l4 + 12
                };
                packet[at] = rng.r#gen();
            }
            // Random bytes anywhere.
            7 | 8 => {
                for _ in 0..rng.gen_range(1..6) {
                    let at = rng.gen_range(0..packet.len());
                    packet[at] = rng.r#gen();
                }
            }
            // The header alone.
            _ => packet.truncate(l4),
        }
        packet
    }
}

fn timestamp_option(value: u32) -> Vec<u8> {
    let mut option = vec![1, 1, 8, 10];
    option.extend_from_slice(&value.to_be_bytes());
    option.extend_from_slice(&[0, 0, 0x30, 0x39]);
    option
}

/// Flips a bit behind the IP header and leaves the checksum as it was.
fn corrupt(rng: &mut StdRng, packet: &mut [u8]) {
    let l4 = l4_of(packet);
    // Not the ports: the packet stays in its flow.
    let at = rng.gen_range(l4 + 4..packet.len());
    packet[at] ^= 1 << rng.gen_range(0..8);
}

fn redo_ipv4_checksum(packet: &mut [u8]) {
    let header = usize::from(packet[0] & 0x0f) * 4;
    packet[10..12].fill(0);
    let checksum = packets::checksum(&packet[..header], 0);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
}

/// What the checks have seen, to tell a test that checked nothing.
#[derive(Default, Debug)]
pub(super) struct Tally {
    pub packets: usize,
    pub frames: usize,
    /// Packets that left in a frame with others.
    pub merged: usize,
}

/// The frames of `batch` and, for each, the batch indexes of its packets.
pub(super) fn frames_of(batch: &[Vec<u8>], udp: bool) -> Vec<(Vec<u8>, Vec<usize>)> {
    let mut coalescer = Coalescer {
        udp,
        ..Default::default()
    };
    coalescer.plan(batch);

    coalescer
        .groups
        .iter()
        .map(|group| {
            let mut frame = Vec::new();
            coalescer.build(group, batch, &mut frame);

            let mut members = vec![group.head];
            let mut index = coalescer.next[group.head];
            while index != END {
                members.push(index);
                index = coalescer.next[index];
            }
            assert_eq!(members.len(), group.count);
            assert_eq!(*members.last().unwrap(), group.tail);

            (frame, members)
        })
        .collect()
}

/// The packets of a frame.
pub(super) fn split(frame: &[u8]) -> Result<Vec<Vec<u8>>, &'static str> {
    let pool = PacketBufPool::new(4);
    let mut out = Vec::new();
    segment(frame, &pool, &mut out)?;
    Ok(out
        .into_iter()
        .map(|packet| packet.into_bytes().to_vec())
        .collect())
}

/// Merges `batch`, splits the frames and holds the result against the
/// batch.
pub(super) fn merge_and_split(batch: &[Vec<u8>], udp: bool, tally: &mut Tally) {
    let frames = frames_of(batch, udp);
    let mut order = Vec::with_capacity(batch.len());

    for (frame, members) in &frames {
        order.extend_from_slice(members);

        if let [alone] = members[..] {
            // Not merged: the packet itself, for the kernel to take as it is.
            assert_eq!(frame[..VNET_HDR_LEN], [0; VNET_HDR_LEN]);
            assert_eq!(frame[VNET_HDR_LEN..], batch[alone][..]);
            continue;
        }

        as_the_kernel_takes_it(frame, udp);
        let packets = split(frame).expect("a merged frame splits");
        assert_eq!(packets.len(), members.len());

        let first = get_u16(&batch[members[0]], 4);
        for (position, (packet, &index)) in packets.iter().zip(members).enumerate() {
            let original = &batch[index];
            assert!(
                original[0] >> 4 == 6 || packets::checksum(&original[..20], 0) == 0,
                "a packet with a wrong IP header checksum was merged"
            );
            assert!(sound(original), "a packet with a wrong checksum was merged");
            assert!(sound(packet), "splitting made an unsound packet");

            if packet[0] >> 4 == 6 {
                same(packet, original);
            } else {
                assert_eq!(get_u16(packet, 4), first.wrapping_add(position as u16));
                same(
                    &but_for_the_identification(packet),
                    &but_for_the_identification(original),
                );
            }
        }
        tally.merged += members.len();
    }

    // Every packet leaves once.
    let mut left = order.clone();
    left.sort_unstable();
    assert!(left.iter().copied().eq(0..batch.len()));

    // And none of a flow before an earlier one of it.
    let mut last: HashMap<FlowKey, usize> = HashMap::new();
    for &index in &order {
        if let Some(flow) = Flow::parse(&batch[index])
            && let Some(before) = last.insert(flow.key, index)
        {
            assert!(before < index, "a packet overtook one of its flow");
        }
    }

    tally.packets += batch.len();
    tally.frames += frames.len();
}

/// Fails with the place where two packets differ, not with the packets.
#[track_caller]
pub(super) fn same(packet: &[u8], expected: &[u8]) {
    if packet == expected {
        return;
    }
    let at = packet
        .iter()
        .zip(expected)
        .position(|(a, b)| a != b)
        .unwrap_or(packet.len().min(expected.len()));
    let window = |bytes: &[u8]| bytes[at.min(bytes.len())..(at + 8).min(bytes.len())].to_vec();
    panic!(
        "packets of {} and {} bytes differ at byte {at}: {:02x?} for {:02x?}",
        packet.len(),
        expected.len(),
        window(packet),
        window(expected),
    );
}

/// An IPv4 packet without its identification and header checksum.
fn but_for_the_identification(packet: &[u8]) -> Vec<u8> {
    let mut packet = packet.to_vec();
    packet[4..6].fill(0);
    packet[10..12].fill(0);
    packet
}

/// What `virtio_net_hdr_to_skb` and the segmentation code of the kernel ask
/// of a frame that carries more than one packet.
pub(super) fn as_the_kernel_takes_it(frame: &[u8], udp: bool) {
    let (header, packet) = VnetHdr::parse(frame).unwrap();
    assert!(packet.len() <= MAX_PACKET);
    assert_eq!(header.flags, VNET_F_NEEDS_CSUM);

    let v6 = packet[0] >> 4 == 6;
    let l4 = l4_of(packet);
    assert_eq!(usize::from(header.csum_start), l4);
    let protocol = if v6 { packet[6] } else { packet[9] };

    let (transport, checksum) = match header.gso_type {
        VNET_GSO_TCPV4 | VNET_GSO_TCPV6 => {
            assert_eq!(header.gso_type == VNET_GSO_TCPV6, v6);
            assert_eq!(protocol, IP_PROTOCOL_TCP);
            assert_eq!(packet[l4 + 13] & !TCP_PSH, TCP_ACK);
            // Below its smallest segment size the kernel cuts elsewhere.
            assert!(usize::from(header.gso_size) >= TCP_MIN_SEGMENT);
            (usize::from(packet[l4 + 12] >> 4) * 4, TCP_CHECKSUM)
        }
        VNET_GSO_UDP_L4 => {
            assert!(udp, "datagrams merged for a kernel that cannot split them");
            assert_eq!(protocol, IP_PROTOCOL_UDP);
            assert_eq!(usize::from(get_u16(packet, l4 + 4)), packet.len() - l4);
            (UDP_HEADER_LEN, UDP_CHECKSUM)
        }
        other => panic!("offload type {other}"),
    };
    assert_eq!(usize::from(header.csum_offset), checksum);
    assert_eq!(usize::from(header.hdr_len), l4 + transport);

    // More than one segment, or the kernel does not take it for merged.
    let size = usize::from(header.gso_size);
    let payload = packet.len() - l4 - transport;
    assert!(size > 0 && payload > size);
    if header.gso_type == VNET_GSO_UDP_L4 {
        assert!(payload <= size * UDP_MAX_SEGMENTS);
    }

    // Lengths of the whole, and the IPv4 header checksum.
    if v6 {
        assert_eq!(usize::from(get_u16(packet, 4)), packet.len() - 40);
    } else {
        assert_eq!(usize::from(get_u16(packet, 2)), packet.len());
        assert_eq!(packets::checksum(&packet[..20], 0), 0);
        assert_eq!(get_u16(packet, 6) & 0x3fff, 0, "a fragment was merged");
    }

    // The checksum field holds the pseudo header sum, not complemented:
    // summed again with the pseudo header alone, the two cancel out.
    let field = get_u16(packet, l4 + checksum);
    let addresses = if v6 { &packet[8..40] } else { &packet[12..20] };
    let length = (packet.len() - l4) as u32;
    let expected = !packets::checksum(addresses, u32::from(protocol) + length);
    assert_eq!(field, expected);
}

fn rounds(default: usize) -> usize {
    let factor = std::env::var("NYM_OFFLOAD_TEST_ROUNDS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(1);
    default * factor
}

pub(super) fn seed() -> u64 {
    std::env::var("NYM_OFFLOAD_TEST_SEED")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(0x6e79_6d5f_7767)
}

#[test]
fn what_is_merged_splits_back_into_the_packets_it_was_made_of() {
    let mut tally = Tally::default();
    for round in 0..rounds(400) as u64 {
        let mut traffic = Traffic::new(seed() + round, Kind::Forwardable, Ends::default(), 1400);
        let mut lengths = StdRng::seed_from_u64(round);
        for _ in 0..4 {
            let batch = traffic.batch(lengths.gen_range(1..=WRITE_BATCH));
            merge_and_split(&batch, round % 4 != 0, &mut tally);
        }
    }

    // Most of this traffic is bursts, and bursts are merged.
    assert!(tally.merged * 2 > tally.packets, "{tally:?}");
    assert!(tally.frames * 2 < tally.packets, "{tally:?}");
}

#[test]
fn nothing_a_peer_sends_upsets_the_merging() {
    let mut tally = Tally::default();
    for round in 0..rounds(400) as u64 {
        let mut traffic = Traffic::new(seed() + round, Kind::Anything, Ends::default(), 1400);
        let mut lengths = StdRng::seed_from_u64(round);
        for _ in 0..4 {
            let batch = traffic.batch(lengths.gen_range(1..=WRITE_BATCH));
            merge_and_split(&batch, round % 4 != 0, &mut tally);
        }
    }
    assert!(tally.merged * 4 > tally.packets, "{tally:?}");

    // Noise alone, and noise that starts like a packet.
    let mut rng = StdRng::seed_from_u64(seed());
    for _ in 0..rounds(2000) {
        let batch: Vec<Vec<u8>> = (0..rng.gen_range(1..40))
            .map(|_| {
                let mut packet = vec![0; rng.gen_range(0..200)];
                rng.fill_bytes(&mut packet);
                if let Some(first) = packet.first_mut()
                    && rng.gen_bool(0.8)
                {
                    *first = if rng.gen_bool(0.5) { 0x45 } else { 0x60 };
                }
                packet
            })
            .collect();
        merge_and_split(&batch, true, &mut tally);
    }
}

#[test]
fn no_frame_upsets_the_splitting() {
    let mut rng = StdRng::seed_from_u64(seed());
    let pool = PacketBufPool::new(4);
    let mut out = Vec::new();

    // Frames of merged traffic with bytes changed, cut short or extended.
    for round in 0..rounds(300) as u64 {
        let mut traffic = Traffic::new(seed() + round, Kind::Forwardable, Ends::default(), 1400);
        let batch = traffic.batch(64);
        for (mut frame, _) in frames_of(&batch, true) {
            match rng.gen_range(0..4) {
                0 => frame.truncate(rng.gen_range(0..frame.len())),
                1 => frame.extend_from_slice(&[0; 9]),
                _ => {
                    for _ in 0..rng.gen_range(1..4) {
                        // Mostly in the headers, where it matters.
                        let at = rng.gen_range(0..frame.len().min(80));
                        frame[at] = rng.r#gen();
                    }
                }
            }
            out.clear();
            let _ = segment(&frame, &pool, &mut out);
        }
    }

    // Noise behind every kind of header.
    for _ in 0..rounds(20_000) {
        let mut frame = vec![0; rng.gen_range(0..300)];
        rng.fill_bytes(&mut frame);
        if frame.len() > VNET_HDR_LEN {
            frame[0] = rng.gen_range(0..4);
            frame[1] = [0, 1, 3, 4, 5, 0x81, 0x84][rng.gen_range(0..7)];
            // Offsets that are sometimes inside the packet.
            for field in [2, 4, 6, 8] {
                if rng.gen_bool(0.7) {
                    let value: u16 = rng.gen_range(0..80);
                    frame[field..field + 2].copy_from_slice(&value.to_ne_bytes());
                }
            }
            if rng.gen_bool(0.7) {
                frame[VNET_HDR_LEN] = if rng.gen_bool(0.5) { 0x45 } else { 0x60 };
            }
        }
        out.clear();
        let _ = segment(&frame, &pool, &mut out);
    }
}

/// A burst of full TCP segments of `payload` bytes each, without options.
fn plain_burst(v6: bool, count: usize, payload: usize) -> Vec<Vec<u8>> {
    let ends = Ends::default();
    let mut spec = if v6 {
        Spec::tcp(ends.v6.0.into(), ends.v6.1.into(), (443, 51000))
    } else {
        Spec::tcp(ends.v4.0.into(), ends.v4.1.into(), (443, 51000))
    };
    (0..count)
        .map(|index| {
            spec.payload = vec![index as u8; payload];
            let packet = spec.build();
            spec.sequence = spec.sequence.wrapping_add(payload as u32);
            spec.identification = spec.identification.wrapping_add(1);
            packet
        })
        .collect()
}

#[test]
fn a_merged_packet_may_be_exactly_the_largest() {
    for v6 in [false, true] {
        let headers = if v6 { 60 } else { 40 };
        // Five payloads that fill the largest IP packet to the byte.
        let payload = (MAX_PACKET - headers) / 5;
        assert_eq!(headers + 5 * payload, MAX_PACKET);

        let mut tally = Tally::default();
        let batch = plain_burst(v6, 5, payload);
        let frames = frames_of(&batch, true);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].0.len(), VNET_HDR_LEN + MAX_PACKET);
        merge_and_split(&batch, true, &mut tally);

        // One byte more and the last one stays out.
        let batch = plain_burst(v6, 6, payload);
        let frames = frames_of(&batch, true);
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].1.len(), 5);
        merge_and_split(&batch, true, &mut tally);
    }
}

#[test]
fn sequence_numbers_and_identifications_wrap() {
    let ends = Ends::default();
    let mut spec = Spec::tcp(ends.v4.0.into(), ends.v4.1.into(), (443, 51000));
    spec.sequence = u32::MAX - 1500;
    spec.identification = u16::MAX - 1;
    let batch: Vec<_> = (0..4)
        .map(|index| {
            spec.payload = vec![index; 1000];
            let packet = spec.build();
            spec.sequence = spec.sequence.wrapping_add(1000);
            spec.identification = spec.identification.wrapping_add(1);
            packet
        })
        .collect();

    let frames = frames_of(&batch, true);
    assert_eq!(frames.len(), 1);
    assert_eq!(split(&frames[0].0).unwrap(), batch);
}

#[test]
fn merging_leaves_everything_but_the_identification() {
    // Identifications that do not count up: the merged packets get the
    // first one's, counted up, and are otherwise the packets that went in.
    let mut batch = plain_burst(false, 3, 1000);
    for (packet, identification) in batch.iter_mut().zip([7u16, 7, 900]) {
        put_u16(packet, 4, identification);
        seal(packet);
    }

    let frames = frames_of(&batch, true);
    assert_eq!(frames.len(), 1);
    let packets = split(&frames[0].0).unwrap();
    let identifications: Vec<u16> = packets.iter().map(|packet| get_u16(packet, 4)).collect();
    assert_eq!(identifications, [7, 8, 9]);

    let mut tally = Tally::default();
    merge_and_split(&batch, true, &mut tally);
    assert_eq!(tally.merged, 3);
}

#[test]
fn without_offload_every_packet_is_a_frame_of_its_own() {
    let batch = plain_burst(false, 5, 1000);
    let mut coalescer = Coalescer::default();
    coalescer.plan_unmerged(batch.len());

    assert_eq!(coalescer.groups.len(), batch.len());
    let mut frame = Vec::new();
    for (group, packet) in coalescer.groups.iter().zip(&batch) {
        coalescer.build(group, &batch, &mut frame);
        assert_eq!(frame[..VNET_HDR_LEN], [0; VNET_HDR_LEN]);
        assert_eq!(frame[VNET_HDR_LEN..], packet[..]);
    }
}

#[test]
fn a_large_packet_with_ip_options_or_extension_headers_splits() {
    // The kernel says where the transport header starts; whatever is in
    // front of it is carried over to every segment.
    for v6 in [false, true] {
        let mut large = plain_burst(v6, 1, 2500).remove(0);
        let l4 = if v6 {
            // A destination options header of eight bytes.
            large.splice(40..40, [IP_PROTOCOL_TCP, 0, 1, 4, 0, 0, 0, 0]);
            large[6] = 60;
            48
        } else {
            // Four bytes of no-operation options.
            large.splice(20..20, [1, 1, 1, 1]);
            large[0] = 0x46;
            24
        };
        // As the kernel hands it over: the pseudo header sum in the checksum.
        let tcp_len = (large.len() - l4) as u32;
        let addresses = if v6 { &large[8..40] } else { &large[12..20] };
        let pseudo = !packets::checksum(addresses, u32::from(IP_PROTOCOL_TCP) + tcp_len);
        put_u16(&mut large, l4 + TCP_CHECKSUM, pseudo);

        let mut frame = vec![0u8; VNET_HDR_LEN];
        VnetHdr {
            flags: VNET_F_NEEDS_CSUM,
            gso_type: if v6 { VNET_GSO_TCPV6 } else { VNET_GSO_TCPV4 },
            hdr_len: (l4 + 20) as u16,
            gso_size: 1000,
            csum_start: l4 as u16,
            csum_offset: TCP_CHECKSUM as u16,
        }
        .write(&mut frame);
        frame.extend_from_slice(&large);

        let segments = split(&frame).unwrap();
        let payloads: Vec<usize> = segments.iter().map(|s| s.len() - l4 - 20).collect();
        assert_eq!(payloads, [1000, 1000, 500]);
        for (index, segment) in segments.iter().enumerate() {
            assert_eq!(segment[..l4.min(4)][0], large[0]);
            if v6 {
                assert_eq!(usize::from(get_u16(segment, 4)), segment.len() - 40);
                assert_eq!(segment[40..48], large[40..48]);
            } else {
                assert_eq!(usize::from(get_u16(segment, 2)), segment.len());
                assert_eq!(packets::checksum(&segment[..24], 0), 0);
                assert_eq!(segment[20..24], [1, 1, 1, 1]);
            }
            assert_eq!(packets::transport_checksum_of(segment, l4, v6), 0);
            assert_eq!(
                get_u32(segment, l4 + 4),
                get_u32(&large, l4 + 4).wrapping_add(index as u32 * 1000)
            );
        }
    }
}
