// Copyright 2026 - Nym Technologies SA <contact@nymtech.net>
// SPDX-License-Identifier: GPL-3.0-only

//! Packets for the tests of the offload code, built field by field, and a
//! checksum that shares nothing with the one under test.

use std::net::IpAddr;

use super::{IP_PROTOCOL_TCP, IP_PROTOCOL_UDP, TCP_ACK};

/// A TCP segment or UDP datagram to build.
#[derive(Clone, Debug)]
pub(super) struct Spec {
    pub source: IpAddr,
    pub destination: IpAddr,
    pub ports: (u16, u16),
    pub udp: bool,
    /// Type of service or traffic class.
    pub tos: u8,
    /// Time to live or hop limit.
    pub ttl: u8,
    /// IPv4 only.
    pub dont_fragment: bool,
    /// IPv4 only.
    pub identification: u16,
    pub sequence: u32,
    pub acknowledgement: u32,
    pub flags: u8,
    /// The four bits between the data offset and the flags.
    pub reserved: u8,
    pub window: u16,
    pub urgent: u16,
    /// TCP options, a multiple of four bytes.
    pub options: Vec<u8>,
    pub payload: Vec<u8>,
}

impl Spec {
    pub fn tcp(source: IpAddr, destination: IpAddr, ports: (u16, u16)) -> Self {
        Self {
            source,
            destination,
            ports,
            udp: false,
            tos: 0,
            ttl: 61,
            dont_fragment: true,
            identification: 0,
            sequence: 0,
            acknowledgement: 0,
            flags: TCP_ACK,
            reserved: 0,
            window: 501,
            urgent: 0,
            options: Vec::new(),
            payload: Vec::new(),
        }
    }

    pub fn udp(source: IpAddr, destination: IpAddr, ports: (u16, u16)) -> Self {
        Self {
            udp: true,
            flags: 0,
            ..Self::tcp(source, destination, ports)
        }
    }

    pub fn v6(&self) -> bool {
        self.source.is_ipv6()
    }

    /// The packet, with its lengths and checksums filled in.
    pub fn build(&self) -> Vec<u8> {
        let protocol = if self.udp {
            IP_PROTOCOL_UDP
        } else {
            IP_PROTOCOL_TCP
        };

        let mut packet = match (self.source, self.destination) {
            (IpAddr::V4(source), IpAddr::V4(destination)) => {
                let mut ip = vec![0u8; 20];
                ip[0] = 0x45;
                ip[1] = self.tos;
                ip[4..6].copy_from_slice(&self.identification.to_be_bytes());
                ip[6] = if self.dont_fragment { 0x40 } else { 0 };
                ip[8] = self.ttl;
                ip[9] = protocol;
                ip[12..16].copy_from_slice(&source.octets());
                ip[16..20].copy_from_slice(&destination.octets());
                ip
            }
            (IpAddr::V6(source), IpAddr::V6(destination)) => {
                let mut ip = vec![0u8; 40];
                ip[0] = 0x60 | self.tos >> 4;
                ip[1] = self.tos << 4;
                ip[6] = protocol;
                ip[7] = self.ttl;
                ip[8..24].copy_from_slice(&source.octets());
                ip[24..40].copy_from_slice(&destination.octets());
                ip
            }
            _ => panic!("source and destination of different address families"),
        };

        packet.extend_from_slice(&self.ports.0.to_be_bytes());
        packet.extend_from_slice(&self.ports.1.to_be_bytes());
        if self.udp {
            packet.extend_from_slice(&[0; 4]);
        } else {
            assert_eq!(self.options.len() % 4, 0);
            let data_offset = (5 + self.options.len() / 4) as u8;
            packet.extend_from_slice(&self.sequence.to_be_bytes());
            packet.extend_from_slice(&self.acknowledgement.to_be_bytes());
            packet.push(data_offset << 4 | self.reserved & 0x0f);
            packet.push(self.flags);
            packet.extend_from_slice(&self.window.to_be_bytes());
            packet.extend_from_slice(&[0; 2]);
            packet.extend_from_slice(&self.urgent.to_be_bytes());
            packet.extend_from_slice(&self.options);
        }
        packet.extend_from_slice(&self.payload);

        seal(&mut packet);
        packet
    }
}

/// Where the transport header of a packet without IP options or extension
/// headers starts.
pub(super) fn l4_of(packet: &[u8]) -> usize {
    if packet[0] >> 4 == 6 { 40 } else { 20 }
}

/// Fills in the lengths and checksums of a TCP or UDP packet without IP
/// options or extension headers.
pub(super) fn seal(packet: &mut [u8]) {
    let v6 = packet[0] >> 4 == 6;
    let l4 = l4_of(packet);
    let total = packet.len();
    let protocol = if v6 { packet[6] } else { packet[9] };

    if v6 {
        packet[4..6].copy_from_slice(&((total - 40) as u16).to_be_bytes());
    } else {
        packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        packet[10..12].copy_from_slice(&[0; 2]);
        let checksum = checksum(&packet[..20], 0);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    }

    let field = match protocol {
        IP_PROTOCOL_UDP => {
            packet[l4 + 4..l4 + 6].copy_from_slice(&((total - l4) as u16).to_be_bytes());
            l4 + 6
        }
        IP_PROTOCOL_TCP => l4 + 16,
        other => panic!("protocol {other} is neither TCP nor UDP"),
    };
    packet[field..field + 2].copy_from_slice(&[0; 2]);
    let mut checksum = transport_checksum(packet, l4);
    if protocol == IP_PROTOCOL_UDP && checksum == 0 {
        checksum = 0xffff;
    }
    packet[field..field + 2].copy_from_slice(&checksum.to_be_bytes());
}

/// The Internet checksum of `data` on top of `initial`, the plain way: 16
/// bits at a time.
pub(super) fn checksum(data: &[u8], initial: u32) -> u16 {
    let mut acc = initial;
    for pair in data.chunks(2) {
        let word = u32::from(pair[0]) << 8 | u32::from(*pair.get(1).unwrap_or(&0));
        acc += word;
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

/// The checksum a transport header starting at `l4` must carry, computed
/// with the field as it stands: zero for a packet whose checksum is right.
pub(super) fn transport_checksum(packet: &[u8], l4: usize) -> u16 {
    let v6 = packet[0] >> 4 == 6;
    let protocol = if v6 { packet[6] } else { packet[9] };
    checksum_with_pseudo_header(packet, l4, v6, protocol)
}

/// The same for a TCP segment behind IP options or extension headers, where
/// the IP header does not name the protocol at a fixed place.
pub(super) fn transport_checksum_of(packet: &[u8], l4: usize, v6: bool) -> u16 {
    checksum_with_pseudo_header(packet, l4, v6, IP_PROTOCOL_TCP)
}

fn checksum_with_pseudo_header(packet: &[u8], l4: usize, v6: bool, protocol: u8) -> u16 {
    let addresses = if v6 { &packet[8..40] } else { &packet[12..20] };
    let length = (packet.len() - l4) as u32;

    let mut pseudo = u32::from(protocol) + (length >> 16) + (length & 0xffff);
    for pair in addresses.chunks(2) {
        pseudo += u32::from(pair[0]) << 8 | u32::from(pair[1]);
    }
    pseudo = (pseudo & 0xffff) + (pseudo >> 16);
    checksum(&packet[l4..], pseudo)
}

/// Whether the IP header checksum (IPv4) and the transport checksum of a
/// packet built by [`Spec::build`], or split off one, are right.
pub(super) fn sound(packet: &[u8]) -> bool {
    let v6 = packet[0] >> 4 == 6;
    let l4 = l4_of(packet);
    let ip = v6 || checksum(&packet[..20], 0) == 0;
    ip && transport_checksum(packet, l4) == 0
}
