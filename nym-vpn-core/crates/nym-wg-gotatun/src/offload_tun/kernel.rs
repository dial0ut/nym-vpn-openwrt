// Copyright 2026 - Nym Technologies SA <contact@nymtech.net>
// SPDX-License-Identifier: GPL-3.0-only

//! The offload code against the kernel it runs on.
//!
//! Two questions, asked of the running kernel:
//!
//! * Does it cut a merged frame into the very packets the frame was made
//!   of? A namespace is set up as a router between two tunnel interfaces,
//!   merged frames go in on one side and what the kernel forwards is read
//!   on the other ([`a_router`]).
//! * Do real connections work across it? Two namespaces, each with a
//!   tunnel interface served by [`open`] as the daemon serves `nym1`, and a
//!   wire between them that can lose, repeat and reorder packets. TCP
//!   streams and UDP bursts run both ways and are checked byte by byte
//!   ([`two_hosts`]).
//!
//! The tests make network namespaces and TUN devices, so they need root, or
//! a user namespace that makes them root, and the `ip` command:
//!
//! `unshare -Ur <test binary> --ignored kernel::`

use std::{
    collections::HashMap,
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket},
    os::fd::AsRawFd,
    process::Command,
    thread,
    time::{Duration, Instant},
};

use gotatun::{
    packet::PacketBufPool,
    tun::{IpRecv, IpSend},
};
use rand::{Rng, SeedableRng, rngs::StdRng};
use tokio::{sync::mpsc, time::timeout};

use super::{
    packets::{self, sound},
    randomized::{Ends, Kind, Traffic, frames_of, seed, split},
    *,
};

const MTU: u16 = 1400;

/// Moves the calling thread, and what it starts from here on, into a
/// network namespace of its own.
fn private_network() {
    // SAFETY: a system call without arguments to get wrong.
    let result = unsafe { libc::unshare(libc::CLONE_NEWNET) };
    assert_eq!(
        result,
        0,
        "no network namespace: {} (run as root: unshare -Ur <test binary>)",
        io::Error::last_os_error()
    );
    ip(&["link", "set", "lo", "up"]);
}

fn ip(arguments: &[&str]) {
    let status = Command::new("ip")
        .args(arguments)
        .status()
        .expect("the ip command");
    assert!(status.success(), "ip {}", arguments.join(" "));
}

fn sysctl(name: &str, value: &str) {
    std::fs::write(format!("/proc/sys/{name}"), value)
        .unwrap_or_else(|err| panic!("sysctl {name}: {err}"));
}

/// A tunnel interface in the namespace of the calling thread.
fn interface(name: &str, address: Ipv4Addr, offload: bool) -> tun::AsyncDevice {
    let mut config = tun::Configuration::default();
    config
        .tun_name(name)
        .address(address)
        .netmask((255, 255, 255, 0))
        .mtu(MTU)
        .up();
    if offload {
        enable_offload(&mut config);
    }
    tun::create_as_async(&config).expect("a TUN device")
}

/// A stream of the generated traffic: its protocol and source port.
type Stream = (u8, u16);

/// The stream a packet built by the tests belongs to.
fn stream_of(packet: &[u8]) -> Stream {
    let l4 = packets::l4_of(packet);
    let protocol = if l4 == 40 { packet[6] } else { packet[9] };
    (protocol, get_u16(packet, l4))
}

/// The packet as a router passes it on: one hop less to live.
fn forwarded(packet: &[u8]) -> Vec<u8> {
    let mut packet = packet.to_vec();
    if packet[0] >> 4 == 6 {
        packet[7] -= 1;
    } else {
        packet[8] -= 1;
        packet[10..12].fill(0);
        let checksum = packets::checksum(&packet[..20], 0);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    }
    packet
}

/// A namespace that routes between two tunnel interfaces: what is written
/// into `near` for the far network comes out of `far`.
struct Router {
    near: Tun,
    far: Tun,
    /// The far interface takes large packets too, so the kernel hands over
    /// what it forwards in one piece.
    far_side_offload: bool,
    offload: Offload,
    ends: Ends,
    buf: Vec<u8>,
    packets: usize,
    merged: usize,
    frames_in: usize,
    frames_out: usize,
}

impl Router {
    fn new(far_side_offload: bool) -> Self {
        private_network();

        let near = adopt(interface("nymk0", Ipv4Addr::new(10, 9, 1, 1), true)).unwrap();
        assert!(has_vnet_hdr(near.as_raw_fd()).unwrap());
        let offload = set_offload(near.as_raw_fd());
        assert_ne!(offload, Offload::None, "this kernel has no offload");

        let far = adopt(interface(
            "nymk1",
            Ipv4Addr::new(10, 9, 2, 1),
            far_side_offload,
        ))
        .unwrap();
        if far_side_offload {
            assert_eq!(set_offload(far.as_raw_fd()), offload);
        }

        sysctl("net/ipv4/ip_forward", "1");
        sysctl("net/ipv6/conf/all/forwarding", "1");
        ip(&["-6", "route", "add", "fd09:1::/64", "dev", "nymk0"]);
        ip(&["-6", "route", "add", "fd09:2::/64", "dev", "nymk1"]);

        Self {
            near,
            far,
            far_side_offload,
            offload,
            ends: Ends {
                v4: (Ipv4Addr::new(10, 9, 1, 2), Ipv4Addr::new(10, 9, 2, 2)),
                v6: ("fd09:1::2".parse().unwrap(), "fd09:2::2".parse().unwrap()),
            },
            buf: vec![0u8; VNET_HDR_LEN + MAX_PACKET],
            packets: 0,
            merged: 0,
            frames_in: 0,
            frames_out: 0,
        }
    }

    /// Whether a packet read from the far side is one of the test's.
    fn ours(&self, packet: &[u8]) -> bool {
        match packet.first().map(|byte| byte >> 4) {
            Some(4) => packet.len() >= 28 && packet[12..16] == self.ends.v4.0.octets(),
            Some(6) => packet.len() >= 48 && packet[8..24] == self.ends.v6.0.octets(),
            _ => false,
        }
    }

    /// Merges `batch`, writes the frames into the near side and holds what
    /// comes out of the far side against the batch: every packet, in the
    /// order of its stream, changed only as a router changes it.
    async fn carries(&mut self, what: &str, batch: &[Vec<u8>]) {
        // Stream by stream: the kernel's queue may let one stream pass
        // another.
        let mut expected: HashMap<Stream, Vec<(Vec<u8>, String)>> = HashMap::new();
        for (frame, members) in frames_of(batch, self.offload == Offload::TcpAndUdp) {
            let (made_of, frame_was) = if members.len() == 1 {
                (
                    vec![batch[members[0]].clone()],
                    "a frame of its own".to_owned(),
                )
            } else {
                self.merged += members.len();
                let header = VnetHdr::parse(&frame).unwrap().0;
                (
                    split(&frame).unwrap(),
                    format!("a frame of {}, {header:?}", members.len()),
                )
            };
            for packet in made_of {
                expected
                    .entry(stream_of(&packet))
                    .or_default()
                    .push((forwarded(&packet), frame_was.clone()));
            }
            write(&self.near, &frame)
                .await
                .unwrap_or_else(|err| panic!("{what}: the kernel refused {frame_was}: {err}"));
            self.frames_in += 1;
        }

        let mut received: HashMap<Stream, Vec<Vec<u8>>> = HashMap::new();
        let mut left = batch.len();
        while left > 0 {
            // What is missing then is named below.
            let patience = Duration::from_secs(3);
            let Ok(len) = timeout(patience, read(&self.far, &mut self.buf)).await else {
                break;
            };
            let frame = &self.buf[..len.unwrap()];
            self.frames_out += 1;
            let arrived = if self.far_side_offload {
                split(frame).expect("a frame of the kernel splits")
            } else {
                vec![frame.to_vec()]
            };
            for packet in arrived {
                if self.ours(&packet) {
                    received.entry(stream_of(&packet)).or_default().push(packet);
                    left = left.checked_sub(1).expect("more packets than went in");
                }
            }
        }

        for (stream, expected) in &expected {
            let received = received.get(stream).map(Vec::as_slice).unwrap_or_default();
            for (index, (expected_packet, frame_was)) in expected.iter().enumerate() {
                let Some(packet) = received.get(index) else {
                    panic!(
                        "{what}: the kernel kept {} of the {} packets of stream {stream:?}, \
                         the first of them from {frame_was}: {:02x?}",
                        expected.len() - received.len(),
                        expected.len(),
                        &expected_packet[..expected_packet.len().min(64)],
                    );
                };
                assert!(
                    packet == expected_packet,
                    "{what}: packet {index} of {} of stream {stream:?}, from {frame_was}, came \
                     out as {:02x?}, not {:02x?}; {} of the stream came out",
                    expected.len(),
                    &packet[..packet.len().min(64)],
                    &expected_packet[..expected_packet.len().min(64)],
                    received.len(),
                );
            }
        }
        self.packets += batch.len();
    }

    /// Nothing is left behind, such as a packet that came out twice.
    async fn has_nothing_more(&mut self) {
        let more = timeout(Duration::from_millis(300), async {
            loop {
                let len = read(&self.far, &mut self.buf).await.unwrap();
                let from = if self.far_side_offload {
                    VNET_HDR_LEN.min(len)
                } else {
                    0
                };
                if self.ours(&self.buf[from..len]) {
                    return;
                }
            }
        })
        .await;
        assert!(more.is_err(), "the kernel sent more than went in");
    }
}

/// Merged frames go into a router and have to come out of it as the packets
/// they were made of.
///
/// With a plain interface on the far side the kernel has to cut every
/// merged frame itself, which holds its segmentation against ours. With an
/// offload interface there it hands over what it forwards in one piece, for
/// our splitting to cut.
async fn a_router(far_side_offload: bool) {
    let mut router = Router::new(far_side_offload);

    // Traffic of every kind.
    for round in 0..rounds(200) {
        let mut traffic = Traffic::new(seed() + round, Kind::Forwardable, router.ends, MTU.into());
        let batch = traffic.batch(96);
        router.carries(&format!("round {round}"), &batch).await;
    }

    // Bursts of every small size, where the kernel has limits of its own.
    for udp in [false, true] {
        for v6 in [false, true] {
            for options in [0, 12] {
                for payload in 1..=24 {
                    for count in [2, 3, 17] {
                        if udp && options != 0 {
                            continue;
                        }
                        let batch = burst_of(&router.ends, udp, v6, options, payload, count);
                        let what = format!(
                            "{count} of {payload} bytes, udp {udp}, v6 {v6}, options {options}"
                        );
                        router.carries(&what, &batch).await;
                    }
                }
            }
        }
    }

    // The largest frames: more datagrams than the kernel takes in one, and
    // more TCP segments than fit the largest IP packet.
    for v6 in [false, true] {
        let datagrams = burst_of(&router.ends, true, v6, 0, 1000, UDP_MAX_SEGMENTS + 16);
        router
            .carries(&format!("many datagrams, v6 {v6}"), &datagrams)
            .await;
        let segments = burst_of(&router.ends, false, v6, 12, 1300, 60);
        router
            .carries(&format!("many segments, v6 {v6}"), &segments)
            .await;
    }

    router.has_nothing_more().await;
    println!(
        "{:?}: {} packets, {} of them merged, in {} frames; {} frames out",
        router.offload, router.packets, router.merged, router.frames_in, router.frames_out
    );
    assert!(router.merged * 2 > router.packets);
}

/// `count` packets of one stream, next to each other, of `payload` bytes
/// each.
fn burst_of(
    ends: &Ends,
    udp: bool,
    v6: bool,
    options: usize,
    payload: usize,
    count: usize,
) -> Vec<Vec<u8>> {
    let (source, destination): (IpAddr, IpAddr) = if v6 {
        (ends.v6.0.into(), ends.v6.1.into())
    } else {
        (ends.v4.0.into(), ends.v4.1.into())
    };
    let mut spec = if udp {
        packets::Spec::udp(source, destination, (4000, 443))
    } else {
        packets::Spec::tcp(source, destination, (4000, 443))
    };
    // No-operation options.
    spec.options = vec![1; options];

    (0..count)
        .map(|index| {
            spec.payload = vec![index as u8; payload];
            let packet = spec.build();
            spec.sequence += payload as u32;
            spec.identification += 1;
            packet
        })
        .collect()
}

#[tokio::test]
#[ignore = "makes network namespaces and TUN devices; needs root"]
async fn the_kernel_cuts_a_merged_frame_into_the_packets_it_was_made_of() {
    a_router(false).await;
}

#[tokio::test]
#[ignore = "makes network namespaces and TUN devices; needs root"]
async fn what_the_kernel_forwards_in_one_piece_splits_into_the_same_packets() {
    a_router(true).await;
}

/// The addresses of the two hosts of [`two_hosts`].
const HOSTS_V4: [Ipv4Addr; 2] = [Ipv4Addr::new(10, 8, 0, 1), Ipv4Addr::new(10, 8, 0, 2)];
const HOSTS_V6: [Ipv6Addr; 2] = [
    Ipv6Addr::new(0xfd08, 0, 0, 0, 0, 0, 0, 1),
    Ipv6Addr::new(0xfd08, 0, 0, 0, 0, 0, 0, 2),
];
const PORT: u16 = 9000;
const TCP_STREAMS: u64 = 6;
const STREAM_BYTES: usize = 6 << 20;
const UDP_BURSTS: u32 = 300;
/// How long a socket waits before the test gives up on it.
const PATIENCE: Duration = Duration::from_secs(30);

/// What the kernel of a host counted.
struct Counters {
    /// Protocol counters by name, such as `Tcp.InCsumErrors`.
    values: HashMap<String, u64>,
    /// Writes to the tunnel interface and reads from it.
    frames_in: u64,
    frames_out: u64,
    /// What the interface would not take from this code: receive errors,
    /// drops, overruns and frame errors.
    not_taken: u64,
    /// What the kernel dropped because its queue for the interface was
    /// full: the reading side did not keep up.
    queue_drops: u64,
    offload: Offload,
}

impl Counters {
    /// Of the namespace of the calling thread.
    fn read(offload: Offload) -> Self {
        let mut values = HashMap::new();
        for file in ["snmp", "netstat"] {
            let text = std::fs::read_to_string(format!("/proc/thread-self/net/{file}")).unwrap();
            let mut lines = text.lines();
            while let (Some(names), Some(numbers)) = (lines.next(), lines.next()) {
                let (group, names) = names.split_once(": ").unwrap();
                let numbers = numbers.split_once(": ").unwrap().1;
                for (name, number) in names.split(' ').zip(numbers.split(' ')) {
                    // Some are signed: MaxConn is -1.
                    if let Ok(number) = number.parse() {
                        values.insert(format!("{group}.{name}"), number);
                    }
                }
            }
        }
        if let Ok(text) = std::fs::read_to_string("/proc/thread-self/net/snmp6") {
            for line in text.lines() {
                let mut fields = line.split_whitespace();
                if let (Some(name), Some(Ok(number))) =
                    (fields.next(), fields.next().map(str::parse))
                {
                    values.insert(name.to_owned(), number);
                }
            }
        }

        let devices = std::fs::read_to_string("/proc/thread-self/net/dev").unwrap();
        let fields: Vec<u64> = devices
            .lines()
            .find_map(|line| line.trim_start().strip_prefix("nymh0:"))
            .expect("the interface in /proc/net/dev")
            .split_whitespace()
            .map(|field| field.parse().unwrap())
            .collect();

        Self {
            values,
            // The interface receives what is written to it.
            frames_in: fields[1],
            frames_out: fields[9],
            not_taken: fields[2..6].iter().sum(),
            queue_drops: fields[10..13].iter().sum(),
            offload,
        }
    }

    fn get(&self, name: &str) -> u64 {
        self.values.get(name).copied().unwrap_or(0)
    }
}

/// Packets that travel together: what one read of an interface gave. The
/// tunnel hands a burst on as a burst too, which is what lets its packets
/// be merged again at the other end.
type Burst = Vec<Vec<u8>>;

/// A host: a namespace with a tunnel interface, and `application` running
/// in it. Returns where to put packets for its kernel, where the packets
/// from it come out, and the thread that ends when the application has.
fn host(
    index: usize,
    application: impl FnOnce(Offload) + Send + 'static,
) -> (
    mpsc::Sender<Burst>,
    mpsc::Receiver<Burst>,
    thread::JoinHandle<Counters>,
) {
    let (inbound, mut to_kernel) = mpsc::channel::<Burst>(64);
    let (from_kernel, outbound) = mpsc::channel::<Burst>(64);

    let serve = move || {
        private_network();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let device = interface("nymh0", HOSTS_V4[index], true);
            let offload = set_offload(device.as_raw_fd());
            ip(&[
                "-6",
                "addr",
                "add",
                &format!("{}/64", HOSTS_V6[index]),
                "dev",
                "nymh0",
            ]);
            // Room for what the streams have in flight, so that a slow
            // machine does not turn into a path that loses packets.
            ip(&["link", "set", "dev", "nymh0", "qlen", "20000"]);
            // The interface, served as the daemon serves the tunnel's.
            let (mut tx, mut rx) = open(device).unwrap();

            let reader = tokio::spawn(async move {
                let mut pool = PacketBufPool::new(256);
                loop {
                    let Ok(packets) = rx.recv(&mut pool).await else {
                        return;
                    };
                    let burst = packets.map(|packet| packet.into_bytes().to_vec()).collect();
                    if from_kernel.send(burst).await.is_err() {
                        return;
                    }
                }
            });
            let writer = tokio::spawn(async move {
                let pool: PacketBufPool = PacketBufPool::new(256);
                while let Some(burst) = to_kernel.recv().await {
                    for bytes in burst {
                        let mut packet = pool.get();
                        let buf = packet.buf_mut();
                        buf.clear();
                        buf.extend_from_slice(&bytes);
                        let Ok(packet) = packet.try_into_ip() else {
                            continue;
                        };
                        if tx.send(packet).await.is_err() {
                            return;
                        }
                    }
                }
            });

            // On a thread of its own, started from this namespace.
            tokio::task::spawn_blocking(move || application(offload))
                .await
                .expect("the application of a host failed");
            // What is still on its way may arrive.
            tokio::time::sleep(Duration::from_millis(300)).await;
            let counters = Counters::read(offload);
            reader.abort();
            writer.abort();
            counters
        })
    };

    let done = thread::Builder::new()
        .name(format!("host-{index}"))
        .spawn(serve)
        .unwrap();
    (inbound, outbound, done)
}

/// What the path between the hosts does to packets.
#[derive(Clone, Copy)]
struct Path {
    loss: f64,
    repeat: f64,
    reorder: f64,
}

impl Path {
    fn lossless(&self) -> bool {
        self.loss == 0.0 && self.repeat == 0.0 && self.reorder == 0.0
    }
}

/// What a [`wire`] carried.
#[derive(Default, Clone, Copy)]
struct Carried {
    /// Packets it was given.
    given: u64,
    /// Of these, TCP and UDP packets with a payload.
    given_with_data: u64,
    /// Packets that arrived at the other end.
    arrived: u64,
    arrived_with_data: u64,
}

/// Carries packets from one host to the other.
///
/// Every TCP and UDP packet is checked on the way: it comes from the
/// splitting side of the offload code, which has to complete its checksums.
async fn wire(
    mut from: mpsc::Receiver<Burst>,
    to: mpsc::Sender<Burst>,
    path: Path,
    seed: u64,
) -> Carried {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut held: Option<Vec<u8>> = None;
    let mut carried = Carried::default();
    let with_data = |packet: &[u8]| {
        let l4 = packets::l4_of(packet);
        let headers = match if l4 == 40 { packet[6] } else { packet[9] } {
            IP_PROTOCOL_TCP => l4 + usize::from(packet[l4 + 12] >> 4) * 4,
            IP_PROTOCOL_UDP => l4 + UDP_HEADER_LEN,
            _ => return 0,
        };
        u64::from(packet.len() > headers)
    };

    while let Some(burst) = from.recv().await {
        let mut arriving = Burst::with_capacity(burst.len());
        for packet in burst {
            carried.given += 1;
            carried.given_with_data += with_data(&packet);

            let transport = match packet[0] >> 4 {
                4 if packet[0] == 0x45 => packet[9],
                6 => packet[6],
                _ => 0,
            };
            if transport == IP_PROTOCOL_TCP || transport == IP_PROTOCOL_UDP {
                assert!(sound(&packet), "an unsound packet from the interface");
            }

            if rng.gen_bool(path.loss) {
                continue;
            }
            // Held back until the next packet has passed.
            if held.is_none() && rng.gen_bool(path.reorder) {
                held = Some(packet);
                continue;
            }
            let copies = if rng.gen_bool(path.repeat) { 2 } else { 1 };
            arriving.extend(std::iter::repeat_n(packet, copies).chain(held.take()));
        }

        carried.arrived += arriving.len() as u64;
        carried.arrived_with_data += arriving.iter().map(|packet| with_data(packet)).sum::<u64>();
        if to.send(arriving).await.is_err() {
            break;
        }
    }
    carried
}

/// Bytes that depend on their place in a stream only, however the stream
/// is cut into reads and writes.
struct Pattern {
    seed: u64,
    at: u64,
}

impl Pattern {
    fn new(seed: u64) -> Self {
        Self { seed, at: 0 }
    }

    /// The eight bytes that start at `at`, a multiple of eight.
    fn word(&self, at: u64) -> [u8; 8] {
        // splitmix64.
        let mut word = ((self.seed << 32) ^ (at / 8)).wrapping_add(0x9e37_79b9_7f4a_7c15);
        word = (word ^ (word >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        word = (word ^ (word >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (word ^ (word >> 31)).to_le_bytes()
    }

    /// Calls `each` with every byte of `buf` and the byte that belongs in
    /// its place.
    fn walk(&mut self, len: usize, mut each: impl FnMut(usize, u8)) {
        let mut done = 0;
        while done < len {
            let within = (self.at % 8) as usize;
            let word = self.word(self.at - within as u64);
            let take = (8 - within).min(len - done);
            for (offset, &byte) in word[within..within + take].iter().enumerate() {
                each(done + offset, byte);
            }
            done += take;
            self.at += take as u64;
        }
    }

    fn fill(&mut self, buf: &mut [u8]) {
        self.walk(buf.len(), |index, byte| buf[index] = byte);
    }

    /// Whether `buf` is what comes next.
    fn matches(&mut self, buf: &[u8]) -> bool {
        let mut same = true;
        self.walk(buf.len(), |index, byte| same &= buf[index] == byte);
        same
    }
}

/// Which way a stream carries data: both ways at once, as a call does, or
/// one way, as a download or an upload does.
fn carries_data(stream: u64, from_client: bool) -> bool {
    match stream % 3 {
        0 => true,
        1 => from_client,
        _ => !from_client,
    }
}

/// Sends the pattern of `send` and checks that what arrives is the pattern
/// of `receive`, both at once. Nothing is sent, or expected, for `None`.
fn exchange(stream: TcpStream, send: Option<u64>, receive: Option<u64>) {
    stream.set_read_timeout(Some(PATIENCE)).unwrap();
    stream.set_write_timeout(Some(PATIENCE)).unwrap();

    let mut writer = stream.try_clone().unwrap();
    let sender = thread::spawn(move || {
        if let Some(send) = send {
            let mut pattern = Pattern::new(send);
            let mut chunk = vec![0u8; 1 << 16];
            let mut left = STREAM_BYTES;
            while left > 0 {
                let len = left.min(chunk.len());
                pattern.fill(&mut chunk[..len]);
                writer.write_all(&chunk[..len]).expect("a stream stalled");
                left -= len;
            }
        }
        writer.shutdown(Shutdown::Write).unwrap();
    });

    let mut stream = stream;
    let mut pattern = Pattern::new(receive.unwrap_or(0));
    let mut chunk = vec![0u8; 1 << 16];
    let mut total = 0;
    loop {
        let len = stream.read(&mut chunk).expect("a stream stalled");
        if len == 0 {
            break;
        }
        assert!(
            pattern.matches(&chunk[..len]),
            "a stream arrived changed after {total} bytes"
        );
        total += len;
    }
    let expected = if receive.is_some() { STREAM_BYTES } else { 0 };
    assert_eq!(total, expected, "a stream ended early");
    sender.join().unwrap();
}

fn stream_address(stream: u64) -> SocketAddr {
    if stream.is_multiple_of(2) {
        (HOSTS_V4[1], PORT).into()
    } else {
        (HOSTS_V6[1], PORT).into()
    }
}

/// Size and number of the datagrams of a burst.
fn burst_shape(burst: u32) -> (usize, usize) {
    let mut rng = StdRng::seed_from_u64(burst.into());
    (rng.gen_range(64..=1300), rng.gen_range(1..=40))
}

fn datagram(burst: u32, index: usize, size: usize, reply: bool) -> Vec<u8> {
    let mut datagram = vec![0u8; size];
    datagram[..4].copy_from_slice(&burst.to_be_bytes());
    datagram[4..8].copy_from_slice(&(index as u32).to_be_bytes());
    let seed = u64::from(burst) << 8 | index as u64 | if reply { 1 << 40 } else { 0 };
    Pattern::new(seed).fill(&mut datagram[8..]);
    datagram
}

/// Sends a burst: datagram by datagram, or in one piece for the kernel to
/// cut where it can do that.
fn send_burst(socket: &UdpSocket, to: SocketAddr, burst: u32, reply: bool, in_one_piece: bool) {
    let (size, count) = burst_shape(burst);
    let datagrams: Vec<_> = (0..count)
        .map(|index| datagram(burst, index, size, reply))
        .collect();

    if in_one_piece && count > 1 {
        let segment: libc::c_int = size as libc::c_int;
        let whole = datagrams.concat();
        // SAFETY: the control message is built in a buffer large enough for
        // one int, and every pointer in `message` outlives the call.
        let sent = unsafe {
            let mut control = [0u8; 64];
            let address = raw_address(to);
            let mut vector = libc::iovec {
                iov_base: whole.as_ptr() as *mut libc::c_void,
                iov_len: whole.len(),
            };
            let mut message: libc::msghdr = std::mem::zeroed();
            message.msg_name = (&raw const address.0) as *mut libc::c_void;
            message.msg_namelen = address.1;
            message.msg_iov = &raw mut vector;
            message.msg_iovlen = 1;
            message.msg_control = control.as_mut_ptr().cast();
            message.msg_controllen = libc::CMSG_SPACE(size_of::<libc::c_int>() as u32) as _;
            let header = libc::CMSG_FIRSTHDR(&raw const message);
            (*header).cmsg_level = libc::SOL_UDP;
            (*header).cmsg_type = libc::UDP_SEGMENT;
            (*header).cmsg_len = libc::CMSG_LEN(size_of::<libc::c_int>() as u32) as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(header).cast(), segment);
            libc::sendmsg(socket.as_raw_fd(), &raw const message, 0)
        };
        if sent == whole.len() as isize {
            return;
        }
        // A kernel without it: one by one, as below.
    }
    for datagram in &datagrams {
        socket.send_to(datagram, to).unwrap();
    }
}

/// The address as `sendmsg` wants it.
fn raw_address(address: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: zeroes are a valid `sockaddr_storage`, and it is large enough
    // for either address family.
    unsafe {
        let mut storage: libc::sockaddr_storage = std::mem::zeroed();
        let len = match address {
            SocketAddr::V4(v4) => {
                let raw = (&raw mut storage).cast::<libc::sockaddr_in>();
                (*raw).sin_family = libc::AF_INET as libc::sa_family_t;
                (*raw).sin_port = v4.port().to_be();
                (*raw).sin_addr.s_addr = u32::from_ne_bytes(v4.ip().octets());
                size_of::<libc::sockaddr_in>()
            }
            SocketAddr::V6(v6) => {
                let raw = (&raw mut storage).cast::<libc::sockaddr_in6>();
                (*raw).sin6_family = libc::AF_INET6 as libc::sa_family_t;
                (*raw).sin6_port = v6.port().to_be();
                (*raw).sin6_addr.s6_addr = v6.ip().octets();
                size_of::<libc::sockaddr_in6>()
            }
        };
        (storage, len as libc::socklen_t)
    }
}

/// The burst and index a datagram names, and whether it is the datagram
/// that was sent under them.
fn checked(received: &[u8], reply: bool) -> (u32, usize) {
    let burst = u32::from_be_bytes(received[..4].try_into().unwrap());
    let index = u32::from_be_bytes(received[4..8].try_into().unwrap()) as usize;
    let (size, _) = burst_shape(burst);
    assert!(
        received == datagram(burst, index, size, reply),
        "datagram {index} of burst {burst} arrived changed"
    );
    (burst, index)
}

/// What ends the bursts.
const LAST_WORD: [u8; 8] = [0xff; 8];

/// The first host: connects, exchanges streams, then sends bursts and
/// checks the ones that come back.
fn client(path: Path, offload: Offload) {
    let streams: Vec<_> = (0..TCP_STREAMS)
        .map(|stream| {
            thread::spawn(move || {
                let started = Instant::now();
                let mut connection = loop {
                    match TcpStream::connect_timeout(&stream_address(stream), PATIENCE) {
                        Ok(connection) => break connection,
                        // The other host is not listening yet.
                        Err(_) if started.elapsed() < Duration::from_secs(10) => {
                            thread::sleep(Duration::from_millis(100));
                        }
                        Err(err) => panic!("no connection: {err}"),
                    }
                };
                connection.write_all(&[stream as u8]).unwrap();
                exchange(
                    connection,
                    carries_data(stream, true).then_some(2 * stream),
                    carries_data(stream, false).then_some(2 * stream + 1),
                );
            })
        })
        .collect();
    for stream in streams {
        stream.join().expect("a stream failed");
    }

    for (local, remote) in [
        (IpAddr::from(HOSTS_V4[0]), IpAddr::from(HOSTS_V4[1])),
        (HOSTS_V6[0].into(), HOSTS_V6[1].into()),
    ] {
        let socket = UdpSocket::bind((local, 0)).unwrap();
        let patience = if path.lossless() {
            PATIENCE
        } else {
            Duration::from_millis(200)
        };
        socket.set_read_timeout(Some(patience)).unwrap();
        let mut buf = [0u8; 2000];

        for burst in 0..UDP_BURSTS {
            let in_one_piece = offload == Offload::TcpAndUdp && burst % 2 == 0;
            send_burst(&socket, (remote, PORT).into(), burst, false, in_one_piece);

            // The same burst comes back, in the other host's bytes.
            let (_, count) = burst_shape(burst);
            let mut next = 0;
            while next < count {
                let len = match socket.recv(&mut buf) {
                    Ok(len) => len,
                    Err(_) if !path.lossless() => break,
                    Err(err) => panic!("burst {burst} stopped at {next} of {count}: {err}"),
                };
                let (of_burst, index) = checked(&buf[..len], true);
                if path.lossless() {
                    assert_eq!((of_burst, index), (burst, next), "out of order");
                }
                if of_burst == burst {
                    next = next.max(index + 1);
                }
            }
        }
        for _ in 0..20 {
            socket.send_to(&LAST_WORD, (remote, PORT)).unwrap();
        }
    }
}

/// The second host: serves the streams, and answers every burst with the
/// same burst, in its own bytes.
fn server(path: Path, offload: Offload) {
    let listener = TcpListener::bind((Ipv6Addr::UNSPECIFIED, PORT)).unwrap();
    let datagrams: Vec<_> = [IpAddr::from(HOSTS_V4[1]), HOSTS_V6[1].into()]
        .into_iter()
        .map(|address| UdpSocket::bind((address, PORT)).unwrap())
        .collect();

    let streams: Vec<_> = (0..TCP_STREAMS)
        .map(|_| {
            let (mut connection, _) = listener.accept().unwrap();
            thread::spawn(move || {
                connection.set_read_timeout(Some(PATIENCE)).unwrap();
                let mut stream = [0u8];
                connection.read_exact(&mut stream).unwrap();
                let stream = u64::from(stream[0]);
                exchange(
                    connection,
                    carries_data(stream, false).then_some(2 * stream + 1),
                    carries_data(stream, true).then_some(2 * stream),
                );
            })
        })
        .collect();
    for stream in streams {
        stream.join().expect("a stream failed");
    }

    for socket in datagrams {
        socket.set_read_timeout(Some(PATIENCE)).unwrap();
        let mut buf = [0u8; 2000];
        let mut expected = (0, 0);
        loop {
            let (len, from) = socket.recv_from(&mut buf).expect("the bursts stopped");
            if buf[..len] == LAST_WORD {
                break;
            }
            let (burst, index) = checked(&buf[..len], false);
            let (_, count) = burst_shape(burst);
            if path.lossless() {
                assert_eq!((burst, index), expected, "out of order");
                expected = if index + 1 == count {
                    (burst + 1, 0)
                } else {
                    (burst, index + 1)
                };
            }
            if index + 1 == count {
                let in_one_piece = offload == Offload::TcpAndUdp && burst % 4 < 2;
                send_burst(&socket, from, burst, true, in_one_piece);
            }
        }
    }
}

/// Two hosts with a path between them, and everything they exchange
/// checked.
async fn two_hosts(path: Path) {
    let (to_first, from_first, first) = host(0, move |offload| client(path, offload));
    let (to_second, from_second, second) = host(1, move |offload| server(path, offload));
    let first_out = tokio::spawn(wire(from_first, to_second, path, seed()));
    let second_out = tokio::spawn(wire(from_second, to_first, path, seed() + 1));

    let finished = |host: thread::JoinHandle<Counters>| async move {
        timeout(
            Duration::from_secs(600),
            tokio::task::spawn_blocking(move || host.join()),
        )
        .await
        .expect("the hosts did not finish")
        .unwrap()
        .expect("a host failed")
    };
    let first = finished(first).await;
    let second = finished(second).await;
    let first_to_second = first_out.await.expect("the wire failed");
    let second_to_first = second_out.await.expect("the wire failed");

    for (name, counters, out, into) in [
        ("first", &first, first_to_second, second_to_first),
        ("second", &second, second_to_first, first_to_second),
    ] {
        let (segments, again) = (counters.get("Tcp.OutSegs"), counters.get("Tcp.RetransSegs"));
        println!(
            "{name} host, {:?}: {} packets out in {} frames, {} packets in in {} frames, \
             {again} of {segments} segments sent again ({} after a timeout, {} as probes, {} \
             fast), {} arrived out of order, {} dropped at a full queue",
            counters.offload,
            out.given,
            counters.frames_out,
            into.arrived,
            counters.frames_in,
            counters.get("TcpExt.TCPSlowStartRetrans"),
            counters.get("TcpExt.TCPLossProbes"),
            counters.get("TcpExt.TCPFastRetrans"),
            counters.get("TcpExt.TCPOFOQueue"),
            counters.queue_drops,
        );

        // No packet reached a kernel in a state it would not take.
        for name in [
            "Ip.InHdrErrors",
            "Tcp.InCsumErrors",
            "Udp.InCsumErrors",
            "Ip6InHdrErrors",
            "Udp6InCsumErrors",
        ] {
            assert_eq!(counters.get(name), 0, "{name}");
        }
        assert_eq!(counters.not_taken, 0, "the interface did not take a frame");
        assert_ne!(
            counters.offload,
            Offload::None,
            "this kernel has no offload"
        );

        // The kernel handed over large packets, and took merged ones: of
        // the packets with data, a good part shared a frame with another.
        assert!(
            (out.given - counters.frames_out) * 5 > out.given_with_data,
            "little came in one piece"
        );
        assert!(
            (into.arrived - counters.frames_in) * 5 > into.arrived_with_data,
            "little was merged"
        );

        // Nothing went missing and nothing changed places: every segment
        // arrived next in line. A slow machine may still send some again,
        // when an acknowledgement is late for its timer; and one too slow
        // to empty the queues of the interfaces loses packets there, which
        // leaves nothing to tell.
        if path.lossless() && first.queue_drops + second.queue_drops == 0 {
            assert_eq!(
                counters.get("TcpExt.TCPOFOQueue"),
                0,
                "segments went missing"
            );
            assert!(again * 20 < segments, "too many segments were sent again");
        }
    }

    // Whatever the path did to the packets, the interfaces took every frame.
    let refused = REFUSED.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(refused, 0, "an interface refused frames");
}

#[tokio::test]
#[ignore = "makes network namespaces and TUN devices; needs root"]
async fn streams_and_bursts_cross_unchanged() {
    two_hosts(Path {
        loss: 0.0,
        repeat: 0.0,
        reorder: 0.0,
    })
    .await;
}

#[tokio::test]
#[ignore = "makes network namespaces and TUN devices; needs root"]
async fn streams_and_bursts_cross_a_bad_path_unchanged() {
    two_hosts(Path {
        loss: 0.01,
        repeat: 0.005,
        reorder: 0.02,
    })
    .await;
}

fn rounds(default: u64) -> u64 {
    default
        * std::env::var("NYM_OFFLOAD_TEST_ROUNDS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(1)
}
