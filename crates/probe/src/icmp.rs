//! Encoding and decoding of ICMP echo messages for IPv4 and IPv6, and of the
//! ICMP errors that answer other packets of ours.

use std::net::IpAddr;

/// Length of the ICMP echo header: type, code, checksum, identifier, sequence.
const HEADER_LEN: usize = 8;
const IPV6_HEADER_LEN: usize = 40;

const PROTOCOL_ICMPV4: u8 = 1;
const PROTOCOL_ICMPV6: u8 = 58;
pub const PROTOCOL_TCP: u8 = 6;
pub const PROTOCOL_UDP: u8 = 17;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

/// The ICMP type numbers one address family uses for the messages we handle.
struct Types {
    echo_request: u8,
    echo_reply: u8,
    unreachable: u8,
    time_exceeded: u8,
}

impl Family {
    pub fn of(address: IpAddr) -> Self {
        match address {
            IpAddr::V4(_) => Self::V4,
            IpAddr::V6(_) => Self::V6,
        }
    }

    fn types(self) -> Types {
        match self {
            Self::V4 => Types {
                echo_request: 8,
                echo_reply: 0,
                unreachable: 3,
                time_exceeded: 11,
            },
            Self::V6 => Types {
                echo_request: 128,
                echo_reply: 129,
                unreachable: 1,
                time_exceeded: 3,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    EchoReply,
    Unreachable { code: u8 },
    TimeExceeded,
}

/// A received ICMP message that answers one of our echo requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Message {
    pub kind: Kind,
    /// Identifier and sequence of the echo request this message answers.
    pub id: u16,
    pub seq: u16,
    /// TTL from the IPv4 header, when the socket delivered one.
    pub ttl: Option<u8>,
    /// Length of the ICMP message, header included.
    pub len: usize,
    /// For an error, where the echo request it quotes was going.
    pub quoted_destination: Option<IpAddr>,
}

impl Message {
    /// Whether the message, which `source` sent, can be the answer to an
    /// echo request to `target`: an echo reply has to come from the target
    /// itself, and an error, which any router on the way may send, has to
    /// quote a request that was going there.
    ///
    /// The identifier and the sequence number alone do not say so. A raw
    /// socket is handed every ICMP message the host receives, those for
    /// another measurement of this probe and those anybody on the internet
    /// cares to send it, and both numbers are short.
    pub fn answers(&self, target: IpAddr, source: Option<IpAddr>) -> bool {
        let target = target.to_canonical();
        let named = match self.kind {
            Kind::EchoReply => source,
            Kind::Unreachable { .. } | Kind::TimeExceeded => self.quoted_destination,
        };
        named.map(|address| address.to_canonical()) == Some(target)
    }
}

pub fn encode_echo_request(family: Family, id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(HEADER_LEN + payload.len());
    packet.extend_from_slice(&[family.types().echo_request, 0, 0, 0]);
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&seq.to_be_bytes());
    packet.extend_from_slice(payload);

    // The ICMPv6 checksum covers a pseudo-header, so the kernel fills it in.
    if family == Family::V4 {
        let checksum = checksum(&packet);
        packet[2..4].copy_from_slice(&checksum.to_be_bytes());
    }
    packet
}

/// Decodes a datagram read from an ICMP socket. Returns `None` for anything
/// that is not an answer to an echo request.
pub fn decode(family: Family, datagram: &[u8]) -> Option<Message> {
    let (ttl, icmp) = match family {
        Family::V4 => strip_ipv4_header(datagram)?,
        Family::V6 => (None, datagram),
    };
    if icmp.len() < HEADER_LEN {
        return None;
    }

    let types = family.types();
    let kind = match icmp[0] {
        kind if kind == types.echo_reply => Kind::EchoReply,
        kind if kind == types.unreachable => Kind::Unreachable { code: icmp[1] },
        kind if kind == types.time_exceeded => Kind::TimeExceeded,
        _ => return None,
    };
    let (quoted_destination, echo) = match kind {
        Kind::EchoReply => (None, icmp),
        Kind::Unreachable { .. } | Kind::TimeExceeded => {
            let (destination, echo) = quoted_echo_request(family, &icmp[HEADER_LEN..])?;
            (Some(destination), echo)
        }
    };

    Some(Message {
        kind,
        id: u16::from_be_bytes([echo[4], echo[5]]),
        seq: u16::from_be_bytes([echo[6], echo[7]]),
        ttl,
        len: icmp.len(),
        quoted_destination,
    })
}

/// An ICMP error about a UDP datagram or a TCP segment: who it was sent to
/// and between which ports, which is as much of it as every router quotes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotedPacket {
    /// [`Kind::TimeExceeded`] or [`Kind::Unreachable`].
    pub kind: Kind,
    /// The IP protocol number of the quoted packet.
    pub protocol: u8,
    pub destination: IpAddr,
    pub source_port: u16,
    pub destination_port: u16,
}

/// Decodes a datagram read from a raw ICMP socket as an error about a UDP
/// or TCP packet. Returns `None` for anything else, the errors about echo
/// requests included: [`decode`] reads those.
pub fn decode_error(family: Family, datagram: &[u8]) -> Option<QuotedPacket> {
    let (_ttl, icmp) = match family {
        Family::V4 => strip_ipv4_header(datagram)?,
        Family::V6 => (None, datagram),
    };
    let types = family.types();
    let kind = match *icmp.first()? {
        kind if kind == types.unreachable => Kind::Unreachable {
            code: *icmp.get(1)?,
        },
        kind if kind == types.time_exceeded => Kind::TimeExceeded,
        _ => return None,
    };

    let quoted = icmp.get(HEADER_LEN..)?;
    let (protocol, destination, transport) = match family {
        Family::V4 => {
            let header_len = usize::from(quoted.first()? & 0x0f) * 4;
            let destination: [u8; 4] = quoted.get(16..20)?.try_into().ok()?;
            (
                *quoted.get(9)?,
                IpAddr::from(destination),
                quoted.get(header_len..)?,
            )
        }
        // A packet of ours has no extension headers.
        Family::V6 => {
            let destination: [u8; 16] = quoted.get(24..40)?.try_into().ok()?;
            (
                *quoted.get(6)?,
                IpAddr::from(destination),
                quoted.get(IPV6_HEADER_LEN..)?,
            )
        }
    };
    if !matches!(protocol, PROTOCOL_TCP | PROTOCOL_UDP) {
        return None;
    }
    // Both headers start with the two ports.
    let ports = transport.get(..4)?;
    Some(QuotedPacket {
        kind,
        protocol,
        destination,
        source_port: u16::from_be_bytes([ports[0], ports[1]]),
        destination_port: u16::from_be_bytes([ports[2], ports[3]]),
    })
}

/// The code with which a host says that nothing listens on a port: "port
/// unreachable", numbered differently in the two families.
pub fn port_unreachable(family: Family) -> u8 {
    match family {
        Family::V4 => 3,
        Family::V6 => 4,
    }
}

/// Splits off the IPv4 header if the socket delivered one. Raw sockets do, and
/// so do datagram sockets on macOS; Linux datagram sockets do not. None of the
/// ICMP types we accept has 4 in its high nibble, so the IP version nibble
/// tells the two layouts apart.
fn strip_ipv4_header(datagram: &[u8]) -> Option<(Option<u8>, &[u8])> {
    let first = *datagram.first()?;
    if first >> 4 != 4 {
        return Some((None, datagram));
    }
    let header_len = usize::from(first & 0x0f) * 4;
    let ttl = *datagram.get(8)?;
    Some((Some(ttl), datagram.get(header_len..)?))
}

/// ICMP errors quote the start of the packet that caused them. Returns
/// where that packet was going and its ICMP header, if it was an echo
/// request.
fn quoted_echo_request(family: Family, quoted: &[u8]) -> Option<(IpAddr, &[u8])> {
    let (destination, echo) = match family {
        Family::V4 => {
            let header_len = usize::from(quoted.first()? & 0x0f) * 4;
            if *quoted.get(9)? != PROTOCOL_ICMPV4 {
                return None;
            }
            let destination: [u8; 4] = quoted.get(16..20)?.try_into().ok()?;
            (IpAddr::from(destination), quoted.get(header_len..)?)
        }
        Family::V6 => {
            if *quoted.get(6)? != PROTOCOL_ICMPV6 {
                return None;
            }
            let destination: [u8; 16] = quoted.get(24..40)?.try_into().ok()?;
            (IpAddr::from(destination), quoted.get(IPV6_HEADER_LEN..)?)
        }
    };
    let is_request = echo.len() >= HEADER_LEN && echo[0] == family.types().echo_request;
    is_request.then_some((destination, echo))
}

/// The Internet checksum (RFC 1071).
fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = data
        .chunks(2)
        .map(|pair| u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)])))
        .sum();
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal IPv4 header carrying ICMP with the given TTL.
    fn ipv4_header(ttl: u8) -> Vec<u8> {
        let mut header = vec![0u8; 20];
        header[0] = 0x45;
        header[8] = ttl;
        header[9] = PROTOCOL_ICMPV4;
        header
    }

    fn echo_reply(family: Family, id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
        let mut packet = encode_echo_request(family, id, seq, payload);
        packet[0] = family.types().echo_reply;
        packet
    }

    /// An ICMP error from a raw socket about a packet from `source_port` to
    /// `destination`: the outer IP header, the ICMP header, and the quoted
    /// IP header with the first eight bytes behind it.
    fn error_about(
        icmp_type: u8,
        code: u8,
        protocol: u8,
        destination: IpAddr,
        (source_port, destination_port): (u16, u16),
    ) -> Vec<u8> {
        let mut transport = Vec::new();
        transport.extend_from_slice(&source_port.to_be_bytes());
        transport.extend_from_slice(&destination_port.to_be_bytes());
        transport.extend_from_slice(&[0; 4]);

        let mut datagram = Vec::new();
        let quoted = match destination {
            IpAddr::V4(destination) => {
                datagram.extend_from_slice(&ipv4_header(250));
                let mut header = vec![0u8; 20];
                header[0] = 0x45;
                header[9] = protocol;
                header[16..20].copy_from_slice(&destination.octets());
                header
            }
            IpAddr::V6(destination) => {
                let mut header = vec![0u8; IPV6_HEADER_LEN];
                header[0] = 0x60;
                header[6] = protocol;
                header[24..40].copy_from_slice(&destination.octets());
                header
            }
        };
        datagram.extend_from_slice(&[icmp_type, code, 0, 0, 0, 0, 0, 0]);
        datagram.extend_from_slice(&quoted);
        datagram.extend_from_slice(&transport);
        datagram
    }

    #[test]
    fn an_error_about_a_udp_or_tcp_packet_names_its_destination_and_ports() {
        let target: IpAddr = "192.0.2.7".parse().unwrap();

        let expired = error_about(11, 0, PROTOCOL_UDP, target, (40_001, 33_434));
        assert_eq!(
            decode_error(Family::V4, &expired),
            Some(QuotedPacket {
                kind: Kind::TimeExceeded,
                protocol: PROTOCOL_UDP,
                destination: target,
                source_port: 40_001,
                destination_port: 33_434,
            })
        );

        let closed = error_about(3, 3, PROTOCOL_UDP, target, (40_002, 33_434));
        let quoted = decode_error(Family::V4, &closed).unwrap();
        assert_eq!(
            quoted.kind,
            Kind::Unreachable {
                code: port_unreachable(Family::V4)
            }
        );
        assert_eq!(quoted.source_port, 40_002);

        let filtered = error_about(3, 13, PROTOCOL_TCP, target, (40_003, 443));
        let quoted = decode_error(Family::V4, &filtered).unwrap();
        assert_eq!(
            (quoted.protocol, quoted.kind, quoted.destination_port),
            (PROTOCOL_TCP, Kind::Unreachable { code: 13 }, 443)
        );
    }

    #[test]
    fn an_ipv6_error_is_read_the_same_way() {
        let target: IpAddr = "2001:db8::7".parse().unwrap();

        let expired = error_about(3, 0, PROTOCOL_TCP, target, (40_001, 80));
        let quoted = decode_error(Family::V6, &expired).unwrap();
        assert_eq!(
            (
                quoted.kind,
                quoted.destination,
                quoted.source_port,
                quoted.destination_port
            ),
            (Kind::TimeExceeded, target, 40_001, 80)
        );

        let closed = error_about(1, 4, PROTOCOL_UDP, target, (40_002, 33_434));
        let quoted = decode_error(Family::V6, &closed).unwrap();
        assert_eq!(
            quoted.kind,
            Kind::Unreachable {
                code: port_unreachable(Family::V6)
            }
        );
    }

    #[test]
    fn what_is_not_an_error_about_udp_or_tcp_is_not_decoded_as_one() {
        let target: IpAddr = "192.0.2.7".parse().unwrap();

        // An error about an echo request, an echo reply, and a redirect.
        let about_echo = error_about(11, 0, PROTOCOL_ICMPV4, target, (0x0800, 0));
        assert_eq!(decode_error(Family::V4, &about_echo), None);
        let mut reply = ipv4_header(60);
        reply.extend_from_slice(&echo_reply(Family::V4, 1, 2, b"hello"));
        assert_eq!(decode_error(Family::V4, &reply), None);
        let redirect = error_about(5, 0, PROTOCOL_UDP, target, (40_001, 53));
        assert_eq!(decode_error(Family::V4, &redirect), None);

        // Cut off anywhere before the end of the ports, which are the last
        // thing read, it is nothing rather than a panic.
        let whole = error_about(11, 0, PROTOCOL_UDP, target, (40_001, 33_434));
        let ports_end = whole.len() - 4;
        assert!(decode_error(Family::V4, &whole[..ports_end]).is_some());
        for len in 0..ports_end {
            assert_eq!(decode_error(Family::V4, &whole[..len]), None, "{len} bytes");
        }
    }

    #[test]
    fn checksum_matches_the_rfc_1071_example() {
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(checksum(&data), !0xddf2);
    }

    #[test]
    fn checksum_pads_odd_lengths_with_zero() {
        assert_eq!(
            checksum(&[0x12, 0x34, 0x56]),
            checksum(&[0x12, 0x34, 0x56, 0])
        );
    }

    #[test]
    fn ipv4_request_carries_a_valid_checksum() {
        let packet = encode_echo_request(Family::V4, 0x1234, 7, b"hello");

        assert_eq!(packet[0], 8);
        assert_eq!(&packet[4..8], &[0x12, 0x34, 0, 7]);
        // Summing a packet together with its own checksum yields zero.
        assert_eq!(checksum(&packet), 0);
    }

    #[test]
    fn ipv6_request_leaves_the_checksum_to_the_kernel() {
        let packet = encode_echo_request(Family::V6, 1, 2, b"hello");

        assert_eq!(packet[0], 128);
        assert_eq!(&packet[2..4], &[0, 0]);
    }

    #[test]
    fn decodes_a_reply_without_an_ip_header() {
        let reply = echo_reply(Family::V4, 0xbeef, 3, &[0; 56]);

        assert_eq!(
            decode(Family::V4, &reply),
            Some(Message {
                kind: Kind::EchoReply,
                id: 0xbeef,
                seq: 3,
                ttl: None,
                len: 64,
                quoted_destination: None,
            })
        );
    }

    #[test]
    fn a_reply_counts_from_the_target_and_an_error_about_a_packet_to_it() {
        let target: IpAddr = "192.0.2.7".parse().unwrap();
        let router: IpAddr = "198.51.100.1".parse().unwrap();
        let elsewhere: IpAddr = "203.0.113.9".parse().unwrap();

        let reply = decode(Family::V4, &echo_reply(Family::V4, 7, 1, &[])).unwrap();
        assert!(reply.answers(target, Some(target)));
        assert!(reply.answers(target, Some("::ffff:192.0.2.7".parse().unwrap())));
        // The right numbers from anybody else are not the target's answer.
        assert!(!reply.answers(target, Some(elsewhere)));
        assert!(!reply.answers(target, None));

        // An error may come from any router, but it quotes what it is about.
        let error_about = |destination: IpAddr| {
            let IpAddr::V4(destination) = destination else {
                unreachable!()
            };
            let mut quoted = ipv4_header(1);
            quoted[16..20].copy_from_slice(&destination.octets());
            let mut packet = vec![11, 0, 0, 0, 0, 0, 0, 0];
            packet.extend(quoted);
            packet.extend(encode_echo_request(Family::V4, 7, 1, &[]));
            decode(Family::V4, &packet).unwrap()
        };
        let ours = error_about(target);
        assert_eq!(ours.quoted_destination, Some(target));
        assert!(ours.answers(target, Some(router)));
        assert!(ours.answers(target, None));
        // One about another measurement's packet, which happens to carry
        // the same numbers.
        assert!(!error_about(elsewhere).answers(target, Some(router)));
    }

    #[test]
    fn an_ipv6_error_says_where_its_packet_was_going() {
        let target: IpAddr = "2001:db8::7".parse().unwrap();
        let IpAddr::V6(destination) = target else {
            unreachable!()
        };
        let mut packet = vec![3, 0, 0, 0, 0, 0, 0, 0];
        let mut quoted_header = vec![0u8; IPV6_HEADER_LEN];
        quoted_header[0] = 0x60;
        quoted_header[6] = PROTOCOL_ICMPV6;
        quoted_header[24..40].copy_from_slice(&destination.octets());
        packet.extend(quoted_header);
        packet.extend(encode_echo_request(Family::V6, 4, 2, &[]));

        let message = decode(Family::V6, &packet).unwrap();

        assert!(message.answers(target, None));
        assert!(!message.answers("2001:db8::8".parse().unwrap(), None));
    }

    #[test]
    fn decodes_a_reply_behind_an_ip_header_and_reads_its_ttl() {
        let mut datagram = ipv4_header(57);
        datagram.extend(echo_reply(Family::V4, 0xbeef, 3, &[0; 56]));

        let message = decode(Family::V4, &datagram).unwrap();

        assert_eq!(message.kind, Kind::EchoReply);
        assert_eq!((message.id, message.seq), (0xbeef, 3));
        assert_eq!(message.ttl, Some(57));
        assert_eq!(message.len, 64);
    }

    #[test]
    fn decodes_an_ipv6_reply() {
        let reply = echo_reply(Family::V6, 9, 1, &[0; 8]);

        let message = decode(Family::V6, &reply).unwrap();

        assert_eq!(message.kind, Kind::EchoReply);
        assert_eq!((message.id, message.seq), (9, 1));
    }

    #[test]
    fn decodes_ipv4_errors_by_the_request_they_quote() {
        let request = encode_echo_request(Family::V4, 0xbeef, 5, &[]);
        let error = |kind: u8, code: u8| {
            let mut packet = vec![kind, code, 0, 0, 0, 0, 0, 0];
            packet.extend(ipv4_header(1));
            packet.extend(&request);
            packet
        };

        let exceeded = decode(Family::V4, &error(11, 0)).unwrap();
        assert_eq!(exceeded.kind, Kind::TimeExceeded);
        assert_eq!((exceeded.id, exceeded.seq), (0xbeef, 5));

        let unreachable = decode(Family::V4, &error(3, 1)).unwrap();
        assert_eq!(unreachable.kind, Kind::Unreachable { code: 1 });
        assert_eq!((unreachable.id, unreachable.seq), (0xbeef, 5));
    }

    #[test]
    fn decodes_ipv6_errors_by_the_request_they_quote() {
        let mut packet = vec![3, 0, 0, 0, 0, 0, 0, 0];
        let mut quoted_header = vec![0u8; IPV6_HEADER_LEN];
        quoted_header[0] = 0x60;
        quoted_header[6] = PROTOCOL_ICMPV6;
        packet.extend(quoted_header);
        packet.extend(encode_echo_request(Family::V6, 4, 2, &[]));

        let message = decode(Family::V6, &packet).unwrap();

        assert_eq!(message.kind, Kind::TimeExceeded);
        assert_eq!((message.id, message.seq), (4, 2));
    }

    #[test]
    fn ignores_messages_that_do_not_answer_an_echo_request() {
        // Our own echo request, as seen when pinging a local address.
        let request = encode_echo_request(Family::V4, 1, 1, &[]);
        assert_eq!(decode(Family::V4, &request), None);

        // An error quoting a UDP packet rather than an echo request.
        let mut udp_error = vec![3, 3, 0, 0, 0, 0, 0, 0];
        let mut quoted_header = ipv4_header(1);
        quoted_header[9] = 17;
        udp_error.extend(quoted_header);
        udp_error.extend([0u8; 8]);
        assert_eq!(decode(Family::V4, &udp_error), None);

        assert_eq!(decode(Family::V4, &[]), None);
        assert_eq!(decode(Family::V4, &[0, 0, 0]), None);
        assert_eq!(decode(Family::V4, &ipv4_header(64)), None);
    }
}
