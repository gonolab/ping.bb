//! Encoding and decoding of ICMP echo messages for IPv4 and IPv6.

use std::net::IpAddr;

/// Length of the ICMP echo header: type, code, checksum, identifier, sequence.
const HEADER_LEN: usize = 8;
const IPV6_HEADER_LEN: usize = 40;

const PROTOCOL_ICMPV4: u8 = 1;
const PROTOCOL_ICMPV6: u8 = 58;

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
    let (kind, echo) = match icmp[0] {
        kind if kind == types.echo_reply => (Kind::EchoReply, icmp),
        kind if kind == types.unreachable => (
            Kind::Unreachable { code: icmp[1] },
            quoted_echo_request(family, &icmp[HEADER_LEN..])?,
        ),
        kind if kind == types.time_exceeded => (
            Kind::TimeExceeded,
            quoted_echo_request(family, &icmp[HEADER_LEN..])?,
        ),
        _ => return None,
    };

    Some(Message {
        kind,
        id: u16::from_be_bytes([echo[4], echo[5]]),
        seq: u16::from_be_bytes([echo[6], echo[7]]),
        ttl,
        len: icmp.len(),
    })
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

/// ICMP errors quote the start of the packet that caused them. Returns the
/// quoted ICMP header if that packet was an echo request.
fn quoted_echo_request(family: Family, quoted: &[u8]) -> Option<&[u8]> {
    let echo = match family {
        Family::V4 => {
            let header_len = usize::from(quoted.first()? & 0x0f) * 4;
            if *quoted.get(9)? != PROTOCOL_ICMPV4 {
                return None;
            }
            quoted.get(header_len..)?
        }
        Family::V6 => {
            if *quoted.get(6)? != PROTOCOL_ICMPV6 {
                return None;
            }
            quoted.get(IPV6_HEADER_LEN..)?
        }
    };
    (echo.len() >= HEADER_LEN && echo[0] == family.types().echo_request).then_some(echo)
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
            })
        );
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
