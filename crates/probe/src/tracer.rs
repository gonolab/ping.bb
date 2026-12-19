//! Sending the packets of a traceroute or an MTR, and reading what comes
//! back for them.
//!
//! A packet is sent with a TTL and a sequence number of the caller's
//! choosing; an [`Answer`] names the sequence number of the packet it is
//! about. How the two are tied together depends on the kind of packet:
//!
//! - An **ICMP** echo request carries the sequence number, and both the
//!   echo reply and a router's error bring it back.
//! - A **UDP** datagram or a **TCP** connection attempt carries nothing a
//!   router would quote in full, but every ICMP error quotes the ports. So
//!   each packet leaves from a socket of its own, and the source port the
//!   kernel gave that socket is what identifies it.
//!
//! The errors are read from an ICMP socket in every case. For UDP and TCP
//! that has to be a raw one, which sees every ICMP message the host
//! receives; an error counts only if it quotes a packet to this target and
//! port from one of the source ports in use.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use pingbb_proto::traceroute::TraceProtocol;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::io::Interest;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::icmp::{self, Family, Kind};
use crate::measure::{RECEIVE_BUFFER_LEN, random_identifier};
use crate::socket::IcmpSocket;

/// Enough to tell the packets apart on the wire; routers only quote the
/// first bytes of a packet anyway.
const PAYLOAD: [u8; 24] = [0; 24];

/// How long a connection attempt may wait for the target. A kernel sends
/// the first packet of a connection again after a second without an answer,
/// and an answer to the copy would be taken for a very late answer to the
/// original; the attempt is given up before that can happen. A router's
/// answer still counts after that, only the target's own no longer does.
const CONNECT_PATIENCE: Duration = Duration::from_millis(950);

/// What came back for one packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Answer {
    /// The sequence number the packet was sent with.
    pub seq: u16,
    pub what: What,
    /// Who sent the answer, where the socket says.
    pub source: Option<IpAddr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum What {
    /// A router reported that the packet's TTL ran out there.
    TimeExceeded,
    /// The target itself answered: with an echo reply, by saying that the
    /// port is closed, or by accepting or refusing the connection.
    Reached,
    /// A router or the target reported the target unreachable.
    Unreachable { code: u8 },
}

/// The packets of one measurement.
pub(crate) struct Tracer {
    family: Family,
    target: IpAddr,
    icmp: IcmpSocket,
    buffer: [u8; RECEIVE_BUFFER_LEN],
    mode: Mode,
}

enum Mode {
    Icmp {
        /// Tells this measurement's echo requests from everybody else's.
        id: u16,
    },
    Udp {
        port: u16,
        /// The sockets of the packets that may still be answered, by their
        /// source port, with the sequence number each was sent with.
        sent: HashMap<u16, (u16, Socket)>,
    },
    Tcp {
        port: u16,
        /// The connection attempts that may still be answered, by their
        /// source port.
        sent: HashMap<u16, (u16, JoinHandle<()>)>,
        /// Where an attempt says that the target answered it.
        answered: mpsc::UnboundedReceiver<u16>,
        answer: mpsc::UnboundedSender<u16>,
    },
}

impl Tracer {
    /// Opens what it takes to send `protocol` packets to `target`. Must be
    /// called inside a tokio runtime.
    pub fn open(target: IpAddr, protocol: TraceProtocol, port: Option<u16>) -> io::Result<Self> {
        let family = Family::of(target);
        let port = port.or(protocol.default_port()).unwrap_or_default();
        let (icmp, mode) = match protocol {
            TraceProtocol::Icmp => (
                IcmpSocket::open_reporting_errors(family)?,
                Mode::Icmp {
                    id: random_identifier(),
                },
            ),
            TraceProtocol::Udp => (
                IcmpSocket::open_raw(family)?,
                Mode::Udp {
                    port,
                    sent: HashMap::new(),
                },
            ),
            TraceProtocol::Tcp => {
                let (answer, answered) = mpsc::unbounded_channel();
                (
                    IcmpSocket::open_raw(family)?,
                    Mode::Tcp {
                        port,
                        sent: HashMap::new(),
                        answered,
                        answer,
                    },
                )
            }
        };
        Ok(Self {
            family,
            target,
            icmp,
            buffer: [0; RECEIVE_BUFFER_LEN],
            mode,
        })
    }

    /// Sends one packet that lives for `ttl` hops.
    pub async fn send(&mut self, ttl: u8, seq: u16) -> io::Result<()> {
        let (family, target) = (self.family, self.target);
        match &mut self.mode {
            Mode::Icmp { id } => {
                self.icmp.set_ttl(ttl)?;
                let packet = icmp::encode_echo_request(family, *id, seq, &PAYLOAD);
                self.icmp.send_to(&packet, target).await
            }
            Mode::Udp { port, sent } => {
                let (socket, source_port) = bound_socket(family, Type::DGRAM, Protocol::UDP, ttl)?;
                let destination = SockAddr::from(SocketAddr::new(target, *port));
                match socket.send_to(&PAYLOAD, &destination) {
                    Ok(_) => {}
                    // The packet is lost before it left, as it could be
                    // anywhere after: it shows as a timeout.
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(error) => return Err(error),
                }
                // Kept open so that nobody else is given the port while an
                // answer to this packet may still come.
                sent.insert(source_port, (seq, socket));
                Ok(())
            }
            Mode::Tcp {
                port, sent, answer, ..
            } => {
                let (attempt, source_port) = Attempt::start(SocketAddr::new(target, *port), ttl)?;
                let answer = answer.clone();
                let attempt = tokio::spawn(async move {
                    if attempt.target_answers().await {
                        let _ = answer.send(seq);
                    }
                });
                sent.insert(source_port, (seq, attempt));
                Ok(())
            }
        }
    }

    /// Waits for the next answer to a packet that was sent and not
    /// forgotten since.
    pub async fn recv(&mut self) -> io::Result<Answer> {
        loop {
            let received = match &mut self.mode {
                Mode::Tcp { answered, .. } => tokio::select! {
                    received = self.icmp.recv(&mut self.buffer) => received?,
                    // The sending half lives in `self`, so this never ends.
                    Some(seq) = answered.recv() => {
                        return Ok(Answer {
                            seq,
                            what: What::Reached,
                            source: Some(self.target),
                        });
                    }
                },
                Mode::Icmp { .. } | Mode::Udp { .. } => self.icmp.recv(&mut self.buffer).await?,
            };
            let datagram = &self.buffer[..received.len];

            let answer = match &self.mode {
                Mode::Icmp { id } => icmp::decode(self.family, datagram)
                    // A raw socket sees every ICMP message the host receives.
                    .filter(|message| !self.icmp.preserves_identifier() || message.id == *id)
                    .filter(|message| message.answers(self.target, received.source))
                    .map(|message| {
                        let what = match message.kind {
                            Kind::EchoReply => What::Reached,
                            Kind::TimeExceeded => What::TimeExceeded,
                            Kind::Unreachable { code } => What::Unreachable { code },
                        };
                        (message.seq, what)
                    }),
                Mode::Udp { port, sent } => self
                    .quoted(datagram, icmp::PROTOCOL_UDP, *port)
                    .and_then(|(source_port, kind)| {
                        let (seq, _socket) = sent.get(&source_port)?;
                        let closed = icmp::port_unreachable(self.family);
                        let what = match kind {
                            // Only the host a datagram is addressed to looks
                            // at its port, so this is the target speaking,
                            // whichever of its addresses it answers from.
                            Kind::Unreachable { code } if code == closed => What::Reached,
                            Kind::Unreachable { code } => What::Unreachable { code },
                            _ => What::TimeExceeded,
                        };
                        Some((*seq, what))
                    }),
                Mode::Tcp { port, sent, .. } => self
                    .quoted(datagram, icmp::PROTOCOL_TCP, *port)
                    .and_then(|(source_port, kind)| {
                        let (seq, _attempt) = sent.get(&source_port)?;
                        let what = match kind {
                            Kind::Unreachable { code } => What::Unreachable { code },
                            _ => What::TimeExceeded,
                        };
                        Some((*seq, what))
                    }),
            };
            if let Some((seq, what)) = answer {
                return Ok(Answer {
                    seq,
                    what,
                    source: received.source,
                });
            }
        }
    }

    /// The source port and kind of an ICMP error about a packet of
    /// `protocol` to this target and `port`.
    fn quoted(&self, datagram: &[u8], protocol: u8, port: u16) -> Option<(u16, Kind)> {
        let quoted = icmp::decode_error(self.family, datagram)?;
        let ours = quoted.protocol == protocol
            && quoted.destination == self.target
            && quoted.destination_port == port;
        ours.then_some((quoted.source_port, quoted.kind))
    }

    /// Gives up on the packets sent so far: what comes back for them from
    /// now on is ignored, and their sockets are closed.
    pub fn forget_sent(&mut self) {
        match &mut self.mode {
            // The caller tells the rounds apart by sequence number.
            Mode::Icmp { .. } => {}
            Mode::Udp { sent, .. } => sent.clear(),
            Mode::Tcp { sent, answered, .. } => {
                for (_port, (_seq, attempt)) in sent.drain() {
                    attempt.abort();
                }
                while answered.try_recv().is_ok() {}
            }
        }
    }
}

impl Drop for Tracer {
    fn drop(&mut self) {
        // A connection attempt must not outlive its measurement.
        self.forget_sent();
    }
}

/// A TCP connection attempt whose first packet lives for a set number of
/// hops.
struct Attempt {
    connection: TcpStream,
    /// The target answered before `connect` returned, which a host does
    /// when it is the target itself.
    answered_at_once: bool,
}

impl Attempt {
    /// Starts connecting to `destination` and returns the attempt with the
    /// port it comes from. Fails if this host cannot even send the packet:
    /// it has no route, say. Must be called inside a tokio runtime.
    fn start(destination: SocketAddr, ttl: u8) -> io::Result<(Self, u16)> {
        let family = Family::of(destination.ip());
        let (socket, source_port) = bound_socket(family, Type::STREAM, Protocol::TCP, ttl)?;
        // Closing sends a reset rather than the four packets of an orderly
        // close, most of which would not arrive anyway with this TTL.
        socket.set_linger(Some(Duration::ZERO))?;
        // The socket does not block, so this only starts the attempt.
        let answered_at_once = match socket.connect(&SockAddr::from(destination)) {
            Ok(()) => true,
            Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => true,
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.raw_os_error() == Some(libc::EINPROGRESS) =>
            {
                false
            }
            Err(error) => return Err(error),
        };
        let attempt = Self {
            connection: TcpStream::from_std(socket.into())?,
            answered_at_once,
        };
        Ok((attempt, source_port))
    }

    /// Waits for the attempt to end, or to run out of patience, and says
    /// whether the target answered it. Accepted or refused, it has. Any
    /// other end is a router's doing, and its ICMP error says more than the
    /// error the kernel makes of it.
    async fn target_answers(self) -> bool {
        self.answered_at_once
            || tokio::time::timeout(CONNECT_PATIENCE, self.ended())
                .await
                .unwrap_or(false)
    }

    /// Waits for the attempt to end, however long that takes.
    async fn ended(&self) -> bool {
        let connection = &self.connection;
        loop {
            // An attempt that ends, either way, makes its socket writable.
            if connection.writable().await.is_err() {
                return false;
            }
            let outcome = connection.try_io(Interest::WRITABLE, || {
                match connection.take_error()? {
                    Some(error) => Ok(error.kind() == io::ErrorKind::ConnectionRefused),
                    None if connection.peer_addr().is_ok() => Ok(true),
                    // Woken for nothing: the attempt is still under way.
                    None => Err(io::ErrorKind::WouldBlock.into()),
                }
            });
            match outcome {
                Ok(answered) => return answered,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => return false,
            }
        }
    }
}

/// A socket that sends with `ttl` from a port of its own, and that port.
fn bound_socket(
    family: Family,
    kind: Type,
    protocol: Protocol,
    ttl: u8,
) -> io::Result<(Socket, u16)> {
    let (domain, any): (Domain, IpAddr) = match family {
        Family::V4 => (Domain::IPV4, Ipv4Addr::UNSPECIFIED.into()),
        Family::V6 => (Domain::IPV6, Ipv6Addr::UNSPECIFIED.into()),
    };
    let socket = Socket::new(domain, kind, Some(protocol))?;
    socket.set_nonblocking(true)?;
    match family {
        Family::V4 => socket.set_ttl(u32::from(ttl))?,
        Family::V6 => socket.set_unicast_hops_v6(u32::from(ttl))?,
    }
    // Bound before anything is sent, so that the port is known by the time
    // an answer can come.
    socket.bind(&SockAddr::from(SocketAddr::new(any, 0)))?;
    let port = socket
        .local_addr()?
        .as_socket()
        .map(|address| address.port())
        .ok_or_else(|| io::Error::other("the socket has no port"))?;
    Ok((socket, port))
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    /// A port on this machine that something listens on, with the listener
    /// that keeps it so.
    async fn open_port() -> (TcpListener, SocketAddr) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        (listener, address)
    }

    #[tokio::test]
    async fn a_target_that_accepts_the_connection_has_answered() {
        let (_listener, address) = open_port().await;

        let (attempt, source_port) = Attempt::start(address, 64).unwrap();

        assert_ne!(source_port, 0);
        assert!(attempt.target_answers().await);
    }

    #[tokio::test]
    async fn a_target_that_refuses_the_connection_has_answered_too() {
        let (listener, address) = open_port().await;
        // Nothing listens on the port any more.
        drop(listener);

        let (attempt, _) = Attempt::start(address, 64).unwrap();

        assert!(attempt.target_answers().await);
    }

    #[tokio::test]
    async fn every_attempt_comes_from_a_port_of_its_own() {
        let (_listener, address) = open_port().await;

        let (first, first_port) = Attempt::start(address, 64).unwrap();
        let (second, second_port) = Attempt::start(address, 64).unwrap();

        assert_ne!(first_port, second_port);
        assert!(first.target_answers().await && second.target_answers().await);
    }

    #[tokio::test]
    async fn a_datagram_socket_knows_its_port_before_anything_is_sent() {
        let (socket, port) = bound_socket(Family::V4, Type::DGRAM, Protocol::UDP, 3).unwrap();

        assert_ne!(port, 0);
        assert_eq!(socket.ttl().unwrap(), 3);
        let (_, other) = bound_socket(Family::V4, Type::DGRAM, Protocol::UDP, 3).unwrap();
        assert_ne!(port, other);
    }
}
