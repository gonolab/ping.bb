//! A non-blocking ICMP socket driven by tokio.

use std::io;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, RawFd};
use std::ptr;

use libc::c_int;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::io::unix::AsyncFd;

use crate::icmp::Family;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SocketKind {
    /// Unprivileged "ping socket".
    Datagram,
    /// Needs root or `CAP_NET_RAW`.
    Raw,
}

pub struct IcmpSocket {
    fd: AsyncFd<Socket>,
    family: Family,
    kind: SocketKind,
}

/// One datagram read from the socket.
pub struct Received {
    pub len: usize,
    pub source: Option<IpAddr>,
    /// TTL or hop limit reported by the kernel alongside the datagram.
    pub hop_limit: Option<u8>,
}

/// Linux hands the ICMP errors for a datagram socket to its error queue
/// instead of delivering them as datagrams, so there only a raw socket sees
/// "time exceeded" and "destination unreachable".
const DATAGRAM_SOCKETS_HIDE_ERRORS: bool = cfg!(any(target_os = "linux", target_os = "android"));

impl IcmpSocket {
    /// Opens an ICMP socket for a ping, of the kind that hears the most.
    /// Must be called inside a tokio runtime.
    ///
    /// Where a datagram socket is handed the routers' errors too, that is
    /// the unprivileged datagram kind, and a raw socket if there is none.
    /// On Linux it is the other way round: a ping through a datagram
    /// socket gets its replies and nothing else, so one whose packets are
    /// turned back on the way, for a `ttl` that is too low to arrive or a
    /// target that cannot be reached, would report nothing but timeouts.
    /// A probe that may open a raw socket uses that, and the datagram kind
    /// is what is left to one that may not.
    pub fn open(family: Family) -> io::Result<Self> {
        let [first, second] = Self::kinds_for_a_ping();
        match Self::open_kind(family, first) {
            Ok(socket) => Ok(socket),
            Err(first_error) => Self::open_kind(family, second).map_err(|second_error| {
                io::Error::new(
                    second_error.kind(),
                    format!(
                        "cannot open an ICMP socket ({first:?}: {first_error}; {second:?}: \
                         {second_error}). Run as root, grant CAP_NET_RAW, or on Linux include \
                         this user's group in net.ipv4.ping_group_range"
                    ),
                )
            }),
        }
    }

    /// The kinds of socket a ping tries, in order.
    fn kinds_for_a_ping() -> [SocketKind; 2] {
        if DATAGRAM_SOCKETS_HIDE_ERRORS {
            [SocketKind::Raw, SocketKind::Datagram]
        } else {
            [SocketKind::Datagram, SocketKind::Raw]
        }
    }

    /// Opens an ICMP socket that also receives the ICMP errors routers send
    /// back, which is what a traceroute is made of. On Linux that takes a raw
    /// socket; elsewhere any kind will do.
    pub fn open_reporting_errors(family: Family) -> io::Result<Self> {
        if !DATAGRAM_SOCKETS_HIDE_ERRORS {
            return Self::open(family);
        }
        Self::open_kind(family, SocketKind::Raw).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "cannot open a raw ICMP socket ({error}). On Linux this measurement needs \
                     one: run as root or grant CAP_NET_RAW"
                ),
            )
        })
    }

    /// Opens a raw ICMP socket, which is handed every ICMP message the host
    /// receives: also the errors about packets that are not ICMP themselves.
    pub fn open_raw(family: Family) -> io::Result<Self> {
        Self::open_kind(family, SocketKind::Raw).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "cannot open a raw ICMP socket ({error}). The answers to UDP and TCP \
                     packets are read from one: run as root or, on Linux, grant CAP_NET_RAW"
                ),
            )
        })
    }

    fn open_kind(family: Family, kind: SocketKind) -> io::Result<Self> {
        let (domain, protocol) = match family {
            Family::V4 => (Domain::IPV4, Protocol::ICMPV4),
            Family::V6 => (Domain::IPV6, Protocol::ICMPV6),
        };
        let socket_type = match kind {
            SocketKind::Datagram => Type::DGRAM,
            SocketKind::Raw => Type::RAW,
        };
        let socket = Socket::new(domain, socket_type, Some(protocol))?;
        socket.set_nonblocking(true)?;

        // Ask the kernel to report each reply's TTL. The reply is still usable
        // without it, so a platform that refuses only loses that field.
        let _ = match family {
            Family::V4 => set_option(&socket, libc::IPPROTO_IP, libc::IP_RECVTTL, 1),
            Family::V6 => set_option(&socket, libc::IPPROTO_IPV6, libc::IPV6_RECVHOPLIMIT, 1),
        };

        // SAFETY: the socket owns a valid file descriptor, and it is neither
        // replaced nor closed while the `AsyncFd` owns it.
        let fd = unsafe { AsyncFd::register(socket)? };
        Ok(Self { fd, family, kind })
    }

    /// Sets the TTL (hop limit for IPv6) of outgoing packets.
    pub fn set_ttl(&self, ttl: u8) -> io::Result<()> {
        let socket = self.fd.get_ref();
        match self.family {
            Family::V4 => socket.set_ttl(u32::from(ttl)),
            Family::V6 => socket.set_unicast_hops_v6(u32::from(ttl)),
        }
    }

    /// Whether replies carry the identifier we sent. Linux rewrites the
    /// identifier of datagram sockets to one it picks itself and only delivers
    /// matching replies, so there the identifier cannot and need not be checked.
    pub fn preserves_identifier(&self) -> bool {
        !(cfg!(any(target_os = "linux", target_os = "android"))
            && self.kind == SocketKind::Datagram)
    }

    pub async fn send_to(&self, packet: &[u8], destination: IpAddr) -> io::Result<()> {
        let address = SockAddr::from(SocketAddr::new(destination, 0));
        loop {
            let mut guard = self.fd.writable().await?;
            match guard.try_io(|fd| fd.get_ref().send_to(packet, &address)) {
                Ok(result) => return result.map(drop),
                Err(_would_block) => continue,
            }
        }
    }

    pub async fn recv(&self, buffer: &mut [u8]) -> io::Result<Received> {
        loop {
            let mut guard = self.fd.readable().await?;
            match guard.try_io(|fd| recv_message(fd.as_raw_fd(), buffer)) {
                Ok(result) => return result,
                Err(_would_block) => continue,
            }
        }
    }
}

fn set_option(socket: &Socket, level: c_int, name: c_int, value: c_int) -> io::Result<()> {
    // SAFETY: `value` is a live c_int and the length passed matches its size.
    let status = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            name,
            (&raw const value).cast(),
            mem::size_of::<c_int>() as libc::socklen_t,
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// `recvmsg` wrapper that also returns the sender and the TTL the kernel
/// attaches as ancillary data.
fn recv_message(fd: RawFd, buffer: &mut [u8]) -> io::Result<Received> {
    // u64 storage keeps the control buffer aligned for `cmsghdr`.
    let mut control = [0u64; 16];
    // SAFETY: all-zero bytes are a valid value for both C structs.
    let mut name: libc::sockaddr_storage = unsafe { mem::zeroed() };
    let mut message: libc::msghdr = unsafe { mem::zeroed() };
    let mut iov = libc::iovec {
        iov_base: buffer.as_mut_ptr().cast(),
        iov_len: buffer.len(),
    };
    message.msg_name = (&raw mut name).cast();
    message.msg_namelen = mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    message.msg_iov = &raw mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    // The field's integer type differs between platforms.
    message.msg_controllen = mem::size_of_val(&control) as _;

    // SAFETY: every pointer in `message` refers to a live local buffer of the
    // stated length, and all of them outlive the call.
    let len = unsafe { libc::recvmsg(fd, &raw mut message, 0) };
    if len < 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(Received {
        len: len as usize,
        source: source_address(&name),
        hop_limit: hop_limit(&message),
    })
}

/// The addresses of this machine's network interfaces.
pub fn interface_addresses() -> io::Result<Vec<IpAddr>> {
    let mut list: *mut libc::ifaddrs = ptr::null_mut();
    // SAFETY: `list` is a live place for the pointer `getifaddrs` writes.
    if unsafe { libc::getifaddrs(&raw mut list) } != 0 {
        return Err(io::Error::last_os_error());
    }

    let mut addresses = Vec::new();
    let mut cursor = list;
    // SAFETY: `getifaddrs` succeeded, so `list` heads a chain of entries
    // that stay valid until `freeifaddrs`, each ending in a null `ifa_next`.
    // An entry's address is either null or a sockaddr of the layout its
    // family names; it is read unaligned, as nothing promises more.
    unsafe {
        while !cursor.is_null() {
            let entry = &*cursor;
            let address = entry.ifa_addr;
            if !address.is_null() {
                match c_int::from(ptr::read_unaligned(address).sa_family) {
                    libc::AF_INET => {
                        let v4 = ptr::read_unaligned(address.cast::<libc::sockaddr_in>());
                        addresses.push(Ipv4Addr::from(u32::from_be(v4.sin_addr.s_addr)).into());
                    }
                    libc::AF_INET6 => {
                        let v6 = ptr::read_unaligned(address.cast::<libc::sockaddr_in6>());
                        addresses.push(Ipv6Addr::from(v6.sin6_addr.s6_addr).into());
                    }
                    _ => {}
                }
            }
            cursor = entry.ifa_next;
        }
        libc::freeifaddrs(list);
    }
    Ok(addresses)
}

fn source_address(storage: &libc::sockaddr_storage) -> Option<IpAddr> {
    let storage = ptr::from_ref(storage);
    // SAFETY: `ss_family` says which sockaddr layout the kernel wrote, and
    // sockaddr_storage is large and aligned enough for either.
    unsafe {
        match c_int::from((*storage).ss_family) {
            libc::AF_INET => {
                let address = (*storage.cast::<libc::sockaddr_in>()).sin_addr;
                Some(Ipv4Addr::from(u32::from_be(address.s_addr)).into())
            }
            libc::AF_INET6 => {
                let address = (*storage.cast::<libc::sockaddr_in6>()).sin6_addr;
                Some(Ipv6Addr::from(address.s6_addr).into())
            }
            _ => None,
        }
    }
}

/// Finds the TTL or hop limit among a message's ancillary data.
fn hop_limit(message: &libc::msghdr) -> Option<u8> {
    // SAFETY: the CMSG_* macros walk the control buffer the kernel filled in,
    // bounded by `msg_controllen`, and each header is checked for null first.
    unsafe {
        let mut cursor = libc::CMSG_FIRSTHDR(message);
        while !cursor.is_null() {
            let header = &*cursor;
            let is_hop_limit = matches!(
                (header.cmsg_level, header.cmsg_type),
                // Linux tags the IPv4 TTL as IP_TTL, the BSDs as IP_RECVTTL.
                (libc::IPPROTO_IP, libc::IP_TTL | libc::IP_RECVTTL)
                    | (libc::IPPROTO_IPV6, libc::IPV6_HOPLIMIT)
            );
            if is_hop_limit {
                let data = libc::CMSG_DATA(cursor);
                let data_len =
                    (header.cmsg_len as usize).saturating_sub(data as usize - cursor as usize);
                // Linux sends an int; the BSDs send a single byte for IPv4.
                if data_len >= mem::size_of::<c_int>() {
                    return u8::try_from(ptr::read_unaligned(data.cast::<c_int>())).ok();
                }
                if data_len >= 1 {
                    return Some(*data);
                }
            }
            cursor = libc::CMSG_NXTHDR(message, cursor);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_ping_gets_the_socket_that_hears_what_routers_answer() {
        // Whichever kinds this machine lets the tests open, the one a ping
        // is given is the first of its order that opens.
        let [first, second] = IcmpSocket::kinds_for_a_ping();
        let first_opens = IcmpSocket::open_kind(Family::V4, first).is_ok();
        let second_opens = IcmpSocket::open_kind(Family::V4, second).is_ok();

        match IcmpSocket::open(Family::V4) {
            Ok(socket) if first_opens => assert_eq!(socket.kind, first),
            Ok(socket) => assert_eq!(socket.kind, second),
            Err(_none) => assert!(!first_opens && !second_opens),
        }

        // Only on Linux does the datagram kind keep the errors to itself,
        // and there it comes second.
        let raw_first = cfg!(any(target_os = "linux", target_os = "android"));
        assert_eq!(first == SocketKind::Raw, raw_first);
        assert_ne!(first, second);
    }
}
