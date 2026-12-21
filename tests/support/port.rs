//! Reserve a loopback port for a subprocess that takes a number, not a listener.
//! Keep the returned socket alive through startup. Binding without listening
//! keeps the kernel from assigning this port to another bind(0) and cannot
//! answer a readiness probe. Tokio's Unix listeners also set SO_REUSEADDR,
//! so the child can bind this specific port without a release/rebind gap.
use std::net::Ipv4Addr;
use tokio::net::TcpSocket;

pub fn reserve() -> (u16, TcpSocket) {
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_reuseaddr(true).unwrap();
    socket.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    (socket.local_addr().unwrap().port(), socket)
}
