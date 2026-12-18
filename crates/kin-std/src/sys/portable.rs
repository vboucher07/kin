//! Portable fallback: a plain `send_to`/`recv_from` loop with the same semantics.

use std::io;
use std::net::{Ipv4Addr, UdpSocket};

use super::{RecvBuffers, Transmit};

pub(super) fn send(socket: &UdpSocket, txs: &[Transmit<'_>]) -> io::Result<usize> {
    for (i, tx) in txs.iter().enumerate() {
        let r = match tx.segment_size.map(usize::from) {
            Some(s) if tx.data.len() > s => tx
                .data
                .chunks(s)
                .try_for_each(|c| socket.send_to(c, tx.dest).map(drop)),
            _ => socket.send_to(tx.data, tx.dest).map(drop),
        };
        if let Err(e) = r {
            return if i == 0 { Err(e) } else { Ok(i) };
        }
    }
    Ok(txs.len())
}

/// Receives one datagram (blocking per the socket's read timeout, or not at all if
/// `dontwait`), then drains whatever else is queued without blocking. The drain stops at the
/// first error of any kind.
pub(super) fn recv(socket: &UdpSocket, bufs: &mut RecvBuffers, dontwait: bool) -> io::Result<()> {
    if dontwait {
        socket.set_nonblocking(true)?;
    }
    let mut nonblocking = dontwait;
    let result = match socket.recv_from(bufs.slot_mut(0)) {
        Ok((n, src)) => {
            bufs.push_message(0, n, src, 0);
            if bufs.slots() > 1 && (nonblocking || socket.set_nonblocking(true).is_ok()) {
                nonblocking = true;
                for slot in 1..bufs.slots() {
                    match socket.recv_from(bufs.slot_mut(slot)) {
                        Ok((n, src)) => bufs.push_message(slot, n, src, 0),
                        Err(_) => break,
                    }
                }
            }
            Ok(())
        }
        Err(e) => Err(e),
    };
    if nonblocking {
        socket.set_nonblocking(false)?;
    }
    result
}

/// Two loopback UDP sockets, `tx` connected to `rx`, `rx` non-blocking (for `Signal`).
pub(super) fn socket_pair() -> io::Result<(UdpSocket, UdpSocket)> {
    let rx = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    let tx = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    tx.connect(rx.local_addr()?)?;
    rx.connect(tx.local_addr()?)?;
    rx.set_nonblocking(true)?;
    tx.set_nonblocking(true)?;
    Ok((rx, tx))
}
