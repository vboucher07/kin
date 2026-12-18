//! A transport (streams, flow control, recovery) fed frames from an authenticated but
//! malicious peer: the bytes after AEAD, which only the peer controls. The input is a script of
//! steps that interleaves received payloads with time passing and local app calls, so state
//! built up by earlier frames (open streams, credit, sent packets to ACK) is in play.
//!
//! Both storage kinds run: fixed arrays (the MCU build) and resizable `Vec`s (the PC build).
#![no_main]

use kin_net::stream::{Config, Params, Storage, StreamBuffers, StreamEvent, Transport};
use kin_net::time::Instant;
use kin_net::wire::frame::FrameIter;
use libfuzzer_sys::fuzz_target;

type Mcu = Transport<[u8; 1024], 2, 16, 8>;
type Pc = Transport<Vec<u8>, 4, 64, 32>;

const PARAMS: Params = Params {
    initial_max_data: 4096,
    initial_max_stream_data: 1024,
    max_streams: 2,
    max_streams_uni: 2,
};

fuzz_target!(|data: &[u8]| {
    let Some((&mode, script)) = data.split_first() else {
        return;
    };
    let initiator = mode & 1 == 1;
    if mode & 2 == 0 {
        let mut cfg = Config::new(initiator);
        cfg.max_payload = 230;
        let bufs = core::array::from_fn(|_| StreamBuffers {
            send: [0u8; 1024],
            recv: [0u8; 1024],
        });
        let t = Box::new(Mcu::new(cfg, PARAMS, bufs, [0u8; 1024], [0u8; 1024]));
        run(t, script);
    } else {
        let t = Box::new(Pc::with_window(
            Config::new(initiator),
            PARAMS,
            4096,
            vec![0u8; 4096],
            vec![0u8; 4096],
        ));
        run(t, script);
    }
});

fn run<B: Storage, const N: usize, const P: usize, const R: usize>(
    mut t: Box<Transport<B, N, P, R>>,
    mut script: &[u8],
) {
    let mut now_us = 1_000_000u64;
    let mut recv_pn = 0u64;
    let mut send_pn = 0u64;
    let mut out = [0u8; 1400];
    let mut buf = [0u8; 4096];
    while let [ctrl, rest @ ..] = script {
        script = rest;
        let arg = u64::from(ctrl >> 2);
        match ctrl & 3 {
            // A received payload of `len` bytes. Packet numbers mostly increase but may jump.
            0 => {
                let Some((&len, rest)) = script.split_first() else {
                    return;
                };
                let len = usize::from(len).min(rest.len());
                let (payload, rest) = rest.split_at(len);
                script = rest;
                recv_pn += 1 + arg * arg;
                let _ = t.handle_frames(Instant(now_us), recv_pn, FrameIter::new(payload));
            }
            // Time passes.
            1 => {
                now_us += arg * arg * 1000 + 1;
                t.handle_timeout(Instant(now_us));
            }
            // The local app does something.
            2 => match arg % 6 {
                0 => {
                    if let Ok(id) = t.open_stream() {
                        let _ = t.stream_write(id, &buf[..(arg as usize * 37) % 1500]);
                    }
                }
                1 => {
                    let _ = t.send_datagram(&buf[..(arg as usize * 13) % 300]);
                }
                2 => {
                    let _ = t.send_message(&buf[..(arg as usize * 101) % 3000], Default::default());
                }
                3 => {
                    for id in 0..16u64 {
                        let _ = t.stream_finish(id);
                    }
                }
                4 => {
                    for id in 0..16u64 {
                        let _ = t.stream_reset(id, arg);
                    }
                }
                _ => t.close(arg),
            },
            // Send what's queued.
            _ => {
                for _ in 0..=arg {
                    if t.poll_payload(Instant(now_us), send_pn, &mut out).is_none() {
                        break;
                    }
                    send_pn += 1;
                }
            }
        }
        drain(&mut t, &mut buf);
        let _ = t.poll_timeout();
        let _ = t.stats();
    }
}

fn drain<B: Storage, const N: usize, const P: usize, const R: usize>(
    t: &mut Transport<B, N, P, R>,
    buf: &mut [u8],
) {
    while let Some(ev) = t.poll_stream_event() {
        if let StreamEvent::Message { stream, .. } = ev {
            let _ = t.read_message(stream, buf);
        }
    }
    while t.accept_stream().is_some() {}
    for id in 0..32u64 {
        while let Ok(r) = t.stream_read(id, buf) {
            if r.len == 0 {
                break;
            }
        }
    }
    while t.recv_datagram(buf).is_some() {}
}
