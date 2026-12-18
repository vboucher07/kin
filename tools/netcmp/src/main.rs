//! `netcmp`: the comparison side of the overview's measurements (docs/overview, "Compared").
//!
//! ```text
//! netcmp server --proto tcp|tls|quic --listen ADDR [--cipher aes|chacha]
//! netcmp client --proto tcp|tls|quic --to ADDR [--cipher aes|chacha] [--cc bbr] [--bytes N] [--pings N]
//! ```
//!
//! The client connects (timed up to the first byte it can send: TCP's handshake, plus TLS 1.3's, or
//! QUIC's), makes `--pings` 64-byte request/response round trips, then sends `--bytes` and waits
//! for the server's acknowledgement that all of it arrived. It prints one line:
//! `connect_ms=… ping_p50_ms=… ping_p99_ms=… bulk_mb_s=…`. Both sides run on one thread.
//!
//! On the wire, per stream: `P` + u32 count, then `count` × (64 B out, 64 B back); `B` + u64 size,
//! then `size` bytes, answered by one byte `K`. `--ping-gap-ms` waits between round trips (as
//! `kin ping` does, 200 ms), so both measure a packet that finds the other side idle.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

type Res<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[derive(Clone, Copy, PartialEq)]
enum Proto {
    Tcp,
    Tls,
    Quic,
}

struct Args {
    server: bool,
    proto: Proto,
    addr: SocketAddr,
    chacha: bool,
    bytes: u64,
    pings: u32,
    gap_ms: u64,
    bbr: bool,
}

fn args() -> Res<Args> {
    let mut it = std::env::args().skip(1);
    let server = match it.next().as_deref() {
        Some("server") => true,
        Some("client") => false,
        _ => {
            return Err(
                "usage: netcmp server|client --proto tcp|tls|quic (--listen|--to) ADDR".into(),
            );
        }
    };
    let mut a = Args {
        server,
        proto: Proto::Tcp,
        addr: "127.0.0.1:5000".parse()?,
        chacha: false,
        bytes: 1 << 30,
        pings: 200,
        gap_ms: 0,
        bbr: false,
    };
    while let Some(k) = it.next() {
        let v = it.next().ok_or(format!("{k} needs a value"))?;
        match k.as_str() {
            "--proto" => {
                a.proto = match v.as_str() {
                    "tcp" => Proto::Tcp,
                    "tls" => Proto::Tls,
                    "quic" => Proto::Quic,
                    _ => return Err(format!("unknown proto {v}").into()),
                }
            }
            "--listen" | "--to" => a.addr = v.parse()?,
            "--cipher" => a.chacha = v == "chacha",
            "--bytes" => a.bytes = v.parse()?,
            "--pings" => a.pings = v.parse()?,
            "--ping-gap-ms" => a.gap_ms = v.parse()?,
            "--cc" => a.bbr = v == "bbr",
            _ => return Err(format!("unknown option {k}").into()),
        }
    }
    Ok(a)
}

/// Only the chosen TLS 1.3 suite (QUIC keeps AES-128-GCM too, after it: Initial packets use it).
#[allow(deprecated)] // ring has no post-quantum key exchange: X25519, like kin
fn provider(chacha: bool, quic: bool) -> Arc<rustls::crypto::CryptoProvider> {
    use rustls::crypto::ring::{cipher_suite as cs, default_provider};
    let mut p = default_provider();
    p.cipher_suites = match (chacha, quic) {
        (true, true) => vec![
            cs::TLS13_CHACHA20_POLY1305_SHA256,
            cs::TLS13_AES_128_GCM_SHA256,
        ],
        (true, false) => vec![cs::TLS13_CHACHA20_POLY1305_SHA256],
        (false, _) => vec![cs::TLS13_AES_128_GCM_SHA256],
    };
    Arc::new(p)
}

fn server_tls(chacha: bool, quic: bool) -> Res<rustls::ServerConfig> {
    let c = rcgen::generate_simple_self_signed(vec!["netcmp".into()])?;
    let cert = CertificateDer::from(c.cert.der().to_vec());
    let key = PrivateKeyDer::try_from(c.key_pair.serialize_der())?;
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider(chacha, quic))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)?;
    if quic {
        cfg.max_early_data_size = u32::MAX;
    }
    Ok(cfg)
}

/// Accepts the server's self-signed certificate but still checks its handshake signature, so the
/// handshake costs what a real one does, less the chain (a real chain is 2–4 KB more on the wire).
#[derive(Debug)]
struct AnyCert(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn client_tls(chacha: bool, quic: bool) -> Res<rustls::ClientConfig> {
    let p = provider(chacha, quic);
    let mut cfg = rustls::ClientConfig::builder_with_provider(p.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCert(p)))
        .with_no_client_auth();
    cfg.enable_sni = false;
    Ok(cfg)
}

/// Serves one stream: pings and bulk transfers until EOF.
async fn serve<S: AsyncRead + AsyncWrite + Unpin>(mut s: S) -> Res<()> {
    let mut buf = vec![0u8; 256 << 10];
    loop {
        let mut cmd = [0u8; 1];
        if s.read(&mut cmd).await? == 0 {
            return Ok(());
        }
        match cmd[0] {
            b'P' => {
                let n = s.read_u32_le().await?;
                let mut m = [0u8; 64];
                for _ in 0..n {
                    s.read_exact(&mut m).await?;
                    s.write_all(&m).await?;
                    s.flush().await?;
                }
            }
            b'B' => {
                let mut left = s.read_u64_le().await?;
                while left > 0 {
                    let want = buf.len().min(left as usize);
                    let got = s.read(&mut buf[..want]).await?;
                    if got == 0 {
                        return Err("eof in bulk".into());
                    }
                    left -= got as u64;
                }
                s.write_all(b"K").await?;
                s.flush().await?;
            }
            c => return Err(format!("bad command {c}").into()),
        }
    }
}

/// The client's measurements on one stream: (ping p50 ms, p99 ms, bulk MB/s).
async fn measure<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    pings: u32,
    gap_ms: u64,
    bytes: u64,
) -> Res<(f64, f64, f64)> {
    let mut rtts = Vec::with_capacity(pings as usize);
    if pings > 0 {
        s.write_all(b"P").await?;
        s.write_u32_le(pings).await?;
        let mut m = [7u8; 64];
        for _ in 0..pings {
            let t = Instant::now();
            s.write_all(&m).await?;
            s.flush().await?;
            s.read_exact(&mut m).await?;
            rtts.push(t.elapsed().as_secs_f64() * 1e3);
            if gap_ms > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(gap_ms)).await;
            }
        }
    }
    rtts.sort_by(f64::total_cmp);
    let pct = |p: usize| {
        rtts.get((rtts.len() * p / 100).min(rtts.len().saturating_sub(1)))
            .copied()
            .unwrap_or(0.0)
    };
    let mut mb_s = 0.0;
    if bytes > 0 {
        let chunk = vec![1u8; 256 << 10];
        let t = Instant::now();
        s.write_all(b"B").await?;
        s.write_u64_le(bytes).await?;
        let mut left = bytes;
        while left > 0 {
            let n = chunk.len().min(left as usize);
            s.write_all(&chunk[..n]).await?;
            left -= n as u64;
        }
        s.flush().await?;
        let mut k = [0u8; 1];
        s.read_exact(&mut k).await?;
        mb_s = bytes as f64 / 1e6 / t.elapsed().as_secs_f64();
    }
    Ok((pct(50), pct(99), mb_s))
}

/// A QUIC bidirectional stream as one `AsyncRead + AsyncWrite`.
struct Bi(quinn::SendStream, quinn::RecvStream);

impl AsyncRead for Bi {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.1).poll_read(cx, buf)
    }
}

impl AsyncWrite for Bi {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        AsyncWrite::poll_write(std::pin::Pin::new(&mut self.0), cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        AsyncWrite::poll_flush(std::pin::Pin::new(&mut self.0), cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        AsyncWrite::poll_shutdown(std::pin::Pin::new(&mut self.0), cx)
    }
}

fn quic_transport(bbr: bool) -> Arc<quinn::TransportConfig> {
    let mut t = quinn::TransportConfig::default();
    // Room for a gigabit × tens of ms (the defaults cap one stream well below that).
    t.stream_receive_window((64u32 << 20).into());
    t.receive_window((128u32 << 20).into());
    t.send_window(128 << 20);
    if bbr {
        t.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    }
    Arc::new(t)
}

async fn run(a: Args) -> Res<()> {
    match (a.server, a.proto) {
        (true, Proto::Tcp | Proto::Tls) => {
            let l = tokio::net::TcpListener::bind(a.addr).await?;
            let acc = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls(a.chacha, false)?));
            loop {
                let (s, _) = l.accept().await?;
                s.set_nodelay(true)?;
                let r = if a.proto == Proto::Tls {
                    match acc.accept(s).await {
                        Ok(t) => serve(t).await,
                        Err(e) => Err(e.into()),
                    }
                } else {
                    serve(s).await
                };
                if let Err(e) = r {
                    eprintln!("connection: {e}");
                }
            }
        }
        (true, Proto::Quic) => {
            let mut sc = quinn::ServerConfig::with_crypto(Arc::new(
                quinn::crypto::rustls::QuicServerConfig::try_from(server_tls(a.chacha, true)?)?,
            ));
            sc.transport_config(quic_transport(a.bbr));
            let ep = quinn::Endpoint::server(sc, a.addr)?;
            while let Some(inc) = ep.accept().await {
                let r: Res<()> = async {
                    let c = inc.await?;
                    while let Ok((tx, rx)) = c.accept_bi().await {
                        serve(Bi(tx, rx)).await?;
                    }
                    Ok(())
                }
                .await;
                if let Err(e) = r {
                    eprintln!("connection: {e}");
                }
            }
            Ok(())
        }
        (false, proto) => {
            let t = Instant::now();
            let (connect_ms, (p50, p99, mb_s)) = match proto {
                Proto::Tcp | Proto::Tls => {
                    let s = tokio::net::TcpStream::connect(a.addr).await?;
                    s.set_nodelay(true)?;
                    if proto == Proto::Tls {
                        let cx = tokio_rustls::TlsConnector::from(Arc::new(client_tls(
                            a.chacha, false,
                        )?));
                        let mut s = cx.connect(ServerName::try_from("netcmp")?, s).await?;
                        let c = t.elapsed().as_secs_f64() * 1e3;
                        let r = measure(&mut s, a.pings, a.gap_ms, a.bytes).await?;
                        let _ = s.shutdown().await; // close_notify
                        (c, r)
                    } else {
                        let mut s = s;
                        let c = t.elapsed().as_secs_f64() * 1e3;
                        (c, measure(&mut s, a.pings, a.gap_ms, a.bytes).await?)
                    }
                }
                Proto::Quic => {
                    let mut ep = quinn::Endpoint::client("0.0.0.0:0".parse()?)?;
                    let mut cc = quinn::ClientConfig::new(Arc::new(
                        quinn::crypto::rustls::QuicClientConfig::try_from(client_tls(
                            a.chacha, true,
                        )?)?,
                    ));
                    cc.transport_config(quic_transport(a.bbr));
                    ep.set_default_client_config(cc);
                    let c = ep.connect(a.addr, "netcmp")?.await?;
                    let ms = t.elapsed().as_secs_f64() * 1e3;
                    let (tx, rx) = c.open_bi().await?;
                    let mut s = Bi(tx, rx);
                    let r = measure(&mut s, a.pings, a.gap_ms, a.bytes).await?;
                    c.close(0u32.into(), b"done");
                    ep.wait_idle().await;
                    (ms, r)
                }
            };
            println!(
                "connect_ms={connect_ms:.3} ping_p50_ms={p50:.3} ping_p99_ms={p99:.3} bulk_mb_s={mb_s:.4}"
            );
            Ok(())
        }
    }
}

fn main() {
    let r = args().and_then(|a| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(run(a))
    });
    if let Err(e) = r {
        eprintln!("netcmp: {e}");
        std::process::exit(1);
    }
}
