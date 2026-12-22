// Shared by the RP reference nodes. Pin the home at build time. A node that
// actually sleeps can call tick immediately after resuming its monotonic clock.
struct MailClient {
    home: kin_net::identity::Address,
    session: Option<kin_net::node::SessionId>,
    next: Now,
    pickup: kin_net::mailbox::Pickup,
}

impl MailClient {
    fn configured(node: &McuNode) -> Option<Self> {
        let home = kin_net::identity::Address::from_hex(option_env!("KIN_MAILBOX")?)?;
        log!("mail recipient {}", Hex(&node.identity().public_key().0));
        Some(Self {
            home,
            session: None,
            next: Now::now(),
            pickup: Default::default(),
        })
    }

    fn tick(&mut self, node: &mut McuNode) {
        if Now::now() < self.next {
            return;
        }
        self.next = Now::now() + Duration::from_secs(10);
        if let Some(id) = self.session.take() {
            let _ = node.close(id);
        } else if let Ok(id) = node.connect(now(), &self.home) {
            self.session = Some(id);
            self.next = Now::now() + Duration::from_secs(60);
        } else {
            let _ = node.request_path(now(), &self.home);
        }
    }

    fn event(&mut self, node: &mut McuNode, event: Event) -> bool {
        let Some(id) = self.session else { return false };
        let next = match event {
            Event::SessionClosed(s, _) if s == id => {
                self.session = None;
                self.next = Now::now() + Duration::from_secs(10);
                return true;
            }
            Event::SessionUp(s) if s == id => Ok(Some(self.pickup.start(node.identity()))),
            Event::Message {
                session, stream, ..
            } if session == id => {
                let mut buf = [0; kin_net::mailbox::MAX_BOX + 1];
                match node.read_message(id, stream, &mut buf) {
                    Ok(n) => self
                        .pickup
                        .reply(node.identity(), &mut buf[..n], accept_mail),
                    Err(_) => {
                        let _ = node.refuse_message(id, stream);
                        Err(kin_net::mailbox::Invalid)
                    }
                }
            }
            _ => return false,
        };
        if let Ok(Some(msg)) = next
            && node.send_message(id, &msg, Default::default()).is_ok()
        {
            self.next = Now::now() + Duration::from_secs(60);
        } else {
            self.session = None;
            let _ = node.close(id);
            let delay = if matches!(next, Ok(None)) { 3600 } else { 10 };
            self.next = Now::now() + Duration::from_secs(delay);
        }
        true
    }
}

// The reference application's consumer is the USB console. Never interpret
// remote bytes as terminal commands. Backpressure leaves mail on the home.
fn log_bytes(mut bytes: &[u8]) -> bool {
    // A write can stop at the end of the pipe's ring buffer.
    while !bytes.is_empty() {
        match LOG.try_write(bytes) {
            Ok(n) if n > 0 => bytes = &bytes[n..],
            _ => return false,
        }
    }
    true
}

fn accept_mail(
    hash: [u8; 32],
    result: Result<(kin_net::identity::PublicKey, &[u8]), kin_net::mailbox::Invalid>,
) -> bool {
    let Ok((sender, body)) = result else {
        log!("rejected mail {}", Hex(&hash));
        return true;
    };
    if LOG.free_capacity() < 160 + body.len() * 2 {
        return false;
    }
    let mut line = Line::new();
    let _ = write!(line, "mail {} from {} ", Hex(&hash), Hex(&sender.0));
    if !log_bytes(line.as_bytes()) {
        return false;
    }
    for chunk in body.chunks(96) {
        let mut part = Line::new();
        let _ = write!(part, "{}", Hex(chunk));
        if !log_bytes(part.as_bytes()) {
            return false;
        }
    }
    log_bytes(b"\r\n")
}
