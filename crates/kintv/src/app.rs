//! The window: a source browser on the left (remote files, local files, Jellyfin, live), the
//! video with its controls on the right. Network work runs on background threads ([`Task`]);
//! the UI only polls results.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use eframe::egui::{self, Color32, RichText};
use eframe::egui_glow;

use crate::jellyfin::{Config, Item, Jellyfin, Login, new_device_id};
use crate::live::Live;
use crate::mpv::{Event, Render};
use crate::net::{Connector, FilesClient, ForwardConnector, Net, Proxy, TcpConnector, lock};
use crate::player::{Player, Sources, Target};
use crate::{Args, Result, fmt_time};
use kin_apps::files::{Entry, Kind, join, parent};

/// A background job whose result the UI picks up.
struct Task<T> {
    slot: Arc<Mutex<Option<Result<T>>>>,
    busy: bool,
}

impl<T> Default for Task<T> {
    fn default() -> Self {
        Task {
            slot: Arc::default(),
            busy: false,
        }
    }
}

impl<T: Send + 'static> Task<T> {
    fn start(&mut self, ctx: &egui::Context, f: impl FnOnce() -> Result<T> + Send + 'static) {
        let slot = Arc::new(Mutex::new(None));
        self.slot = slot.clone();
        self.busy = true;
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let r = f();
            *lock(&slot) = Some(r);
            ctx.request_repaint();
        });
    }

    fn poll(&mut self) -> Option<Result<T>> {
        let r = lock(&self.slot).take();
        if r.is_some() {
            self.busy = false;
        }
        r
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Remote,
    Local,
    Jellyfin,
    Live,
}

struct App {
    sources: Arc<Sources>,
    net: Option<Arc<Net>>,
    net_note: String,
    player: Option<Player>,
    render: Arc<Mutex<Option<Render>>>,
    error: String,
    cfg: Config,
    cfg_path: Option<PathBuf>,
    tab: Tab,

    remote_path: String,
    remote_list: Vec<Entry>,
    remote_task: Task<(String, Vec<Entry>)>,

    local_dir: PathBuf,
    local_list: Vec<(String, bool, u64)>,

    jf: Option<Arc<Mutex<Jellyfin>>>,
    jf_password: String,
    /// Breadcrumbs: (id, name); empty = libraries.
    jf_stack: Vec<(String, String)>,
    jf_items: Vec<Item>,
    jf_task: Task<Vec<Item>>,
    jf_login_task: Task<Login>,
    proxy: Option<((String, String, u16), Proxy)>,

    live: Option<Arc<Live>>,

    volume: f64,
    fullscreen: bool,
    seek_drag: Option<f64>,

    start: Instant,
    seek_once: Option<f64>,
    screenshot: Option<(PathBuf, f64)>,
    shot_requested: bool,
}

/// Starts the window.
pub fn run(a: Args) -> Result<()> {
    let opts = eframe::NativeOptions {
        renderer: eframe::Renderer::Glow,
        viewport: egui::ViewportBuilder::default()
            .with_title("kintv")
            .with_app_id("kintv")
            .with_inner_size([1280.0, 760.0]),
        ..Default::default()
    };
    eframe::run_native(
        "kintv",
        opts,
        Box::new(move |cc| Ok(Box::new(App::new(cc, a)?) as Box<dyn eframe::App>)),
    )
    .map_err(|e| format!("window: {e}"))
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>, a: Args) -> std::result::Result<App, String> {
        let cfg_path = a.config.clone().or_else(Config::default_path);
        let mut cfg = cfg_path
            .as_deref()
            .map(Config::load)
            .transpose()?
            .unwrap_or_default();
        if cfg.jellyfin.device_id.is_empty() {
            cfg.jellyfin.device_id = new_device_id();
        }
        if let Some(n) = &a.live_name {
            cfg.live_name = n.clone();
        }
        let sources = Arc::new(Sources::default());
        let (net, net_note) = match Net::new(&a.net) {
            Ok(n) => {
                let what = format!("network: {}", n.what);
                *lock(&sources.net) = Some(n.clone());
                (Some(n), what)
            }
            Err(e) => (None, format!("network unavailable: {e}")),
        };
        let render = Arc::new(Mutex::new(None));
        let mut error = String::new();
        let player = match Player::new(true, sources.clone()) {
            Ok(p) => {
                match cc.get_proc_address.clone() {
                    Some(gpa) => match Render::new(p.mpv.clone(), gpa) {
                        Ok(mut r) => {
                            let ctx = cc.egui_ctx.clone();
                            r.set_update_callback(move || ctx.request_repaint());
                            *lock(&render) = Some(r);
                        }
                        Err(e) => error = e,
                    },
                    None => error = "no OpenGL context (glow renderer)".into(),
                }
                Some(p)
            }
            Err(e) => {
                error = e;
                None
            }
        };
        let local_dir = std::env::var_os("HOME").map_or_else(|| PathBuf::from("/"), PathBuf::from);
        let mut app = App {
            sources,
            net,
            net_note,
            player,
            render,
            error,
            cfg,
            cfg_path,
            tab: Tab::Remote,
            remote_path: String::new(),
            remote_list: Vec::new(),
            remote_task: Task::default(),
            local_dir,
            local_list: Vec::new(),
            jf: None,
            jf_password: String::new(),
            jf_stack: Vec::new(),
            jf_items: Vec::new(),
            jf_task: Task::default(),
            jf_login_task: Task::default(),
            proxy: None,
            live: None,
            volume: 100.0,
            fullscreen: false,
            seek_drag: None,
            start: Instant::now(),
            seek_once: a.seek,
            screenshot: a.screenshot.map(|p| (p, a.after)),
            shot_requested: false,
        };
        app.read_local();
        if !app.cfg.jellyfin.token.is_empty() {
            app.restore_jellyfin();
        }
        if let Some(src) = &a.open {
            match Target::parse(src) {
                Ok(t) => {
                    if let Target::Remote { node, path } = &t {
                        app.cfg.files_node = node.clone();
                        app.list_remote(&cc.egui_ctx, parent(path));
                    }
                    if t == Target::Live {
                        app.tab = Tab::Live;
                        app.start_live();
                    }
                    app.play(t);
                }
                Err(e) => app.error = e,
            }
        }
        Ok(app)
    }

    fn save_cfg(&mut self) {
        if let Some(p) = &self.cfg_path
            && let Err(e) = self.cfg.save(p)
        {
            self.error = e;
        }
    }

    fn play(&mut self, t: Target) {
        let Some(p) = &mut self.player else { return };
        match p.play(t) {
            Ok(()) => self.error.clear(),
            Err(e) => self.error = e,
        }
    }

    // ----- remote files -----

    fn list_remote(&mut self, ctx: &egui::Context, path: String) {
        let Some(net) = self.net.clone() else {
            self.error = self.net_note.clone();
            return;
        };
        let node = match net.resolve(&self.cfg.files_node) {
            Ok(n) => n,
            Err(e) => {
                self.error = e;
                return;
            }
        };
        self.remote_task.start(ctx, move || {
            let c = FilesClient { net, node };
            c.list(&path).map(|l| (path, l)).map_err(|e| e.to_string())
        });
    }

    fn ui_remote(&mut self, ui: &mut egui::Ui) {
        if let Some(r) = self.remote_task.poll() {
            match r {
                Ok((p, l)) => {
                    self.remote_path = p;
                    self.remote_list = l;
                    self.save_cfg();
                }
                Err(e) => self.error = e,
            }
        }
        ui.horizontal(|ui| {
            ui.label("node");
            ui.add(
                egui::TextEdit::singleline(&mut self.cfg.files_node)
                    .hint_text("alias or address of kintv.files"),
            );
            // Aliases and heard `kintv.files` announces; only queried while the list is open.
            let net = self.net.clone();
            let node = &mut self.cfg.files_node;
            egui::ComboBox::from_id_salt("files_node")
                .selected_text("▾")
                .width(24.0)
                .show_ui(ui, |ui| {
                    let choices = net
                        .as_ref()
                        .map(|n| n.node_choices(kin_apps::files::SERVICE))
                        .unwrap_or_default();
                    if choices.is_empty() {
                        ui.label("no aliases, nothing heard yet");
                    }
                    for (label, value) in choices {
                        if ui.selectable_label(*node == value, label).clicked() {
                            *node = value;
                        }
                    }
                });
        });
        ui.horizontal(|ui| {
            if ui.button("Connect").clicked() {
                self.list_remote(ui.ctx(), String::new());
            }
            if ui.button("Up").clicked() {
                let p = parent(&self.remote_path);
                self.list_remote(ui.ctx(), p);
            }
            if self.remote_task.busy {
                ui.spinner();
            }
        });
        ui.label(RichText::new(format!("/{}", self.remote_path)).monospace());
        let mut action = None;
        egui::ScrollArea::vertical().show(ui, |ui| {
            for e in &self.remote_list {
                let label = match e.meta.kind {
                    Kind::Dir => format!("{}/", e.name),
                    _ => format!("{}  ({})", e.name, human(e.meta.size)),
                };
                if ui.selectable_label(false, label).clicked() {
                    action = Some((e.meta.kind, join(&self.remote_path, &e.name)));
                }
            }
        });
        match action {
            Some((Kind::Dir, p)) => self.list_remote(ui.ctx(), p),
            Some((_, path)) => {
                let node = self.cfg.files_node.trim().to_string();
                self.play(Target::Remote { node, path });
            }
            None => {}
        }
    }

    // ----- local files -----

    fn read_local(&mut self) {
        self.local_list.clear();
        match std::fs::read_dir(&self.local_dir) {
            Ok(rd) => {
                for e in rd.flatten() {
                    let name = e.file_name().to_string_lossy().into_owned();
                    if name.starts_with('.') {
                        continue;
                    }
                    let m = std::fs::metadata(e.path()).ok();
                    let dir = m.as_ref().is_some_and(|m| m.is_dir());
                    self.local_list.push((name, dir, m.map_or(0, |m| m.len())));
                }
                self.local_list.sort_by_key(|e| (!e.1, e.0.to_lowercase()));
            }
            Err(e) => self.error = format!("{}: {e}", self.local_dir.display()),
        }
    }

    fn ui_local(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if ui.button("Up").clicked()
                && let Some(p) = self.local_dir.parent()
            {
                self.local_dir = p.to_path_buf();
                self.read_local();
            }
            if ui.button("Home").clicked()
                && let Some(h) = std::env::var_os("HOME")
            {
                self.local_dir = PathBuf::from(h);
                self.read_local();
            }
        });
        ui.label(RichText::new(self.local_dir.display().to_string()).monospace());
        let mut action: Option<(bool, PathBuf)> = None;
        egui::ScrollArea::vertical().show(ui, |ui| {
            for (name, dir, size) in &self.local_list {
                let label = if *dir {
                    format!("{name}/")
                } else {
                    format!("{name}  ({})", human(*size))
                };
                if ui.selectable_label(false, label).clicked() {
                    action = Some((*dir, self.local_dir.join(name)));
                }
            }
        });
        match action {
            Some((true, p)) => {
                self.local_dir = p;
                self.read_local();
            }
            Some((false, p)) => self.play(Target::Local(p)),
            None => {}
        }
    }

    // ----- Jellyfin -----

    fn connector(&self) -> Result<Arc<dyn Connector>> {
        let j = &self.cfg.jellyfin;
        if j.node.trim().is_empty() {
            return Ok(Arc::new(TcpConnector {
                host: j.host.clone(),
                port: j.port,
            }));
        }
        let net = self.net.clone().ok_or_else(|| self.net_note.clone())?;
        let node = net.resolve(&j.node)?;
        Ok(Arc::new(ForwardConnector {
            net,
            node,
            host: j.host.clone(),
            port: j.port,
        }))
    }

    fn restore_jellyfin(&mut self) {
        let Ok(c) = self.connector() else { return };
        let j = &self.cfg.jellyfin;
        let mut jf = Jellyfin::new(c, &j.device_id);
        jf.login = Some(Login {
            user_id: j.user_id.clone(),
            user_name: j.username.clone(),
            token: j.token.clone(),
        });
        self.jf = Some(Arc::new(Mutex::new(jf)));
    }

    fn jf_load(&mut self, ctx: &egui::Context) {
        let Some(jf) = self.jf.clone() else { return };
        let parent = self.jf_stack.last().map(|p| p.0.clone());
        self.jf_task.start(ctx, move || {
            let j = lock(&jf);
            match parent {
                None => j.views(),
                Some(p) => j.items(&p),
            }
        });
    }

    fn jf_play(&mut self, item: &Item) {
        let Some(jf) = self.jf.clone() else { return };
        let j = &self.cfg.jellyfin;
        let key = (j.node.clone(), j.host.clone(), j.port);
        if self.proxy.as_ref().is_none_or(|p| p.0 != key) {
            let started = self
                .connector()
                .and_then(|c| Proxy::start(c).map_err(|e| e.to_string()));
            match started {
                Ok(p) => self.proxy = Some((key, p)),
                Err(e) => {
                    self.error = e;
                    return;
                }
            }
        }
        let port = self.proxy.as_ref().map_or(0, |p| p.1.port);
        let j = lock(&jf);
        match j.stream_path(&item.id) {
            Ok(path) => {
                let header = j.media_header();
                drop(j);
                self.play(Target::Url {
                    url: format!("http://127.0.0.1:{port}{path}"),
                    header,
                });
            }
            Err(e) => self.error = e,
        }
    }

    fn ui_jellyfin(&mut self, ui: &mut egui::Ui) {
        if let Some(r) = self.jf_login_task.poll() {
            match r {
                Ok(l) => {
                    self.cfg.jellyfin.user_id = l.user_id;
                    self.cfg.jellyfin.token = l.token;
                    self.jf_password.clear();
                    self.save_cfg();
                    self.jf_stack.clear();
                    self.jf_load(ui.ctx());
                }
                Err(e) => {
                    self.jf = None;
                    self.error = e;
                }
            }
        }
        if let Some(r) = self.jf_task.poll() {
            match r {
                Ok(items) => self.jf_items = items,
                Err(e) => self.error = e,
            }
        }
        let logged_in =
            self.jf.as_ref().is_some_and(|j| lock(j).login.is_some()) && !self.jf_login_task.busy;
        if !logged_in {
            let j = &mut self.cfg.jellyfin;
            egui::Grid::new("jf").num_columns(2).show(ui, |ui| {
                ui.label("via node");
                ui.add(
                    egui::TextEdit::singleline(&mut j.node)
                        .hint_text("kin.forward alias (empty: direct)"),
                );
                ui.end_row();
                ui.label("server");
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut j.host).desired_width(110.0));
                    ui.add(egui::DragValue::new(&mut j.port));
                });
                ui.end_row();
                ui.label("user");
                ui.text_edit_singleline(&mut j.username);
                ui.end_row();
                ui.label("password");
                ui.add(egui::TextEdit::singleline(&mut self.jf_password).password(true));
                ui.end_row();
            });
            ui.horizontal(|ui| {
                if ui.button("Log in").clicked() {
                    match self.connector() {
                        Ok(c) => {
                            let jf = Arc::new(Mutex::new(Jellyfin::new(
                                c,
                                &self.cfg.jellyfin.device_id,
                            )));
                            self.jf = Some(jf.clone());
                            let (u, p) =
                                (self.cfg.jellyfin.username.clone(), self.jf_password.clone());
                            self.jf_login_task
                                .start(ui.ctx(), move || lock(&jf).authenticate(&u, &p));
                        }
                        Err(e) => self.error = e,
                    }
                }
                if self.jf_login_task.busy {
                    ui.spinner();
                }
            });
            return;
        }
        ui.horizontal(|ui| {
            ui.label(format!(
                "{} on {}",
                self.cfg.jellyfin.username, self.cfg.jellyfin.host
            ));
            if ui.button("Log out").clicked() {
                self.jf = None;
                self.cfg.jellyfin.token.clear();
                self.cfg.jellyfin.user_id.clear();
                self.jf_items.clear();
                self.save_cfg();
            }
        });
        ui.horizontal_wrapped(|ui| {
            if ui.link("Libraries").clicked() {
                self.jf_stack.clear();
                self.jf_load(ui.ctx());
            }
            let mut cut = None;
            for (i, (_, name)) in self.jf_stack.iter().enumerate() {
                ui.label(">");
                if ui.link(name).clicked() {
                    cut = Some(i + 1);
                }
            }
            if let Some(n) = cut {
                self.jf_stack.truncate(n);
                self.jf_load(ui.ctx());
            }
            if self.jf_task.busy {
                ui.spinner();
            }
        });
        if self.jf_items.is_empty() && !self.jf_task.busy && self.jf_stack.is_empty() {
            self.jf_load(ui.ctx());
        }
        let mut action = None;
        egui::ScrollArea::vertical().show(ui, |ui| {
            for it in &self.jf_items {
                if ui.selectable_label(false, it.label()).clicked() {
                    action = Some(it.clone());
                }
            }
        });
        if let Some(it) = action {
            if it.is_folder {
                self.jf_stack.push((it.id.clone(), it.name.clone()));
                self.jf_load(ui.ctx());
            } else if it.playable() {
                self.jf_play(&it);
            }
        }
    }

    // ----- live -----

    fn start_live(&mut self) {
        if self.live.is_some() {
            return;
        }
        let Some(net) = &self.net else {
            self.error = self.net_note.clone();
            return;
        };
        match Live::listen(&net.ep, &self.cfg.live_name) {
            Ok(l) => {
                let l = Arc::new(l);
                *lock(&self.sources.live) = Some(l.clone());
                self.live = Some(l);
                self.save_cfg();
            }
            Err(e) => self.error = format!("listen as {}: {e}", self.cfg.live_name),
        }
    }

    fn ui_live(&mut self, ui: &mut egui::Ui) {
        ui.label(
            "Receive an `kin pipe send` stream: listen, then start the sender with our address.",
        );
        match &self.live {
            None => {
                ui.horizontal(|ui| {
                    ui.label("name");
                    ui.text_edit_singleline(&mut self.cfg.live_name);
                });
                if ui.button("Listen").clicked() {
                    self.start_live();
                    self.play(Target::Live);
                }
            }
            Some(l) => {
                let addr = l.address.clone();
                ui.label("address:");
                ui.label(RichText::new(&addr).monospace());
                if ui.button("Copy sender command").clicked() {
                    ui.ctx()
                        .copy_text(format!("ffmpeg ... -f mpegts - | kin pipe send {addr}"));
                }
                ui.label(lock(&l.stats).state.clone());
                if ui.button("Play").clicked() {
                    self.play(Target::Live);
                }
            }
        }
    }

    // ----- video and controls -----

    fn handle_events(&mut self) {
        let Some(p) = &self.player else { return };
        while let Some(ev) = p.mpv.next_event(0.0) {
            match ev {
                Event::EndFile { error: Some(e) } => self.error = format!("playback failed: {e}"),
                Event::FileLoaded => {
                    if let Some(s) = self.seek_once.take() {
                        let _ = p.mpv.command(&["seek", &s.to_string(), "absolute"]);
                    }
                }
                _ => {}
            }
        }
    }

    fn ui_video(&mut self, ui: &mut egui::Ui) {
        let rect = ui.available_rect_before_wrap();
        ui.painter().rect_filled(rect, 0.0, Color32::BLACK);
        let render = self.render.clone();
        let cb = egui_glow::CallbackFn::new(move |info, painter| {
            let vp = info.viewport_in_pixels();
            if let Some(r) = lock(&render).as_mut() {
                r.draw(
                    painter.gl(),
                    painter.intermediate_fbo(),
                    vp.left_px,
                    vp.from_bottom_px,
                    vp.width_px,
                    vp.height_px,
                );
            }
        });
        ui.painter().add(egui::PaintCallback {
            rect,
            callback: Arc::new(cb),
        });
        let resp = ui.allocate_rect(rect, egui::Sense::click());
        if resp.double_clicked() {
            self.toggle_fullscreen(ui.ctx());
        } else if resp.clicked() {
            self.toggle_pause();
        }
        // Live overlay.
        let live = matches!(
            self.player.as_ref().and_then(|p| p.current.as_ref()),
            Some(Target::Live)
        );
        if live && let Some(l) = &self.live {
            let mut text = lock(&l.stats).overlay();
            if let Some(p) = &self.player {
                let d = p.mpv.get_f64("frame-drop-count").unwrap_or(0.0)
                    + p.mpv.get_f64("decoder-frame-drop-count").unwrap_or(0.0);
                text += &format!(
                    "\nplayer: {d} frames dropped, {} skipped (fell behind)",
                    l.overflow()
                );
            }
            let font = egui::FontId::monospace(13.0);
            let galley = ui.painter().layout_no_wrap(text, font, Color32::WHITE);
            let pos = rect.left_top() + egui::vec2(8.0, 8.0);
            let bg = egui::Rect::from_min_size(pos, galley.size()).expand(6.0);
            ui.painter()
                .rect_filled(bg, 4.0, Color32::from_black_alpha(170));
            ui.painter().galley(pos, galley, Color32::WHITE);
        }
    }

    fn toggle_pause(&self) {
        if let Some(p) = &self.player {
            let paused = p.mpv.get_flag("pause").unwrap_or(false);
            let _ = p
                .mpv
                .set_property("pause", if paused { "no" } else { "yes" });
        }
    }

    fn toggle_fullscreen(&mut self, ctx: &egui::Context) {
        self.fullscreen = !self.fullscreen;
        ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(self.fullscreen));
    }

    fn ui_controls(&mut self, ui: &mut egui::Ui) {
        let Some(p) = &self.player else {
            ui.colored_label(Color32::LIGHT_RED, &self.error);
            return;
        };
        let mpv = p.mpv.clone();
        let paused = mpv.get_flag("pause").unwrap_or(false);
        let pos = mpv.get_f64("time-pos").unwrap_or(0.0);
        let dur = mpv.get_f64("duration").unwrap_or(0.0);
        let seekable = mpv.get_flag("seekable").unwrap_or(false);
        let title = p.current.as_ref().map(Target::title).unwrap_or_default();
        ui.horizontal(|ui| {
            if ui.button(if paused { "Play" } else { "Pause" }).clicked() {
                self.toggle_pause();
            }
            if ui.button("Stop").clicked()
                && let Some(p) = &mut self.player
            {
                p.stop();
            }
            ui.label(RichText::new(format!("{} / {}", fmt_time(pos), fmt_time(dur))).monospace());
            let right = 300.0;
            let w = (ui.available_width() - right).max(80.0);
            ui.spacing_mut().slider_width = w;
            let mut v = self.seek_drag.unwrap_or(pos);
            let r = ui.add_enabled(
                seekable && dur > 0.0,
                egui::Slider::new(&mut v, 0.0..=dur.max(0.001)).show_value(false),
            );
            if r.dragged() {
                self.seek_drag = Some(v);
            }
            if r.drag_stopped() || (r.changed() && !r.dragged()) {
                let _ = mpv.command(&["seek", &format!("{v:.3}"), "absolute"]);
                self.seek_drag = None;
            }
            ui.spacing_mut().slider_width = 90.0;
            ui.label("Vol");
            if ui
                .add(egui::Slider::new(&mut self.volume, 0.0..=130.0).show_value(false))
                .changed()
            {
                let _ = mpv.set_property("volume", &format!("{:.0}", self.volume));
            }
            if ui
                .button(if self.fullscreen {
                    "Window"
                } else {
                    "Fullscreen"
                })
                .clicked()
            {
                self.toggle_fullscreen(ui.ctx());
            }
        });
        ui.horizontal(|ui| {
            ui.label(RichText::new(title).strong());
            if !self.error.is_empty() {
                ui.colored_label(Color32::LIGHT_RED, &self.error);
            }
        });
    }

    fn keys(&mut self, ctx: &egui::Context) {
        if ctx.egui_wants_keyboard_input() {
            return;
        }
        let (space, f, esc, left, right) = ctx.input(|i| {
            (
                i.key_pressed(egui::Key::Space),
                i.key_pressed(egui::Key::F),
                i.key_pressed(egui::Key::Escape),
                i.key_pressed(egui::Key::ArrowLeft),
                i.key_pressed(egui::Key::ArrowRight),
            )
        });
        if space {
            self.toggle_pause();
        }
        if f || (esc && self.fullscreen) {
            self.toggle_fullscreen(ctx);
        }
        if let Some(p) = &self.player {
            for (pressed, d) in [(left, "-5"), (right, "5")] {
                if pressed {
                    let _ = p.mpv.command(&["seek", d, "relative"]);
                }
            }
        }
    }

    fn maybe_screenshot(&mut self, ctx: &egui::Context) {
        let Some((path, after)) = self.screenshot.clone() else {
            return;
        };
        if self.shot_requested {
            return;
        }
        if self.start.elapsed().as_secs_f64() < after {
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
            return;
        }
        self.shot_requested = true;
        let ctx2 = ctx.clone();
        ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(
            egui::ScreenshotCallback::new(move |img| {
                match save_png(&path, &img) {
                    Ok(()) => eprintln!("kintv: screenshot saved to {}", path.display()),
                    Err(e) => eprintln!("kintv: screenshot: {e}"),
                }
                ctx2.send_viewport_cmd(egui::ViewportCommand::Close);
                ctx2.request_repaint();
            }),
        ));
    }
}

fn save_png(path: &Path, img: &egui::ColorImage) -> Result<()> {
    let [w, h] = img.resolution();
    let rgba: Vec<u8> = img.pixels().iter().flat_map(|c| c.to_array()).collect();
    let png = crate::png::encode_rgba(w as u32, h as u32, &rgba);
    std::fs::write(path, png).map_err(|e| format!("{}: {e}", path.display()))
}

fn human(n: u64) -> String {
    let f = n as f64;
    match n {
        0..1_000 => format!("{n} B"),
        1_000..1_000_000 => format!("{:.1} kB", f / 1e3),
        1_000_000..1_000_000_000 => format!("{:.1} MB", f / 1e6),
        _ => format!("{:.2} GB", f / 1e9),
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.handle_events();
        self.keys(&ctx);
        self.maybe_screenshot(&ctx);
        // Keep the time display moving while something plays.
        if self.player.as_ref().is_some_and(|p| p.current.is_some()) {
            ctx.request_repaint_after(std::time::Duration::from_millis(250));
        }
        if !self.fullscreen {
            egui::Panel::left("sources")
                .resizable(true)
                .default_size(330.0)
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        for (t, name) in [
                            (Tab::Remote, "Remote"),
                            (Tab::Local, "Local"),
                            (Tab::Jellyfin, "Jellyfin"),
                            (Tab::Live, "Live"),
                        ] {
                            ui.selectable_value(&mut self.tab, t, name);
                        }
                    });
                    ui.separator();
                    match self.tab {
                        Tab::Remote => self.ui_remote(ui),
                        Tab::Local => self.ui_local(ui),
                        Tab::Jellyfin => self.ui_jellyfin(ui),
                        Tab::Live => self.ui_live(ui),
                    }
                    ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                        ui.small(&self.net_note);
                    });
                });
            egui::Panel::bottom("controls").show(ui, |ui| self.ui_controls(ui));
        }
        egui::CentralPanel::no_frame().show(ui, |ui| self.ui_video(ui));
    }

    fn on_exit(&mut self, gl: Option<&eframe::glow::Context>) {
        if let Some(p) = &mut self.player {
            p.stop();
        }
        if let (Some(r), Some(gl)) = (lock(&self.render).take(), gl) {
            r.destroy(gl);
        }
    }
}
