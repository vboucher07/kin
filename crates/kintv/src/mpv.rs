//! Our own small binding to libmpv (client API 2.x), loaded at run time with `dlopen`, so rtv
//! builds without libmpv's headers and fails with a clear message where it is missing. Covers
//! what rtv uses: options/properties/commands/events, custom stream protocols
//! (`mpv_stream_cb_add_ro`, reading from a [`CbStream`]) and the OpenGL render API, plus the
//! few GL calls that put mpv's frame into the egui window.
//!
//! This is the only module with `unsafe` code; every block says why it is sound.
#![allow(unsafe_code)]

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::io;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use eframe::glow::{self, HasContext};

use crate::Result;
use crate::reader::CbStream;

// ---------------------------------------------------------------------------------------------
// C declarations (from mpv/client.h, render.h, render_gl.h, stream_cb.h)
// ---------------------------------------------------------------------------------------------

const RTLD_NOW: c_int = 2;

unsafe extern "C" {
    fn dlopen(file: *const c_char, mode: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, name: *const c_char) -> *mut c_void;
    fn dlerror() -> *const c_char;
}

type Handle = *mut c_void;

const MPV_FORMAT_FLAG: c_int = 3;
const MPV_FORMAT_DOUBLE: c_int = 5;
const MPV_ERROR_LOADING_FAILED: c_int = -13;
const MPV_ERROR_UNSUPPORTED: i64 = -18;
const MPV_ERROR_GENERIC: i64 = -20;

const MPV_EVENT_NONE: c_int = 0;
const MPV_EVENT_SHUTDOWN: c_int = 1;
const MPV_EVENT_START_FILE: c_int = 6;
const MPV_EVENT_END_FILE: c_int = 7;
const MPV_EVENT_FILE_LOADED: c_int = 8;
const MPV_EVENT_PLAYBACK_RESTART: c_int = 21;

const MPV_RENDER_PARAM_INVALID: c_int = 0;
const MPV_RENDER_PARAM_API_TYPE: c_int = 1;
const MPV_RENDER_PARAM_OPENGL_INIT_PARAMS: c_int = 2;
const MPV_RENDER_PARAM_OPENGL_FBO: c_int = 3;
const MPV_RENDER_PARAM_FLIP_Y: c_int = 4;

type ReadFn = unsafe extern "C" fn(*mut c_void, *mut c_char, u64) -> i64;
type SeekFn = unsafe extern "C" fn(*mut c_void, i64) -> i64;
type SizeFn = unsafe extern "C" fn(*mut c_void) -> i64;
type CookieFn = unsafe extern "C" fn(*mut c_void);
type OpenFn = unsafe extern "C" fn(*mut c_void, *mut c_char, *mut StreamCbInfo) -> c_int;
type ProcAddrFn = unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void;
type UpdateFn = unsafe extern "C" fn(*mut c_void);

#[repr(C)]
struct StreamCbInfo {
    cookie: *mut c_void,
    read_fn: Option<ReadFn>,
    seek_fn: Option<SeekFn>,
    size_fn: Option<SizeFn>,
    close_fn: Option<CookieFn>,
    cancel_fn: Option<CookieFn>,
}

#[repr(C)]
struct RenderParam {
    kind: c_int,
    data: *mut c_void,
}

#[repr(C)]
struct OpenGlInitParams {
    get_proc_address: Option<ProcAddrFn>,
    get_proc_address_ctx: *mut c_void,
}

#[repr(C)]
struct OpenGlFbo {
    fbo: c_int,
    w: c_int,
    h: c_int,
    internal_format: c_int,
}

#[repr(C)]
struct RawEvent {
    event_id: c_int,
    error: c_int,
    reply_userdata: u64,
    data: *mut c_void,
}

#[repr(C)]
struct RawEndFile {
    reason: c_int,
    error: c_int,
}

/// Function pointers resolved from libmpv.
struct Api {
    create: unsafe extern "C" fn() -> Handle,
    initialize: unsafe extern "C" fn(Handle) -> c_int,
    terminate_destroy: unsafe extern "C" fn(Handle),
    set_option_string: unsafe extern "C" fn(Handle, *const c_char, *const c_char) -> c_int,
    set_property_string: unsafe extern "C" fn(Handle, *const c_char, *const c_char) -> c_int,
    get_property: unsafe extern "C" fn(Handle, *const c_char, c_int, *mut c_void) -> c_int,
    get_property_string: unsafe extern "C" fn(Handle, *const c_char) -> *mut c_char,
    free: unsafe extern "C" fn(*mut c_void),
    command: unsafe extern "C" fn(Handle, *mut *const c_char) -> c_int,
    wait_event: unsafe extern "C" fn(Handle, f64) -> *mut RawEvent,
    error_string: unsafe extern "C" fn(c_int) -> *const c_char,
    stream_cb_add_ro: unsafe extern "C" fn(Handle, *const c_char, *mut c_void, OpenFn) -> c_int,
    render_context_create: unsafe extern "C" fn(*mut Handle, Handle, *mut RenderParam) -> c_int,
    render_context_set_update_callback: unsafe extern "C" fn(Handle, Option<UpdateFn>, *mut c_void),
    render_context_update: unsafe extern "C" fn(Handle) -> u64,
    render_context_render: unsafe extern "C" fn(Handle, *mut RenderParam) -> c_int,
    render_context_free: unsafe extern "C" fn(Handle),
}

// Each transmute's target is the `Api` field it initializes (spelled out once, there).
#[allow(clippy::missing_transmute_annotations)]
fn load() -> std::result::Result<Api, String> {
    let mut lib = std::ptr::null_mut();
    for name in [c"libmpv.so.2", c"libmpv.so"] {
        // SAFETY: `name` is a NUL-terminated string; dlopen has no other preconditions.
        lib = unsafe { dlopen(name.as_ptr(), RTLD_NOW) };
        if !lib.is_null() {
            break;
        }
    }
    if lib.is_null() {
        // SAFETY: dlerror returns NULL or a NUL-terminated message owned by libc.
        let why = unsafe {
            let e = dlerror();
            if e.is_null() {
                "unknown error".to_string()
            } else {
                CStr::from_ptr(e).to_string_lossy().into_owned()
            }
        };
        return Err(format!("cannot load libmpv (install mpv/libmpv): {why}"));
    }
    macro_rules! sym {
        ($name:literal) => {{
            // SAFETY: `lib` is a live handle from dlopen and the name is NUL-terminated.
            let p = unsafe { dlsym(lib, concat!($name, "\0").as_ptr().cast()) };
            if p.is_null() {
                return Err(format!("libmpv lacks {}", $name));
            }
            // SAFETY: the symbol is the libmpv function of that name, whose C signature (from
            // the mpv headers, client API 2.x) is the field type it is assigned to.
            unsafe { std::mem::transmute::<*mut c_void, _>(p) }
        }};
    }
    Ok(Api {
        create: sym!("mpv_create"),
        initialize: sym!("mpv_initialize"),
        terminate_destroy: sym!("mpv_terminate_destroy"),
        set_option_string: sym!("mpv_set_option_string"),
        set_property_string: sym!("mpv_set_property_string"),
        get_property: sym!("mpv_get_property"),
        get_property_string: sym!("mpv_get_property_string"),
        free: sym!("mpv_free"),
        command: sym!("mpv_command"),
        wait_event: sym!("mpv_wait_event"),
        error_string: sym!("mpv_error_string"),
        stream_cb_add_ro: sym!("mpv_stream_cb_add_ro"),
        render_context_create: sym!("mpv_render_context_create"),
        render_context_set_update_callback: sym!("mpv_render_context_set_update_callback"),
        render_context_update: sym!("mpv_render_context_update"),
        render_context_render: sym!("mpv_render_context_render"),
        render_context_free: sym!("mpv_render_context_free"),
    })
}

fn api() -> Result<&'static Api> {
    static API: OnceLock<std::result::Result<Api, String>> = OnceLock::new();
    API.get_or_init(load).as_ref().map_err(Clone::clone)
}

fn cstr(s: &str) -> Result<CString> {
    CString::new(s).map_err(|_| format!("NUL byte in {s:?}"))
}

// ---------------------------------------------------------------------------------------------
// Stream callbacks
// ---------------------------------------------------------------------------------------------

/// Opens a [`CbStream`] for a URI of a registered protocol.
pub type Opener = Box<dyn Fn(&str) -> io::Result<Box<dyn CbStream>> + Send + Sync>;

struct Cookie {
    stream: Mutex<Box<dyn CbStream>>,
    cancel: Box<dyn Fn() + Send + Sync>,
}

fn with_stream<T>(cookie: *mut c_void, f: impl FnOnce(&mut dyn CbStream) -> T) -> T {
    // SAFETY: mpv passes back the cookie `open_cb` created with Box::into_raw; it stays valid
    // until close_cb, after which mpv makes no more calls with it.
    let c = unsafe { &*(cookie as *const Cookie) };
    let mut s = c.stream.lock().unwrap_or_else(PoisonError::into_inner);
    f(&mut **s)
}

unsafe extern "C" fn read_cb(cookie: *mut c_void, buf: *mut c_char, n: u64) -> i64 {
    let n = usize::try_from(n)
        .unwrap_or(usize::MAX)
        .min(isize::MAX as usize);
    // SAFETY: mpv hands us a writable buffer of `n` bytes for the duration of this call.
    let buf = unsafe { std::slice::from_raw_parts_mut(buf.cast::<u8>(), n) };
    match with_stream(cookie, |s| s.read(buf)) {
        Ok(k) => k as i64,
        Err(e) => {
            if e.kind() != io::ErrorKind::Interrupted {
                eprintln!("kintv: stream read: {e}");
            }
            -1
        }
    }
}

unsafe extern "C" fn seek_cb(cookie: *mut c_void, offset: i64) -> i64 {
    let Ok(off) = u64::try_from(offset) else {
        return MPV_ERROR_GENERIC;
    };
    match with_stream(cookie, |s| s.seek(off)) {
        Ok(p) => i64::try_from(p).unwrap_or(MPV_ERROR_GENERIC),
        Err(_) => MPV_ERROR_GENERIC,
    }
}

unsafe extern "C" fn size_cb(cookie: *mut c_void) -> i64 {
    with_stream(cookie, |s| s.size())
        .and_then(|v| i64::try_from(v).ok())
        .unwrap_or(MPV_ERROR_UNSUPPORTED)
}

unsafe extern "C" fn close_cb(cookie: *mut c_void) {
    // SAFETY: the cookie came from Box::into_raw in `open_cb`; mpv calls close exactly once.
    drop(unsafe { Box::from_raw(cookie as *mut Cookie) });
}

unsafe extern "C" fn cancel_cb(cookie: *mut c_void) {
    // SAFETY: as in `with_stream`; only the (Sync) canceller is used, without the lock, so it
    // can interrupt a read blocked on another thread.
    let c = unsafe { &*(cookie as *const Cookie) };
    (c.cancel)();
}

unsafe extern "C" fn open_cb(
    user: *mut c_void,
    uri: *mut c_char,
    info: *mut StreamCbInfo,
) -> c_int {
    // SAFETY: `user` points to the `Opener` boxed in `Mpv::add_protocol`, which lives as long
    // as the `Mpv` (mpv is destroyed before the box is dropped).
    let opener = unsafe { &*(user as *const Opener) };
    // SAFETY: mpv passes a NUL-terminated URI.
    let uri = unsafe { CStr::from_ptr(uri) }
        .to_string_lossy()
        .into_owned();
    match opener(&uri) {
        Ok(stream) => {
            let seekable = stream.seekable();
            let cookie = Box::into_raw(Box::new(Cookie {
                cancel: stream.canceller(),
                stream: Mutex::new(stream),
            }));
            // SAFETY: `info` is a valid, writable struct provided by mpv for this call.
            unsafe {
                *info = StreamCbInfo {
                    cookie: cookie.cast(),
                    read_fn: Some(read_cb),
                    seek_fn: seekable.then_some(seek_cb as SeekFn),
                    size_fn: Some(size_cb),
                    close_fn: Some(close_cb),
                    cancel_fn: Some(cancel_cb),
                };
            }
            0
        }
        Err(e) => {
            eprintln!("kintv: cannot open {uri}: {e}");
            MPV_ERROR_LOADING_FAILED
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Handle
// ---------------------------------------------------------------------------------------------

/// Something that happened in mpv.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    StartFile,
    FileLoaded,
    PlaybackRestart,
    /// Playback ended; `error` is mpv's message when it failed.
    EndFile {
        error: Option<String>,
    },
    Shutdown,
    Other(i32),
}

/// An mpv instance.
pub struct Mpv {
    h: Handle,
    api: &'static Api,
    /// Boxed so each `Opener` keeps its address (mpv holds a pointer to it) when the Vec grows.
    #[allow(clippy::vec_box)]
    protocols: Mutex<Vec<Box<Opener>>>,
}

// SAFETY: the libmpv client API is thread-safe: any function may be called on a handle from
// any thread (client.h, "Thread safety"). The openers are Send + Sync.
unsafe impl Send for Mpv {}
// SAFETY: as above.
unsafe impl Sync for Mpv {}

impl std::fmt::Debug for Mpv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Mpv({:p})", self.h)
    }
}

impl Drop for Mpv {
    fn drop(&mut self) {
        // SAFETY: `h` is our live handle; no other reference to it remains (render contexts
        // hold an Arc<Mpv> and are freed first).
        unsafe { (self.api.terminate_destroy)(self.h) };
    }
}

impl Mpv {
    /// Creates and initializes mpv with `options` (set before initialization).
    pub fn new(options: &[(&str, &str)]) -> Result<Arc<Mpv>> {
        let api = api()?;
        // SAFETY: plain constructor; NULL on failure.
        let h = unsafe { (api.create)() };
        if h.is_null() {
            return Err("mpv_create failed".into());
        }
        let m = Mpv {
            h,
            api,
            protocols: Mutex::default(),
        };
        for (k, v) in options {
            let (k2, v2) = (cstr(k)?, cstr(v)?);
            // SAFETY: valid handle and NUL-terminated strings that outlive the call.
            m.check(unsafe { (api.set_option_string)(h, k2.as_ptr(), v2.as_ptr()) })
                .map_err(|e| format!("mpv option {k}={v}: {e}"))?;
        }
        // SAFETY: valid, not yet initialized handle.
        m.check(unsafe { (api.initialize)(h) })?;
        Ok(Arc::new(m))
    }

    fn check(&self, rc: c_int) -> Result<()> {
        if rc >= 0 {
            return Ok(());
        }
        // SAFETY: mpv_error_string returns a static NUL-terminated string for any code.
        let msg = unsafe { CStr::from_ptr((self.api.error_string)(rc)) };
        Err(msg.to_string_lossy().into_owned())
    }

    pub fn set_property(&self, name: &str, value: &str) -> Result<()> {
        let (n, v) = (cstr(name)?, cstr(value)?);
        // SAFETY: valid handle and NUL-terminated strings that outlive the call.
        self.check(unsafe { (self.api.set_property_string)(self.h, n.as_ptr(), v.as_ptr()) })
            .map_err(|e| format!("mpv {name}={value}: {e}"))
    }

    pub fn get_f64(&self, name: &str) -> Option<f64> {
        let n = cstr(name).ok()?;
        let mut v = 0f64;
        // SAFETY: valid handle; for MPV_FORMAT_DOUBLE mpv writes one f64 to the pointer.
        let rc = unsafe {
            (self.api.get_property)(self.h, n.as_ptr(), MPV_FORMAT_DOUBLE, (&raw mut v).cast())
        };
        (rc >= 0).then_some(v)
    }

    pub fn get_flag(&self, name: &str) -> Option<bool> {
        let n = cstr(name).ok()?;
        let mut v: c_int = 0;
        // SAFETY: valid handle; for MPV_FORMAT_FLAG mpv writes one C int to the pointer.
        let rc = unsafe {
            (self.api.get_property)(self.h, n.as_ptr(), MPV_FORMAT_FLAG, (&raw mut v).cast())
        };
        (rc >= 0).then_some(v != 0)
    }

    pub fn get_string(&self, name: &str) -> Option<String> {
        let n = cstr(name).ok()?;
        // SAFETY: valid handle; the result is NULL or a string we must free with mpv_free.
        unsafe {
            let p = (self.api.get_property_string)(self.h, n.as_ptr());
            if p.is_null() {
                return None;
            }
            let s = CStr::from_ptr(p).to_string_lossy().into_owned();
            (self.api.free)(p.cast());
            Some(s)
        }
    }

    /// Runs a command, e.g. `["seek", "10", "absolute"]`.
    pub fn command(&self, args: &[&str]) -> Result<()> {
        let owned: Vec<CString> = args.iter().map(|a| cstr(a)).collect::<Result<_>>()?;
        let mut ptrs: Vec<*const c_char> = owned.iter().map(|c| c.as_ptr()).collect();
        ptrs.push(std::ptr::null());
        // SAFETY: a NULL-terminated array of NUL-terminated strings, alive during the call.
        self.check(unsafe { (self.api.command)(self.h, ptrs.as_mut_ptr()) })
            .map_err(|e| format!("mpv {}: {e}", args.join(" ")))
    }

    /// The next event, waiting up to `timeout` seconds (0: don't wait). Call from one thread.
    pub fn next_event(&self, timeout: f64) -> Option<Event> {
        // SAFETY: valid handle; the returned event stays valid until the next wait_event call
        // on this handle, and we copy what we need out of it before returning.
        unsafe {
            let e = &*(self.api.wait_event)(self.h, timeout);
            Some(match e.event_id {
                MPV_EVENT_NONE => return None,
                MPV_EVENT_SHUTDOWN => Event::Shutdown,
                MPV_EVENT_START_FILE => Event::StartFile,
                MPV_EVENT_FILE_LOADED => Event::FileLoaded,
                MPV_EVENT_PLAYBACK_RESTART => Event::PlaybackRestart,
                MPV_EVENT_END_FILE => {
                    let ef = &*(e.data as *const RawEndFile);
                    // reason 4 = MPV_END_FILE_REASON_ERROR
                    let error = (ef.reason == 4).then(|| {
                        CStr::from_ptr((self.api.error_string)(ef.error))
                            .to_string_lossy()
                            .into_owned()
                    });
                    Event::EndFile { error }
                }
                id => Event::Other(id),
            })
        }
    }

    /// Registers `scheme://` URIs, opened with `opener` on mpv's demuxer thread.
    pub fn add_protocol(&self, scheme: &str, opener: Opener) -> Result<()> {
        let s = cstr(scheme)?;
        let boxed = Box::new(opener);
        let user = (&*boxed as *const Opener).cast_mut().cast::<c_void>();
        let mut list = self
            .protocols
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // SAFETY: valid handle and scheme string; `user` points into a box kept in
        // `self.protocols` until after mpv is destroyed (see `open_cb`).
        self.check(unsafe { (self.api.stream_cb_add_ro)(self.h, s.as_ptr(), user, open_cb) })
            .map_err(|e| format!("mpv protocol {scheme}: {e}"))?;
        list.push(boxed);
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// OpenGL rendering
// ---------------------------------------------------------------------------------------------

/// Looks up GL functions (eframe's `get_proc_address`).
pub type GetProcAddress = Arc<dyn Fn(&CStr) -> *const c_void + Send + Sync>;
type UpdateCb = Box<dyn Fn() + Send + Sync>;

unsafe extern "C" fn proc_address_cb(ctx: *mut c_void, name: *const c_char) -> *mut c_void {
    // SAFETY: ctx is the `GetProcAddress` boxed in `Render::new`, alive while the render
    // context exists; mpv passes a NUL-terminated name.
    let (f, name) = unsafe { (&*(ctx as *const GetProcAddress), CStr::from_ptr(name)) };
    f(name).cast_mut()
}

unsafe extern "C" fn update_cb(ctx: *mut c_void) {
    // SAFETY: ctx is the `UpdateCb` boxed in `Render::set_update_callback`, kept alive until
    // the render context is freed (which unregisters the callback).
    let f = unsafe { &*(ctx as *const UpdateCb) };
    f();
}

/// mpv's OpenGL renderer plus the framebuffer it draws into.
pub struct Render {
    ctx: Handle,
    mpv: Arc<Mpv>,
    _gpa: Box<GetProcAddress>,
    update: Option<Box<UpdateCb>>,
    target: Option<(glow::Framebuffer, glow::Texture, i32, i32)>,
}

// SAFETY: the render context is only used on the GL thread (the app keeps it behind a mutex
// and only touches it in paint callbacks and on exit, which eframe runs on that thread).
unsafe impl Send for Render {}

impl std::fmt::Debug for Render {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Render({:p})", self.ctx)
    }
}

impl Render {
    /// Creates mpv's OpenGL renderer; the GL context must be current.
    pub fn new(mpv: Arc<Mpv>, gpa: GetProcAddress) -> Result<Render> {
        let gpa = Box::new(gpa);
        let mut init = OpenGlInitParams {
            get_proc_address: Some(proc_address_cb),
            get_proc_address_ctx: (&*gpa as *const GetProcAddress).cast_mut().cast(),
        };
        let mut params = [
            RenderParam {
                kind: MPV_RENDER_PARAM_API_TYPE,
                data: c"opengl".as_ptr().cast_mut().cast(),
            },
            RenderParam {
                kind: MPV_RENDER_PARAM_OPENGL_INIT_PARAMS,
                data: (&raw mut init).cast(),
            },
            RenderParam {
                kind: MPV_RENDER_PARAM_INVALID,
                data: std::ptr::null_mut(),
            },
        ];
        let mut ctx: Handle = std::ptr::null_mut();
        // SAFETY: valid mpv handle; params is an INVALID-terminated array whose pointers live
        // through the call; `gpa` (used later by mpv too) is kept in the returned struct.
        mpv.check(unsafe {
            (mpv.api.render_context_create)(&raw mut ctx, mpv.h, params.as_mut_ptr())
        })
        .map_err(|e| format!("mpv OpenGL renderer: {e}"))?;
        Ok(Render {
            ctx,
            mpv,
            _gpa: gpa,
            update: None,
            target: None,
        })
    }

    /// `f` runs (on an mpv thread) whenever a new frame should be drawn.
    pub fn set_update_callback(&mut self, f: impl Fn() + Send + Sync + 'static) {
        let b: Box<UpdateCb> = Box::new(Box::new(f));
        // SAFETY: valid render context; the boxed callback is stored in `self.update` and
        // outlives the registration (replaced only after re-registering, freed after the
        // context).
        unsafe {
            (self.mpv.api.render_context_set_update_callback)(
                self.ctx,
                Some(update_cb),
                (&*b as *const UpdateCb).cast_mut().cast(),
            );
        }
        self.update = Some(b);
    }

    /// Draws the current video frame into the `w`×`h` pixel rectangle at (`x`, `y`) (from the
    /// bottom left) of framebuffer `dest` (`None`: the window's). GL context must be current.
    pub fn draw(
        &mut self,
        gl: &glow::Context,
        dest: Option<glow::Framebuffer>,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
    ) {
        if w <= 0 || h <= 0 {
            return;
        }
        // SAFETY: GL calls on the current context with objects we created on it; mpv's render
        // call gets an INVALID-terminated param array whose pointers live through the call.
        unsafe {
            (self.mpv.api.render_context_update)(self.ctx);
            if self.target.is_some_and(|t| t.2 != w || t.3 != h) {
                let (f, t, _, _) = self.target.take().expect("checked");
                gl.delete_framebuffer(f);
                gl.delete_texture(t);
            }
            if self.target.is_none() {
                let Ok(tex) = gl.create_texture() else { return };
                gl.bind_texture(glow::TEXTURE_2D, Some(tex));
                gl.tex_image_2d(
                    glow::TEXTURE_2D,
                    0,
                    glow::RGBA8 as i32,
                    w,
                    h,
                    0,
                    glow::RGBA,
                    glow::UNSIGNED_BYTE,
                    glow::PixelUnpackData::Slice(None),
                );
                gl.tex_parameter_i32(
                    glow::TEXTURE_2D,
                    glow::TEXTURE_MIN_FILTER,
                    glow::LINEAR as i32,
                );
                gl.tex_parameter_i32(
                    glow::TEXTURE_2D,
                    glow::TEXTURE_MAG_FILTER,
                    glow::LINEAR as i32,
                );
                gl.bind_texture(glow::TEXTURE_2D, None);
                let Ok(fb) = gl.create_framebuffer() else {
                    return;
                };
                gl.bind_framebuffer(glow::FRAMEBUFFER, Some(fb));
                gl.framebuffer_texture_2d(
                    glow::FRAMEBUFFER,
                    glow::COLOR_ATTACHMENT0,
                    glow::TEXTURE_2D,
                    Some(tex),
                    0,
                );
                gl.bind_framebuffer(glow::FRAMEBUFFER, dest);
                self.target = Some((fb, tex, w, h));
            }
            let (fb, _, _, _) = self.target.expect("created above");
            let mut fbo = OpenGlFbo {
                fbo: fb.0.get() as c_int,
                w,
                h,
                internal_format: 0,
            };
            // Blitting keeps rows as they are, so render upside down as for a window.
            let mut flip: c_int = 1;
            let mut params = [
                RenderParam {
                    kind: MPV_RENDER_PARAM_OPENGL_FBO,
                    data: (&raw mut fbo).cast(),
                },
                RenderParam {
                    kind: MPV_RENDER_PARAM_FLIP_Y,
                    data: (&raw mut flip).cast(),
                },
                RenderParam {
                    kind: MPV_RENDER_PARAM_INVALID,
                    data: std::ptr::null_mut(),
                },
            ];
            (self.mpv.api.render_context_render)(self.ctx, params.as_mut_ptr());
            gl.disable(glow::SCISSOR_TEST);
            gl.bind_framebuffer(glow::READ_FRAMEBUFFER, Some(fb));
            gl.bind_framebuffer(glow::DRAW_FRAMEBUFFER, dest);
            gl.blit_framebuffer(
                0,
                0,
                w,
                h,
                x,
                y,
                x + w,
                y + h,
                glow::COLOR_BUFFER_BIT,
                glow::NEAREST,
            );
            gl.bind_framebuffer(glow::FRAMEBUFFER, dest);
        }
    }

    /// Frees GL objects and the renderer; the GL context must be current.
    pub fn destroy(mut self, gl: &glow::Context) {
        if let Some((f, t, _, _)) = self.target.take() {
            // SAFETY: objects created on this (current) context.
            unsafe {
                gl.delete_framebuffer(f);
                gl.delete_texture(t);
            }
        }
    }
}

impl Drop for Render {
    fn drop(&mut self) {
        // SAFETY: valid render context, freed once; mpv requires the GL context to be current,
        // which holds for `destroy` and for drops on the GL thread. Unregister first so the
        // boxed update callback is not called after this.
        unsafe {
            (self.mpv.api.render_context_set_update_callback)(self.ctx, None, std::ptr::null_mut());
            (self.mpv.api.render_context_free)(self.ctx);
        }
    }
}
