//! `libHttpClient.GDK.dll` HLE implementation for GDK / Xbox Live / PlayFab / telemetry.
//!
//! Provides immediate mock HTTP 200 OK responses with empty JSON bodies (`{}`) for
//! all `libHttpClient` requests, preventing network stalls, retry timers, and boot hangs.
//! All signatures and pointer/integer widths match `libHttpClient.GDK.dll` x64 ABI.
#![allow(non_snake_case)]
#![allow(clippy::not_unsafe_ptr_arg_deref)]

use std::ffi::{CStr, CString, c_char, c_void};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Mutex, MutexGuard};

use crate::modules::xasync::{self, AsyncBlock, E_INVALIDARG};
use crate::modules::xgameruntime::{HRESULT, S_OK};
use crate::{HleModule, hle_export};

static HTTP_CALL_IDENTITY: u8 = 0;
static CLEANUP_IDENTITY: u8 = 0;
static WS_IDENTITY: u8 = 0;

static EMPTY_JSON: &[u8] = b"{}\0";
static EMPTY_STR: &[u8] = b"\0";
static CONTENT_TYPE_NAME: &[u8] = b"Content-Type\0";
static APP_JSON: &[u8] = b"application/json\0";
static CONTENT_LENGTH_NAME: &[u8] = b"Content-Length\0";
static CONTENT_LENGTH_VAL: &[u8] = b"2\0";
static LIB_VERSION: &[u8] = b"1.0.0.0\0";

static DEFAULT_RETRY_ALLOWED: AtomicBool = AtomicBool::new(false);
static DEFAULT_RETRY_DELAY: AtomicU32 = AtomicU32::new(0);
static DEFAULT_TIMEOUT: AtomicU32 = AtomicU32::new(0);
static DEFAULT_TIMEOUT_WINDOW: AtomicU32 = AtomicU32::new(0);

struct CallState {
    method: CString,
    url: CString,
    headers: Vec<(CString, CString)>,
    request_body: Vec<u8>,
    retired_cstrings: Vec<CString>,
    retired_bodies: Vec<Vec<u8>>,
    retry_allowed: bool,
    retry_cache_id: u32,
    retry_delay: u32,
    timeout: u32,
    timeout_window: u32,
}

impl CallState {
    fn new() -> Self {
        Self {
            method: c"GET".to_owned(),
            url: c"".to_owned(),
            headers: Vec::new(),
            request_body: Vec::new(),
            retired_cstrings: Vec::new(),
            retired_bodies: Vec::new(),
            retry_allowed: DEFAULT_RETRY_ALLOWED.load(Ordering::Relaxed),
            retry_cache_id: 0,
            retry_delay: DEFAULT_RETRY_DELAY.load(Ordering::Relaxed),
            timeout: DEFAULT_TIMEOUT.load(Ordering::Relaxed),
            timeout_window: DEFAULT_TIMEOUT_WINDOW.load(Ordering::Relaxed),
        }
    }
}

pub struct HttpCall {
    ref_count: AtomicU32,
    state: Mutex<CallState>,
    status_code: AtomicU32,
    network_error: HRESULT,
    platform_error: u32,
}

impl HttpCall {
    fn new() -> Self {
        Self {
            ref_count: AtomicU32::new(1),
            state: Mutex::new(CallState::new()),
            status_code: AtomicU32::new(200),
            network_error: S_OK,
            platform_error: 0,
        }
    }

    fn lock(&self) -> MutexGuard<'_, CallState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

fn copy_cstr(ptr: *const c_char) -> Option<CString> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: caller supplies a NUL-terminated C string; `to_bytes` contains no interior NULs.
    let bytes = unsafe { CStr::from_ptr(ptr) }.to_bytes();
    Some(CString::new(bytes).expect("CStr bytes never contain interior NUL"))
}

pub extern "system" fn HCInitialize(_args: *mut c_void) -> HRESULT {
    tracing::info!("libHttpClient: initialized HLE mock provider");
    S_OK
}

pub extern "system" fn HCCleanup() -> HRESULT {
    S_OK
}

pub extern "system" fn HCCleanupAsync(block: *mut AsyncBlock) -> HRESULT {
    if block.is_null() {
        return E_INVALIDARG;
    }
    xasync::finished(block, (&raw const CLEANUP_IDENTITY).cast(), S_OK)
}

pub extern "system" fn HCHttpCallCreate(out: *mut *mut HttpCall) -> HRESULT {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let call = Box::new(HttpCall::new());
    // SAFETY: checked non-null; caller owns room for a pointer.
    unsafe { out.write(Box::into_raw(call)) };
    S_OK
}

pub extern "system" fn HCHttpCallDuplicateHandle(call: *mut HttpCall) -> *mut HttpCall {
    if call.is_null() {
        return std::ptr::null_mut();
    }
    // SAFETY: valid handle created by `HCHttpCallCreate` with ref_count >= 1.
    unsafe { (*call).ref_count.fetch_add(1, Ordering::SeqCst) };
    call
}

pub extern "system" fn HCHttpCallCloseHandle(call: *mut HttpCall) -> HRESULT {
    if call.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: valid handle created by `HCHttpCallCreate`.
    unsafe {
        if (*call).ref_count.fetch_sub(1, Ordering::SeqCst) == 1 {
            drop(Box::from_raw(call));
        }
    }
    S_OK
}

pub extern "system" fn HCHttpCallRequestSetUrl(
    call: *mut HttpCall,
    method: *const c_char,
    url: *const c_char,
) -> HRESULT {
    let (Some(m), Some(u)) = (copy_cstr(method), copy_cstr(url)) else {
        return E_INVALIDARG;
    };
    if call.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: checked non-null handle.
    let mut state = unsafe { &*call }.lock();
    let old_m = std::mem::replace(&mut state.method, m);
    let old_u = std::mem::replace(&mut state.url, u);
    state.retired_cstrings.push(old_m);
    state.retired_cstrings.push(old_u);
    S_OK
}

pub extern "system" fn HCHttpCallSetUrl(
    call: *mut HttpCall,
    method: *const c_char,
    url: *const c_char,
) -> HRESULT {
    HCHttpCallRequestSetUrl(call, method, url)
}

pub extern "system" fn HCHttpCallRequestGetUrl(
    call: *mut HttpCall,
    method: *mut *const c_char,
    url: *mut *const c_char,
) -> HRESULT {
    if call.is_null() || method.is_null() || url.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: checked non-null handle and out pointers.
    let state = unsafe { &*call }.lock();
    unsafe {
        method.write(state.method.as_ptr());
        url.write(state.url.as_ptr());
    }
    S_OK
}

pub extern "system" fn HCHttpCallGetRequestUrl(
    call: *mut HttpCall,
    url: *mut *const c_char,
) -> HRESULT {
    if call.is_null() || url.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: checked non-null handle and out pointer.
    let state = unsafe { &*call }.lock();
    unsafe { url.write(state.url.as_ptr()) };
    S_OK
}

pub extern "system" fn HCHttpCallRequestSetHeader(
    call: *mut HttpCall,
    name: *const c_char,
    value: *const c_char,
    _allow_tracing: bool,
) -> HRESULT {
    let (Some(n), Some(v)) = (copy_cstr(name), copy_cstr(value)) else {
        return E_INVALIDARG;
    };
    if call.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: checked non-null handle.
    let mut state = unsafe { &*call }.lock();
    if let Some((_, existing_val)) = state
        .headers
        .iter_mut()
        .find(|(k, _)| k.as_bytes().eq_ignore_ascii_case(n.as_bytes()))
    {
        let old_v = std::mem::replace(existing_val, v);
        state.retired_cstrings.push(old_v);
    } else {
        state.headers.push((n, v));
    }
    S_OK
}

pub extern "system" fn HCHttpCallRequestGetNumHeaders(
    call: *mut HttpCall,
    num: *mut u32,
) -> HRESULT {
    if call.is_null() || num.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: checked non-null handle and out pointer.
    let state = unsafe { &*call }.lock();
    unsafe { num.write(state.headers.len() as u32) };
    S_OK
}

pub extern "system" fn HCHttpCallRequestGetHeaderAtIndex(
    call: *mut HttpCall,
    idx: u32,
    name: *mut *const c_char,
    val: *mut *const c_char,
) -> HRESULT {
    if call.is_null() || name.is_null() || val.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: checked non-null handle and out pointers.
    let state = unsafe { &*call }.lock();
    if let Some((k, v)) = state.headers.get(idx as usize) {
        unsafe {
            name.write(k.as_ptr());
            val.write(v.as_ptr());
        }
    } else {
        unsafe {
            name.write(std::ptr::null());
            val.write(std::ptr::null());
        }
    }
    S_OK
}

pub extern "system" fn HCHttpCallRequestSetRequestBodyString(
    call: *mut HttpCall,
    body: *const c_char,
) -> HRESULT {
    if call.is_null() || body.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: checked non-null; caller passes a NUL-terminated string.
    let bytes = unsafe { CStr::from_ptr(body) }.to_bytes().to_vec();
    let mut state = unsafe { &*call }.lock();
    let old = std::mem::replace(&mut state.request_body, bytes);
    if !old.is_empty() {
        state.retired_bodies.push(old);
    }
    S_OK
}

pub extern "system" fn HCHttpCallRequestSetRequestBodyBytes(
    call: *mut HttpCall,
    body: *const u8,
    size: u32,
) -> HRESULT {
    if call.is_null() || body.is_null() || size == 0 {
        return E_INVALIDARG;
    }
    // SAFETY: checked non-null and non-zero size; caller provides `size` readable bytes.
    let bytes = unsafe { std::slice::from_raw_parts(body, size as usize) }.to_vec();
    let mut state = unsafe { &*call }.lock();
    let old = std::mem::replace(&mut state.request_body, bytes);
    if !old.is_empty() {
        state.retired_bodies.push(old);
    }
    S_OK
}

pub extern "system" fn HCHttpCallRequestGetRequestBodyBytes(
    call: *mut HttpCall,
    body: *mut *const u8,
    size: *mut u32,
) -> HRESULT {
    if call.is_null() || body.is_null() || size.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: checked non-null handle and out pointers.
    let state = unsafe { &*call }.lock();
    let len = state.request_body.len() as u32;
    let ptr = if len == 0 {
        std::ptr::null()
    } else {
        state.request_body.as_ptr()
    };
    unsafe {
        size.write(len);
        body.write(ptr);
    }
    S_OK
}

pub extern "system" fn HCHttpCallRequestSetRetryAllowed(
    call: *mut HttpCall,
    allowed: bool,
) -> HRESULT {
    if call.is_null() {
        DEFAULT_RETRY_ALLOWED.store(allowed, Ordering::Relaxed);
    } else {
        // SAFETY: checked non-null handle.
        unsafe { &*call }.lock().retry_allowed = allowed;
    }
    S_OK
}

pub extern "system" fn HCHttpCallRequestGetRetryAllowed(
    call: *mut HttpCall,
    allowed: *mut bool,
) -> HRESULT {
    if allowed.is_null() {
        return E_INVALIDARG;
    }
    let val = if call.is_null() {
        DEFAULT_RETRY_ALLOWED.load(Ordering::Relaxed)
    } else {
        // SAFETY: checked non-null handle.
        unsafe { &*call }.lock().retry_allowed
    };
    // SAFETY: checked non-null out pointer.
    unsafe { allowed.write(val) };
    S_OK
}

pub extern "system" fn HCHttpCallRequestSetRetryCacheId(
    call: *mut HttpCall,
    id: u32,
) -> HRESULT {
    if call.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: checked non-null handle.
    unsafe { &*call }.lock().retry_cache_id = id;
    S_OK
}

pub extern "system" fn HCHttpCallRequestGetRetryCacheId(
    call: *mut HttpCall,
    id: *mut u32,
) -> HRESULT {
    if call.is_null() || id.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: checked non-null handle and out pointer.
    let val = unsafe { &*call }.lock().retry_cache_id;
    unsafe { id.write(val) };
    S_OK
}

pub extern "system" fn HCHttpCallRequestSetRetryDelay(
    call: *mut HttpCall,
    delay: u32,
) -> HRESULT {
    if call.is_null() {
        DEFAULT_RETRY_DELAY.store(delay, Ordering::Relaxed);
    } else {
        // SAFETY: checked non-null handle.
        unsafe { &*call }.lock().retry_delay = delay;
    }
    S_OK
}

pub extern "system" fn HCHttpCallRequestGetRetryDelay(
    call: *mut HttpCall,
    delay: *mut u32,
) -> HRESULT {
    if delay.is_null() {
        return E_INVALIDARG;
    }
    let val = if call.is_null() {
        DEFAULT_RETRY_DELAY.load(Ordering::Relaxed)
    } else {
        // SAFETY: checked non-null handle.
        unsafe { &*call }.lock().retry_delay
    };
    // SAFETY: checked non-null out pointer.
    unsafe { delay.write(val) };
    S_OK
}

pub extern "system" fn HCHttpCallRequestSetTimeout(
    call: *mut HttpCall,
    timeout: u32,
) -> HRESULT {
    if call.is_null() {
        DEFAULT_TIMEOUT.store(timeout, Ordering::Relaxed);
    } else {
        // SAFETY: checked non-null handle.
        unsafe { &*call }.lock().timeout = timeout;
    }
    S_OK
}

pub extern "system" fn HCHttpCallRequestGetTimeout(
    call: *mut HttpCall,
    timeout: *mut u32,
) -> HRESULT {
    if timeout.is_null() {
        return E_INVALIDARG;
    }
    let val = if call.is_null() {
        DEFAULT_TIMEOUT.load(Ordering::Relaxed)
    } else {
        // SAFETY: checked non-null handle.
        unsafe { &*call }.lock().timeout
    };
    // SAFETY: checked non-null out pointer.
    unsafe { timeout.write(val) };
    S_OK
}

pub extern "system" fn HCHttpCallRequestSetTimeoutWindow(
    call: *mut HttpCall,
    timeout_window: u32,
) -> HRESULT {
    if call.is_null() {
        DEFAULT_TIMEOUT_WINDOW.store(timeout_window, Ordering::Relaxed);
    } else {
        // SAFETY: checked non-null handle.
        unsafe { &*call }.lock().timeout_window = timeout_window;
    }
    S_OK
}

pub extern "system" fn HCHttpCallRequestGetTimeoutWindow(
    call: *mut HttpCall,
    timeout_window: *mut u32,
) -> HRESULT {
    if timeout_window.is_null() {
        return E_INVALIDARG;
    }
    let val = if call.is_null() {
        DEFAULT_TIMEOUT_WINDOW.load(Ordering::Relaxed)
    } else {
        // SAFETY: checked non-null handle.
        unsafe { &*call }.lock().timeout_window
    };
    // SAFETY: checked non-null out pointer.
    unsafe { timeout_window.write(val) };
    S_OK
}

pub extern "system" fn HCHttpCallSetTracing(call: *mut HttpCall, _trace: bool) -> HRESULT {
    if call.is_null() {
        return E_INVALIDARG;
    }
    S_OK
}

pub extern "system" fn HCHttpCallPerformAsync(
    call: *mut HttpCall,
    block: *mut AsyncBlock,
) -> HRESULT {
    if call.is_null() || block.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: checked non-null handle.
    let (method, url) = {
        let state = unsafe { &*call }.lock();
        (
            state.method.to_string_lossy().into_owned(),
            state.url.to_string_lossy().into_owned(),
        )
    };
    tracing::info!(%method, %url, "libHttpClient HLE: immediate mock HTTP 200 OK");
    xasync::finished(block, (&raw const HTTP_CALL_IDENTITY).cast(), S_OK)
}

pub extern "system" fn HCHttpCallResponseGetStatusCode(
    call: *mut HttpCall,
    code: *mut u32,
) -> HRESULT {
    if call.is_null() || code.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: checked non-null handle and out pointer.
    let status = unsafe { &*call }.status_code.load(Ordering::Relaxed);
    unsafe { code.write(status) };
    S_OK
}

pub extern "system" fn HCHttpCallResponseGetResponseString(
    call: *mut HttpCall,
    out: *mut *const c_char,
) -> HRESULT {
    if call.is_null() || out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: checked non-null out pointer; `EMPTY_JSON` is static NUL-terminated.
    unsafe { out.write(EMPTY_JSON.as_ptr().cast()) };
    S_OK
}

pub extern "system" fn HCHttpCallResponseGetResponseBodyBytesSize(
    call: *mut HttpCall,
    size: *mut usize,
) -> HRESULT {
    if call.is_null() || size.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: checked non-null out pointer; body is `b"{}"` (2 bytes).
    unsafe { size.write(2) };
    S_OK
}

pub extern "system" fn HCHttpCallResponseGetResponseBodyBytes(
    call: *mut HttpCall,
    size: usize,
    buf: *mut u8,
    written: *mut usize,
) -> HRESULT {
    if call.is_null() || buf.is_null() {
        return E_INVALIDARG;
    }
    let raw = b"{}";
    // SAFETY: checked non-null; `buf` holds `size` writable bytes.
    unsafe {
        if size >= raw.len() {
            std::ptr::copy_nonoverlapping(raw.as_ptr(), buf, raw.len());
        } else {
            std::ptr::write_bytes(buf, 0, size);
        }
        if !written.is_null() {
            written.write(raw.len());
        }
    }
    S_OK
}

pub extern "system" fn HCHttpCallResponseGetNumHeaders(
    call: *mut HttpCall,
    num: *mut u32,
) -> HRESULT {
    if call.is_null() || num.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: checked non-null out pointer.
    unsafe { num.write(2) };
    S_OK
}

pub extern "system" fn HCHttpCallResponseGetHeader(
    call: *mut HttpCall,
    name: *const c_char,
    val: *mut *const c_char,
) -> HRESULT {
    if call.is_null() || name.is_null() || val.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: checked non-null; caller passes a NUL-terminated header name.
    let name_bytes = unsafe { CStr::from_ptr(name) }.to_bytes();
    let found = if name_bytes.eq_ignore_ascii_case(b"content-type") {
        APP_JSON.as_ptr().cast()
    } else if name_bytes.eq_ignore_ascii_case(b"content-length") {
        CONTENT_LENGTH_VAL.as_ptr().cast()
    } else {
        std::ptr::null()
    };
    // SAFETY: checked non-null out pointer.
    unsafe { val.write(found) };
    S_OK
}

pub extern "system" fn HCHttpCallResponseGetHeaderAtIndex(
    call: *mut HttpCall,
    idx: u32,
    name: *mut *const c_char,
    val: *mut *const c_char,
) -> HRESULT {
    if call.is_null() || name.is_null() || val.is_null() {
        return E_INVALIDARG;
    }
    match idx {
        0 => {
            // SAFETY: checked non-null out pointers.
            unsafe {
                name.write(CONTENT_TYPE_NAME.as_ptr().cast());
                val.write(APP_JSON.as_ptr().cast());
            }
            S_OK
        }
        1 => {
            // SAFETY: checked non-null out pointers.
            unsafe {
                name.write(CONTENT_LENGTH_NAME.as_ptr().cast());
                val.write(CONTENT_LENGTH_VAL.as_ptr().cast());
            }
            S_OK
        }
        _ => {
            // SAFETY: checked non-null out pointers.
            unsafe {
                name.write(std::ptr::null());
                val.write(std::ptr::null());
            }
            E_INVALIDARG
        }
    }
}

pub extern "system" fn HCHttpCallResponseGetNetworkErrorCode(
    call: *mut HttpCall,
    net_err: *mut HRESULT,
    plat_err: *mut u32,
) -> HRESULT {
    if call.is_null() || net_err.is_null() || plat_err.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: checked non-null handle and out pointers.
    let call_ref = unsafe { &*call };
    unsafe {
        net_err.write(call_ref.network_error);
        plat_err.write(call_ref.platform_error);
    }
    S_OK
}

pub extern "system" fn HCHttpCallResponseGetPlatformNetworkErrorMessage(
    call: *mut HttpCall,
    msg: *mut *const c_char,
) -> HRESULT {
    if call.is_null() || msg.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: checked non-null out pointer.
    unsafe { msg.write(EMPTY_STR.as_ptr().cast()) };
    S_OK
}

pub extern "system" fn HCSettingsGetTraceLevel(level: *mut u32) -> HRESULT {
    if level.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: checked non-null out pointer.
    unsafe { level.write(0) };
    S_OK
}

pub extern "system" fn HCSettingsSetTraceLevel(_level: u32) -> HRESULT {
    S_OK
}

pub extern "C" fn HCTraceImplMessage(
    _area: *const c_void,
    _level: u32,
    _id: u64,
    _format: *const c_char,
) {
}

pub extern "system" fn HCTraceSetEtwEnabled(_enabled: bool) -> HRESULT {
    S_OK
}

pub extern "system" fn HCGetLibVersion(version: *mut *const c_char) -> HRESULT {
    if version.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: checked non-null out pointer.
    unsafe { version.write(LIB_VERSION.as_ptr().cast()) };
    S_OK
}

pub extern "system" fn HCSetHttpCallPerformFunction(
    _func: *const c_void,
    _ctx: *mut c_void,
) -> HRESULT {
    S_OK
}

pub extern "system" fn HCGetHttpCallPerformFunction(
    func: *mut *const c_void,
    ctx: *mut *mut c_void,
) -> HRESULT {
    if !func.is_null() {
        // SAFETY: checked non-null out pointer.
        unsafe { func.write(std::ptr::null()) };
    }
    if !ctx.is_null() {
        // SAFETY: checked non-null out pointer.
        unsafe { ctx.write(std::ptr::null_mut()) };
    }
    S_OK
}

pub extern "system" fn HCSetGlobalProxy(_proxy: *const c_char) -> HRESULT {
    S_OK
}

pub extern "system" fn HCMockCallCreate(out: *mut *mut c_void) -> HRESULT {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: checked non-null out pointer.
    unsafe { out.write(0x1 as *mut c_void) };
    S_OK
}

pub extern "system" fn HCMockCallCloseHandle(_call: *mut c_void) -> HRESULT {
    S_OK
}

pub extern "system" fn HCMockCallDuplicateHandle(call: *mut c_void) -> *mut c_void {
    call
}

pub extern "system" fn HCMockResponseSetStatusCode(_call: *mut c_void, _code: u32) -> HRESULT {
    S_OK
}

pub extern "system" fn HCMockResponseSetResponseBodyBytes(
    _call: *mut c_void,
    _body: *const u8,
    _size: u32,
) -> HRESULT {
    S_OK
}

pub extern "system" fn HCMockResponseSetHeader(
    _call: *mut c_void,
    _name: *const c_char,
    _val: *const c_char,
) -> HRESULT {
    S_OK
}

pub extern "system" fn HCMockResponseSetNetworkErrorCode(
    _call: *mut c_void,
    _net_err: HRESULT,
    _plat_err: u32,
) -> HRESULT {
    S_OK
}

pub extern "system" fn HCMockAddMock(
    _call: *mut c_void,
    _method: *const c_char,
    _url: *const c_char,
    _body: *const u8,
    _size: u32,
) -> HRESULT {
    S_OK
}

pub extern "system" fn HCMockRemoveMock(_call: *mut c_void) -> HRESULT {
    S_OK
}

pub extern "system" fn HCMockClearMocks() -> HRESULT {
    S_OK
}

pub extern "system" fn HCMockSetMockMatchedCallback(
    _cb: *const c_void,
    _ctx: *mut c_void,
) -> HRESULT {
    S_OK
}

pub extern "system" fn HCWebSocketCreate(
    out: *mut *mut c_void,
    _msg_func: *const c_void,
    _bin_func: *const c_void,
    _close_func: *const c_void,
    _ctx: *mut c_void,
) -> HRESULT {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: checked non-null out pointer.
    unsafe { out.write(0x1 as *mut c_void) };
    S_OK
}

pub extern "system" fn HCWebSocketCloseHandle(_ws: *mut c_void) -> HRESULT {
    S_OK
}

pub extern "system" fn HCWebSocketDuplicateHandle(ws: *mut c_void) -> *mut c_void {
    ws
}

pub extern "system" fn HCWebSocketSetHeader(
    _ws: *mut c_void,
    _name: *const c_char,
    _val: *const c_char,
) -> HRESULT {
    S_OK
}

pub extern "system" fn HCWebSocketConnectAsync(
    _ws: *mut c_void,
    _url: *const c_char,
    _sub_protocol: *const c_char,
    block: *mut AsyncBlock,
) -> HRESULT {
    if block.is_null() {
        return E_INVALIDARG;
    }
    xasync::finished(block, (&raw const WS_IDENTITY).cast(), S_OK)
}

pub extern "system" fn HCWebSocketDisconnect(_ws: *mut c_void) -> HRESULT {
    S_OK
}

pub extern "system" fn HCWebSocketSendMessageAsync(
    _ws: *mut c_void,
    _msg: *const c_char,
    block: *mut AsyncBlock,
) -> HRESULT {
    if block.is_null() {
        return E_INVALIDARG;
    }
    xasync::finished(block, (&raw const WS_IDENTITY).cast(), S_OK)
}

pub extern "system" fn HCWebSocketSendBinaryMessageAsync(
    _ws: *mut c_void,
    _payload: *const u8,
    _size: u32,
    block: *mut AsyncBlock,
) -> HRESULT {
    if block.is_null() {
        return E_INVALIDARG;
    }
    xasync::finished(block, (&raw const WS_IDENTITY).cast(), S_OK)
}

pub(crate) fn module() -> HleModule {
    HleModule {
        name: "httpclient",
        dlls: &["libhttpclient.gdk.dll"],
        exports: vec![
            hle_export!(HCInitialize),
            hle_export!(HCCleanup),
            hle_export!(HCCleanupAsync),
            hle_export!(HCHttpCallCreate),
            hle_export!(HCHttpCallDuplicateHandle),
            hle_export!(HCHttpCallCloseHandle),
            hle_export!(HCHttpCallRequestSetUrl),
            hle_export!(HCHttpCallSetUrl),
            hle_export!(HCHttpCallRequestGetUrl),
            hle_export!(HCHttpCallGetRequestUrl),
            hle_export!(HCHttpCallRequestSetHeader),
            hle_export!(HCHttpCallRequestGetNumHeaders),
            hle_export!(HCHttpCallRequestGetHeaderAtIndex),
            hle_export!(HCHttpCallRequestSetRequestBodyString),
            hle_export!(HCHttpCallRequestSetRequestBodyBytes),
            hle_export!(HCHttpCallRequestGetRequestBodyBytes),
            hle_export!(HCHttpCallRequestSetRetryAllowed),
            hle_export!(HCHttpCallRequestGetRetryAllowed),
            hle_export!(HCHttpCallRequestSetRetryCacheId),
            hle_export!(HCHttpCallRequestGetRetryCacheId),
            hle_export!(HCHttpCallRequestSetRetryDelay),
            hle_export!(HCHttpCallRequestGetRetryDelay),
            hle_export!(HCHttpCallRequestSetTimeout),
            hle_export!(HCHttpCallRequestGetTimeout),
            hle_export!(HCHttpCallRequestSetTimeoutWindow),
            hle_export!(HCHttpCallRequestGetTimeoutWindow),
            hle_export!(HCHttpCallSetTracing),
            hle_export!(HCHttpCallPerformAsync),
            hle_export!(HCHttpCallResponseGetStatusCode),
            hle_export!(HCHttpCallResponseGetResponseString),
            hle_export!(HCHttpCallResponseGetResponseBodyBytesSize),
            hle_export!(HCHttpCallResponseGetResponseBodyBytes),
            hle_export!(HCHttpCallResponseGetNumHeaders),
            hle_export!(HCHttpCallResponseGetHeader),
            hle_export!(HCHttpCallResponseGetHeaderAtIndex),
            hle_export!(HCHttpCallResponseGetNetworkErrorCode),
            hle_export!(HCHttpCallResponseGetPlatformNetworkErrorMessage),
            hle_export!(HCSettingsGetTraceLevel),
            hle_export!(HCSettingsSetTraceLevel),
            hle_export!(HCTraceImplMessage),
            hle_export!(HCTraceSetEtwEnabled),
            hle_export!(HCGetLibVersion),
            hle_export!(HCSetHttpCallPerformFunction),
            hle_export!(HCGetHttpCallPerformFunction),
            hle_export!(HCSetGlobalProxy),
            hle_export!(HCMockCallCreate),
            hle_export!(HCMockCallCloseHandle),
            hle_export!(HCMockCallDuplicateHandle),
            hle_export!(HCMockResponseSetStatusCode),
            hle_export!(HCMockResponseSetResponseBodyBytes),
            hle_export!(HCMockResponseSetHeader),
            hle_export!(HCMockResponseSetNetworkErrorCode),
            hle_export!(HCMockAddMock),
            hle_export!(HCMockRemoveMock),
            hle_export!(HCMockClearMocks),
            hle_export!(HCMockSetMockMatchedCallback),
            hle_export!(HCWebSocketCreate),
            hle_export!(HCWebSocketCloseHandle),
            hle_export!(HCWebSocketDuplicateHandle),
            hle_export!(HCWebSocketSetHeader),
            hle_export!(HCWebSocketConnectAsync),
            hle_export!(HCWebSocketDisconnect),
            hle_export!(HCWebSocketSendMessageAsync),
            hle_export!(HCWebSocketSendBinaryMessageAsync),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_call_roundtrip_and_immediate_mock_200() {
        assert_eq!(HCInitialize(std::ptr::null_mut()), S_OK);

        // Global defaults work with NULL call handle.
        assert_eq!(HCHttpCallRequestSetTimeout(std::ptr::null_mut(), 5000), S_OK);
        let mut global_timeout = 0u32;
        assert_eq!(
            HCHttpCallRequestGetTimeout(std::ptr::null_mut(), &mut global_timeout),
            S_OK
        );
        assert_eq!(global_timeout, 5000);
        assert_eq!(HCHttpCallRequestSetTimeout(std::ptr::null_mut(), 0), S_OK);

        let mut call = std::ptr::null_mut();
        assert_eq!(HCHttpCallCreate(&mut call), S_OK);
        assert!(!call.is_null());

        // DuplicateHandle returns the handle directly in RAX and increments refcount.
        assert!(HCHttpCallDuplicateHandle(std::ptr::null_mut()).is_null());
        let dup = HCHttpCallDuplicateHandle(call);
        assert_eq!(dup, call);

        // Set/Get URL & Method.
        assert_eq!(
            HCHttpCallRequestSetUrl(
                call,
                c"POST".as_ptr(),
                c"https://sessiondirectory.xboxlive.com/connections/".as_ptr()
            ),
            S_OK
        );
        let (mut m, mut u) = (std::ptr::null(), std::ptr::null());
        assert_eq!(HCHttpCallRequestGetUrl(call, &mut m, &mut u), S_OK);
        assert_eq!(unsafe { CStr::from_ptr(m) }, c"POST");
        assert_eq!(
            unsafe { CStr::from_ptr(u) },
            c"https://sessiondirectory.xboxlive.com/connections/"
        );
        let mut single_u = std::ptr::null();
        assert_eq!(HCHttpCallGetRequestUrl(call, &mut single_u), S_OK);
        assert_eq!(
            unsafe { CStr::from_ptr(single_u) },
            c"https://sessiondirectory.xboxlive.com/connections/"
        );

        // Set/Get Headers (case-insensitive update).
        assert_eq!(
            HCHttpCallRequestSetHeader(call, c"X-Test".as_ptr(), c"v1".as_ptr(), false),
            S_OK
        );
        assert_eq!(
            HCHttpCallRequestSetHeader(call, c"x-test".as_ptr(), c"v2".as_ptr(), true),
            S_OK
        );
        let mut n_hdrs = 0u32;
        assert_eq!(HCHttpCallRequestGetNumHeaders(call, &mut n_hdrs), S_OK);
        assert_eq!(n_hdrs, 1);
        let (mut hk, mut hv) = (std::ptr::null(), std::ptr::null());
        assert_eq!(
            HCHttpCallRequestGetHeaderAtIndex(call, 0, &mut hk, &mut hv),
            S_OK
        );
        assert_eq!(unsafe { CStr::from_ptr(hv) }, c"v2");

        // Request body bytes uses 32-bit size (must not overwrite adjacent sentinel).
        let payload = b"hello";
        assert_eq!(
            HCHttpCallRequestSetRequestBodyBytes(call, payload.as_ptr(), payload.len() as u32),
            S_OK
        );
        let mut pair = [0u32, 0xCAFE_BABE];
        let mut body_ptr = std::ptr::null();
        assert_eq!(
            HCHttpCallRequestGetRequestBodyBytes(call, &mut body_ptr, pair.as_mut_ptr()),
            S_OK
        );
        assert_eq!(pair[0], 5);
        assert_eq!(pair[1], 0xCAFE_BABE);
        assert_eq!(
            unsafe { std::slice::from_raw_parts(body_ptr, pair[0] as usize) },
            b"hello"
        );

        // PerformAsync completes immediately with 200 OK and "{}" JSON.
        let mut block = AsyncBlock {
            queue: std::ptr::null(),
            context: std::ptr::null_mut(),
            callback: None,
            internal: [0; 4],
        };
        assert_eq!(HCHttpCallPerformAsync(call, &mut block), S_OK);
        assert_eq!(xasync::XAsyncGetStatus(&mut block, true), S_OK);

        let mut status = 0u32;
        assert_eq!(HCHttpCallResponseGetStatusCode(call, &mut status), S_OK);
        assert_eq!(status, 200);

        let mut resp_str = std::ptr::null();
        assert_eq!(
            HCHttpCallResponseGetResponseString(call, &mut resp_str),
            S_OK
        );
        assert_eq!(unsafe { CStr::from_ptr(resp_str) }, c"{}");

        let mut body_size = 0usize;
        assert_eq!(
            HCHttpCallResponseGetResponseBodyBytesSize(call, &mut body_size),
            S_OK
        );
        assert_eq!(body_size, 2);

        let mut buf = [0u8; 8];
        let mut written = 0usize;
        assert_eq!(
            HCHttpCallResponseGetResponseBodyBytes(call, buf.len(), buf.as_mut_ptr(), &mut written),
            S_OK
        );
        assert_eq!(written, 2);
        assert_eq!(&buf[..written], b"{}");

        // Response headers: Content-Type present, unknown Retry-After is NULL.
        let mut hdr_val = std::ptr::null();
        assert_eq!(
            HCHttpCallResponseGetHeader(call, c"Content-Type".as_ptr(), &mut hdr_val),
            S_OK
        );
        assert_eq!(unsafe { CStr::from_ptr(hdr_val) }, c"application/json");
        assert_eq!(
            HCHttpCallResponseGetHeader(call, c"Retry-After".as_ptr(), &mut hdr_val),
            S_OK
        );
        assert!(hdr_val.is_null());

        let (mut net_err, mut plat_err) = (-1, 99);
        assert_eq!(
            HCHttpCallResponseGetNetworkErrorCode(call, &mut net_err, &mut plat_err),
            S_OK
        );
        assert_eq!(net_err, S_OK);
        assert_eq!(plat_err, 0);

        // Closing duplicate then original releases cleanly.
        assert_eq!(HCHttpCallCloseHandle(dup), S_OK);
        assert_eq!(HCHttpCallCloseHandle(call), S_OK);

        let mut cleanup_block = AsyncBlock {
            queue: std::ptr::null(),
            context: std::ptr::null_mut(),
            callback: None,
            internal: [0; 4],
        };
        assert_eq!(HCCleanupAsync(&mut cleanup_block), S_OK);
        assert_eq!(xasync::XAsyncGetStatus(&mut cleanup_block, true), S_OK);
    }
}
