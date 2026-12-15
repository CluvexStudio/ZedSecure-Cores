use std::ffi::{c_char, c_void, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::sync::Arc;
use std::time::Duration;

use zedscan::engine::country_groups;
use zedscan::sweep::Protect;
use zedscan::{start_json, Scan};

pub type ZedscanProtect = Option<extern "C" fn(ctx: *mut c_void, fd: i64) -> bool>;

struct Context(*mut c_void);

unsafe impl Send for Context {}
unsafe impl Sync for Context {}

impl Context {
    fn ask(&self, f: extern "C" fn(*mut c_void, i64) -> bool, fd: i64) -> bool {
        f(self.0, fd)
    }
}

fn read(p: *const c_char) -> Option<String> {
    if p.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(p) }.to_str().ok().map(str::to_owned)
}

fn give(s: String) -> *mut c_char {
    CString::new(s).map(CString::into_raw).unwrap_or(ptr::null_mut())
}

fn report(slot: *mut *mut c_char, message: String) {
    if !slot.is_null() {
        unsafe { *slot = give(message) };
    }
}

#[no_mangle]
pub extern "C" fn zedscan_start(config: *const c_char, protect: ZedscanProtect, ctx: *mut c_void, error: *mut *mut c_char) -> *mut c_void {
    let Some(cfg) = read(config) else {
        report(error, "no config".to_string());
        return ptr::null_mut();
    };
    let guard: Option<Protect> = protect.map(|f| {
        let context = Arc::new(Context(ctx));
        Arc::new(move |fd: i64| context.ask(f, fd)) as Protect
    });
    match catch_unwind(AssertUnwindSafe(|| start_json(&cfg, guard))) {
        Ok(Ok(scan)) => Box::into_raw(Box::new(scan)) as *mut c_void,
        Ok(Err(e)) => {
            report(error, e);
            ptr::null_mut()
        }
        Err(_) => {
            report(error, "zedscan could not start".to_string());
            ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "C" fn zedscan_poll(scan: *mut c_void, wait_ms: i32) -> *mut c_char {
    if scan.is_null() {
        return ptr::null_mut();
    }
    let scan = unsafe { &*(scan as *const Scan) };
    let wait = Duration::from_millis(wait_ms.clamp(0, 60_000) as u64);
    match catch_unwind(AssertUnwindSafe(|| scan.poll(wait, 4000))) {
        Ok(Some(events)) => serde_json::to_string(&events).map(give).unwrap_or(ptr::null_mut()),
        _ => ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "C" fn zedscan_stop(scan: *mut c_void) {
    if !scan.is_null() {
        let scan = unsafe { &*(scan as *const Scan) };
        let _ = catch_unwind(AssertUnwindSafe(|| scan.stop()));
    }
}

#[no_mangle]
pub extern "C" fn zedscan_free(scan: *mut c_void) {
    if !scan.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| unsafe { drop(Box::from_raw(scan as *mut Scan)) }));
    }
}

#[no_mangle]
pub extern "C" fn zedscan_country_groups(geoip: *const c_char, codes: *const c_char) -> *mut c_char {
    let (Some(path), Some(list)) = (read(geoip), read(codes)) else {
        return ptr::null_mut();
    };
    let codes: Vec<String> = list.split(',').map(|c| c.trim().to_string()).filter(|c| !c.is_empty()).collect();
    match catch_unwind(AssertUnwindSafe(|| country_groups(&path, &codes))) {
        Ok(Ok(json)) => give(json),
        _ => ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "C" fn zedscan_version() -> *mut c_char {
    give(zedscan::VERSION.to_string())
}

#[no_mangle]
pub extern "C" fn zedscan_string_free(s: *mut c_char) {
    if !s.is_null() {
        unsafe { drop(CString::from_raw(s)) };
    }
}
