//! Small stable C ABI for native platform shells.
use crate::config::Config;
use std::{ffi::c_char,slice,str};

static VERSION:&[u8]=concat!(env!("CARGO_PKG_VERSION"),"\0").as_bytes();

#[no_mangle]
pub extern "C" fn nexora_abi_version()->u32 { 1 }

#[no_mangle]
pub extern "C" fn nexora_version_string()->*const c_char {
    VERSION.as_ptr().cast()
}

/// Validate UTF-8 TOML configuration bytes. Returns 0 when valid, negative on failure.
/// # Safety
/// data must reference len readable bytes for the duration of this call.
#[no_mangle]
pub unsafe extern "C" fn nexora_validate_config_toml(data:*const u8,len:usize)->i32 {
    if data.is_null()||len==0||len>1024*1024 { return -1; }
    let bytes=unsafe { slice::from_raw_parts(data,len) };
    let text=match str::from_utf8(bytes) { Ok(value)=>value,Err(_)=>return -2 };
    let config:Config=match toml::from_str(text) { Ok(value)=>value,Err(_)=>return -3 };
    if config.validate().is_err() { return -4; }
    0
}

/// Calculate a BLAKE3 digest into a caller-provided 32-byte output buffer.
/// Returns 0 on success, -1 for invalid pointers or lengths.
///
/// # Safety
/// data must reference len readable bytes; out must reference out_len writable bytes.\n/// The input and output regions must not overlap.
#[no_mangle]
pub unsafe extern "C" fn nexora_blake3(data:*const u8,len:usize,out:*mut u8,out_len:usize)->i32 {
    if data.is_null()||out.is_null()||out_len<32||len>isize::MAX as usize { return -1; }
    let input=unsafe { slice::from_raw_parts(data,len) };
    let digest=blake3::hash(input);
    let target=unsafe { slice::from_raw_parts_mut(out,32) };
    target.copy_from_slice(digest.as_bytes());
    0
}
