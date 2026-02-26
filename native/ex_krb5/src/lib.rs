// native/ex_krb5/src/lib.rs
//
// Elixir NIF for macOS Kerberos via GSS.framework
//
// Uses Apple's public GSS APIs (gss_aapl_initial_cred, gss_aapl_change_password,
// gss_iter_creds_f, gss_init_sec_context) to provide Kerberos integration
// that writes to the system KCM credential cache.

use core_foundation::base::{CFRelease, TCFType};
use core_foundation::dictionary::CFDictionary;
use core_foundation::error::CFError;
use core_foundation::string::CFString;
use rustler::NifMap;
use std::os::raw::{c_uint, c_void};
use std::ptr;

// ============================================================
// Rustler map structs — these become Elixir maps
// ============================================================

/// Returned from credential_info/1 and as elements of list_credentials/0.
/// In Elixir: %{principal: "user@REALM", time_remaining: 35971, is_expired: false}
#[derive(Debug, Clone, NifMap)]
struct CredentialInfo {
    principal: String,
    time_remaining: u32,
    is_expired: bool,
}

// ============================================================
// GSS.framework C FFI declarations
// ============================================================

type OmUint32 = c_uint;
type GssNameT = *mut c_void;
type GssCredIdT = *mut c_void;
type GssCtxIdT = *mut c_void;
type GssOid = *const GssOidDesc;

#[repr(C)]
struct GssOidDesc {
    length: OmUint32,
    elements: *mut c_void,
}

#[repr(C)]
struct GssBufferDesc {
    length: usize,
    value: *mut c_void,
}

impl GssBufferDesc {
    fn empty() -> Self {
        GssBufferDesc {
            length: 0,
            value: ptr::null_mut(),
        }
    }

    fn from_str(s: &str) -> Self {
        GssBufferDesc {
            length: s.len(),
            value: s.as_ptr() as *mut c_void,
        }
    }

    fn to_vec(&self) -> Vec<u8> {
        if self.value.is_null() || self.length == 0 {
            return Vec::new();
        }
        unsafe { std::slice::from_raw_parts(self.value as *const u8, self.length).to_vec() }
    }
}

const GSS_S_COMPLETE: OmUint32 = 0;
const GSS_S_CONTINUE_NEEDED: OmUint32 = 1;
const GSS_C_DELEG_FLAG: OmUint32 = 1;
const GSS_C_MUTUAL_FLAG: OmUint32 = 2;
const GSS_C_NO_CREDENTIAL: GssCredIdT = 0 as GssCredIdT;
const GSS_C_NO_CONTEXT: GssCtxIdT = 0 as GssCtxIdT;
const GSS_C_NO_CHANNEL_BINDINGS: *const c_void = 0 as *const c_void;

extern "C" {
    // OID constants (linked from GSS.framework)
    static __gss_krb5_mechanism_oid_desc: GssOidDesc;
    static __gss_c_nt_user_name_oid_desc: GssOidDesc;
    static __gss_c_nt_hostbased_service_oid_desc: GssOidDesc;
    static __gss_spnego_mechanism_oid_desc: GssOidDesc;

    // Name operations
    fn gss_import_name(
        minor_status: *mut OmUint32,
        input_name_buffer: *const GssBufferDesc,
        input_name_type: GssOid,
        output_name: *mut GssNameT,
    ) -> OmUint32;

    fn gss_release_name(minor_status: *mut OmUint32, name: *mut GssNameT) -> OmUint32;

    // Apple extensions
    fn gss_aapl_initial_cred(
        name: GssNameT,
        mech: GssOid,
        attributes: core_foundation_sys::dictionary::CFDictionaryRef,
        output_cred_handle: *mut GssCredIdT,
        error: *mut core_foundation_sys::error::CFErrorRef,
    ) -> OmUint32;

    fn gss_aapl_change_password(
        name: GssNameT,
        mech: GssOid,
        attributes: core_foundation_sys::dictionary::CFDictionaryRef,
        error: *mut core_foundation_sys::error::CFErrorRef,
    ) -> OmUint32;

    // Credential operations
    fn gss_release_cred(minor_status: *mut OmUint32, cred_handle: *mut GssCredIdT) -> OmUint32;

    fn gss_inquire_cred(
        minor_status: *mut OmUint32,
        cred_handle: GssCredIdT,
        name: *mut GssNameT,
        lifetime: *mut OmUint32,
        cred_usage: *mut c_uint,
        mechanisms: *mut *mut c_void,
    ) -> OmUint32;

    fn gss_iter_creds_f(
        minor_status: *mut OmUint32,
        flags: OmUint32,
        mech: GssOid,
        userctx: *mut c_void,
        callback: extern "C" fn(*mut c_void, GssOid, GssCredIdT),
    ) -> OmUint32;

    fn gss_destroy_cred(minor_status: *mut OmUint32, cred_handle: *mut GssCredIdT) -> OmUint32;

    // Security context
    fn gss_init_sec_context(
        minor_status: *mut OmUint32,
        initiator_cred_handle: GssCredIdT,
        context_handle: *mut GssCtxIdT,
        target_name: GssNameT,
        mech_type: GssOid,
        req_flags: OmUint32,
        time_req: OmUint32,
        input_chan_bindings: *const c_void,
        input_token: *const GssBufferDesc,
        actual_mech_type: *mut GssOid,
        output_token: *mut GssBufferDesc,
        ret_flags: *mut OmUint32,
        time_rec: *mut OmUint32,
    ) -> OmUint32;

    fn gss_delete_sec_context(
        minor_status: *mut OmUint32,
        context_handle: *mut GssCtxIdT,
        output_token: *mut GssBufferDesc,
    ) -> OmUint32;

    fn gss_release_buffer(minor_status: *mut OmUint32, buffer: *mut GssBufferDesc) -> OmUint32;

    fn gss_display_status(
        minor_status: *mut OmUint32,
        status_value: OmUint32,
        status_type: c_uint,
        mech_type: GssOid,
        message_context: *mut OmUint32,
        status_string: *mut GssBufferDesc,
    ) -> OmUint32;

    // Apple helpers
    fn GSSCreateName(
        name: core_foundation_sys::base::CFTypeRef,
        name_type: GssOid,
        error: *mut core_foundation_sys::error::CFErrorRef,
    ) -> GssNameT;

    fn GSSNameCreateDisplayString(
        name: GssNameT,
    ) -> core_foundation_sys::string::CFStringRef;
}

// ============================================================
// Helper functions
// ============================================================

fn gss_error_string(major: OmUint32, minor: OmUint32) -> String {
    let mut msg_ctx: OmUint32 = 0;
    let mut minor_status: OmUint32 = 0;
    let mut buf = GssBufferDesc::empty();

    let ret = unsafe {
        gss_display_status(
            &mut minor_status, major, 1, ptr::null(), &mut msg_ctx, &mut buf,
        )
    };

    if ret == GSS_S_COMPLETE && !buf.value.is_null() {
        let s = unsafe {
            String::from_utf8_lossy(std::slice::from_raw_parts(buf.value as *const u8, buf.length))
                .to_string()
        };
        unsafe { gss_release_buffer(&mut minor_status, &mut buf); }
        return s;
    }

    let ret = unsafe {
        gss_display_status(
            &mut minor_status, minor, 2, ptr::null(), &mut msg_ctx, &mut buf,
        )
    };

    if ret == GSS_S_COMPLETE && !buf.value.is_null() {
        let s = unsafe {
            String::from_utf8_lossy(std::slice::from_raw_parts(buf.value as *const u8, buf.length))
                .to_string()
        };
        unsafe { gss_release_buffer(&mut minor_status, &mut buf); }
        return s;
    }

    format!("GSS error: major={}, minor={}", major, minor)
}

fn cferror_string(err: core_foundation_sys::error::CFErrorRef) -> String {
    if err.is_null() {
        return "Unknown error".to_string();
    }
    unsafe {
        let cf_err = CFError::wrap_under_get_rule(err);
        cf_err.description().to_string()
    }
}

fn import_service_name(service: &str) -> Result<GssNameT, String> {
    let mut minor: OmUint32 = 0;
    let mut name: GssNameT = ptr::null_mut();
    // GSS hostbased service expects "service@host" format
    // Convert "HTTP/host" to "HTTP@host" if needed
    let gss_name = service.replace('/', "@");
    let buf = GssBufferDesc::from_str(&gss_name);

    let major = unsafe {
        gss_import_name(
            &mut minor, &buf,
            &__gss_c_nt_hostbased_service_oid_desc as GssOid,
            &mut name,
        )
    };

    if major != GSS_S_COMPLETE {
        return Err(gss_error_string(major, minor));
    }
    Ok(name)
}

fn release_name(name: &mut GssNameT) {
    let mut minor: OmUint32 = 0;
    unsafe { gss_release_name(&mut minor, name); }
}

fn name_to_string(name: GssNameT) -> String {
    if name.is_null() {
        return String::new();
    }
    let cf_str = unsafe { GSSNameCreateDisplayString(name) };
    if cf_str.is_null() {
        return String::new();
    }
    let s = unsafe { CFString::wrap_under_create_rule(cf_str) };
    s.to_string()
}

fn create_gss_name(principal: &str) -> Result<GssNameT, String> {
    let cf_principal = CFString::new(principal);
    let mut error: core_foundation_sys::error::CFErrorRef = ptr::null_mut();

    let name = unsafe {
        GSSCreateName(
            cf_principal.as_CFTypeRef(),
            &__gss_c_nt_user_name_oid_desc as GssOid,
            &mut error,
        )
    };

    if name.is_null() {
        return Err(if !error.is_null() {
            let s = cferror_string(error);
            unsafe { CFRelease(error as *const c_void) };
            s
        } else {
            "Failed to create GSS name".to_string()
        });
    }
    Ok(name)
}

/// Shared helper: build CredentialInfo from a GSS credential handle.
fn inquire_cred_info(cred: GssCredIdT) -> Option<CredentialInfo> {
    let mut minor: OmUint32 = 0;
    let mut name: GssNameT = ptr::null_mut();
    let mut lifetime: OmUint32 = 0;

    let major = unsafe {
        gss_inquire_cred(
            &mut minor, cred, &mut name, &mut lifetime,
            ptr::null_mut(), ptr::null_mut(),
        )
    };

    if major != GSS_S_COMPLETE {
        return None;
    }

    let principal = name_to_string(name);
    if !name.is_null() {
        unsafe { gss_release_name(&mut minor, &mut name); }
    }

    Some(CredentialInfo {
        principal,
        time_remaining: lifetime,
        is_expired: lifetime == 0,
    })
}

// ============================================================
// NIF implementations
// ============================================================

/// kinit — acquire a TGT using a password
#[rustler::nif(schedule = "DirtyIo")]
fn kinit(principal: String, password: String, _opts: Vec<(String, bool)>) -> Result<(), String> {
    let name = create_gss_name(&principal)?;

    // kGSSICPassword is #define CFSTR("kGSSICPassword") — create inline
    let key = CFString::from_static_string("kGSSICPassword");
    let cf_password = CFString::new(&password);
    let pairs = &[(key.as_CFType(), cf_password.as_CFType())];
    let attrs = CFDictionary::from_CFType_pairs(pairs);

    let mut cred_handle: GssCredIdT = ptr::null_mut();
    let mut error: core_foundation_sys::error::CFErrorRef = ptr::null_mut();

    let major = unsafe {
        gss_aapl_initial_cred(
            name,
            &__gss_krb5_mechanism_oid_desc as GssOid,
            attrs.as_concrete_TypeRef(),
            &mut cred_handle,
            &mut error,
        )
    };

    unsafe { gss_release_name(&mut 0, &mut (name as GssNameT)); }

    if major != GSS_S_COMPLETE {
        let err_str = if !error.is_null() {
            let s = cferror_string(error);
            unsafe { CFRelease(error as *const c_void) };
            s
        } else {
            gss_error_string(major, 0)
        };
        return Err(err_str);
    }

    if !cred_handle.is_null() {
        let mut minor: OmUint32 = 0;
        unsafe { gss_release_cred(&mut minor, &mut cred_handle); }
    }

    Ok(())
}

/// change_password — change a Kerberos password on the KDC
#[rustler::nif(schedule = "DirtyIo")]
fn change_password(principal: String, old_password: String, new_password: String) -> Result<(), String> {
    let name = create_gss_name(&principal)?;

    let key_old = CFString::from_static_string("kGSSChangePasswordOldPassword");
    let key_new = CFString::from_static_string("kGSSChangePasswordNewPassword");
    let cf_old = CFString::new(&old_password);
    let cf_new = CFString::new(&new_password);
    let pairs = &[
        (key_old.as_CFType(), cf_old.as_CFType()),
        (key_new.as_CFType(), cf_new.as_CFType()),
    ];
    let attrs = CFDictionary::from_CFType_pairs(pairs);

    let mut error: core_foundation_sys::error::CFErrorRef = ptr::null_mut();

    let major = unsafe {
        gss_aapl_change_password(
            name,
            &__gss_krb5_mechanism_oid_desc as GssOid,
            attrs.as_concrete_TypeRef(),
            &mut error,
        )
    };

    unsafe { gss_release_name(&mut 0, &mut (name as GssNameT)); }

    if major != GSS_S_COMPLETE {
        let err_str = if !error.is_null() {
            let s = cferror_string(error);
            unsafe { CFRelease(error as *const c_void) };
            s
        } else {
            gss_error_string(major, 0)
        };
        return Err(err_str);
    }

    Ok(())
}

/// list_credentials — enumerate all credentials in the system cache
#[rustler::nif(schedule = "DirtyIo")]
fn list_credentials() -> Result<Vec<CredentialInfo>, String> {
    let mut creds: Vec<CredentialInfo> = Vec::new();

    extern "C" fn collect_cred(userctx: *mut c_void, _mech: GssOid, cred: GssCredIdT) {
        if cred.is_null() {
            return;
        }
        if let Some(info) = inquire_cred_info(cred) {
            let vec = unsafe { &mut *(userctx as *mut Vec<CredentialInfo>) };
            vec.push(info);
        }
    }

    let mut minor: OmUint32 = 0;
    let major = unsafe {
        gss_iter_creds_f(
            &mut minor, 0, ptr::null(),
            &mut creds as *mut Vec<CredentialInfo> as *mut c_void,
            collect_cred,
        )
    };

    if major != GSS_S_COMPLETE {
        return Err(gss_error_string(major, minor));
    }

    Ok(creds)
}

/// credential_info — get info about a specific credential
#[rustler::nif(schedule = "DirtyIo")]
fn credential_info(principal: String) -> Result<CredentialInfo, String> {
    struct SearchCtx {
        target: String,
        found: Option<CredentialInfo>,
    }

    let mut ctx = SearchCtx {
        target: principal.clone(),
        found: None,
    };

    extern "C" fn find_cred(userctx: *mut c_void, _mech: GssOid, cred: GssCredIdT) {
        if cred.is_null() {
            return;
        }
        if let Some(info) = inquire_cred_info(cred) {
            let ctx = unsafe { &mut *(userctx as *mut SearchCtx) };
            if info.principal == ctx.target {
                ctx.found = Some(info);
            }
        }
    }

    let mut minor: OmUint32 = 0;
    unsafe {
        gss_iter_creds_f(
            &mut minor, 0, ptr::null(),
            &mut ctx as *mut SearchCtx as *mut c_void,
            find_cred,
        );
    }

    ctx.found.ok_or_else(|| "No credentials found for principal".to_string())
}

/// renew — not available via public GSS.framework API
#[rustler::nif(schedule = "DirtyIo")]
fn renew(_principal: String) -> Result<(), String> {
    Err("Renewal requires re-authentication. Use kinit/2 with a password, or enable the Kerberos SSO Extension for automatic renewal.".to_string())
}

/// hold — not available in public GSS.framework API
#[rustler::nif(schedule = "DirtyIo")]
fn hold(_principal: String) -> Result<(), String> {
    Err("gss_cred_hold is not available in the public GSS.framework API. Credentials acquired via kinit are automatically managed by the GSSCred daemon.".to_string())
}

/// unhold — not available in public GSS.framework API
#[rustler::nif(schedule = "DirtyIo")]
fn unhold(_principal: String) -> Result<(), String> {
    Err("gss_cred_unhold is not available in the public GSS.framework API.".to_string())
}

/// destroy — remove a credential from the cache
#[rustler::nif(schedule = "DirtyIo")]
fn destroy(principal: String) -> Result<(), String> {
    struct DestroyCtx {
        target: String,
        cred: GssCredIdT,
    }

    let mut ctx = DestroyCtx {
        target: principal.clone(),
        cred: ptr::null_mut(),
    };

    extern "C" fn find_for_destroy(userctx: *mut c_void, _mech: GssOid, cred: GssCredIdT) {
        if cred.is_null() {
            return;
        }
        if let Some(info) = inquire_cred_info(cred) {
            let ctx = unsafe { &mut *(userctx as *mut DestroyCtx) };
            if info.principal == ctx.target {
                ctx.cred = cred;
            }
        }
    }

    let mut minor: OmUint32 = 0;
    unsafe {
        gss_iter_creds_f(
            &mut minor, 0, ptr::null(),
            &mut ctx as *mut DestroyCtx as *mut c_void,
            find_for_destroy,
        );
    }

    if ctx.cred.is_null() {
        return Err("No credentials found for principal".to_string());
    }

    let major = unsafe { gss_destroy_cred(&mut minor, &mut ctx.cred) };
    if major != GSS_S_COMPLETE {
        return Err(gss_error_string(major, minor));
    }

    Ok(())
}

/// init_sec_context — generate a token for service authentication
///
/// Uses the krb5 mechanism directly. For HTTP Negotiate, wrap the
/// resulting token in base64 for the Authorization header.
/// Pass target as "HTTP/hostname" or "HTTP@hostname".
#[rustler::nif(schedule = "DirtyIo")]
fn init_sec_context(
    _principal: String,
    target: String,
    opts: Vec<(String, bool)>,
) -> Result<Vec<u8>, String> {
    let delegate = opts.iter().any(|(k, v)| k == "delegate" && *v);
    let mutual = opts.iter().any(|(k, v)| k == "mutual" && *v);

    let mut target_name = import_service_name(&target)?;

    let mut req_flags: OmUint32 = 0;
    if delegate { req_flags |= GSS_C_DELEG_FLAG; }
    if mutual { req_flags |= GSS_C_MUTUAL_FLAG; }

    let mut minor: OmUint32 = 0;
    let mut ctx: GssCtxIdT = GSS_C_NO_CONTEXT;
    let mut output_token = GssBufferDesc::empty();
    let input_token = GssBufferDesc::empty();
    let mut ret_flags: OmUint32 = 0;
    let mut time_rec: OmUint32 = 0;

    // Use NULL mechanism — lets GSS choose the best available.
    // On macOS this typically selects krb5 or SPNEGO as appropriate.
    let major = unsafe {
        gss_init_sec_context(
            &mut minor,
            GSS_C_NO_CREDENTIAL,
            &mut ctx,
            target_name,
            ptr::null(), // NULL mech — auto-select
            req_flags,
            0,
            GSS_C_NO_CHANNEL_BINDINGS,
            &input_token,
            ptr::null_mut(),
            &mut output_token,
            &mut ret_flags,
            &mut time_rec,
        )
    };

    release_name(&mut target_name);

    if major != GSS_S_COMPLETE && major != GSS_S_CONTINUE_NEEDED {
        if ctx != GSS_C_NO_CONTEXT {
            unsafe { gss_delete_sec_context(&mut minor, &mut ctx, ptr::null_mut()); }
        }
        return Err(gss_error_string(major, minor));
    }

    let token = output_token.to_vec();
    unsafe { gss_release_buffer(&mut minor, &mut output_token); }

    if ctx != GSS_C_NO_CONTEXT {
        unsafe { gss_delete_sec_context(&mut minor, &mut ctx, ptr::null_mut()); }
    }

    Ok(token)
}

rustler::init!("Elixir.ExKrb5");
