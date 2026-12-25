//! Defender's WMI classes over COM, for the Defender helper
//! ([`crate::defender`]): `SELECT * FROM <class>` in
//! `ROOT\Microsoft\Windows\Defender`, each enumeration step bounded at 50
//! seconds, as `Get-CimInstance -OperationTimeoutSec 50` was. The parent's
//! deadline bounds the whole.

mod sys;

use std::{cell::RefCell, ffi::c_void};

use windows_core::{BSTR, HRESULT, Interface, PCWSTR};

use self::sys::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
    CoInitializeSecurity, CoSetProxyBlanket, EOAC_NONE, IEnumWbemClassObject, IWbemClassObject,
    IWbemContext, IWbemLocator, IWbemServices, RPC_C_AUTHN_LEVEL_CALL, RPC_C_AUTHN_LEVEL_DEFAULT,
    RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, RPC_C_IMP_LEVEL_IMPERSONATE, RPC_E_TOO_LATE, VARIANT,
    VT_BOOL, VT_BSTR, VT_EMPTY, VT_I4, VT_I8, VT_NULL, VT_UI4, VT_UI8, VariantClear,
    WBEM_FLAG_FORWARD_ONLY, WBEM_FLAG_RETURN_IMMEDIATELY, WBEM_S_TIMEDOUT, WbemLocator,
};
use crate::{
    defender::{Status, Threat},
    error::{Error, Result},
    time,
};

const NAMESPACE: &str = r"ROOT\Microsoft\Windows\Defender";
/// One enumeration step's bound, in milliseconds.
const STEP_TIMEOUT_MS: i32 = 50_000;

fn check(what: &str, h: HRESULT) -> Result<()> {
    if h.is_ok() {
        return Ok(());
    }
    Err(Error::new(format!(
        "{what}: {} ({:#010x})",
        h.message(),
        h.0
    )))
}

fn flag(v: i32) -> u32 {
    u32::try_from(v).unwrap_or_default()
}

thread_local! {
    static SERVICES: RefCell<Option<IWbemServices>> = const { RefCell::new(None) };
}

/// The Defender namespace, connected once per process.
fn services() -> Result<IWbemServices> {
    if let Some(s) = SERVICES.with(|s| s.borrow().clone()) {
        return Ok(s);
    }
    // SAFETY: COM is started on this thread before any COM call, with
    // process-wide default security, as every WMI client does.
    unsafe {
        check(
            "CoInitializeEx",
            CoInitializeEx(std::ptr::null_mut(), flag(COINIT_MULTITHREADED)),
        )?;
        let h = CoInitializeSecurity(
            std::ptr::null_mut(),
            -1,
            std::ptr::null(),
            std::ptr::null(),
            flag(RPC_C_AUTHN_LEVEL_DEFAULT),
            flag(RPC_C_IMP_LEVEL_IMPERSONATE),
            std::ptr::null(),
            flag(EOAC_NONE),
            std::ptr::null(),
        );
        if h != RPC_E_TOO_LATE {
            check("CoInitializeSecurity", h)?;
        }
    }
    let mut raw: *mut c_void = std::ptr::null_mut();
    // SAFETY: the locator's class and interface IDs; `raw` receives an
    // owned interface pointer on success.
    let locator = unsafe {
        check(
            "the WMI locator",
            CoCreateInstance(
                &WbemLocator,
                std::ptr::null_mut(),
                flag(CLSCTX_INPROC_SERVER),
                &IWbemLocator::IID,
                &raw mut raw,
            ),
        )?;
        IWbemLocator::from_raw(raw)
    };
    let mut services: Option<IWbemServices> = None;
    let none = BSTR::new();
    // SAFETY: valid BSTRs and an out pointer for the services.
    unsafe {
        check(
            &format!("WMI namespace {NAMESPACE}"),
            locator.ConnectServer(
                &BSTR::from(NAMESPACE),
                &none,
                &none,
                &none,
                0,
                &none,
                None::<&IWbemContext>,
                &raw mut services,
            ),
        )?;
    }
    let services = services.ok_or_else(|| Error::new("WMI gave no namespace"))?;
    // SAFETY: the proxy is the services interface just obtained.
    unsafe {
        check(
            "CoSetProxyBlanket",
            CoSetProxyBlanket(
                services.as_raw(),
                flag(RPC_C_AUTHN_WINNT),
                flag(RPC_C_AUTHZ_NONE),
                std::ptr::null(),
                flag(RPC_C_AUTHN_LEVEL_CALL),
                flag(RPC_C_IMP_LEVEL_IMPERSONATE),
                std::ptr::null_mut(),
                flag(EOAC_NONE),
            ),
        )?;
    }
    SERVICES.with(|s| *s.borrow_mut() = Some(services.clone()));
    Ok(services)
}

/// Every instance of `class`.
fn instances(class: &str) -> Result<Vec<IWbemClassObject>> {
    let services = services()?;
    let flags = WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY;
    // SAFETY: valid BSTRs; no context.
    let found: IEnumWbemClassObject = unsafe {
        services.ExecQuery(
            &BSTR::from("WQL"),
            &BSTR::from(format!("SELECT * FROM {class}")),
            flags,
            None::<&IWbemContext>,
        )
    }
    .map_err(|e| Error::new(format!("{class}: {e}")))?;
    let mut out = Vec::new();
    loop {
        let mut next: [Option<IWbemClassObject>; 1] = [None];
        let mut returned = 0_u32;
        // SAFETY: room for one object and its count.
        let h = unsafe { found.Next(STEP_TIMEOUT_MS, 1, next.as_mut_ptr(), &raw mut returned) };
        if h.0 == WBEM_S_TIMEDOUT {
            return Err(Error::new(format!(
                "{class}: no answer in {} s",
                STEP_TIMEOUT_MS / 1000
            )));
        }
        check(class, h)?;
        match next[0].take() {
            Some(o) if returned == 1 => out.push(o),
            _ => return Ok(out),
        }
    }
}

/// A property's value, cleared when dropped.
struct Value(VARIANT);

impl Drop for Value {
    fn drop(&mut self) {
        // SAFETY: the VARIANT came from IWbemClassObject::Get. A failure to
        // clear leaves only memory, and the helper exits soon after.
        unsafe { VariantClear(&raw mut self.0) }.ok().ok();
    }
}

impl Value {
    fn get(obj: &IWbemClassObject, class: &str, name: &str) -> Result<Self> {
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let mut v = Self(VARIANT::default());
        // SAFETY: a NUL-terminated name and an out VARIANT.
        let h = unsafe {
            obj.Get(
                PCWSTR(wide.as_ptr()),
                0,
                &raw mut v.0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        check(&format!("{class}.{name}"), h)?;
        Ok(v)
    }

    fn vt(&self) -> i32 {
        // SAFETY: `vt` is valid in every VARIANT.
        i32::from(unsafe { self.0.Anonymous.Anonymous.vt })
    }

    fn is_missing(&self) -> bool {
        matches!(self.vt(), VT_EMPTY | VT_NULL)
    }

    /// A boolean, `None` when missing; any other type is malformed.
    fn boolean(&self, what: &str) -> Result<Option<bool>> {
        if self.is_missing() {
            return Ok(None);
        }
        if self.vt() != VT_BOOL {
            return Err(Error::new(format!("{what} is not a boolean")));
        }
        // SAFETY: read under its type tag.
        Ok(Some(
            unsafe { self.0.Anonymous.Anonymous.Anonymous.boolVal } != 0,
        ))
    }

    /// A string, `None` when missing or another type.
    fn text(&self) -> Option<String> {
        // SAFETY: each field is read under its type tag.
        unsafe {
            let v = &self.0.Anonymous.Anonymous.Anonymous;
            match self.vt() {
                VT_BSTR => Some(String::from_utf16_lossy(&v.bstrVal)),
                VT_I4 => Some(v.lVal.to_string()),
                VT_UI4 => Some(v.ulVal.to_string()),
                VT_I8 => Some(v.llVal.to_string()),
                VT_UI8 => Some(v.ullVal.to_string()),
                _ => None,
            }
        }
    }
}

const STATUS: &str = "MSFT_MpComputerStatus";
const THREAT: &str = "MSFT_MpThreat";

pub(crate) fn defender_status() -> Result<Status> {
    let all = instances(STATUS)?;
    let [s] = all.as_slice() else {
        return Err(Error::new(format!("expected one {STATUS} instance")));
    };
    let boolean = |name: &str| Value::get(s, STATUS, name)?.boolean(&format!("{STATUS}.{name}"));
    let updated = "AntivirusSignatureLastUpdated";
    let v = Value::get(s, STATUS, updated)?;
    let signatures = if v.is_missing() {
        None
    } else {
        let text = v.text().unwrap_or_default();
        Some(
            time::parse_dmtf(&text)
                .ok_or_else(|| Error::new(format!("{STATUS}.{updated} is not a time: {text}")))?,
        )
    };
    Ok(Status {
        realtime: boolean("RealTimeProtectionEnabled")?,
        behavior: boolean("BehaviorMonitorEnabled")?,
        tamper: boolean("IsTamperProtected")?,
        signatures,
    })
}

pub(crate) fn defender_threats() -> Result<Vec<Threat>> {
    instances(THREAT)?
        .iter()
        .map(|t| {
            let id = Value::get(t, THREAT, "ThreatID")?
                .text()
                .unwrap_or_default();
            let active =
                Value::get(t, THREAT, "IsActive")?.boolean(&format!("{THREAT}.IsActive"))?;
            Ok(Threat { id, active })
        })
        .collect()
}
