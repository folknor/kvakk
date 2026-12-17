windows_core::link!("ole32.dll" "system" fn CoCreateInstance(rclsid : *const IID, punkouter : *mut core::ffi::c_void, dwclscontext : DWORD, riid : *const IID, ppv : *mut LPVOID) -> windows_core::HRESULT);
windows_core::link!("ole32.dll" "system" fn CoInitializeEx(pvreserved : LPVOID, dwcoinit : DWORD) -> windows_core::HRESULT);
windows_core::link!("ole32.dll" "system" fn CoInitializeSecurity(psecdesc : PSECURITY_DESCRIPTOR, cauthsvc : LONG, asauthsvc : *const SOLE_AUTHENTICATION_SERVICE, preserved1 : *const core::ffi::c_void, dwauthnlevel : DWORD, dwimplevel : DWORD, pauthlist : *const core::ffi::c_void, dwcapabilities : DWORD, preserved3 : *const core::ffi::c_void) -> windows_core::HRESULT);
windows_core::link!("ole32.dll" "system" fn CoSetProxyBlanket(pproxy : *mut core::ffi::c_void, dwauthnsvc : DWORD, dwauthzsvc : DWORD, pserverprincname : *const OLECHAR, dwauthnlevel : DWORD, dwimplevel : DWORD, pauthinfo : RPC_AUTH_IDENTITY_HANDLE, dwcapabilities : DWORD) -> windows_core::HRESULT);
windows_core::link!("ole32.dll" "system" fn CoUninitialize());
windows_core::link!("oleaut32.dll" "system" fn VariantClear(pvarg : *mut VARIANTARG) -> windows_core::HRESULT);
pub type BYTE = u8;
pub type CHAR = i8;
pub type CIMTYPE = i32;
pub type CLSCTX = i32;
pub const CLSCTX_INPROC_SERVER: CLSCTX = 1;
pub type COINIT = i32;
pub const COINIT_MULTITHREADED: COINIT = 0;
#[repr(C)]
#[derive(Clone, Copy)]
pub union CY {
    pub Anonymous: CY_0,
    pub int64: LONGLONG,
}
impl Default for CY {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CY_0 {
    pub Lo: ULONG,
    pub Hi: LONG,
}
pub type DATE = f64;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DECIMAL {
    pub wReserved: USHORT,
    pub Anonymous: DECIMAL_0,
    pub Hi32: ULONG,
    pub Anonymous2: DECIMAL_1,
}
impl Default for DECIMAL {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union DECIMAL_0 {
    pub Anonymous: DECIMAL_0_0,
    pub signscale: USHORT,
}
impl Default for DECIMAL_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DECIMAL_0_0 {
    pub scale: BYTE,
    pub sign: BYTE,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union DECIMAL_1 {
    pub Anonymous: DECIMAL_1_0,
    pub Lo64: ULONGLONG,
}
impl Default for DECIMAL_1 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DECIMAL_1_0 {
    pub Lo32: ULONG,
    pub Mid32: ULONG,
}
pub type DOUBLE = f64;
pub type DWORD = u32;
pub const EOAC_NONE: EOLE_AUTHENTICATION_CAPABILITIES = 0;
pub type EOLE_AUTHENTICATION_CAPABILITIES = i32;
pub type FLOAT = f32;
windows_core::imp::define_interface!(
    IDispatch,
    IDispatch_Vtbl,
    0x00020400_0000_0000_c000_000000000046
);
windows_core::imp::interface_hierarchy!(IDispatch, windows_core::IUnknown);
#[repr(C)]
pub struct IDispatch_Vtbl {
    pub base__: windows_core::IUnknown_Vtbl,
    GetTypeInfoCount: usize,
    GetTypeInfo: usize,
    GetIDsOfNames: usize,
    Invoke: usize,
}
windows_core::imp::define_interface!(
    IEnumWbemClassObject,
    IEnumWbemClassObject_Vtbl,
    0x027947e1_d731_11ce_a357_000000000001
);
windows_core::imp::interface_hierarchy!(IEnumWbemClassObject, windows_core::IUnknown);
impl IEnumWbemClassObject {
    pub unsafe fn Reset(&self) -> windows_core::HRESULT {
        unsafe {
            (windows_core::Interface::vtable(self).Reset)(windows_core::Interface::as_raw(self))
        }
    }
    pub unsafe fn Next(
        &self,
        ltimeout: i32,
        ucount: ULONG,
        apobjects: *mut Option<IWbemClassObject>,
        pureturned: *mut ULONG,
    ) -> windows_core::HRESULT {
        unsafe {
            (windows_core::Interface::vtable(self).Next)(
                windows_core::Interface::as_raw(self),
                ltimeout,
                ucount,
                apobjects as _,
                pureturned as _,
            )
        }
    }
    pub unsafe fn NextAsync<P1>(&self, ucount: ULONG, psink: P1) -> windows_core::HRESULT
    where
        P1: windows_core::Param<IWbemObjectSink>,
    {
        unsafe {
            (windows_core::Interface::vtable(self).NextAsync)(
                windows_core::Interface::as_raw(self),
                ucount,
                psink.param().abi(),
            )
        }
    }
    pub unsafe fn Clone(&self) -> windows_core::Result<Self> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).Clone)(
                windows_core::Interface::as_raw(self),
                &mut result__,
            )
            .and_then(|| windows_core::imp::from_abi(result__))
        }
    }
    pub unsafe fn Skip(&self, ltimeout: i32, ncount: ULONG) -> windows_core::HRESULT {
        unsafe {
            (windows_core::Interface::vtable(self).Skip)(
                windows_core::Interface::as_raw(self),
                ltimeout,
                ncount,
            )
        }
    }
}
#[repr(C)]
pub struct IEnumWbemClassObject_Vtbl {
    pub base__: windows_core::IUnknown_Vtbl,
    pub Reset: unsafe extern "system" fn(*mut core::ffi::c_void) -> windows_core::HRESULT,
    pub Next: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        i32,
        ULONG,
        *mut *mut core::ffi::c_void,
        *mut ULONG,
    ) -> windows_core::HRESULT,
    pub NextAsync: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        ULONG,
        *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub Clone: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub Skip:
        unsafe extern "system" fn(*mut core::ffi::c_void, i32, ULONG) -> windows_core::HRESULT,
}
pub type IID = windows_core::GUID;
pub type INT = i32;
windows_core::imp::define_interface!(
    IRecordInfo,
    IRecordInfo_Vtbl,
    0x0000002f_0000_0000_c000_000000000046
);
windows_core::imp::interface_hierarchy!(IRecordInfo, windows_core::IUnknown);
#[repr(C)]
pub struct IRecordInfo_Vtbl {
    pub base__: windows_core::IUnknown_Vtbl,
    RecordInit: usize,
    RecordClear: usize,
    RecordCopy: usize,
    GetGuid: usize,
    GetName: usize,
    GetSize: usize,
    GetTypeInfo: usize,
    GetField: usize,
    GetFieldNoCopy: usize,
    PutField: usize,
    PutFieldNoCopy: usize,
    GetFieldNames: usize,
    IsMatchingType: usize,
    RecordCreate: usize,
    RecordCreateCopy: usize,
    RecordDestroy: usize,
}
windows_core::imp::define_interface!(
    IWbemCallResult,
    IWbemCallResult_Vtbl,
    0x44aca675_e8fc_11d0_a07c_00c04fb68820
);
windows_core::imp::interface_hierarchy!(IWbemCallResult, windows_core::IUnknown);
#[repr(C)]
pub struct IWbemCallResult_Vtbl {
    pub base__: windows_core::IUnknown_Vtbl,
    GetResultObject: usize,
    GetResultString: usize,
    GetResultServices: usize,
    GetCallStatus: usize,
}
windows_core::imp::define_interface!(
    IWbemClassObject,
    IWbemClassObject_Vtbl,
    0xdc12a681_737f_11cf_884d_00aa004b2e24
);
windows_core::imp::interface_hierarchy!(IWbemClassObject, windows_core::IUnknown);
impl IWbemClassObject {
    pub unsafe fn GetQualifierSet(
        &self,
        ppqualset: *mut Option<IWbemQualifierSet>,
    ) -> windows_core::HRESULT {
        unsafe {
            (windows_core::Interface::vtable(self).GetQualifierSet)(
                windows_core::Interface::as_raw(self),
                ppqualset as _,
            )
        }
    }
    pub unsafe fn Get<P0>(
        &self,
        wszname: P0,
        lflags: i32,
        pval: *mut VARIANT,
        ptype: *mut CIMTYPE,
        plflavor: *mut i32,
    ) -> windows_core::HRESULT
    where
        P0: windows_core::Param<windows_core::PCWSTR>,
    {
        unsafe {
            (windows_core::Interface::vtable(self).Get)(
                windows_core::Interface::as_raw(self),
                wszname.param().abi(),
                lflags,
                pval,
                ptype as _,
                plflavor as _,
            )
        }
    }
    pub unsafe fn Put<P0>(
        &self,
        wszname: P0,
        lflags: i32,
        pval: *mut VARIANT,
        r#type: CIMTYPE,
    ) -> windows_core::HRESULT
    where
        P0: windows_core::Param<windows_core::PCWSTR>,
    {
        unsafe {
            (windows_core::Interface::vtable(self).Put)(
                windows_core::Interface::as_raw(self),
                wszname.param().abi(),
                lflags,
                pval,
                r#type,
            )
        }
    }
    pub unsafe fn Delete<P0>(&self, wszname: P0) -> windows_core::HRESULT
    where
        P0: windows_core::Param<windows_core::PCWSTR>,
    {
        unsafe {
            (windows_core::Interface::vtable(self).Delete)(
                windows_core::Interface::as_raw(self),
                wszname.param().abi(),
            )
        }
    }
    pub unsafe fn GetNames<P0>(
        &self,
        wszqualifiername: P0,
        lflags: i32,
        pqualifierval: *mut VARIANT,
        pnames: *mut *mut SAFEARRAY,
    ) -> windows_core::HRESULT
    where
        P0: windows_core::Param<windows_core::PCWSTR>,
    {
        unsafe {
            (windows_core::Interface::vtable(self).GetNames)(
                windows_core::Interface::as_raw(self),
                wszqualifiername.param().abi(),
                lflags,
                pqualifierval,
                pnames as _,
            )
        }
    }
    pub unsafe fn BeginEnumeration(&self, lenumflags: i32) -> windows_core::HRESULT {
        unsafe {
            (windows_core::Interface::vtable(self).BeginEnumeration)(
                windows_core::Interface::as_raw(self),
                lenumflags,
            )
        }
    }
    pub unsafe fn Next(
        &self,
        lflags: i32,
        strname: *mut windows_core::BSTR,
        pval: *mut VARIANT,
        ptype: *mut CIMTYPE,
        plflavor: *mut i32,
    ) -> windows_core::HRESULT {
        unsafe {
            (windows_core::Interface::vtable(self).Next)(
                windows_core::Interface::as_raw(self),
                lflags,
                strname as _,
                pval,
                ptype as _,
                plflavor as _,
            )
        }
    }
    pub unsafe fn EndEnumeration(&self) -> windows_core::HRESULT {
        unsafe {
            (windows_core::Interface::vtable(self).EndEnumeration)(windows_core::Interface::as_raw(
                self,
            ))
        }
    }
    pub unsafe fn GetPropertyQualifierSet<P0>(
        &self,
        wszproperty: P0,
        ppqualset: *mut Option<IWbemQualifierSet>,
    ) -> windows_core::HRESULT
    where
        P0: windows_core::Param<windows_core::PCWSTR>,
    {
        unsafe {
            (windows_core::Interface::vtable(self).GetPropertyQualifierSet)(
                windows_core::Interface::as_raw(self),
                wszproperty.param().abi(),
                ppqualset as _,
            )
        }
    }
    pub unsafe fn Clone(&self, ppcopy: *mut Option<Self>) -> windows_core::HRESULT {
        unsafe {
            (windows_core::Interface::vtable(self).Clone)(
                windows_core::Interface::as_raw(self),
                ppcopy as _,
            )
        }
    }
    pub unsafe fn GetObjectText(
        &self,
        lflags: i32,
        pstrobjecttext: *mut windows_core::BSTR,
    ) -> windows_core::HRESULT {
        unsafe {
            (windows_core::Interface::vtable(self).GetObjectText)(
                windows_core::Interface::as_raw(self),
                lflags,
                pstrobjecttext as _,
            )
        }
    }
    pub unsafe fn SpawnDerivedClass(
        &self,
        lflags: i32,
        ppnewclass: *mut Option<Self>,
    ) -> windows_core::HRESULT {
        unsafe {
            (windows_core::Interface::vtable(self).SpawnDerivedClass)(
                windows_core::Interface::as_raw(self),
                lflags,
                ppnewclass as _,
            )
        }
    }
    pub unsafe fn SpawnInstance(
        &self,
        lflags: i32,
        ppnewinstance: *mut Option<Self>,
    ) -> windows_core::HRESULT {
        unsafe {
            (windows_core::Interface::vtable(self).SpawnInstance)(
                windows_core::Interface::as_raw(self),
                lflags,
                ppnewinstance as _,
            )
        }
    }
    pub unsafe fn CompareTo<P1>(&self, lflags: i32, pcompareto: P1) -> windows_core::HRESULT
    where
        P1: windows_core::Param<Self>,
    {
        unsafe {
            (windows_core::Interface::vtable(self).CompareTo)(
                windows_core::Interface::as_raw(self),
                lflags,
                pcompareto.param().abi(),
            )
        }
    }
    pub unsafe fn GetPropertyOrigin<P0>(
        &self,
        wszname: P0,
        pstrclassname: *mut windows_core::BSTR,
    ) -> windows_core::HRESULT
    where
        P0: windows_core::Param<windows_core::PCWSTR>,
    {
        unsafe {
            (windows_core::Interface::vtable(self).GetPropertyOrigin)(
                windows_core::Interface::as_raw(self),
                wszname.param().abi(),
                pstrclassname as _,
            )
        }
    }
    pub unsafe fn InheritsFrom<P0>(&self, strancestor: P0) -> windows_core::HRESULT
    where
        P0: windows_core::Param<windows_core::PCWSTR>,
    {
        unsafe {
            (windows_core::Interface::vtable(self).InheritsFrom)(
                windows_core::Interface::as_raw(self),
                strancestor.param().abi(),
            )
        }
    }
    pub unsafe fn GetMethod<P0>(
        &self,
        wszname: P0,
        lflags: i32,
        ppinsignature: *mut Option<Self>,
        ppoutsignature: *mut Option<Self>,
    ) -> windows_core::HRESULT
    where
        P0: windows_core::Param<windows_core::PCWSTR>,
    {
        unsafe {
            (windows_core::Interface::vtable(self).GetMethod)(
                windows_core::Interface::as_raw(self),
                wszname.param().abi(),
                lflags,
                ppinsignature as _,
                ppoutsignature as _,
            )
        }
    }
    pub unsafe fn PutMethod<P0, P2, P3>(
        &self,
        wszname: P0,
        lflags: i32,
        pinsignature: P2,
        poutsignature: P3,
    ) -> windows_core::HRESULT
    where
        P0: windows_core::Param<windows_core::PCWSTR>,
        P2: windows_core::Param<Self>,
        P3: windows_core::Param<Self>,
    {
        unsafe {
            (windows_core::Interface::vtable(self).PutMethod)(
                windows_core::Interface::as_raw(self),
                wszname.param().abi(),
                lflags,
                pinsignature.param().abi(),
                poutsignature.param().abi(),
            )
        }
    }
    pub unsafe fn DeleteMethod<P0>(&self, wszname: P0) -> windows_core::HRESULT
    where
        P0: windows_core::Param<windows_core::PCWSTR>,
    {
        unsafe {
            (windows_core::Interface::vtable(self).DeleteMethod)(
                windows_core::Interface::as_raw(self),
                wszname.param().abi(),
            )
        }
    }
    pub unsafe fn BeginMethodEnumeration(&self, lenumflags: i32) -> windows_core::HRESULT {
        unsafe {
            (windows_core::Interface::vtable(self).BeginMethodEnumeration)(
                windows_core::Interface::as_raw(self),
                lenumflags,
            )
        }
    }
    pub unsafe fn NextMethod(
        &self,
        lflags: i32,
        pstrname: *mut windows_core::BSTR,
        ppinsignature: *mut Option<Self>,
        ppoutsignature: *mut Option<Self>,
    ) -> windows_core::HRESULT {
        unsafe {
            (windows_core::Interface::vtable(self).NextMethod)(
                windows_core::Interface::as_raw(self),
                lflags,
                pstrname as _,
                ppinsignature as _,
                ppoutsignature as _,
            )
        }
    }
    pub unsafe fn EndMethodEnumeration(&self) -> windows_core::HRESULT {
        unsafe {
            (windows_core::Interface::vtable(self).EndMethodEnumeration)(
                windows_core::Interface::as_raw(self),
            )
        }
    }
    pub unsafe fn GetMethodQualifierSet<P0>(
        &self,
        wszmethod: P0,
        ppqualset: *mut Option<IWbemQualifierSet>,
    ) -> windows_core::HRESULT
    where
        P0: windows_core::Param<windows_core::PCWSTR>,
    {
        unsafe {
            (windows_core::Interface::vtable(self).GetMethodQualifierSet)(
                windows_core::Interface::as_raw(self),
                wszmethod.param().abi(),
                ppqualset as _,
            )
        }
    }
    pub unsafe fn GetMethodOrigin<P0>(
        &self,
        wszmethodname: P0,
        pstrclassname: *mut windows_core::BSTR,
    ) -> windows_core::HRESULT
    where
        P0: windows_core::Param<windows_core::PCWSTR>,
    {
        unsafe {
            (windows_core::Interface::vtable(self).GetMethodOrigin)(
                windows_core::Interface::as_raw(self),
                wszmethodname.param().abi(),
                pstrclassname as _,
            )
        }
    }
}
#[repr(C)]
pub struct IWbemClassObject_Vtbl {
    pub base__: windows_core::IUnknown_Vtbl,
    pub GetQualifierSet: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub Get: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        windows_core::PCWSTR,
        i32,
        *mut VARIANT,
        *mut CIMTYPE,
        *mut i32,
    ) -> windows_core::HRESULT,
    pub Put: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        windows_core::PCWSTR,
        i32,
        *mut VARIANT,
        CIMTYPE,
    ) -> windows_core::HRESULT,
    pub Delete: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        windows_core::PCWSTR,
    ) -> windows_core::HRESULT,
    pub GetNames: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        windows_core::PCWSTR,
        i32,
        *mut VARIANT,
        *mut *mut SAFEARRAY,
    ) -> windows_core::HRESULT,
    pub BeginEnumeration:
        unsafe extern "system" fn(*mut core::ffi::c_void, i32) -> windows_core::HRESULT,
    pub Next: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        i32,
        *mut *mut core::ffi::c_void,
        *mut VARIANT,
        *mut CIMTYPE,
        *mut i32,
    ) -> windows_core::HRESULT,
    pub EndEnumeration: unsafe extern "system" fn(*mut core::ffi::c_void) -> windows_core::HRESULT,
    pub GetPropertyQualifierSet: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        windows_core::PCWSTR,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub Clone: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub GetObjectText: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        i32,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub SpawnDerivedClass: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        i32,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub SpawnInstance: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        i32,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub CompareTo: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        i32,
        *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub GetPropertyOrigin: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        windows_core::PCWSTR,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub InheritsFrom: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        windows_core::PCWSTR,
    ) -> windows_core::HRESULT,
    pub GetMethod: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        windows_core::PCWSTR,
        i32,
        *mut *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub PutMethod: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        windows_core::PCWSTR,
        i32,
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub DeleteMethod: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        windows_core::PCWSTR,
    ) -> windows_core::HRESULT,
    pub BeginMethodEnumeration:
        unsafe extern "system" fn(*mut core::ffi::c_void, i32) -> windows_core::HRESULT,
    pub NextMethod: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        i32,
        *mut *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub EndMethodEnumeration:
        unsafe extern "system" fn(*mut core::ffi::c_void) -> windows_core::HRESULT,
    pub GetMethodQualifierSet: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        windows_core::PCWSTR,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub GetMethodOrigin: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        windows_core::PCWSTR,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
}
windows_core::imp::define_interface!(
    IWbemContext,
    IWbemContext_Vtbl,
    0x44aca674_e8fc_11d0_a07c_00c04fb68820
);
windows_core::imp::interface_hierarchy!(IWbemContext, windows_core::IUnknown);
#[repr(C)]
pub struct IWbemContext_Vtbl {
    pub base__: windows_core::IUnknown_Vtbl,
    Clone: usize,
    GetNames: usize,
    BeginEnumeration: usize,
    Next: usize,
    EndEnumeration: usize,
    SetValue: usize,
    GetValue: usize,
    DeleteValue: usize,
    DeleteAll: usize,
}
windows_core::imp::define_interface!(
    IWbemLocator,
    IWbemLocator_Vtbl,
    0xdc12a687_737f_11cf_884d_00aa004b2e24
);
windows_core::imp::interface_hierarchy!(IWbemLocator, windows_core::IUnknown);
impl IWbemLocator {
    pub unsafe fn ConnectServer<P6>(
        &self,
        strnetworkresource: &windows_core::BSTR,
        struser: &windows_core::BSTR,
        strpassword: &windows_core::BSTR,
        strlocale: &windows_core::BSTR,
        lsecurityflags: i32,
        strauthority: &windows_core::BSTR,
        pctx: P6,
        ppnamespace: *mut Option<IWbemServices>,
    ) -> windows_core::HRESULT
    where
        P6: windows_core::Param<IWbemContext>,
    {
        unsafe {
            (windows_core::Interface::vtable(self).ConnectServer)(
                windows_core::Interface::as_raw(self),
                core::mem::transmute_copy(strnetworkresource),
                core::mem::transmute_copy(struser),
                core::mem::transmute_copy(strpassword),
                core::mem::transmute_copy(strlocale),
                lsecurityflags,
                core::mem::transmute_copy(strauthority),
                pctx.param().abi(),
                ppnamespace as _,
            )
        }
    }
}
#[repr(C)]
pub struct IWbemLocator_Vtbl {
    pub base__: windows_core::IUnknown_Vtbl,
    pub ConnectServer: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        i32,
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
}
windows_core::imp::define_interface!(
    IWbemObjectSink,
    IWbemObjectSink_Vtbl,
    0x7c857801_7381_11cf_884d_00aa004b2e24
);
windows_core::imp::interface_hierarchy!(IWbemObjectSink, windows_core::IUnknown);
#[repr(C)]
pub struct IWbemObjectSink_Vtbl {
    pub base__: windows_core::IUnknown_Vtbl,
    Indicate: usize,
    SetStatus: usize,
}
windows_core::imp::define_interface!(
    IWbemQualifierSet,
    IWbemQualifierSet_Vtbl,
    0xdc12a680_737f_11cf_884d_00aa004b2e24
);
windows_core::imp::interface_hierarchy!(IWbemQualifierSet, windows_core::IUnknown);
#[repr(C)]
pub struct IWbemQualifierSet_Vtbl {
    pub base__: windows_core::IUnknown_Vtbl,
    Get: usize,
    Put: usize,
    Delete: usize,
    GetNames: usize,
    BeginEnumeration: usize,
    Next: usize,
    EndEnumeration: usize,
}
windows_core::imp::define_interface!(
    IWbemServices,
    IWbemServices_Vtbl,
    0x9556dc99_828c_11cf_a37e_00aa003240c7
);
windows_core::imp::interface_hierarchy!(IWbemServices, windows_core::IUnknown);
impl IWbemServices {
    pub unsafe fn OpenNamespace<P2>(
        &self,
        strnamespace: &windows_core::BSTR,
        lflags: i32,
        pctx: P2,
        ppworkingnamespace: Option<*mut Option<Self>>,
        ppresult: Option<*mut Option<IWbemCallResult>>,
    ) -> windows_core::HRESULT
    where
        P2: windows_core::Param<IWbemContext>,
    {
        unsafe {
            (windows_core::Interface::vtable(self).OpenNamespace)(
                windows_core::Interface::as_raw(self),
                core::mem::transmute_copy(strnamespace),
                lflags,
                pctx.param().abi(),
                ppworkingnamespace.unwrap_or(core::mem::zeroed()) as _,
                ppresult.unwrap_or(core::mem::zeroed()) as _,
            )
        }
    }
    pub unsafe fn CancelAsyncCall<P0>(&self, psink: P0) -> windows_core::HRESULT
    where
        P0: windows_core::Param<IWbemObjectSink>,
    {
        unsafe {
            (windows_core::Interface::vtable(self).CancelAsyncCall)(
                windows_core::Interface::as_raw(self),
                psink.param().abi(),
            )
        }
    }
    pub unsafe fn QueryObjectSink(&self, lflags: i32) -> windows_core::Result<IWbemObjectSink> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).QueryObjectSink)(
                windows_core::Interface::as_raw(self),
                lflags,
                &mut result__,
            )
            .and_then(|| windows_core::imp::from_abi(result__))
        }
    }
    pub unsafe fn GetObject<P2>(
        &self,
        strobjectpath: &windows_core::BSTR,
        lflags: i32,
        pctx: P2,
        ppobject: Option<*mut Option<IWbemClassObject>>,
        ppcallresult: Option<*mut Option<IWbemCallResult>>,
    ) -> windows_core::HRESULT
    where
        P2: windows_core::Param<IWbemContext>,
    {
        unsafe {
            (windows_core::Interface::vtable(self).GetObject)(
                windows_core::Interface::as_raw(self),
                core::mem::transmute_copy(strobjectpath),
                lflags,
                pctx.param().abi(),
                ppobject.unwrap_or(core::mem::zeroed()) as _,
                ppcallresult.unwrap_or(core::mem::zeroed()) as _,
            )
        }
    }
    pub unsafe fn GetObjectAsync<P2, P3>(
        &self,
        strobjectpath: &windows_core::BSTR,
        lflags: i32,
        pctx: P2,
        presponsehandler: P3,
    ) -> windows_core::HRESULT
    where
        P2: windows_core::Param<IWbemContext>,
        P3: windows_core::Param<IWbemObjectSink>,
    {
        unsafe {
            (windows_core::Interface::vtable(self).GetObjectAsync)(
                windows_core::Interface::as_raw(self),
                core::mem::transmute_copy(strobjectpath),
                lflags,
                pctx.param().abi(),
                presponsehandler.param().abi(),
            )
        }
    }
    pub unsafe fn PutClass<P0, P2>(
        &self,
        pobject: P0,
        lflags: i32,
        pctx: P2,
        ppcallresult: Option<*mut Option<IWbemCallResult>>,
    ) -> windows_core::HRESULT
    where
        P0: windows_core::Param<IWbemClassObject>,
        P2: windows_core::Param<IWbemContext>,
    {
        unsafe {
            (windows_core::Interface::vtable(self).PutClass)(
                windows_core::Interface::as_raw(self),
                pobject.param().abi(),
                lflags,
                pctx.param().abi(),
                ppcallresult.unwrap_or(core::mem::zeroed()) as _,
            )
        }
    }
    pub unsafe fn PutClassAsync<P0, P2, P3>(
        &self,
        pobject: P0,
        lflags: i32,
        pctx: P2,
        presponsehandler: P3,
    ) -> windows_core::HRESULT
    where
        P0: windows_core::Param<IWbemClassObject>,
        P2: windows_core::Param<IWbemContext>,
        P3: windows_core::Param<IWbemObjectSink>,
    {
        unsafe {
            (windows_core::Interface::vtable(self).PutClassAsync)(
                windows_core::Interface::as_raw(self),
                pobject.param().abi(),
                lflags,
                pctx.param().abi(),
                presponsehandler.param().abi(),
            )
        }
    }
    pub unsafe fn DeleteClass<P2>(
        &self,
        strclass: &windows_core::BSTR,
        lflags: i32,
        pctx: P2,
        ppcallresult: Option<*mut Option<IWbemCallResult>>,
    ) -> windows_core::HRESULT
    where
        P2: windows_core::Param<IWbemContext>,
    {
        unsafe {
            (windows_core::Interface::vtable(self).DeleteClass)(
                windows_core::Interface::as_raw(self),
                core::mem::transmute_copy(strclass),
                lflags,
                pctx.param().abi(),
                ppcallresult.unwrap_or(core::mem::zeroed()) as _,
            )
        }
    }
    pub unsafe fn DeleteClassAsync<P2, P3>(
        &self,
        strclass: &windows_core::BSTR,
        lflags: i32,
        pctx: P2,
        presponsehandler: P3,
    ) -> windows_core::HRESULT
    where
        P2: windows_core::Param<IWbemContext>,
        P3: windows_core::Param<IWbemObjectSink>,
    {
        unsafe {
            (windows_core::Interface::vtable(self).DeleteClassAsync)(
                windows_core::Interface::as_raw(self),
                core::mem::transmute_copy(strclass),
                lflags,
                pctx.param().abi(),
                presponsehandler.param().abi(),
            )
        }
    }
    pub unsafe fn CreateClassEnum<P2>(
        &self,
        strsuperclass: &windows_core::BSTR,
        lflags: i32,
        pctx: P2,
    ) -> windows_core::Result<IEnumWbemClassObject>
    where
        P2: windows_core::Param<IWbemContext>,
    {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).CreateClassEnum)(
                windows_core::Interface::as_raw(self),
                core::mem::transmute_copy(strsuperclass),
                lflags,
                pctx.param().abi(),
                &mut result__,
            )
            .and_then(|| windows_core::imp::from_abi(result__))
        }
    }
    pub unsafe fn CreateClassEnumAsync<P2, P3>(
        &self,
        strsuperclass: &windows_core::BSTR,
        lflags: i32,
        pctx: P2,
        presponsehandler: P3,
    ) -> windows_core::HRESULT
    where
        P2: windows_core::Param<IWbemContext>,
        P3: windows_core::Param<IWbemObjectSink>,
    {
        unsafe {
            (windows_core::Interface::vtable(self).CreateClassEnumAsync)(
                windows_core::Interface::as_raw(self),
                core::mem::transmute_copy(strsuperclass),
                lflags,
                pctx.param().abi(),
                presponsehandler.param().abi(),
            )
        }
    }
    pub unsafe fn PutInstance<P0, P2>(
        &self,
        pinst: P0,
        lflags: i32,
        pctx: P2,
        ppcallresult: Option<*mut Option<IWbemCallResult>>,
    ) -> windows_core::HRESULT
    where
        P0: windows_core::Param<IWbemClassObject>,
        P2: windows_core::Param<IWbemContext>,
    {
        unsafe {
            (windows_core::Interface::vtable(self).PutInstance)(
                windows_core::Interface::as_raw(self),
                pinst.param().abi(),
                lflags,
                pctx.param().abi(),
                ppcallresult.unwrap_or(core::mem::zeroed()) as _,
            )
        }
    }
    pub unsafe fn PutInstanceAsync<P0, P2, P3>(
        &self,
        pinst: P0,
        lflags: i32,
        pctx: P2,
        presponsehandler: P3,
    ) -> windows_core::HRESULT
    where
        P0: windows_core::Param<IWbemClassObject>,
        P2: windows_core::Param<IWbemContext>,
        P3: windows_core::Param<IWbemObjectSink>,
    {
        unsafe {
            (windows_core::Interface::vtable(self).PutInstanceAsync)(
                windows_core::Interface::as_raw(self),
                pinst.param().abi(),
                lflags,
                pctx.param().abi(),
                presponsehandler.param().abi(),
            )
        }
    }
    pub unsafe fn DeleteInstance<P2>(
        &self,
        strobjectpath: &windows_core::BSTR,
        lflags: i32,
        pctx: P2,
        ppcallresult: Option<*mut Option<IWbemCallResult>>,
    ) -> windows_core::HRESULT
    where
        P2: windows_core::Param<IWbemContext>,
    {
        unsafe {
            (windows_core::Interface::vtable(self).DeleteInstance)(
                windows_core::Interface::as_raw(self),
                core::mem::transmute_copy(strobjectpath),
                lflags,
                pctx.param().abi(),
                ppcallresult.unwrap_or(core::mem::zeroed()) as _,
            )
        }
    }
    pub unsafe fn DeleteInstanceAsync<P2, P3>(
        &self,
        strobjectpath: &windows_core::BSTR,
        lflags: i32,
        pctx: P2,
        presponsehandler: P3,
    ) -> windows_core::HRESULT
    where
        P2: windows_core::Param<IWbemContext>,
        P3: windows_core::Param<IWbemObjectSink>,
    {
        unsafe {
            (windows_core::Interface::vtable(self).DeleteInstanceAsync)(
                windows_core::Interface::as_raw(self),
                core::mem::transmute_copy(strobjectpath),
                lflags,
                pctx.param().abi(),
                presponsehandler.param().abi(),
            )
        }
    }
    pub unsafe fn CreateInstanceEnum<P2>(
        &self,
        strfilter: &windows_core::BSTR,
        lflags: i32,
        pctx: P2,
    ) -> windows_core::Result<IEnumWbemClassObject>
    where
        P2: windows_core::Param<IWbemContext>,
    {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).CreateInstanceEnum)(
                windows_core::Interface::as_raw(self),
                core::mem::transmute_copy(strfilter),
                lflags,
                pctx.param().abi(),
                &mut result__,
            )
            .and_then(|| windows_core::imp::from_abi(result__))
        }
    }
    pub unsafe fn CreateInstanceEnumAsync<P2, P3>(
        &self,
        strfilter: &windows_core::BSTR,
        lflags: i32,
        pctx: P2,
        presponsehandler: P3,
    ) -> windows_core::HRESULT
    where
        P2: windows_core::Param<IWbemContext>,
        P3: windows_core::Param<IWbemObjectSink>,
    {
        unsafe {
            (windows_core::Interface::vtable(self).CreateInstanceEnumAsync)(
                windows_core::Interface::as_raw(self),
                core::mem::transmute_copy(strfilter),
                lflags,
                pctx.param().abi(),
                presponsehandler.param().abi(),
            )
        }
    }
    pub unsafe fn ExecQuery<P3>(
        &self,
        strquerylanguage: &windows_core::BSTR,
        strquery: &windows_core::BSTR,
        lflags: i32,
        pctx: P3,
    ) -> windows_core::Result<IEnumWbemClassObject>
    where
        P3: windows_core::Param<IWbemContext>,
    {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).ExecQuery)(
                windows_core::Interface::as_raw(self),
                core::mem::transmute_copy(strquerylanguage),
                core::mem::transmute_copy(strquery),
                lflags,
                pctx.param().abi(),
                &mut result__,
            )
            .and_then(|| windows_core::imp::from_abi(result__))
        }
    }
    pub unsafe fn ExecQueryAsync<P3, P4>(
        &self,
        strquerylanguage: &windows_core::BSTR,
        strquery: &windows_core::BSTR,
        lflags: i32,
        pctx: P3,
        presponsehandler: P4,
    ) -> windows_core::HRESULT
    where
        P3: windows_core::Param<IWbemContext>,
        P4: windows_core::Param<IWbemObjectSink>,
    {
        unsafe {
            (windows_core::Interface::vtable(self).ExecQueryAsync)(
                windows_core::Interface::as_raw(self),
                core::mem::transmute_copy(strquerylanguage),
                core::mem::transmute_copy(strquery),
                lflags,
                pctx.param().abi(),
                presponsehandler.param().abi(),
            )
        }
    }
    pub unsafe fn ExecNotificationQuery<P3>(
        &self,
        strquerylanguage: &windows_core::BSTR,
        strquery: &windows_core::BSTR,
        lflags: i32,
        pctx: P3,
    ) -> windows_core::Result<IEnumWbemClassObject>
    where
        P3: windows_core::Param<IWbemContext>,
    {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).ExecNotificationQuery)(
                windows_core::Interface::as_raw(self),
                core::mem::transmute_copy(strquerylanguage),
                core::mem::transmute_copy(strquery),
                lflags,
                pctx.param().abi(),
                &mut result__,
            )
            .and_then(|| windows_core::imp::from_abi(result__))
        }
    }
    pub unsafe fn ExecNotificationQueryAsync<P3, P4>(
        &self,
        strquerylanguage: &windows_core::BSTR,
        strquery: &windows_core::BSTR,
        lflags: i32,
        pctx: P3,
        presponsehandler: P4,
    ) -> windows_core::HRESULT
    where
        P3: windows_core::Param<IWbemContext>,
        P4: windows_core::Param<IWbemObjectSink>,
    {
        unsafe {
            (windows_core::Interface::vtable(self).ExecNotificationQueryAsync)(
                windows_core::Interface::as_raw(self),
                core::mem::transmute_copy(strquerylanguage),
                core::mem::transmute_copy(strquery),
                lflags,
                pctx.param().abi(),
                presponsehandler.param().abi(),
            )
        }
    }
    pub unsafe fn ExecMethod<P3, P4>(
        &self,
        strobjectpath: &windows_core::BSTR,
        strmethodname: &windows_core::BSTR,
        lflags: i32,
        pctx: P3,
        pinparams: P4,
        ppoutparams: Option<*mut Option<IWbemClassObject>>,
        ppcallresult: Option<*mut Option<IWbemCallResult>>,
    ) -> windows_core::HRESULT
    where
        P3: windows_core::Param<IWbemContext>,
        P4: windows_core::Param<IWbemClassObject>,
    {
        unsafe {
            (windows_core::Interface::vtable(self).ExecMethod)(
                windows_core::Interface::as_raw(self),
                core::mem::transmute_copy(strobjectpath),
                core::mem::transmute_copy(strmethodname),
                lflags,
                pctx.param().abi(),
                pinparams.param().abi(),
                ppoutparams.unwrap_or(core::mem::zeroed()) as _,
                ppcallresult.unwrap_or(core::mem::zeroed()) as _,
            )
        }
    }
    pub unsafe fn ExecMethodAsync<P3, P4, P5>(
        &self,
        strobjectpath: &windows_core::BSTR,
        strmethodname: &windows_core::BSTR,
        lflags: i32,
        pctx: P3,
        pinparams: P4,
        presponsehandler: P5,
    ) -> windows_core::HRESULT
    where
        P3: windows_core::Param<IWbemContext>,
        P4: windows_core::Param<IWbemClassObject>,
        P5: windows_core::Param<IWbemObjectSink>,
    {
        unsafe {
            (windows_core::Interface::vtable(self).ExecMethodAsync)(
                windows_core::Interface::as_raw(self),
                core::mem::transmute_copy(strobjectpath),
                core::mem::transmute_copy(strmethodname),
                lflags,
                pctx.param().abi(),
                pinparams.param().abi(),
                presponsehandler.param().abi(),
            )
        }
    }
}
#[repr(C)]
pub struct IWbemServices_Vtbl {
    pub base__: windows_core::IUnknown_Vtbl,
    pub OpenNamespace: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        i32,
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub CancelAsyncCall: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub QueryObjectSink: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        i32,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub GetObject: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        i32,
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub GetObjectAsync: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        i32,
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub PutClass: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        i32,
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub PutClassAsync: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        i32,
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub DeleteClass: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        i32,
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub DeleteClassAsync: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        i32,
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub CreateClassEnum: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        i32,
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub CreateClassEnumAsync: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        i32,
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub PutInstance: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        i32,
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub PutInstanceAsync: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        i32,
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub DeleteInstance: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        i32,
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub DeleteInstanceAsync: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        i32,
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub CreateInstanceEnum: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        i32,
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub CreateInstanceEnumAsync: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        i32,
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub ExecQuery: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        i32,
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub ExecQueryAsync: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        i32,
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub ExecNotificationQuery: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        i32,
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub ExecNotificationQueryAsync: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        i32,
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub ExecMethod: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        i32,
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub ExecMethodAsync: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        i32,
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
}
pub type LONG = i32;
pub type LONGLONG = i64;
pub type LPVOID = *mut core::ffi::c_void;
pub type OLECHAR = u16;
pub type PSECURITY_DESCRIPTOR = *mut core::ffi::c_void;
pub type PVOID = *mut core::ffi::c_void;
pub type RPC_AUTH_IDENTITY_HANDLE = *mut core::ffi::c_void;
pub const RPC_C_AUTHN_LEVEL_CALL: i32 = 3;
pub const RPC_C_AUTHN_LEVEL_DEFAULT: i32 = 0;
pub const RPC_C_AUTHN_WINNT: i32 = 10;
pub const RPC_C_AUTHZ_NONE: i32 = 0;
pub const RPC_C_IMP_LEVEL_IMPERSONATE: i32 = 3;
pub const RPC_E_TOO_LATE: windows_core::HRESULT = windows_core::HRESULT(0x80010119_u32 as _);
#[repr(C, packed(8))]
#[derive(Clone, Copy)]
pub struct SAFEARRAY {
    pub cDims: USHORT,
    pub fFeatures: USHORT,
    pub cbElements: ULONG,
    pub cLocks: ULONG,
    pub pvData: PVOID,
    pub rgsabound: [SAFEARRAYBOUND; 1],
}
impl Default for SAFEARRAY {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C, packed(8))]
#[derive(Clone, Copy, Default)]
pub struct SAFEARRAYBOUND {
    pub cElements: ULONG,
    pub lLbound: LONG,
}
pub type SCODE = i32;
pub type SHORT = i16;
#[repr(C, packed(8))]
#[derive(Clone, Copy)]
pub struct SOLE_AUTHENTICATION_SERVICE {
    pub dwAuthnSvc: DWORD,
    pub dwAuthzSvc: DWORD,
    pub pPrincipalName: *mut OLECHAR,
    pub hr: windows_core::HRESULT,
}
impl Default for SOLE_AUTHENTICATION_SERVICE {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type UINT = u32;
pub type ULONG = u32;
pub type ULONGLONG = u64;
pub type USHORT = u16;
pub type VARENUM = i32;
pub type VARIANT = tagVARIANT;
pub type VARIANTARG = tagVARIANT;
pub type VARIANT_BOOL = i16;
pub type VARTYPE = u16;
pub const VT_BOOL: VARENUM = 11;
pub const VT_BSTR: VARENUM = 8;
pub const VT_EMPTY: VARENUM = 0;
pub const VT_I4: VARENUM = 3;
pub const VT_I8: VARENUM = 20;
pub const VT_NULL: VARENUM = 1;
pub const VT_UI4: VARENUM = 19;
pub const VT_UI8: VARENUM = 21;
pub type WBEMSTATUS = i32;
pub const WBEM_FLAG_FORWARD_ONLY: WBEM_GENERIC_FLAG_TYPE = 32;
pub const WBEM_FLAG_RETURN_IMMEDIATELY: WBEM_GENERIC_FLAG_TYPE = 16;
pub type WBEM_GENERIC_FLAG_TYPE = i32;
pub const WBEM_S_FALSE: WBEMSTATUS = 1;
pub const WBEM_S_TIMEDOUT: WBEMSTATUS = 262148;
pub type WORD = u16;
pub const WbemLocator: windows_core::GUID =
    windows_core::GUID::from_u128(0x4590f811_1d3a_11d0_891f_00aa004b2e24);
#[repr(C, packed(8))]
pub struct tagVARIANT {
    pub Anonymous: tagVARIANT_0,
}
impl Clone for tagVARIANT {
    fn clone(&self) -> Self {
        unsafe { core::mem::transmute_copy(self) }
    }
}
impl Default for tagVARIANT {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C, packed(8))]
pub union tagVARIANT_0 {
    pub Anonymous: core::mem::ManuallyDrop<tagVARIANT_0_0>,
    pub decVal: DECIMAL,
}
impl Clone for tagVARIANT_0 {
    fn clone(&self) -> Self {
        unsafe { core::mem::transmute_copy(self) }
    }
}
impl Default for tagVARIANT_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C, packed(8))]
pub struct tagVARIANT_0_0 {
    pub vt: VARTYPE,
    pub wReserved1: WORD,
    pub wReserved2: WORD,
    pub wReserved3: WORD,
    pub Anonymous: tagVARIANT_0_0_0,
}
impl Clone for tagVARIANT_0_0 {
    fn clone(&self) -> Self {
        unsafe { core::mem::transmute_copy(self) }
    }
}
impl Default for tagVARIANT_0_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C, packed(8))]
pub union tagVARIANT_0_0_0 {
    pub llVal: LONGLONG,
    pub lVal: LONG,
    pub bVal: BYTE,
    pub iVal: SHORT,
    pub fltVal: FLOAT,
    pub dblVal: DOUBLE,
    pub boolVal: VARIANT_BOOL,
    pub __OBSOLETE__VARIANT_BOOL: VARIANT_BOOL,
    pub scode: SCODE,
    pub cyVal: CY,
    pub date: DATE,
    pub bstrVal: core::mem::ManuallyDrop<windows_core::BSTR>,
    pub punkVal: core::mem::ManuallyDrop<Option<windows_core::IUnknown>>,
    pub pdispVal: core::mem::ManuallyDrop<Option<IDispatch>>,
    pub parray: *mut SAFEARRAY,
    pub pbVal: *mut BYTE,
    pub piVal: *mut SHORT,
    pub plVal: *mut LONG,
    pub pllVal: *mut LONGLONG,
    pub pfltVal: *mut FLOAT,
    pub pdblVal: *mut DOUBLE,
    pub pboolVal: *mut VARIANT_BOOL,
    pub __OBSOLETE__VARIANT_PBOOL: *mut VARIANT_BOOL,
    pub pscode: *mut SCODE,
    pub pcyVal: *mut CY,
    pub pdate: *mut DATE,
    pub pbstrVal: *mut windows_core::BSTR,
    pub ppunkVal: *mut Option<windows_core::IUnknown>,
    pub ppdispVal: *mut Option<IDispatch>,
    pub pparray: *mut *mut SAFEARRAY,
    pub pvarVal: *mut VARIANT,
    pub byref: PVOID,
    pub cVal: CHAR,
    pub uiVal: USHORT,
    pub ulVal: ULONG,
    pub ullVal: ULONGLONG,
    pub intVal: INT,
    pub uintVal: UINT,
    pub pdecVal: *mut DECIMAL,
    pub pcVal: *mut CHAR,
    pub puiVal: *mut USHORT,
    pub pulVal: *mut ULONG,
    pub pullVal: *mut ULONGLONG,
    pub pintVal: *mut INT,
    pub puintVal: *mut UINT,
    pub Anonymous: core::mem::ManuallyDrop<tagVARIANT_0_0_0_0>,
}
impl Clone for tagVARIANT_0_0_0 {
    fn clone(&self) -> Self {
        unsafe { core::mem::transmute_copy(self) }
    }
}
impl Default for tagVARIANT_0_0_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C, packed(8))]
pub struct tagVARIANT_0_0_0_0 {
    pub pvRecord: PVOID,
    pub pRecInfo: core::mem::ManuallyDrop<Option<IRecordInfo>>,
}
impl Default for tagVARIANT_0_0_0_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
