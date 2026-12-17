use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use windows::Win32::Foundation::{
    BOOL, DRAGDROP_S_CANCEL, DRAGDROP_S_DROP, DRAGDROP_S_USEDEFAULTCURSORS, DV_E_FORMATETC,
    E_NOTIMPL, GlobalFree, HGLOBAL, POINT, S_OK,
};
use windows::Win32::System::Com::{
    ADVF, DVASPECT_CONTENT, FORMATETC, IAdviseSink, IDataObject, IDataObject_Impl, IEnumFORMATETC,
    IEnumSTATDATA, STGMEDIUM, TYMED_HGLOBAL,
};
use windows::Win32::System::Memory::{GMEM_MOVEABLE, GMEM_ZEROINIT, GlobalAlloc, GlobalLock, GlobalUnlock};
use windows::Win32::System::Ole::{
    CF_HDROP, DROPEFFECT, DROPEFFECT_COPY, DoDragDrop, IDropSource, IDropSource_Impl, OleInitialize,
    OleUninitialize,
};
use windows::Win32::System::SystemServices::{MK_LBUTTON, MODIFIERKEYS_FLAGS};
use windows::Win32::UI::Shell::DROPFILES;
use windows::core::{HRESULT, implement};

#[implement(IDropSource)]
struct RustBucketDropSource;

impl IDropSource_Impl for RustBucketDropSource_Impl {
    fn QueryContinueDrag(&self, fescapepressed: BOOL, grfkeystate: MODIFIERKEYS_FLAGS) -> HRESULT {
        if fescapepressed.as_bool() {
            return DRAGDROP_S_CANCEL;
        }
        if (grfkeystate.0 & MK_LBUTTON.0) == 0 {
            return DRAGDROP_S_DROP;
        }
        S_OK
    }

    fn GiveFeedback(&self, _dweffect: DROPEFFECT) -> HRESULT {
        DRAGDROP_S_USEDEFAULTCURSORS
    }
}

#[implement(IDataObject)]
struct FileDropDataObject {
    paths: Vec<PathBuf>,
}

fn build_hdrop_hglobal(paths: &[PathBuf]) -> windows::core::Result<HGLOBAL> {
    let mut wide_chars: Vec<u16> = Vec::new();
    for p in paths {
        wide_chars.extend(p.as_os_str().encode_wide());
        wide_chars.push(0);
    }
    wide_chars.push(0); // double-NUL terminator

    let header_bytes = std::mem::size_of::<DROPFILES>();
    let total_bytes = header_bytes + wide_chars.len() * 2;
    unsafe {
        let hglobal = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, total_bytes)?;
        let ptr = GlobalLock(hglobal) as *mut u8;
        if ptr.is_null() {
            let _ = GlobalFree(hglobal);
            return Err(windows::core::Error::from_win32());
        }
        let drop_files = DROPFILES {
            pFiles: header_bytes as u32,
            pt: POINT { x: 0, y: 0 },
            fNC: BOOL(0),
            fWide: BOOL(1),
        };
        std::ptr::copy_nonoverlapping(
            (&drop_files as *const DROPFILES).cast::<u8>(),
            ptr,
            header_bytes,
        );
        std::ptr::copy_nonoverlapping(
            wide_chars.as_ptr().cast::<u8>(),
            ptr.add(header_bytes),
            wide_chars.len() * 2,
        );
        let _ = GlobalUnlock(hglobal);
        Ok(hglobal)
    }
}

fn is_hdrop(fmt: *const FORMATETC) -> bool {
    if fmt.is_null() {
        return false;
    }
    unsafe {
        let f = &*fmt;
        f.cfFormat == CF_HDROP.0
            && (f.tymed & (TYMED_HGLOBAL.0 as u32)) != 0
            && f.dwAspect == DVASPECT_CONTENT.0
    }
}

impl IDataObject_Impl for FileDropDataObject_Impl {
    fn GetData(&self, pformatetcin: *const FORMATETC) -> windows::core::Result<STGMEDIUM> {
        if !is_hdrop(pformatetcin) {
            return Err(DV_E_FORMATETC.into());
        }
        let hglobal = build_hdrop_hglobal(&self.paths)?;
        let mut med = STGMEDIUM {
            tymed: TYMED_HGLOBAL.0 as u32,
            ..Default::default()
        };
        med.u.hGlobal = hglobal;
        Ok(med)
    }

    fn GetDataHere(&self, _pformatetc: *const FORMATETC, _pmedium: *mut STGMEDIUM) -> windows::core::Result<()> {
        Err(E_NOTIMPL.into())
    }

    fn QueryGetData(&self, pformatetc: *const FORMATETC) -> HRESULT {
        if is_hdrop(pformatetc) {
            S_OK
        } else {
            DV_E_FORMATETC
        }
    }

    fn GetCanonicalFormatEtc(
        &self,
        _pformatectin: *const FORMATETC,
        _pformatetcout: *mut FORMATETC,
    ) -> HRESULT {
        E_NOTIMPL
    }

    fn SetData(
        &self,
        _pformatetc: *const FORMATETC,
        _pmedium: *const STGMEDIUM,
        _frelease: BOOL,
    ) -> windows::core::Result<()> {
        Err(E_NOTIMPL.into())
    }

    fn EnumFormatEtc(&self, _dwdirection: u32) -> windows::core::Result<IEnumFORMATETC> {
        Err(E_NOTIMPL.into())
    }

    fn DAdvise(
        &self,
        _pformatetc: *const FORMATETC,
        _advf: u32,
        _padvsink: Option<&IAdviseSink>,
    ) -> windows::core::Result<u32> {
        let _ = ADVF(0);
        Err(E_NOTIMPL.into())
    }

    fn DUnadvise(&self, _dwconnection: u32) -> windows::core::Result<()> {
        Err(E_NOTIMPL.into())
    }

    fn EnumDAdvise(&self) -> windows::core::Result<IEnumSTATDATA> {
        Err(E_NOTIMPL.into())
    }
}

/// Starts a native Windows OLE drag-and-drop operation (`IDropSource` / `DoDragDrop`) for `paths`.
pub fn start_file_drag(paths: &[PathBuf]) -> Result<(), String> {
    if paths.is_empty() {
        return Ok(());
    }
    unsafe {
        let init_hr = OleInitialize(None);
        let data_obj: IDataObject = FileDropDataObject {
            paths: paths.to_vec(),
        }
        .into();
        let drop_src: IDropSource = RustBucketDropSource.into();
        let mut effect = DROPEFFECT(0);
        let hr = DoDragDrop(&data_obj, &drop_src, DROPEFFECT_COPY, &mut effect);
        if init_hr.is_ok() {
            OleUninitialize();
        }
        if hr == DRAGDROP_S_DROP || hr == DRAGDROP_S_CANCEL || hr == S_OK {
            Ok(())
        } else {
            Err(format!("DoDragDrop failed with HRESULT 0x{:08X}", hr.0))
        }
    }
}
