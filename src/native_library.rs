use crate::{Result, fail};
use std::{ffi::{CStr, c_void}, ptr::NonNull};

pub(crate) struct NativeLibrary {
    handle: NonNull<c_void>,
    label: &'static str,
}

// glibc synchronizes symbol lookup on the opaque handle. The owner closes it
// only after all users of its symbol table have released the owner.
unsafe impl Send for NativeLibrary {}
unsafe impl Sync for NativeLibrary {}

impl NativeLibrary {
    pub(crate) fn open(name: &CStr, label: &'static str) -> Result<Self> {
        let handle = unsafe { libc::dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        let handle = NonNull::new(handle)
            .ok_or_else(|| fail(format!("Cannot load {label} library")))?;
        Ok(Self { handle, label })
    }

    // The caller supplies the exact C function pointer type for the symbol.
    pub(crate) unsafe fn symbol<T: Copy>(&self, name: &CStr) -> Result<T> {
        let symbol = unsafe { libc::dlsym(self.handle.as_ptr(), name.as_ptr()) };
        if symbol.is_null() {
            return Err(fail(format!("Cannot resolve {} symbol {}", self.label, name.to_string_lossy())));
        }
        Ok(unsafe { std::mem::transmute_copy(&symbol) })
    }
}

impl Drop for NativeLibrary {
    fn drop(&mut self) { unsafe { libc::dlclose(self.handle.as_ptr()); } }
}
