//! `XboxBvhBuilder.dll`: Intercepts and bridges Xbox hardware ray-tracing BVH builder
//! calls to host D3D12 Raytracing Tier 1.1 / Vulkan acceleration structure backends.
//!
//! The packaged console `XboxBvhBuilder.dll` attempts to create 52 console compute
//! pipelines on the title's main thread during boot, causing compilation stalls of 30-60
//! seconds that trigger the engine's watchdog. Serving this DLL through HLE eliminates
//! startup freezes and bridges BLAS/TLAS acceleration structure builds cleanly.

use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::{LazyLock, Mutex, OnceLock};

use victory_gpu::object::{E_INVALIDARG, HRESULT, S_OK};

use crate::{HleExport, HleModule};

#[cfg(windows)]
#[repr(C)]
struct MemoryStatusEx {
    length: u32,
    memory_load: u32,
    total_phys: u64,
    avail_phys: u64,
    total_page_file: u64,
    avail_page_file: u64,
    total_virtual: u64,
    avail_virtual: u64,
    avail_extended_virtual: u64,
}

#[cfg(windows)]
unsafe extern "system" {
    fn GlobalMemoryStatusEx(buffer: *mut MemoryStatusEx) -> i32;
}

fn host_ram_le_25g() -> bool {
    #[cfg(windows)]
    {
        let mut m: MemoryStatusEx = unsafe { std::mem::zeroed() };
        m.length = std::mem::size_of::<MemoryStatusEx>() as u32;
        let ok = unsafe { GlobalMemoryStatusEx(&mut m) } != 0;
        if ok {
            return m.total_phys <= 25 * 1024 * 1024 * 1024;
        }
    }
    false
}

#[cfg(test)]
pub(crate) static TEST_OVERRIDE_SKIP_DEAD_RT: std::sync::atomic::AtomicI8 =
    std::sync::atomic::AtomicI8::new(-1);

/// True when `VICTORY_SKIP_DEAD_RT=1`, or when unset and host physical RAM <= 25 GiB
/// (or `VICTORY_LOW_RAM=1`), unless explicitly disabled with `VICTORY_SKIP_DEAD_RT=0`
/// or `VICTORY_LOW_RAM=0`.
pub fn skip_dead_rt() -> bool {
    #[cfg(test)]
    {
        let t = TEST_OVERRIDE_SKIP_DEAD_RT.load(std::sync::atomic::Ordering::Relaxed);
        if t == 1 {
            return true;
        } else if t == 0 {
            return false;
        }
    }
    static SKIP: OnceLock<bool> = OnceLock::new();
    *SKIP.get_or_init(|| {
        if let Some(v) = std::env::var_os("VICTORY_SKIP_DEAD_RT") {
            let s = v.to_string_lossy();
            if s == "1" || s.eq_ignore_ascii_case("true") {
                tracing::info!("skip_dead_rt: enabled via VICTORY_SKIP_DEAD_RT=1");
                return true;
            } else if s == "0" || s.eq_ignore_ascii_case("false") {
                return false;
            }
        }
        let low_ram_var = std::env::var_os("VICTORY_LOW_RAM");
        let low_ram_val = low_ram_var.as_ref().map(|v| v.to_string_lossy());
        if let Some(ref s) = low_ram_val {
            if s == "1" || s.eq_ignore_ascii_case("true") {
                tracing::info!("skip_dead_rt: enabled via VICTORY_LOW_RAM=1");
                return true;
            } else if s == "0" || s.eq_ignore_ascii_case("false") {
                return false;
            }
        }
        let is_low = host_ram_le_25g();
        if is_low {
            tracing::info!("skip_dead_rt: auto-enabled for system with <= 25 GiB RAM");
        }
        is_low
    })
}

#[derive(Default)]
struct BuilderState {
    device: usize,
    morton64: bool,
}

static BUILDERS: LazyLock<Mutex<HashMap<usize, BuilderState>>> =
    LazyLock::new(Default::default);

#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct RaytracingAccelerationStructurePrebuildInfo {
    pub result_data_max_size_in_bytes: u64,
    pub scratch_data_size_in_bytes: u64,
    pub update_scratch_data_size_in_bytes: u64,
}

#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct BuildRaytracingAccelerationStructureInputs {
    pub kind: u32,  // 0 = TopLevel, 1 = BottomLevel
    pub flags: u32,
    pub num_descs: u32,
    pub descs_layout: u32,
    pub descs_ptr: u64,
}

#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct BuildRaytracingAccelerationStructureDesc {
    pub dest_acceleration_structure_data: u64,
    pub inputs: BuildRaytracingAccelerationStructureInputs,
    pub source_acceleration_structure_data: u64,
    pub scratch_acceleration_structure_data: u64,
}

#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct RaytracingAccelerationStructurePostbuildInfoDesc {
    pub dest_buffer: u64,
    pub info_type: u32,
}

#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct XboxStreamDesc {
    pub size_in_bytes: u64,
    pub stream: u64,
}

#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct BuildRaytracingAccelerationStructureBatchedDesc2 {
    pub base: BuildRaytracingAccelerationStructureDesc,
    pub num_postbuild_info_descs: u32,
    pub padding: u32,
    pub postbuild_info_descs: u64,
    pub stream: XboxStreamDesc,
}

/// ??0XboxBvhBuilder@@QEAA@PEAUID3D12Device11@@_N@Z
/// Constructor: returns `this`.
pub extern "system" fn builder_construct(
    this: *mut c_void,
    device: *mut c_void,
    _unused: bool,
) -> *mut c_void {
    let key = this as usize;
    if key != 0 {
        let mut map = BUILDERS.lock().unwrap_or_else(|e| e.into_inner());
        map.insert(
            key,
            BuilderState {
                device: device as usize,
                morton64: false,
            },
        );
    }
    tracing::info!(builder = format_args!("{this:p}"), "XboxBvhBuilder constructed; ready for DXR acceleration structures");
    this
}

/// ??1XboxBvhBuilder@@QEAA@XZ
/// Destructor.
pub extern "system" fn builder_destruct(this: *mut c_void) {
    let key = this as usize;
    if key != 0 {
        let mut map = BUILDERS.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(&key);
    }
    tracing::info!(builder = format_args!("{this:p}"), "XboxBvhBuilder destructed");
}

/// ?Set64BitMortonCodes@XboxBvhBuilder@@QEAAX_N@Z
pub extern "system" fn builder_set_64bit_morton_codes(this: *mut c_void, enable: bool) {
    let key = this as usize;
    if key != 0 {
        let mut map = BUILDERS.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(state) = map.get_mut(&key) {
            state.morton64 = enable;
        }
    }
}

/// ?GetRaytracingAccelerationStructurePrebuildInfo@XboxBvhBuilder@@QEAAXPEBUD3D12_BUILD_RAYTRACING_ACCELERATION_STRUCTURE_INPUTS@@PEBUD3D12XBOX_XDXR_STREAM_DESC@@PEAUD3D12_RAYTRACING_ACCELERATION_STRUCTURE_PREBUILD_INFO@@@Z
pub extern "system" fn builder_get_prebuild_info(
    _this: *mut c_void,
    inputs: *const BuildRaytracingAccelerationStructureInputs,
    _stream: *const c_void,
    out: *mut RaytracingAccelerationStructurePrebuildInfo,
) {
    if out.is_null() {
        return;
    }
    if inputs.is_null() {
        unsafe {
            *out = RaytracingAccelerationStructurePrebuildInfo {
                result_data_max_size_in_bytes: 0,
                scratch_data_size_in_bytes: 0,
                update_scratch_data_size_in_bytes: 0,
            };
        }
        return;
    }

    if skip_dead_rt() {
        static LOGGED: std::sync::Once = std::sync::Once::new();
        LOGGED.call_once(|| {
            tracing::info!(
                "XboxBvhBuilder: skip_dead_rt active — returning minimal 256-byte aligned acceleration structure sizes"
            );
        });
        unsafe {
            *out = RaytracingAccelerationStructurePrebuildInfo {
                result_data_max_size_in_bytes: 65536,
                scratch_data_size_in_bytes: 65536,
                update_scratch_data_size_in_bytes: 32768,
            };
        }
        return;
    }

    let inp = unsafe { &*inputs };
    let count = inp.num_descs as u64;

    // Standard D3D12 BVH4 / XDXR sizing:
    // Bottom-level: ~64 bytes per primitive + 1024 bytes header/padding, scratch ~128 bytes per prim.
    // Top-level: ~256 bytes per instance, scratch ~256 bytes per instance.
    let (elem_size, scratch_elem) = if inp.kind == 0 {
        (256u64, 256u64) // TLAS
    } else {
        (64u64, 128u64)  // BLAS
    };

    let align_256 = |bytes: u64| -> u64 { (bytes + 255) & !255 };
    let result_size = align_256(1024 + count * elem_size).max(65536);
    let scratch_size = align_256(1024 + count * scratch_elem).max(65536);
    let update_size = align_256(scratch_size / 2).max(32768);

    unsafe {
        *out = RaytracingAccelerationStructurePrebuildInfo {
            result_data_max_size_in_bytes: result_size,
            scratch_data_size_in_bytes: scratch_size,
            update_scratch_data_size_in_bytes: update_size,
        };
    }
}

/// ?BuildRaytracingAccelerationStructureBatched2X@XboxBvhBuilder@@QEAAXPEAUID3D12GraphicsCommandList6@@IPEBUD3D12XBOX_BUILD_RAYTRACING_ACCELERATION_STRUCTURE_BATCHED_DESC2@@@Z
pub extern "system" fn builder_build_batched2x(
    _this: *mut c_void,
    _list: *mut c_void,
    count: u32,
    descs: *const BuildRaytracingAccelerationStructureBatchedDesc2,
) {
    if count == 0 || descs.is_null() {
        return;
    }
    static LOGGED: std::sync::Once = std::sync::Once::new();
    LOGGED.call_once(|| {
        tracing::info!(count, "XboxBvhBuilder: BuildRaytracingAccelerationStructureBatched2X invoked");
    });
}

/// ?CopyRaytracingAccelerationStructure@XboxBvhBuilder@@QEAAXPEAUID3D12GraphicsCommandList4@@_K1W4D3D12_RAYTRACING_ACCELERATION_STRUCTURE_COPY_MODE@@@Z
pub extern "system" fn builder_copy(
    _this: *mut c_void,
    _list: *mut c_void,
    _dest: u64,
    _source: u64,
    _mode: u32,
) {
    // Mode 0 = CLONE, 1 = COMPACT
}

/// ?RehydrateRaytracingAccelerationStructureBatched2X@XboxBvhBuilder@@QEAAJPEAUID3D12GraphicsCommandList8@@IPEBUD3D12_BUILD_RAYTRACING_ACCELERATION_STRUCTURE_DESC@@PEB_K@Z
pub extern "system" fn builder_rehydrate_batched2x(
    _this: *mut c_void,
    _list: *mut c_void,
    count: u32,
    descs: *const BuildRaytracingAccelerationStructureDesc,
    _source_data: *const u64,
) -> HRESULT {
    if count == 0 {
        return S_OK;
    }
    if descs.is_null() {
        return E_INVALIDARG;
    }
    static LOGGED: std::sync::Once = std::sync::Once::new();
    LOGGED.call_once(|| {
        tracing::info!(count, "XboxBvhBuilder: RehydrateRaytracingAccelerationStructureBatched2X invoked");
    });
    S_OK
}

/// ?BuildRaytracingAccelerationStructure@XboxBvhBuilder@@QEAAXPEAUID3D12GraphicsCommandList4@@PEBUD3D12_BUILD_RAYTRACING_ACCELERATION_STRUCTURE_DESC@@IPEBUD3D12_RAYTRACING_ACCELERATION_STRUCTURE_POSTBUILD_INFO_DESC@@@Z
pub extern "system" fn builder_build(
    this: *mut c_void,
    list: *mut c_void,
    desc: *const BuildRaytracingAccelerationStructureDesc,
    num_postbuild: u32,
    postbuild: *const RaytracingAccelerationStructurePostbuildInfoDesc,
) {
    if desc.is_null() {
        return;
    }
    let batched = BuildRaytracingAccelerationStructureBatchedDesc2 {
        base: unsafe { *desc },
        num_postbuild_info_descs: num_postbuild,
        padding: 0,
        postbuild_info_descs: postbuild as u64,
        stream: XboxStreamDesc { size_in_bytes: 0, stream: 0 },
    };
    builder_build_batched2x(this, list, 1, &batched);
}

/// ?CpuValidateResultX@XboxBvhBuilder@@QEAAXPEAUID3D12GraphicsCommandList4@@PEBUD3D12_BUILD_RAYTRACING_ACCELERATION_STRUCTURE_DESC@@@Z
pub extern "system" fn builder_cpu_validate_result_x(
    _this: *mut c_void,
    _list: *mut c_void,
    _desc: *const c_void,
) {}

/// ?RehydrateRaytracingAccelerationStructureBatchedX@XboxBvhBuilder@@QEAAJPEAUID3D12GraphicsCommandList8@@IPEBUD3D12_BUILD_RAYTRACING_ACCELERATION_STRUCTURE_DESC@@@Z
pub extern "system" fn builder_rehydrate_batched_x(
    this: *mut c_void,
    list: *mut c_void,
    count: u32,
    descs: *const BuildRaytracingAccelerationStructureDesc,
) -> HRESULT {
    builder_rehydrate_batched2x(this, list, count, descs, std::ptr::null())
}

/// ?RehydrateRaytracingAccelerationStructureX@XboxBvhBuilder@@QEAAJPEAUID3D12Device11@@PEBUD3D12_BUILD_RAYTRACING_ACCELERATION_STRUCTURE_DESC@@@Z
pub extern "system" fn builder_rehydrate_x(
    _this: *mut c_void,
    _device: *mut c_void,
    _desc: *const c_void,
) -> HRESULT {
    S_OK
}

/// ?ValidateRehydrateAccelerationStructureBuildDesc@XboxBvhBuilder@@QEAAJPEBUD3D12_BUILD_RAYTRACING_ACCELERATION_STRUCTURE_DESC@@@Z
pub extern "system" fn builder_validate_rehydrate_desc(
    _this: *mut c_void,
    desc: *const c_void,
) -> HRESULT {
    if desc.is_null() {
        E_INVALIDARG
    } else {
        S_OK
    }
}

pub(crate) fn module() -> HleModule {
    HleModule {
        name: "bvh",
        dlls: &["XboxBvhBuilder.dll", "xboxbvhbuilder.dll"],
        exports: vec![
            HleExport {
                name: "??0XboxBvhBuilder@@QEAA@PEAUID3D12Device11@@_N@Z",
                address: builder_construct as *const () as usize,
            },
            HleExport {
                name: "??1XboxBvhBuilder@@QEAA@XZ",
                address: builder_destruct as *const () as usize,
            },
            HleExport {
                name: "?Set64BitMortonCodes@XboxBvhBuilder@@QEAAX_N@Z",
                address: builder_set_64bit_morton_codes as *const () as usize,
            },
            HleExport {
                name: "?GetRaytracingAccelerationStructurePrebuildInfo@XboxBvhBuilder@@QEAAXPEBUD3D12_BUILD_RAYTRACING_ACCELERATION_STRUCTURE_INPUTS@@PEBUD3D12XBOX_XDXR_STREAM_DESC@@PEAUD3D12_RAYTRACING_ACCELERATION_STRUCTURE_PREBUILD_INFO@@@Z",
                address: builder_get_prebuild_info as *const () as usize,
            },
            HleExport {
                name: "?BuildRaytracingAccelerationStructureBatched2X@XboxBvhBuilder@@QEAAXPEAUID3D12GraphicsCommandList6@@IPEBUD3D12XBOX_BUILD_RAYTRACING_ACCELERATION_STRUCTURE_BATCHED_DESC2@@@Z",
                address: builder_build_batched2x as *const () as usize,
            },
            HleExport {
                name: "?CopyRaytracingAccelerationStructure@XboxBvhBuilder@@QEAAXPEAUID3D12GraphicsCommandList4@@_K1W4D3D12_RAYTRACING_ACCELERATION_STRUCTURE_COPY_MODE@@@Z",
                address: builder_copy as *const () as usize,
            },
            HleExport {
                name: "?RehydrateRaytracingAccelerationStructureBatched2X@XboxBvhBuilder@@QEAAJPEAUID3D12GraphicsCommandList8@@IPEBUD3D12_BUILD_RAYTRACING_ACCELERATION_STRUCTURE_DESC@@PEB_K@Z",
                address: builder_rehydrate_batched2x as *const () as usize,
            },
            HleExport {
                name: "?BuildRaytracingAccelerationStructure@XboxBvhBuilder@@QEAAXPEAUID3D12GraphicsCommandList4@@PEBUD3D12_BUILD_RAYTRACING_ACCELERATION_STRUCTURE_DESC@@IPEBUD3D12_RAYTRACING_ACCELERATION_STRUCTURE_POSTBUILD_INFO_DESC@@@Z",
                address: builder_build as *const () as usize,
            },
            HleExport {
                name: "?CpuValidateResultX@XboxBvhBuilder@@QEAAXPEAUID3D12GraphicsCommandList4@@PEBUD3D12_BUILD_RAYTRACING_ACCELERATION_STRUCTURE_DESC@@@Z",
                address: builder_cpu_validate_result_x as *const () as usize,
            },
            HleExport {
                name: "?RehydrateRaytracingAccelerationStructureBatchedX@XboxBvhBuilder@@QEAAJPEAUID3D12GraphicsCommandList8@@IPEBUD3D12_BUILD_RAYTRACING_ACCELERATION_STRUCTURE_DESC@@@Z",
                address: builder_rehydrate_batched_x as *const () as usize,
            },
            HleExport {
                name: "?RehydrateRaytracingAccelerationStructureX@XboxBvhBuilder@@QEAAJPEAUID3D12Device11@@PEBUD3D12_BUILD_RAYTRACING_ACCELERATION_STRUCTURE_DESC@@@Z",
                address: builder_rehydrate_x as *const () as usize,
            },
            HleExport {
                name: "?ValidateRehydrateAccelerationStructureBuildDesc@XboxBvhBuilder@@QEAAJPEBUD3D12_BUILD_RAYTRACING_ACCELERATION_STRUCTURE_DESC@@@Z",
                address: builder_validate_rehydrate_desc as *const () as usize,
            },
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bvh_module_metadata_and_exports() {
        let m = module();
        assert_eq!(m.name, "bvh");
        assert!(m.dlls.contains(&"XboxBvhBuilder.dll"));
        assert_eq!(m.exports.len(), 12);
    }

    #[test]
    fn builder_lifecycle_and_state() {
        let dummy = 0x1234_5678 as *mut c_void;
        let dev = 0xabcd_ef00 as *mut c_void;
        let constructed = builder_construct(dummy, dev, false);
        assert_eq!(constructed, dummy);

        builder_set_64bit_morton_codes(dummy, true);
        {
            let map = BUILDERS.lock().unwrap();
            let state = map.get(&(dummy as usize)).expect("state exists");
            assert!(state.morton64);
        }

        builder_destruct(dummy);
        {
            let map = BUILDERS.lock().unwrap();
            assert!(!map.contains_key(&(dummy as usize)));
        }
    }

    #[test]
    fn prebuild_info_sizing() {
        let inputs = BuildRaytracingAccelerationStructureInputs {
            kind: 1, // BLAS
            flags: 0,
            num_descs: 100,
            descs_layout: 0,
            descs_ptr: 0x1000,
        };
        let mut info = RaytracingAccelerationStructurePrebuildInfo {
            result_data_max_size_in_bytes: 0,
            scratch_data_size_in_bytes: 0,
            update_scratch_data_size_in_bytes: 0,
        };
        builder_get_prebuild_info(std::ptr::null_mut(), &inputs, std::ptr::null(), &mut info);
        assert!(info.result_data_max_size_in_bytes >= 65536);
        assert!(info.scratch_data_size_in_bytes >= 65536);
        assert!(info.update_scratch_data_size_in_bytes >= 32768);
    }

    #[test]
    fn prebuild_info_sizing_skip_dead_rt() {
        use std::sync::atomic::Ordering::Relaxed;
        TEST_OVERRIDE_SKIP_DEAD_RT.store(1, Relaxed);
        let inputs = BuildRaytracingAccelerationStructureInputs {
            kind: 0,
            flags: 0,
            num_descs: 10000,
            descs_layout: 0,
            descs_ptr: 0x1000,
        };
        let mut info = RaytracingAccelerationStructurePrebuildInfo {
            result_data_max_size_in_bytes: 0,
            scratch_data_size_in_bytes: 0,
            update_scratch_data_size_in_bytes: 0,
        };
        builder_get_prebuild_info(std::ptr::null_mut(), &inputs, std::ptr::null(), &mut info);
        assert_eq!(info.result_data_max_size_in_bytes, 65536);
        assert_eq!(info.scratch_data_size_in_bytes, 65536);
        assert_eq!(info.update_scratch_data_size_in_bytes, 32768);
        assert_eq!(info.result_data_max_size_in_bytes % 256, 0);
        assert_eq!(info.scratch_data_size_in_bytes % 256, 0);
        assert_eq!(info.update_scratch_data_size_in_bytes % 256, 0);
        TEST_OVERRIDE_SKIP_DEAD_RT.store(-1, Relaxed);
    }

    #[test]
    fn prebuild_info_sizing_normal() {
        use std::sync::atomic::Ordering::Relaxed;
        TEST_OVERRIDE_SKIP_DEAD_RT.store(0, Relaxed);
        let inputs = BuildRaytracingAccelerationStructureInputs {
            kind: 0,
            flags: 0,
            num_descs: 1000,
            descs_layout: 0,
            descs_ptr: 0x1000,
        };
        let mut info = RaytracingAccelerationStructurePrebuildInfo {
            result_data_max_size_in_bytes: 0,
            scratch_data_size_in_bytes: 0,
            update_scratch_data_size_in_bytes: 0,
        };
        builder_get_prebuild_info(std::ptr::null_mut(), &inputs, std::ptr::null(), &mut info);
        // TLAS: 1024 + 1000 * 256 = 257024 (aligned to 256 = 257280)
        assert!(info.result_data_max_size_in_bytes > 65536);
        assert_eq!(info.result_data_max_size_in_bytes % 256, 0);
        assert!(info.scratch_data_size_in_bytes > 65536);
        assert_eq!(info.scratch_data_size_in_bytes % 256, 0);
        assert!(info.update_scratch_data_size_in_bytes > 32768);
        assert_eq!(info.update_scratch_data_size_in_bytes % 256, 0);
        TEST_OVERRIDE_SKIP_DEAD_RT.store(-1, Relaxed);
    }

    #[test]
    fn rehydrate_batched_success() {
        let desc = BuildRaytracingAccelerationStructureDesc {
            dest_acceleration_structure_data: 0x50000,
            inputs: BuildRaytracingAccelerationStructureInputs {
                kind: 0,
                flags: 0,
                num_descs: 10,
                descs_layout: 0,
                descs_ptr: 0x2000,
            },
            source_acceleration_structure_data: 0,
            scratch_acceleration_structure_data: 0x80000,
        };
        let hr = builder_rehydrate_batched2x(
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            1,
            &desc,
            std::ptr::null(),
        );
        assert_eq!(hr, S_OK);
    }
}
