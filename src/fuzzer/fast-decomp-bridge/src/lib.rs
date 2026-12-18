use std::ffi::CStr;
use std::os::raw::c_char;
use std::path::Path;

use fd_core::Va;
use fd_image::Image;

fn write_error(err_buf: *mut c_char, err_buf_len: usize, msg: &str) {
    if err_buf.is_null() || err_buf_len == 0 {
        return;
    }
    let bytes = msg.as_bytes();
    let copy_len = bytes.len().min(err_buf_len - 1);
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), err_buf.cast::<u8>(), copy_len);
        *err_buf.add(copy_len) = 0;
    }
}

fn is_inside_pointer_slot(slots: &[fd_image::PointerSlot], ptr_size: u64, va: u64) -> bool {
    let idx = slots.partition_point(|s| s.slot <= va);
    if idx == 0 {
        return false;
    }
    let prev = slots[idx - 1].slot;
    va - prev < ptr_size
}

fn is_inside_data_range(ranges: &[fd_image::DataRange], va: u64) -> bool {
    ranges.iter().any(|r| va >= r.va && va - r.va < r.size)
}

fn discover_rvas_from_image(image: &Image, jobs: usize) -> Result<Vec<u64>, String> {
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(jobs)
        .thread_name(|i| format!("fd-worker-{i}"))
        .build()
        .map_err(|e| format!("failed to build rayon pool: {e}"))?;

    let options = fd_discover::Options {
        gap_scan: false,
        ..fd_discover::Options::default()
    };
    let program = pool
        .install(|| fd_discover::discover(image, &options))
        .map_err(|e| format!("discovery failed: {e}"))?;

    let image_base = image.image_base();
    let ptr_size = u64::from(image.bitness() / 8);
    let pointer_slots = image.pointer_slots();
    let data_ranges = image.data_ranges();

    // Collect (rva_start, rva_end, priority) for every non-speculative function block.
    // Exclude low-confidence, invalid-code, and heuristic overlapping functions, plus any block
    // start landing inside a PE base-relocation slot (instruction operand or .text jump-table entry)
    // or known data-in-code range, and drop overlapping/mid-instruction block starts.
    let mut ranges: Vec<(u64, u64, u8)> = Vec::new();
    for func in program.functions() {
        let conf = func.confidence();
        if conf == fd_discover::Confidence::Low || func.has_invalid_code() {
            continue;
        }
        if conf != fd_discover::Confidence::High && func.overlaps_other() {
            continue;
        }
        let prio = if conf == fd_discover::Confidence::High { 2 } else { 1 };
        for (Va(start), Va(end)) in func.block_ranges() {
            if end <= start {
                continue;
            }
            if is_inside_pointer_slot(pointer_slots, ptr_size, start)
                || is_inside_data_range(data_ranges, start)
            {
                continue;
            }
            if let (Some(rva_start), Some(rva_end)) =
                (start.checked_sub(image_base), end.checked_sub(image_base))
            {
                ranges.push((rva_start, rva_end, prio));
            }
        }
    }

    // Sort by start ascending, preferring higher confidence and longer blocks at the same start.
    ranges.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| b.2.cmp(&a.2)).then_with(|| b.1.cmp(&a.1)));

    // Keep only non-overlapping block starts: if a block start lies strictly inside an earlier
    // block's [start, end) range, it would land mid-instruction (or inside data decoded as code).
    let mut rvas: Vec<u64> = Vec::with_capacity(ranges.len());
    let mut accepted_end: u64 = 0;
    let mut last_start: Option<u64> = None;
    for (start, end, _) in ranges {
        if last_start == Some(start) {
            accepted_end = accepted_end.max(end);
            continue;
        }
        if start < accepted_end {
            continue;
        }
        rvas.push(start);
        last_start = Some(start);
        accepted_end = end;
    }

    Ok(rvas)
}

fn export_rvas(rvas: Vec<u64>, out_rvas: *mut *mut u64, out_count: *mut usize) {
    let boxed = rvas.into_boxed_slice();
    let len = boxed.len();
    let ptr = Box::into_raw(boxed).cast::<u64>();
    unsafe {
        *out_rvas = ptr;
        *out_count = len;
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sogen_fast_decomp_discover_block_rvas_file(
    path: *const c_char,
    jobs: usize,
    out_rvas: *mut *mut u64,
    out_count: *mut usize,
    err_buf: *mut c_char,
    err_buf_len: usize,
) -> i32 {
    if path.is_null() || out_rvas.is_null() || out_count.is_null() {
        write_error(err_buf, err_buf_len, "null pointer argument");
        return -1;
    }
    unsafe {
        *out_rvas = std::ptr::null_mut();
        *out_count = 0;
    }

    let path_str = match unsafe { CStr::from_ptr(path) }.to_str() {
        Ok(s) => s,
        Err(e) => {
            write_error(err_buf, err_buf_len, &format!("invalid utf-8 path: {e}"));
            return -1;
        }
    };

    let image = match Image::open(Path::new(path_str)) {
        Ok(img) => img,
        Err(e) => {
            write_error(err_buf, err_buf_len, &format!("failed to open image: {e}"));
            return -2;
        }
    };

    match discover_rvas_from_image(&image, jobs) {
        Ok(rvas) => {
            export_rvas(rvas, out_rvas, out_count);
            0
        }
        Err(msg) => {
            write_error(err_buf, err_buf_len, &msg);
            -3
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sogen_fast_decomp_discover_block_rvas_bytes(
    data: *const u8,
    len: usize,
    jobs: usize,
    out_rvas: *mut *mut u64,
    out_count: *mut usize,
    err_buf: *mut c_char,
    err_buf_len: usize,
) -> i32 {
    if (data.is_null() && len != 0) || out_rvas.is_null() || out_count.is_null() {
        write_error(err_buf, err_buf_len, "null pointer argument");
        return -1;
    }
    unsafe {
        *out_rvas = std::ptr::null_mut();
        *out_count = 0;
    }

    let bytes = if len == 0 {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(data, len) }.to_vec()
    };

    let image = match Image::parse(bytes) {
        Ok(img) => img,
        Err(e) => {
            write_error(err_buf, err_buf_len, &format!("failed to parse image: {e}"));
            return -2;
        }
    };

    match discover_rvas_from_image(&image, jobs) {
        Ok(rvas) => {
            export_rvas(rvas, out_rvas, out_count);
            0
        }
        Err(msg) => {
            write_error(err_buf, err_buf_len, &msg);
            -3
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sogen_fast_decomp_free_block_rvas(rvas: *mut u64, count: usize) {
    if rvas.is_null() {
        return;
    }
    unsafe {
        drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(rvas, count)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pointer_slot_check_rejects_interior_bytes() {
        let slots = [
            fd_image::PointerSlot { slot: 0x1000, target: 0x2000 },
            fd_image::PointerSlot { slot: 0x1004, target: 0x2010 },
        ];
        assert!(!is_inside_pointer_slot(&slots, 4, 0x0fff));
        assert!(is_inside_pointer_slot(&slots, 4, 0x1000));
        assert!(is_inside_pointer_slot(&slots, 4, 0x1003));
        assert!(is_inside_pointer_slot(&slots, 4, 0x1004));
        assert!(is_inside_pointer_slot(&slots, 4, 0x1007));
        assert!(!is_inside_pointer_slot(&slots, 4, 0x1008));
    }

    #[test]
    fn invalid_bytes_return_error_with_message() {
        let mut rvas: *mut u64 = std::ptr::null_mut();
        let mut count: usize = 42;
        let mut err = [0 as c_char; 128];
        let bogus = b"not a pe or elf";
        let rc = unsafe {
            sogen_fast_decomp_discover_block_rvas_bytes(
                bogus.as_ptr(),
                bogus.len(),
                1,
                &mut rvas,
                &mut count,
                err.as_mut_ptr(),
                err.len(),
            )
        };
        assert_ne!(rc, 0);
        assert!(rvas.is_null());
        assert_eq!(count, 0);
        let msg = unsafe { CStr::from_ptr(err.as_ptr()) }.to_str().unwrap();
        assert!(!msg.is_empty());
    }
}
