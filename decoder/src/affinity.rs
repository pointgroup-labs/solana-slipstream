//! CPU affinity for the pipeline's threads. Linux-only; a no-op elsewhere.

/// Core indices a `cpu_set_t` can hold; `CPU_SET` panics past it.
const MAX_CORES: usize = 1024;

/// The comma-separated core list in `var`, empty when unset. An entry that is not a core index
/// (a range such as `2-5` included) is skipped with a warning.
pub fn cores_from_env(var: &str) -> Vec<usize> {
    let Ok(spec) = std::env::var(var) else {
        return Vec::new();
    };
    let (cores, skipped) = parse_cores(&spec);
    if !skipped.is_empty() {
        log::warn!(
            "{var}='{spec}': skipped {skipped:?} — entries must be single core indices below {MAX_CORES}"
        );
    }
    cores
}

fn parse_cores(spec: &str) -> (Vec<usize>, Vec<&str>) {
    let (mut cores, mut skipped) = (Vec::new(), Vec::new());
    for entry in spec.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        match entry.parse() {
            Ok(core) if core < MAX_CORES => cores.push(core),
            _ => skipped.push(entry),
        }
    }
    (cores, skipped)
}

/// Confine the calling thread to `cores`; empty leaves its mask alone. A refusal (a container's
/// cpuset, say) is logged and the thread keeps running where it was.
#[cfg(target_os = "linux")]
pub fn pin_current_thread(label: &str, cores: &[usize]) {
    if cores.is_empty() {
        return;
    }
    let mut cpuset: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    for &core in cores.iter().filter(|&&core| core < MAX_CORES) {
        unsafe { libc::CPU_SET(core, &mut cpuset) };
    }
    // pid 0 = the calling thread.
    let rc = unsafe { libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &cpuset) };
    if rc != 0 {
        log::warn!(
            "{label}: sched_setaffinity({cores:?}) failed ({}), affinity unchanged",
            std::io::Error::last_os_error()
        );
    }
}

#[cfg(not(target_os = "linux"))]
pub fn pin_current_thread(_label: &str, _cores: &[usize]) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_core_list_is_trimmed_and_keeps_its_order() {
        assert_eq!(parse_cores("7, 6"), (vec![7, 6], vec![]));
        assert_eq!(parse_cores(""), (vec![], vec![]));
    }

    #[test]
    fn entries_that_are_not_one_core_are_reported() {
        assert_eq!(
            parse_cores("1,2-5,x,1024"),
            (vec![1], vec!["2-5", "x", "1024"])
        );
    }
}
