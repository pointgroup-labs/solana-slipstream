// Shared by every decoder's crate through `include!`, so all of them load, time and report alike.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

struct Shred {
    arrival_ns: u64,
    data: Vec<u8>,
}

/// `(signature, index of the batch whose call returned it)`.
type Emitted = Vec<([u8; 64], usize)>;

struct Pass {
    elapsed: Duration,
    emitted: Emitted,
}

struct Args {
    dataset: String,
    batch: usize,
    passes: usize,
    out: String,
    flags: Vec<String>,
}

impl Args {
    #[allow(dead_code)]
    fn flag(&self, name: &str) -> bool {
        self.flags.iter().any(|f| f == name)
    }
}

fn u32_at(d: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(d[at..at + 4].try_into().unwrap())
}

fn u64_at(d: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(d[at..at + 8].try_into().unwrap())
}

fn load(path: &str) -> Vec<Shred> {
    let d = std::fs::read(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let mut at = 4;
    (0..u32_at(&d, 0))
        .map(|_| {
            let (arrival_ns, len) = (u64_at(&d, at), u32_at(&d, at + 8) as usize);
            at += 12 + len;
            Shred {
                arrival_ns,
                data: d[at - len..at].to_vec(),
            }
        })
        .collect()
}

fn is_data(shred: &[u8]) -> bool {
    matches!(shred[64] & 0xf0, 0x80 | 0x90 | 0xb0)
}

/// Data shreds of the slots the capture holds whole, in order: no loss, so no decoder recovers.
fn complete_slots(shreds: Vec<Shred>) -> Vec<Shred> {
    let mut seen: HashMap<u64, HashSet<u32>> = HashMap::new();
    let mut last: HashMap<u64, u32> = HashMap::new();
    for d in shreds.iter().map(|s| &s.data).filter(|d| is_data(d)) {
        let (slot, index) = (u64_at(d, 65), u32_at(d, 73));
        seen.entry(slot).or_default().insert(index);
        if d[85] & 0xc0 == 0xc0 {
            last.insert(slot, index);
        }
    }
    let mut out: Vec<Shred> = shreds
        .into_iter()
        .filter(|s| {
            let slot = u64_at(&s.data, 65);
            is_data(&s.data)
                && last
                    .get(&slot)
                    .is_some_and(|l| seen[&slot].len() == *l as usize + 1)
        })
        .collect();
    out.sort_by_key(|s| (u64_at(&s.data, 65), u32_at(&s.data, 73)));
    out
}

/// `pass` builds its own input and decoder state, then times only the decode loop.
fn run(name: &str, mut pass: impl FnMut(&Args, &[Shred]) -> Pass) {
    let mut argv = std::env::args().skip(1);
    let mut next = || {
        argv.next()
            .expect("usage: <dataset> <batch> <passes> <out> [flags]")
    };
    let args = Args {
        dataset: next(),
        batch: next().parse().unwrap(),
        passes: next().parse().unwrap(),
        out: next(),
        flags: argv.collect(),
    };
    let mut shreds = load(&args.dataset);
    if args.flag("--complete-slots") {
        shreds = complete_slots(shreds);
    }

    let warmup = pass(&args, &shreds);
    let mut emitted = Vec::with_capacity(warmup.emitted.len() * 76);
    for (signature, batch) in &warmup.emitted {
        let last = ((batch + 1) * args.batch).min(shreds.len()) - 1;
        emitted.extend_from_slice(signature);
        emitted.extend_from_slice(&(last as u32).to_le_bytes());
        emitted.extend_from_slice(&shreds[last].arrival_ns.to_le_bytes());
    }
    std::fs::write(&args.out, emitted).unwrap();

    let ns: Vec<String> = (0..args.passes)
        .map(|_| pass(&args, &shreds).elapsed.as_nanos().to_string())
        .collect();
    println!(
        r#"{{"decoder":"{name}","shreds":{},"pass_ns":[{}]}}"#,
        shreds.len(),
        ns.join(",")
    );
}
