//! Reed-Solomon encoder over GF(2^8). Translated from `New`, `Encode`,
//! `Verify`, `Reconstruct`, and `codeSomeShards` in klauspost's
//! [`reedsolomon.go`](https://github.com/klauspost/reedsolomon/blob/master/reedsolomon.go).
//! Omits the streaming API and the inversion-tree cache; Sia only needs the
//! synchronous, in-memory codec.

use crate::error::{Error, Result};
use crate::galois::{dot_slices, inv, mul, mul_slice_xor};
use crate::matrix::Matrix;

/// Reed-Solomon encoder.
#[derive(Debug)]
pub struct ReedSolomon {
    data_shards: usize,
    parity_shards: usize,
    matrix: Matrix,
}

impl ReedSolomon {
    /// Vandermonde encoding matrix. Wire-compatible with klauspost's `New()`.
    pub fn new(data_shards: usize, parity_shards: usize) -> Result<Self> {
        let total = check_counts(data_shards, parity_shards)?;
        Ok(Self::with_matrix(
            data_shards,
            parity_shards,
            Matrix::vandermonde_encoding(data_shards, total)?,
        ))
    }

    /// Cauchy encoding matrix. Same algebraic guarantees as [`new`](Self::new)
    /// but produces different parity bytes; not wire-compatible.
    pub fn new_cauchy(data_shards: usize, parity_shards: usize) -> Result<Self> {
        let total = check_counts(data_shards, parity_shards)?;
        Ok(Self::with_matrix(
            data_shards,
            parity_shards,
            Matrix::cauchy(data_shards, total),
        ))
    }

    fn with_matrix(data_shards: usize, parity_shards: usize, matrix: Matrix) -> Self {
        Self {
            data_shards,
            parity_shards,
            matrix,
        }
    }

    fn parity_rows(&self) -> Vec<&[u8]> {
        (self.data_shards..self.total_shards())
            .map(|r| self.matrix.row(r))
            .collect()
    }

    #[inline]
    pub fn data_shards(&self) -> usize {
        self.data_shards
    }

    #[inline]
    pub fn parity_shards(&self) -> usize {
        self.parity_shards
    }

    #[inline]
    pub fn total_shards(&self) -> usize {
        self.data_shards + self.parity_shards
    }

    /// Encodes parity shards in-place. `shards` must have length
    /// `total_shards()`; the last `parity_shards` slots are overwritten.
    pub fn encode<T>(&self, shards: &mut [T]) -> Result<()>
    where
        T: AsRef<[u8]> + AsMut<[u8]>,
    {
        let shard_size = check_shards(shards, self.total_shards())?;
        if self.parity_shards == 0 {
            return Ok(());
        }

        let (inputs, outputs) = shards.split_at_mut(self.data_shards);
        let input_slices: Vec<&[u8]> = inputs
            .iter()
            .map(|s| {
                let s = s.as_ref();
                &s[..shard_size]
            })
            .collect();
        let output_slices: Vec<&mut [u8]> = outputs
            .iter_mut()
            .map(|s| &mut s.as_mut()[..shard_size])
            .collect();

        code_some_shards(&self.parity_rows(), &input_slices, output_slices);
        Ok(())
    }

    /// Returns `true` iff the parity shards match a re-encode of the data.
    pub fn verify<T>(&self, shards: &[T]) -> Result<bool>
    where
        T: AsRef<[u8]>,
    {
        let shard_size = check_shards(shards, self.total_shards())?;
        if self.parity_shards == 0 {
            return Ok(true);
        }

        let input_slices: Vec<&[u8]> = shards[..self.data_shards]
            .iter()
            .map(|s| &s.as_ref()[..shard_size])
            .collect();
        let expected: Vec<&[u8]> = shards[self.data_shards..]
            .iter()
            .map(|s| &s.as_ref()[..shard_size])
            .collect();

        let mut scratch: Vec<Vec<u8>> = (0..self.parity_shards)
            .map(|_| vec![0u8; shard_size])
            .collect();
        {
            let scratch_refs: Vec<&mut [u8]> =
                scratch.iter_mut().map(|s| s.as_mut_slice()).collect();
            code_some_shards(&self.parity_rows(), &input_slices, scratch_refs);
        }

        Ok(scratch.iter().zip(expected).all(|(a, b)| a.as_slice() == b))
    }

    /// Reconstructs all missing (`None`) shards in place. Present shards
    /// must have matching length. Mirrors klauspost's `Reconstruct`.
    pub fn reconstruct(&self, shards: &mut [Option<Vec<u8>>]) -> Result<()> {
        self.reconstruct_inner(shards, false)
    }

    /// Like [`reconstruct`](Self::reconstruct) but leaves missing parity
    /// shards as `None`. Mirrors klauspost's `ReconstructData`.
    pub fn reconstruct_data(&self, shards: &mut [Option<Vec<u8>>]) -> Result<()> {
        self.reconstruct_inner(shards, true)
    }

    /// Mirrors klauspost's `reconstruct` without the inversion-tree cache.
    /// Data-shard recovery goes through [`solve_missing_data`]; callers that
    /// already hold their shards should prefer
    /// [`reconstruct_data_borrowed`](Self::reconstruct_data_borrowed), which
    /// skips the copy into this method's owned-`Vec` shape.
    ///
    /// [`solve_missing_data`]: Self::solve_missing_data
    fn reconstruct_inner(&self, shards: &mut [Option<Vec<u8>>], data_only: bool) -> Result<()> {
        if shards.len() != self.total_shards() {
            return Err(Error::WrongShardCount {
                expected: self.total_shards(),
                actual: shards.len(),
            });
        }

        let shard_size = shards
            .iter()
            .filter_map(|s| s.as_ref())
            .map(|s| s.len())
            .next()
            .ok_or(Error::TooFewShards {
                present: 0,
                needed: self.data_shards,
            })?;
        if shard_size == 0 {
            return Err(Error::EmptyShard);
        }
        for shard in shards.iter().flatten() {
            if shard.len() != shard_size {
                return Err(Error::ShardSizeMismatch);
            }
        }

        let data_missing = (0..self.data_shards).any(|i| shards[i].is_none());
        let parity_missing = (self.data_shards..self.total_shards()).any(|i| shards[i].is_none());
        if !data_missing && (data_only || !parity_missing) {
            return Ok(());
        }

        let present_count = shards.iter().filter(|s| s.is_some()).count();
        if present_count < self.data_shards {
            return Err(Error::TooFewShards {
                present: present_count,
                needed: self.data_shards,
            });
        }

        if data_missing {
            let present: Vec<Option<&[u8]>> = shards.iter().map(|s| s.as_deref()).collect();
            let recovered = self.solve_missing_data(&present, shard_size)?;
            for (index, shard) in recovered {
                shards[index] = Some(shard);
            }
        }

        if data_only {
            return Ok(());
        }

        let missing_parity: Vec<usize> = (self.data_shards..self.total_shards())
            .filter(|&i| shards[i].is_none())
            .collect();
        if missing_parity.is_empty() {
            return Ok(());
        }
        let coeff_rows: Vec<&[u8]> = missing_parity.iter().map(|&p| self.matrix.row(p)).collect();

        let input_slices: Vec<&[u8]> = (0..self.data_shards)
            .map(|i| shards[i].as_ref().unwrap().as_slice())
            .collect();

        let mut outputs: Vec<Vec<u8>> = (0..missing_parity.len())
            .map(|_| vec![0u8; shard_size])
            .collect();
        {
            let out_refs: Vec<&mut [u8]> = outputs.iter_mut().map(|s| s.as_mut_slice()).collect();
            code_some_shards(&coeff_rows, &input_slices, out_refs);
        }
        for (&p, out) in missing_parity.iter().zip(outputs) {
            shards[p] = Some(out);
        }
        Ok(())
    }

    /// Recovers the `m` missing data shards by solving an m-by-m system rather
    /// than inverting the k-by-k decode matrix.
    ///
    /// The generator is systematic, so parity shard `j` is `c_j = Σ_i A[j][i]·d_i`.
    /// Taking `m` present parity rows and moving the known data to the right
    /// leaves `B·d_M = [A_known | I]·[d_known ; c]`, with `B` the block of `A` at
    /// those rows and the missing columns. Reducing `[B | A_known | I]` therefore
    /// yields the decode coefficients directly, and the shards are read in a
    /// single multiply-accumulate of `m·k` slices; forming the right-hand side
    /// and then applying `B⁻¹` costs `m·(k + m)`.
    ///
    /// `B` is never singular: any `k` rows of the generator are independent, so
    /// every square block of its parity part is invertible.
    fn solve_missing_data(
        &self,
        present: &[Option<&[u8]>],
        shard_size: usize,
    ) -> Result<Vec<(usize, Vec<u8>)>> {
        let k = self.data_shards;
        let (known, missing): (Vec<usize>, Vec<usize>) =
            (0..k).partition(|&i| present[i].is_some());
        let m = missing.len();
        if m == 0 {
            return Ok(Vec::new());
        }
        let parity_rows: Vec<usize> = (k..self.total_shards())
            .filter(|&i| present[i].is_some())
            .take(m)
            .collect();
        if parity_rows.len() < m {
            return Err(Error::TooFewShards {
                present: known.len() + parity_rows.len(),
                needed: k,
            });
        }

        let mut system = Matrix::zero_padded(m, m + k);
        for (r, &j) in parity_rows.iter().enumerate() {
            let row = self.matrix.row(j);
            for (c, &i) in missing.iter().chain(&known).enumerate() {
                system.set(r, c, row[i]);
            }
            system.set(r, k + r, 1);
        }
        system.reduce()?;

        let inputs: Vec<&[u8]> = known
            .iter()
            .chain(&parity_rows)
            .filter_map(|&i| present[i])
            .collect();
        let coeff_rows: Vec<&[u8]> = (0..m).map(|r| &system.row(r)[m..m + k]).collect();
        let mut outputs: Vec<Vec<u8>> = (0..m).map(|_| vec![0u8; shard_size]).collect();
        let out_refs: Vec<&mut [u8]> = outputs.iter_mut().map(|s| s.as_mut_slice()).collect();
        code_some_shards(&coeff_rows, &inputs, out_refs);
        Ok(missing.into_iter().zip(outputs).collect())
    }

    /// Recovers only the missing data shards, borrowing the present ones.
    ///
    /// [`reconstruct_data`](Self::reconstruct_data) takes `&mut [Option<Vec<u8>>]`,
    /// which forces a caller holding shards in its own storage to copy every
    /// present shard into a fresh `Vec` first. This entry point reads them where
    /// they already live and allocates only what it recovers.
    ///
    /// `present[i]` is the shard at index `i`, or `None` if it was not received.
    /// Returns `(index, shard)` for each recovered data shard.
    pub fn reconstruct_data_borrowed(
        &self,
        present: &[Option<&[u8]>],
    ) -> Result<Vec<(usize, Vec<u8>)>> {
        if present.len() != self.total_shards() {
            return Err(Error::WrongShardCount {
                expected: self.total_shards(),
                actual: present.len(),
            });
        }

        let shard_size =
            present
                .iter()
                .flatten()
                .map(|s| s.len())
                .next()
                .ok_or(Error::TooFewShards {
                    present: 0,
                    needed: self.data_shards,
                })?;
        if shard_size == 0 {
            return Err(Error::EmptyShard);
        }
        if present.iter().flatten().any(|s| s.len() != shard_size) {
            return Err(Error::ShardSizeMismatch);
        }

        let present_count = present.iter().filter(|s| s.is_some()).count();
        if present_count < self.data_shards {
            return Err(Error::TooFewShards {
                present: present_count,
                needed: self.data_shards,
            });
        }

        self.solve_missing_data(present, shard_size)
    }

    /// Does all but the last step of a recovery that is exactly one shard short.
    ///
    /// With `k - 1` shards the missing data has one degree of freedom left, so every missing
    /// shard but one is `base + factor · free`. [`finish_data`](Self::finish_data) then needs
    /// about `k + m` slice multiplies once the last shard is in, where solving from scratch needs
    /// `m · k` and a matrix reduction.
    pub fn prepare_data(&self, present: &[Option<&[u8]>]) -> Result<PreparedData> {
        self.check_count(present)?;
        let shard_size = common_size(present)?;
        let k = self.data_shards;
        let (known, mut missing): (Vec<usize>, Vec<usize>) =
            (0..k).partition(|&i| present[i].is_some());
        let parity_rows: Vec<usize> = (k..self.total_shards())
            .filter(|&i| present[i].is_some())
            .collect();
        if known.len() + parity_rows.len() + 1 != k {
            return Err(Error::WrongShardCount {
                expected: k - 1,
                actual: known.len() + parity_rows.len(),
            });
        }
        let free = missing.pop().ok_or(Error::EmptyShard)?;
        let m = missing.len();
        if m == 0 {
            return Ok(PreparedData {
                free,
                shard_size,
                rows: Vec::new(),
            });
        }

        let mut system = Matrix::zero_padded(m, m + k);
        for (r, &j) in parity_rows.iter().enumerate() {
            let row = self.matrix.row(j);
            let columns = missing.iter().chain(&known).chain([&free]);
            for (c, &i) in columns.enumerate() {
                system.set(r, c, row[i]);
            }
            system.set(r, k + r, 1);
        }
        // Columns: missing (m) | known | free | identity (m), and m + known + 1 == k.
        system.reduce()?;

        let inputs: Vec<&[u8]> = known
            .iter()
            .chain(&parity_rows)
            .filter_map(|&i| present[i])
            .collect();
        let free_column = m + known.len();
        let coeffs: Vec<Vec<u8>> = (0..m)
            .map(|r| {
                let row = system.row(r);
                [&row[m..free_column], &row[k..k + m]].concat()
            })
            .collect();
        let coeff_rows: Vec<&[u8]> = coeffs.iter().map(Vec::as_slice).collect();
        let mut bases: Vec<Vec<u8>> = (0..m).map(|_| vec![0u8; shard_size]).collect();
        let out_refs: Vec<&mut [u8]> = bases.iter_mut().map(Vec::as_mut_slice).collect();
        code_some_shards(&coeff_rows, &inputs, out_refs);

        let rows = missing
            .into_iter()
            .zip(bases)
            .enumerate()
            .map(|(r, (index, base))| PreparedRow {
                index,
                factor: system.get(r, free_column),
                base,
            })
            .collect();
        Ok(PreparedData {
            free,
            shard_size,
            rows,
        })
    }

    /// Completes [`prepare_data`](Self::prepare_data) with shard `last`, which was absent then.
    /// `present` is the same set plus `last`; the result is what
    /// [`reconstruct_data_borrowed`](Self::reconstruct_data_borrowed) returns for it.
    pub fn finish_data(
        &self,
        prepared: PreparedData,
        present: &[Option<&[u8]>],
        last: usize,
    ) -> Result<Vec<(usize, Vec<u8>)>> {
        self.check_count(present)?;
        let PreparedData {
            free,
            shard_size,
            mut rows,
        } = prepared;
        if common_size(present)? != shard_size {
            return Err(Error::ShardSizeMismatch);
        }
        let value = present[last].ok_or(Error::EmptyShard)?;

        let mut free_shard = vec![0u8; shard_size];
        if last == free {
            free_shard.copy_from_slice(value);
        } else if let Some(row) = rows.iter().find(|row| row.index == last) {
            let scale = inverse(row.factor)?;
            dot_slices(&[scale, scale], &[value, &row.base], &mut free_shard);
        } else if last >= self.data_shards {
            let parity = self.matrix.row(last);
            let factor = rows.iter().fold(parity[free], |sum, row| {
                sum ^ mul(parity[row.index], row.factor)
            });
            let scale = inverse(factor)?;
            let mut coeffs = vec![scale];
            let mut inputs = vec![value];
            for row in &rows {
                coeffs.push(mul(scale, parity[row.index]));
                inputs.push(&row.base);
            }
            for (i, shard) in present[..self.data_shards].iter().enumerate() {
                if let Some(shard) = shard
                    && i != free
                    && rows.iter().all(|row| row.index != i)
                {
                    coeffs.push(mul(scale, parity[i]));
                    inputs.push(shard);
                }
            }
            dot_slices(&coeffs, &inputs, &mut free_shard);
        } else {
            return Err(Error::SingularMatrix);
        }

        rows.retain(|row| present[row.index].is_none());
        for row in &mut rows {
            mul_slice_xor(row.factor, &free_shard, &mut row.base);
        }
        let mut recovered: Vec<_> = rows.into_iter().map(|row| (row.index, row.base)).collect();
        if present[free].is_none() {
            recovered.push((free, free_shard));
        }
        Ok(recovered)
    }

    fn check_count(&self, present: &[Option<&[u8]>]) -> Result<()> {
        if present.len() != self.total_shards() {
            return Err(Error::WrongShardCount {
                expected: self.total_shards(),
                actual: present.len(),
            });
        }
        Ok(())
    }
}

/// A recovery one shard short of solvable — see [`ReedSolomon::prepare_data`].
#[derive(Debug, Clone)]
pub struct PreparedData {
    free: usize,
    shard_size: usize,
    rows: Vec<PreparedRow>,
}

/// Missing data shard `index` is `base + factor · free`.
#[derive(Debug, Clone)]
struct PreparedRow {
    index: usize,
    factor: u8,
    base: Vec<u8>,
}

fn inverse(a: u8) -> Result<u8> {
    match inv(a) {
        0 => Err(Error::SingularMatrix),
        inverse => Ok(inverse),
    }
}

fn common_size(present: &[Option<&[u8]>]) -> Result<usize> {
    let mut sizes = present.iter().flatten().map(|s| s.len());
    let size = sizes.next().ok_or(Error::EmptyShard)?;
    if size == 0 {
        return Err(Error::EmptyShard);
    }
    if sizes.any(|s| s != size) {
        return Err(Error::ShardSizeMismatch);
    }
    Ok(size)
}

/// Working-set block. Sized to fit one block per shard plus MUL_TABLE in L2;
/// must be a multiple of the 64-byte cacheline.
const BLOCK_SIZE: usize = 32 * 1024;
const _: () = assert!(
    BLOCK_SIZE.is_multiple_of(64),
    "BLOCK_SIZE must be a multiple of 64"
);

/// Cache-blocked port of klauspost's `codeSomeShards`. For each output row r,
/// outputs[r] = sum over c of matrix_rows[r][c] * inputs[c] in GF(2^8).
fn code_some_shards(matrix_rows: &[&[u8]], inputs: &[&[u8]], outputs: Vec<&mut [u8]>) {
    if outputs.is_empty() {
        return;
    }
    let len = inputs.first().map(|s| s.len()).unwrap_or(0);
    if len == 0 {
        return;
    }

    #[cfg(all(feature = "parallel", not(target_arch = "wasm32")))]
    {
        let n_blocks = len.div_ceil(BLOCK_SIZE);
        let n_threads = rayon::current_num_threads().max(1);
        if n_blocks >= n_threads {
            code_some_shards_blocked_par(matrix_rows, inputs, outputs, len);
            return;
        }
        // Row-major fallback when blocks alone don't fill the thread pool.
        if outputs.len() > 1 && n_blocks * outputs.len() >= n_threads * 2 {
            code_some_shards_rows_par(matrix_rows, inputs, outputs);
            return;
        }
    }

    #[cfg(not(any(
        all(feature = "parallel", not(target_arch = "wasm32")),
        feature = "simd"
    )))]
    return process_block(matrix_rows, inputs, outputs);

    #[cfg(any(
        all(feature = "parallel", not(target_arch = "wasm32")),
        feature = "simd"
    ))]
    return code_some_shards_blocked_seq(matrix_rows, inputs, outputs, len);
}

#[cfg(all(feature = "parallel", not(target_arch = "wasm32")))]
fn code_some_shards_rows_par(matrix_rows: &[&[u8]], inputs: &[&[u8]], outputs: Vec<&mut [u8]>) {
    use rayon::prelude::*;
    outputs.into_par_iter().enumerate().for_each(|(r, out)| {
        let coeffs = core::slice::from_ref(&matrix_rows[r]);
        let mut start = 0;
        while start < out.len() {
            let end = (start + BLOCK_SIZE).min(out.len());
            let in_block: Vec<&[u8]> = inputs.iter().map(|s| &s[start..end]).collect();
            let mut out_block: [&mut [u8]; 1] = [&mut out[start..end]];
            process_block(coeffs, &in_block, &mut out_block[..]);
            start = end;
        }
    });
}

#[cfg(any(
    all(feature = "parallel", not(target_arch = "wasm32")),
    feature = "simd"
))]
fn code_some_shards_blocked_seq(
    matrix_rows: &[&[u8]],
    inputs: &[&[u8]],
    mut outputs: Vec<&mut [u8]>,
    len: usize,
) {
    let mut start = 0;
    while start < len {
        let end = (start + BLOCK_SIZE).min(len);
        let in_block: Vec<&[u8]> = inputs.iter().map(|s| &s[start..end]).collect();
        let mut out_block: Vec<&mut [u8]> =
            outputs.iter_mut().map(|o| &mut o[start..end]).collect();
        process_block(matrix_rows, &in_block, &mut out_block);
        start = end;
    }
}

#[cfg(all(feature = "parallel", not(target_arch = "wasm32")))]
fn code_some_shards_blocked_par(
    matrix_rows: &[&[u8]],
    inputs: &[&[u8]],
    mut outputs: Vec<&mut [u8]>,
    len: usize,
) {
    use rayon::prelude::*;

    let n_blocks = len.div_ceil(BLOCK_SIZE);
    let n_outputs = outputs.len();

    // Transpose to [block][output] so each rayon task owns one block of every
    // output shard.
    let mut chunked: Vec<Vec<&mut [u8]>> = (0..n_blocks)
        .map(|_| Vec::with_capacity(n_outputs))
        .collect();
    for out in outputs.iter_mut() {
        for (i, chunk) in out.chunks_mut(BLOCK_SIZE).enumerate() {
            chunked[i].push(chunk);
        }
    }

    chunked
        .into_par_iter()
        .enumerate()
        .for_each(|(block_idx, mut block_outs)| {
            let start = block_idx * BLOCK_SIZE;
            let end = start + block_outs[0].len();
            let in_block: Vec<&[u8]> = inputs.iter().map(|s| &s[start..end]).collect();
            process_block(matrix_rows, &in_block, &mut block_outs);
        });
}

/// Process one block. Callers pre-slice so every input and output here has
/// the same length.
#[inline(always)]
fn process_block<'a, O: AsMut<[&'a mut [u8]]>>(
    matrix_rows: &[&[u8]],
    inputs: &[&[u8]],
    mut outputs: O,
) {
    for (coeffs, out_chunk) in matrix_rows.iter().zip(outputs.as_mut()) {
        dot_slices(&coeffs[..inputs.len()], inputs, out_chunk);
    }
}

fn check_counts(data_shards: usize, parity_shards: usize) -> Result<usize> {
    if data_shards == 0 || data_shards + parity_shards > 256 {
        return Err(Error::InvalidShardCounts {
            data: data_shards,
            parity: parity_shards,
        });
    }
    Ok(data_shards + parity_shards)
}

fn check_shards<T: AsRef<[u8]>>(shards: &[T], expected: usize) -> Result<usize> {
    if shards.len() != expected {
        return Err(Error::WrongShardCount {
            expected,
            actual: shards.len(),
        });
    }
    let size = shards[0].as_ref().len();
    if size == 0 {
        return Err(Error::EmptyShard);
    }
    for s in &shards[1..] {
        if s.as_ref().len() != size {
            return Err(Error::ShardSizeMismatch);
        }
    }
    Ok(size)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rand_shard(seed: u8, len: usize) -> Vec<u8> {
        // Deterministic, no rand dep needed.
        (0..len)
            .map(|i| seed.wrapping_mul(31).wrapping_add(i as u8))
            .collect()
    }

    // Verbatim port of klauspost's
    // [`TestOneEncode`](https://github.com/klauspost/reedsolomon/blob/master/reedsolomon_test.go).
    #[test]
    fn klauspost_one_encode_golden() {
        let rs = ReedSolomon::new(5, 5).unwrap();
        let mut shards: Vec<Vec<u8>> = vec![
            vec![0, 1],
            vec![4, 5],
            vec![2, 3],
            vec![6, 7],
            vec![8, 9],
            vec![0, 0],
            vec![0, 0],
            vec![0, 0],
            vec![0, 0],
            vec![0, 0],
        ];
        rs.encode(&mut shards).unwrap();
        assert_eq!(shards[5], vec![12, 13], "parity shard 0 (#5) mismatch");
        assert_eq!(shards[6], vec![10, 11], "parity shard 1 (#6) mismatch");
        assert_eq!(shards[7], vec![14, 15], "parity shard 2 (#7) mismatch");
        assert_eq!(shards[8], vec![90, 91], "parity shard 3 (#8) mismatch");
        assert_eq!(shards[9], vec![94, 95], "parity shard 4 (#9) mismatch");
    }

    #[test]
    fn encode_then_verify() {
        let rs = ReedSolomon::new(4, 3).unwrap();
        let mut shards: Vec<Vec<u8>> = (0..7)
            .map(|i| {
                if i < 4 {
                    rand_shard(i + 1, 128)
                } else {
                    vec![0u8; 128]
                }
            })
            .collect();
        rs.encode(&mut shards).unwrap();
        assert!(rs.verify(&shards).unwrap());
    }

    #[test]
    fn a_prepared_recovery_matches_the_full_solve_for_every_last_shard() {
        for (k, parity) in [(32, 32), (5, 3), (1, 1)] {
            let rs = ReedSolomon::new(k, parity).unwrap();
            let total = k + parity;
            let mut state = 1u64;
            let mut next = || {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                state >> 33
            };
            let mut shards: Vec<Vec<u8>> = (0..total)
                .map(|_| (0..987).map(|_| next() as u8).collect())
                .collect();
            rs.encode(&mut shards).unwrap();

            for _ in 0..8 {
                let mut order: Vec<usize> = (0..total).collect();
                for i in (1..total).rev() {
                    order.swap(i, next() as usize % (i + 1));
                }
                let mut present: Vec<Option<&[u8]>> = vec![None; total];
                for &i in &order[..k - 1] {
                    present[i] = Some(&shards[i]);
                }
                if present.iter().all(Option::is_none) {
                    continue;
                }
                for &last in &order[k - 1..] {
                    let prepared = rs.prepare_data(&present).unwrap();
                    let mut with_last = present.clone();
                    with_last[last] = Some(&shards[last]);
                    // Another shard may land in the same batch as the last one needed.
                    let extra = order[k - 1..].iter().copied().find(|&i| i != last);
                    for also in [None, extra] {
                        let mut now = with_last.clone();
                        if let Some(also) = also {
                            now[also] = Some(&shards[also]);
                        }
                        let got = rs.finish_data(prepared.clone(), &now, last).unwrap();
                        let missing: Vec<usize> = (0..k).filter(|&i| now[i].is_none()).collect();
                        assert_eq!(got.iter().map(|r| r.0).collect::<Vec<_>>(), missing);
                        assert!(got.iter().all(|(i, shard)| *shard == shards[*i]));
                    }
                }
            }
        }
    }

    #[test]
    fn preparing_needs_exactly_one_shard_short() {
        let rs = ReedSolomon::new(4, 2).unwrap();
        let shard = [1u8; 8];
        for held in [2, 4] {
            let present: Vec<Option<&[u8]>> =
                (0..6).map(|i| (i < held).then_some(&shard[..])).collect();
            assert!(rs.prepare_data(&present).is_err());
        }
    }

    #[test]
    fn verify_fails_after_corruption() {
        let rs = ReedSolomon::new(4, 3).unwrap();
        const TOTAL: usize = 7;
        const SIZE: usize = 32;
        let mut shards: Vec<Vec<u8>> = (0..TOTAL)
            .map(|i| {
                if i < 4 {
                    rand_shard((i + 1) as u8, SIZE)
                } else {
                    vec![0u8; SIZE]
                }
            })
            .collect();
        rs.encode(&mut shards).unwrap();
        assert!(
            rs.verify(&shards).unwrap(),
            "freshly encoded shards must verify"
        );

        for shard_idx in 0..TOTAL {
            for byte_idx in 0..SIZE {
                shards[shard_idx][byte_idx] ^= 0xFF;
                assert!(
                    !rs.verify(&shards).unwrap(),
                    "verify accepted corruption at shard={shard_idx} byte={byte_idx}"
                );
                shards[shard_idx][byte_idx] ^= 0xFF;
            }
        }
        assert!(
            rs.verify(&shards).unwrap(),
            "unflipped shards must still verify"
        );
    }

    #[test]
    fn reconstruct_one_missing_data() {
        let rs = ReedSolomon::new(4, 3).unwrap();
        let mut shards: Vec<Vec<u8>> = (0..7)
            .map(|i| {
                if i < 4 {
                    rand_shard(i + 1, 64)
                } else {
                    vec![0u8; 64]
                }
            })
            .collect();
        rs.encode(&mut shards).unwrap();
        let original = shards.clone();

        let mut opt: Vec<Option<Vec<u8>>> = shards.into_iter().map(Some).collect();
        opt[2] = None;
        rs.reconstruct(&mut opt).unwrap();
        let rebuilt: Vec<Vec<u8>> = opt.into_iter().map(|s| s.unwrap()).collect();
        assert_eq!(rebuilt, original);
    }

    #[test]
    fn reconstruct_max_failures() {
        // Recover from `parity_shards` total drops (mix of data and parity).
        let rs = ReedSolomon::new(5, 3).unwrap();
        let mut shards: Vec<Vec<u8>> = (0..8)
            .map(|i| {
                if i < 5 {
                    rand_shard(i + 1, 200)
                } else {
                    vec![0u8; 200]
                }
            })
            .collect();
        rs.encode(&mut shards).unwrap();
        let original = shards.clone();

        let mut opt: Vec<Option<Vec<u8>>> = shards.into_iter().map(Some).collect();
        opt[1] = None;
        opt[6] = None;
        opt[7] = None;
        rs.reconstruct(&mut opt).unwrap();
        let rebuilt: Vec<Vec<u8>> = opt.into_iter().map(|s| s.unwrap()).collect();
        assert_eq!(rebuilt, original);
    }

    /// Every missing count from 1 to k, with the parity rows that survive varied,
    /// at the shard sizes Merkle shreds use.
    #[test]
    fn borrowed_reconstruction_restores_every_missing_count() {
        for (k, p, size) in [(32, 32, 987), (32, 32, 923), (17, 20, 40), (3, 5, 1)] {
            let rs = ReedSolomon::new(k, p).unwrap();
            let mut shards: Vec<Vec<u8>> = (0..k + p)
                .map(|i| rand_shard((i as u8).wrapping_mul(37) ^ 0x5B, size))
                .collect();
            rs.encode(&mut shards).unwrap();
            for m in 1..=k.min(p) {
                let mut present: Vec<Option<&[u8]>> =
                    shards.iter().map(|s| Some(s.as_slice())).collect();
                for i in 0..m {
                    present[(i * 5 + m) % k] = None;
                }
                let lost = present.iter().filter(|s| s.is_none()).count();
                for i in 0..p - lost {
                    present[k + (i * 7 + m) % p] = None;
                }
                let rebuilt = rs.reconstruct_data_borrowed(&present).unwrap();
                assert_eq!(rebuilt.len(), lost, "k={k} m={m}");
                for (i, shard) in rebuilt {
                    assert_eq!(shard, shards[i], "k={k} m={m} shard={i}");
                }
            }
        }
    }

    #[test]
    fn reconstruct_too_few_shards() {
        let rs = ReedSolomon::new(4, 2).unwrap();
        let mut shards: Vec<Vec<u8>> = (0..6)
            .map(|i| {
                if i < 4 {
                    rand_shard(i + 1, 16)
                } else {
                    vec![0u8; 16]
                }
            })
            .collect();
        rs.encode(&mut shards).unwrap();
        let mut opt: Vec<Option<Vec<u8>>> = shards.into_iter().map(Some).collect();
        opt[0] = None;
        opt[1] = None;
        opt[2] = None;
        assert!(matches!(
            rs.reconstruct(&mut opt),
            Err(Error::TooFewShards { .. })
        ));
    }

    #[test]
    fn zero_parity_shards() {
        let rs = ReedSolomon::new(3, 0).unwrap();
        let mut shards: Vec<Vec<u8>> = (0..3).map(|i| rand_shard(i + 1, 8)).collect();
        rs.encode(&mut shards).unwrap();
        assert!(rs.verify(&shards).unwrap());
    }

    #[test]
    fn wrong_shard_count_rejected() {
        let rs = ReedSolomon::new(3, 2).unwrap();
        let mut shards: Vec<Vec<u8>> = (0..4).map(|_| vec![0u8; 8]).collect();
        assert!(matches!(
            rs.encode(&mut shards),
            Err(Error::WrongShardCount {
                expected: 5,
                actual: 4
            })
        ));
    }

    #[test]
    fn shard_size_mismatch_rejected() {
        let rs = ReedSolomon::new(2, 1).unwrap();
        let mut shards: Vec<Vec<u8>> = vec![vec![0u8; 8], vec![0u8; 9], vec![0u8; 8]];
        assert!(matches!(
            rs.encode(&mut shards),
            Err(Error::ShardSizeMismatch)
        ));
    }

    #[test]
    fn invalid_shard_counts_rejected() {
        assert!(matches!(
            ReedSolomon::new(0, 1),
            Err(Error::InvalidShardCounts { .. })
        ));
        assert!(matches!(
            ReedSolomon::new(200, 100),
            Err(Error::InvalidShardCounts { .. })
        ));
    }
}
