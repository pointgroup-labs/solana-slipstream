//! Row-major matrix over GF(2^8). Ports `newMatrix`, `identityMatrix`,
//! `vandermonde`, `buildMatrix`, `buildMatrixCauchy`, `Multiply`, `SubMatrix`,
//! and `Invert` from klauspost/reedsolomon's
//! [`matrix.go`](https://github.com/klauspost/reedsolomon/blob/master/matrix.go).
//! Elimination differs: it runs on whole rows through the SIMD slice kernels.

use crate::error::{Error, Result};
use crate::galois::{INV_TABLE, MUL_TABLE, exp, mul_slice, mul_slice_xor};

/// Rows handed to [`Matrix::reduce`] are zero-padded to a multiple of this, so
/// the slice kernels never fall back to their sub-vector path.
const ROW_ALIGN: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Matrix {
    rows: usize,
    cols: usize,
    data: Vec<u8>,
}

impl Matrix {
    pub fn zero(rows: usize, cols: usize) -> Self {
        assert!(rows > 0 && cols > 0, "matrix dimensions must be positive");
        Self {
            rows,
            cols,
            data: vec![0u8; rows * cols],
        }
    }

    #[cfg(test)]
    pub fn identity(n: usize) -> Self {
        let mut m = Self::zero(n, n);
        for i in 0..n {
            m.set(i, i, 1);
        }
        m
    }

    /// klauspost's [`buildMatrix`]: Vandermonde times the inverse of its own
    /// top k-by-k block, so the result has identity on top.
    ///
    /// [`buildMatrix`]: https://github.com/klauspost/reedsolomon/blob/master/matrix.go
    pub fn vandermonde_encoding(data_shards: usize, total_shards: usize) -> Result<Self> {
        let v = Self::vandermonde_raw(total_shards, data_shards);
        let top = v.sub_matrix(0, 0, data_shards, data_shards);
        let top_inv = top.invert()?;
        v.multiply(&top_inv)
    }

    fn vandermonde_raw(rows: usize, cols: usize) -> Self {
        let mut m = Self::zero(rows, cols);
        for r in 0..rows {
            for c in 0..cols {
                m.set(r, c, exp(r as u8, c));
            }
        }
        m
    }

    /// klauspost's [`buildMatrixCauchy`]: identity on top, `INV_TABLE[r ^ c]`
    /// on the parity rows. Cheaper than Vandermonde (no inversion), different
    /// parity bytes, not wire-compatible.
    ///
    /// [`buildMatrixCauchy`]: https://github.com/klauspost/reedsolomon/blob/master/matrix.go
    pub fn cauchy(data_shards: usize, total_shards: usize) -> Self {
        let mut m = Self::zero(total_shards, data_shards);
        for r in 0..total_shards {
            for c in 0..data_shards {
                let v = if r < data_shards {
                    if r == c { 1 } else { 0 }
                } else {
                    INV_TABLE[(r ^ c) & 0xff]
                };
                m.set(r, c, v);
            }
        }
        m
    }

    #[inline(always)]
    pub fn get(&self, r: usize, c: usize) -> u8 {
        self.data[r * self.cols + c]
    }

    #[inline(always)]
    pub fn set(&mut self, r: usize, c: usize, v: u8) {
        self.data[r * self.cols + c] = v;
    }

    #[inline(always)]
    pub fn row(&self, r: usize) -> &[u8] {
        let start = r * self.cols;
        &self.data[start..start + self.cols]
    }

    pub fn multiply(&self, other: &Matrix) -> Result<Matrix> {
        if self.cols != other.rows {
            return Err(Error::SingularMatrix);
        }
        let mut result = Matrix::zero(self.rows, other.cols);
        for r in 0..self.rows {
            for c in 0..other.cols {
                let mut v: u8 = 0;
                for i in 0..self.cols {
                    v ^= MUL_TABLE[self.get(r, i) as usize][other.get(i, c) as usize];
                }
                result.set(r, c, v);
            }
        }
        Ok(result)
    }

    pub fn sub_matrix(&self, rmin: usize, cmin: usize, rmax: usize, cmax: usize) -> Matrix {
        let mut out = Matrix::zero(rmax - rmin, cmax - cmin);
        for r in rmin..rmax {
            for c in cmin..cmax {
                out.set(r - rmin, c - cmin, self.get(r, c));
            }
        }
        out
    }

    /// A zeroed matrix whose rows hold `cols` entries plus [`ROW_ALIGN`] padding.
    pub fn zero_padded(rows: usize, cols: usize) -> Self {
        Self::zero(rows, cols.next_multiple_of(ROW_ALIGN))
    }

    pub fn invert(&self) -> Result<Matrix> {
        if self.rows != self.cols {
            return Err(Error::SingularMatrix);
        }
        let n = self.rows;
        let mut work = Self::zero_padded(n, 2 * n);
        for r in 0..n {
            let start = r * work.cols;
            work.data[start..start + n].copy_from_slice(self.row(r));
            work.set(r, n + r, 1);
        }
        work.reduce()?;
        Ok(work.sub_matrix(0, n, n, 2 * n))
    }

    /// Gauss-Jordan on the leading `rows`-by-`rows` block `B`: turns `[B | X]`
    /// into `[I | B⁻¹·X]`. XOR is subtraction in char 2.
    pub fn reduce(&mut self) -> Result<()> {
        debug_assert!(self.cols >= self.rows);
        let cols = self.cols;
        let mut pivot = vec![0u8; cols];
        for p in 0..self.rows {
            let found = (p..self.rows)
                .find(|&r| self.get(r, p) != 0)
                .ok_or(Error::SingularMatrix)?;
            if found != p {
                let (head, tail) = self.data.split_at_mut(found * cols);
                head[p * cols..(p + 1) * cols].swap_with_slice(&mut tail[..cols]);
            }
            let scale = INV_TABLE[self.get(p, p) as usize];
            mul_slice(scale, self.row(p), &mut pivot);
            for (r, row) in self.data.chunks_exact_mut(cols).enumerate() {
                if r == p {
                    row.copy_from_slice(&pivot);
                } else if row[p] != 0 {
                    mul_slice_xor(row[p], &pivot, row);
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_inverse_is_self() {
        let i = Matrix::identity(5);
        let inv = i.invert().unwrap();
        assert_eq!(i, inv);
    }

    #[test]
    fn invert_round_trip() {
        let full = Matrix::cauchy(4, 8);
        let parity = full.sub_matrix(4, 0, 8, 4);
        let inv = parity.invert().unwrap();
        let product = parity.multiply(&inv).unwrap();
        assert_eq!(product, Matrix::identity(4));
    }

    #[test]
    fn invert_swaps_in_a_pivot_from_a_later_row() {
        let m = from_rows(&[&[0, 0, 5], &[0, 7, 1], &[3, 2, 9]]);
        let inv = m.invert().unwrap();
        assert_eq!(m.multiply(&inv).unwrap(), Matrix::identity(3));
        assert_eq!(inv.multiply(&m).unwrap(), Matrix::identity(3));
    }

    #[test]
    fn vandermonde_top_is_identity() {
        let m = Matrix::vandermonde_encoding(5, 10).unwrap();
        for r in 0..5 {
            for c in 0..5 {
                assert_eq!(m.get(r, c), if r == c { 1 } else { 0 });
            }
        }
    }

    #[test]
    fn vandermonde_any_square_submatrix_is_invertible() {
        let data = 4;
        let m = Matrix::vandermonde_encoding(data, data + 6).unwrap();
        let mut sub = Matrix::zero(data, data);
        for (i, &r) in [1usize, 3, 7, 9].iter().enumerate() {
            for c in 0..data {
                sub.set(i, c, m.get(r, c));
            }
        }
        sub.invert()
            .expect("Vandermonde submatrix must be invertible");
    }

    #[test]
    fn cauchy_top_is_identity() {
        let m = Matrix::cauchy(6, 10);
        for r in 0..6 {
            for c in 0..6 {
                assert_eq!(m.get(r, c), if r == c { 1 } else { 0 });
            }
        }
    }

    #[test]
    fn cauchy_any_square_submatrix_is_invertible() {
        let data = 4;
        let parity = 6;
        let m = Matrix::cauchy(data, data + parity);

        // Rows [0, 2, 5, 8] are a mix of identity and Cauchy rows.
        let mut sub = Matrix::zero(data, data);
        for (i, &r) in [0usize, 2, 5, 8].iter().enumerate() {
            for c in 0..data {
                sub.set(i, c, m.get(r, c));
            }
        }
        sub.invert().expect("submatrix must be invertible");
    }

    #[test]
    fn singular_matrix_detected() {
        // Two identical rows => singular.
        let mut m = Matrix::identity(3);
        m.set(1, 1, 0);
        m.set(1, 0, 1);
        assert!(matches!(m.invert(), Err(Error::SingularMatrix)));
    }

    #[test]
    fn multiply_with_identity_is_self() {
        let m = Matrix::cauchy(3, 5);
        let i = Matrix::identity(3);
        let prod = m.multiply(&i).unwrap();
        assert_eq!(prod, m);
    }

    // `invert_round_trip` exercises multiply but only checks the result equals
    // I; these pin specific output bytes.
    #[test]
    fn multiply_hand_computed() {
        // 2x2 with no polynomial reduction (every product fits in 8 bits).
        //   [2 3]   [2 1]   [2*2^3*3  2*1^3*2]   [4^5  2^6]   [1 4]
        //   [1 1] * [3 2] = [1*2^1*3  1*1^1*2] = [2^3  1^2] = [1 3]
        let a = from_rows(&[&[2, 3], &[1, 1]]);
        let b = from_rows(&[&[2, 1], &[3, 2]]);
        let expected = from_rows(&[&[1, 4], &[1, 3]]);
        assert_eq!(a.multiply(&b).unwrap(), expected);

        // Triggers polynomial reduction: mul(0x80, 2) = x^7 * x = x^8 = 0x1D.
        let a = from_rows(&[&[0x80]]);
        let b = from_rows(&[&[2]]);
        let expected = from_rows(&[&[0x1D]]);
        assert_eq!(a.multiply(&b).unwrap(), expected);
    }

    fn from_rows(rows: &[&[u8]]) -> Matrix {
        let mut m = Matrix::zero(rows.len(), rows[0].len());
        for (r, row) in rows.iter().enumerate() {
            for (c, &v) in row.iter().enumerate() {
                m.set(r, c, v);
            }
        }
        m
    }
}
