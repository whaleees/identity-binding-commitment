//! Scalar-vector helpers over Z_q (Fase 1): building blocks for the
//! product argument and multi-exponentiation argument used later by the
//! shuffle argument.

use curve25519_dalek::scalar::Scalar;
// use sha2::digest::typenum::Len;

/// `[x^0, x^1, ..., x^(n-1)]`.
pub fn powers_of(x: Scalar, n: usize) -> Vec<Scalar> {
    if n == 0 {
        return Vec::new();
    }

    let mut powers = Vec::with_capacity(n);
    let mut acc = Scalar::ONE;
    powers.push(acc);

    for _ in 1..n {
        acc *= x;
        powers.push(acc);
    }

    powers
}

/// `sum_i a[i] * b[i]`. Panics if `a.len() != b.len()`.
pub fn inner_product(_a: &[Scalar], _b: &[Scalar]) -> Scalar {
    if _a.len() != _b.len() {
        panic!("slices must have the same length (a: {}, b: {})", _a.len(), _b.len());
    }

    let mut acc = Scalar::ZERO;

    for (val_a, val_b) in _a.iter().zip(_b.iter()) {
        acc += val_a*val_b
    }

    acc
}

/// `[a[0]*b[0], a[1]*b[1], ...]`. Panics if `a.len() != b.len()`.
pub fn hadamard_product(_a: &[Scalar], _b: &[Scalar]) -> Vec<Scalar> {
    if _a.len() != _b.len() {
        panic!("slices must have the same length (a: {}, b: {})", _a.len(), _b.len());
    }

    let mut acc = Vec::with_capacity(_a.len());

    for (val_a, val_b) in _a.iter().zip(_b.iter()) {
        acc.push(val_a*val_b);
    }

    acc
}

/// `[a[0]+b[0], a[1]+b[1], ...]`. Panics if `a.len() != b.len()`.
pub fn vec_add(_a: &[Scalar], _b: &[Scalar]) -> Vec<Scalar> {
    if _a.len() != _b.len() {
        panic!("slices must have the same length (a: {}, b: {})", _a.len(), _b.len());
    }

    let mut acc = Vec::with_capacity(_a.len());

    for (val_a, val_b) in _a.iter().zip(_b.iter()) {
        acc.push(val_a+val_b);
    }

    acc
}

/// `[c*a[0], c*a[1], ...]`.
pub fn vec_scale(_a: &[Scalar], _c: Scalar) -> Vec<Scalar> {
    let mut acc = Vec::with_capacity(_a.len());

    for val_a in _a.iter() {
        acc.push(val_a*_c);
    }

    acc
}

// Evaluate `coeffs[0] + coeffs[1]*z + coeffs[2]*z^2 + ...` via Horner's method.
pub fn poly_eval(_coeffs: &[Scalar], _z: Scalar) -> Scalar {
    let mut acc = Scalar::ZERO;
    let mut base = Scalar::ONE;

    for val_coeffs in _coeffs.iter() {
        acc += val_coeffs*base;
        base *= _z;
    }

    acc
}

/// `prod_i (d[i] - z)`.
pub fn product_check(_d: &[Scalar], _z: Scalar) -> Scalar {
    let mut acc = Scalar::ONE;

    for val_d in _d.iter() {
        acc *= val_d-_z;
    }

    acc
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    #[test]
    fn powers_of_zero_length() {
        let result = powers_of(Scalar::from(2u64), 0);
        assert_eq!(result.len(), 0);
        assert!(result.is_empty());
    }

    #[test]
    fn powers_of_correctness() {
        let result = powers_of(Scalar::from(3u64), 4);
        let expected = vec![
            Scalar::from(1u64),
            Scalar::from(3u64),
            Scalar::from(9u64),
            Scalar::from(27u64),
        ];
        assert_eq!(result, expected);
    }

    #[test]
    fn inner_product_matches_manual_sum() {
        let a = [Scalar::from(1u64), Scalar::from(2u64), Scalar::from(3u64)];
        let b = [Scalar::from(4u64), Scalar::from(5u64), Scalar::from(6u64)];
        let expected = a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
        assert_eq!(inner_product(&a, &b), expected);
    }

    #[test]
    fn hadamard_product_correctness() {
        let a = [Scalar::from(1u64), Scalar::from(2u64), Scalar::from(3u64)];
        let b = [Scalar::from(4u64), Scalar::from(5u64), Scalar::from(6u64)];
        let expected = vec![a[0] * b[0], a[1] * b[1], a[2] * b[2]];
        assert_eq!(hadamard_product(&a, &b), expected);
    }

    #[test]
    fn vec_add_and_scale_correctness() {
        let a = [Scalar::from(1u64), Scalar::from(2u64), Scalar::from(3u64)];
        let b = [Scalar::from(4u64), Scalar::from(5u64), Scalar::from(6u64)];

        let added = vec_add(&a, &b);
        let expected_added = vec![a[0] + b[0], a[1] + b[1], a[2] + b[2]];
        assert_eq!(added, expected_added);

        let scaled = vec_scale(&a, Scalar::from(2u64));
        let expected_scaled = vec![a[0] * Scalar::from(2u64), a[1] * Scalar::from(2u64), a[2] * Scalar::from(2u64)];
        assert_eq!(scaled, expected_scaled);
    }

    #[test]
    fn poly_eval_matches_direct_computation() {
        let c0 = Scalar::from(5u64);
        let c1 = Scalar::from(3u64);
        let c2 = Scalar::from(2u64);
        let z = Scalar::from(7u64);

        let expected = c0 + c1 * z + c2 * z * z;
        assert_eq!(poly_eval(&[c0, c1, c2], z), expected);
    }

    #[test]
    fn product_check_matches_naive_loop() {
        let d = [Scalar::from(1u64), Scalar::from(2u64), Scalar::from(3u64)];
        let z = Scalar::from(5u64);

        let mut expected = Scalar::ONE;
        for di in d.iter() {
            expected *= di - z;
        }

        assert_eq!(product_check(&d, z), expected);
    }

    #[test]
    fn permutation_invariance() {
        // b is a permutation of a: same multiset of values, different order.
        let a = [
            Scalar::from(1u64),
            Scalar::from(2u64),
            Scalar::from(3u64),
            Scalar::from(4u64),
        ];
        let b = [
            Scalar::from(3u64),
            Scalar::from(1u64),
            Scalar::from(4u64),
            Scalar::from(2u64),
        ];

        for _ in 0..5 {
            let z = Scalar::random(&mut OsRng);
            assert_eq!(product_check(&a, z), product_check(&b, z));
        }
    }

    #[test]
    fn non_permutation_changes_product_check() {
        // c is NOT a permutation of a: value 5 does not appear in a, and 2 is missing.
        let a = [
            Scalar::from(1u64),
            Scalar::from(2u64),
            Scalar::from(3u64),
            Scalar::from(4u64),
        ];
        let c = [
            Scalar::from(1u64),
            Scalar::from(5u64),
            Scalar::from(3u64),
            Scalar::from(4u64),
        ];

        let z = Scalar::from(7u64);
        assert_ne!(product_check(&a, z), product_check(&c, z));
    }
}
