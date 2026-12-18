//! Randomness is passed in ([CLI-1]): the core never draws it itself.

/// A source of cryptographically secure random bytes, supplied by the caller (the bindings use the platform's).
pub trait Random {
    /// Fill `out` with random bytes.
    fn fill(&mut self, out: &mut [u8]);

    /// The next `N` random bytes.
    fn bytes<const N: usize>(&mut self) -> [u8; N]
    where
        Self: Sized,
    {
        let mut b = [0u8; N];
        self.fill(&mut b);
        b
    }
}

/// rootcard's deterministic stream, for tests and vectors only.
impl Random for rootcard::testing::TestRandom {
    fn fill(&mut self, out: &mut [u8]) {
        rootcard::testing::TestRandom::fill(self, out)
    }
}
