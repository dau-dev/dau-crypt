//! Dice matching of 1,024-bit Bloom filters, the comparison step of
//! privacy-preserving record linkage.
//!
//! A query `a` matches a library filter `b` at the threshold `P/D` when
//! `2 * D * c >= P * (pa + pb)`, with `c` the number of bits set in both and
//! `pa` and `pb` the number set in each. The rule uses integers only, so every
//! implementation gives the same answer, and two all-zero filters match.
//!
//! The library is sorted by popcount and cut into tiles of 256 rows, and each
//! tile is transposed to 1,024 bit planes: bit `k` of plane `i` is bit `i` of
//! the tile's row `k`. A query adds the planes of its set bits into bit-sliced
//! carry-save counters, one counter for each row of the tile, and compares all
//! 256 counters with the threshold in one bit-sliced step. It adds its bits
//! rarest first, counted over the library, and leaves the tile as soon as no
//! row can meet the threshold with the bits it has left to add.

use std::ops::{BitAnd, BitOr, BitXor, Not};

use rayon::prelude::*;

/// A 1,024-bit filter as 16 little-endian 64-bit words.
pub type Filter = [u64; 16];

const BITS: usize = 1024;
const TILE: usize = 256;
const QUERY_CHUNK: usize = 1024;
const QUERY_BATCH: usize = 64 * QUERY_CHUNK;

/// One bit for each row of a tile.
#[derive(Clone, Copy, Default)]
#[repr(align(32))]
struct Lanes([u64; TILE / 64]);

macro_rules! lanes_op {
    ($trait:ident, $method:ident, $op:tt) => {
        impl $trait for Lanes {
            type Output = Lanes;

            #[inline(always)]
            fn $method(self, other: Lanes) -> Lanes {
                let (a, b) = (self.0, other.0);
                Lanes([a[0] $op b[0], a[1] $op b[1], a[2] $op b[2], a[3] $op b[3]])
            }
        }
    };
}

lanes_op!(BitAnd, bitand, &);
lanes_op!(BitOr, bitor, |);
lanes_op!(BitXor, bitxor, ^);

impl Not for Lanes {
    type Output = Lanes;

    #[inline(always)]
    fn not(self) -> Lanes {
        let a = self.0;
        Lanes([!a[0], !a[1], !a[2], !a[3]])
    }
}

impl Lanes {
    #[inline(always)]
    fn any(self) -> bool {
        let a = self.0;
        (a[0] | a[1] | a[2] | a[3]) != 0
    }
}

/// The threshold `P/D` as the integers of the rule.
#[derive(Clone, Copy)]
struct Rule {
    numerator: u32,
    twice_denominator: u32,
}

impl Rule {
    fn new(numerator: u32, denominator: u32) -> Self {
        Rule {
            numerator,
            twice_denominator: 2 * denominator,
        }
    }

    #[inline(always)]
    fn pass(self, common: u32, pa: u32, pb: u32) -> bool {
        self.twice_denominator * common >= self.numerator * (pa + pb)
    }

    /// The fewest common bits a query of popcount `pa` needs with a filter
    /// of popcount `pb` or more.
    #[inline(always)]
    fn least(self, pa: u32, pb: u32) -> u32 {
        (self.numerator * (pa + pb)).div_ceil(self.twice_denominator)
    }
}

/// 256 library rows as bit planes, with a zero plane at index `BITS` that
/// pads a query's bits to a multiple of 16.
struct Tile {
    planes: Box<[Lanes; BITS + 1]>,
    rows: Vec<u32>,
    pops: Vec<u32>,
    valid: Lanes,
}

/// The library, sorted by popcount, as tiles.
fn tiles(library: &[Filter]) -> Vec<Tile> {
    let pops: Vec<u32> = library.iter().map(popcount).collect();
    let mut order: Vec<u32> = (0..library.len() as u32).collect();
    order.sort_by_key(|&row| pops[row as usize]);
    order
        .par_chunks(TILE)
        .map(|rows| {
            let mut planes = Box::new([Lanes::default(); BITS + 1]);
            let mut valid = Lanes::default();
            for (lane, &row) in rows.iter().enumerate() {
                let bit = 1u64 << (lane % 64);
                valid.0[lane / 64] |= bit;
                for (word, &value) in library[row as usize].iter().enumerate() {
                    let mut value = value;
                    while value != 0 {
                        planes[64 * word + value.trailing_zeros() as usize].0[lane / 64] |= bit;
                        value &= value - 1;
                    }
                }
            }
            Tile {
                planes,
                pops: rows.iter().map(|&row| pops[row as usize]).collect(),
                rows: rows.to_vec(),
                valid,
            }
        })
        .collect()
}

fn popcount(filter: &Filter) -> u32 {
    filter.iter().map(|word| word.count_ones()).sum()
}

/// The bits ordered from the one the library sets least often to the one it
/// sets most often, and the place of each bit in that order.
struct Rarity {
    bits: Vec<u16>,
    place: Vec<u16>,
}

impl Rarity {
    fn new(tiles: &[Tile]) -> Self {
        let mut seen = [0u32; BITS];
        for tile in tiles {
            for (count, plane) in seen.iter_mut().zip(tile.planes.iter()) {
                *count += plane.0.iter().map(|word| word.count_ones()).sum::<u32>();
            }
        }
        let mut bits: Vec<u16> = (0..BITS as u16).collect();
        bits.sort_by_key(|&bit| seen[bit as usize]);
        let mut place = vec![0u16; BITS];
        for (rank, &bit) in bits.iter().enumerate() {
            place[bit as usize] = rank as u16;
        }
        Rarity { bits, place }
    }
}

/// A run of queries, each as its set bits, rarest first, padded with `BITS`
/// to a multiple of 16.
struct Queries {
    first: usize,
    pops: Vec<u32>,
    bits: Vec<u16>,
    ends: Vec<usize>,
}

impl Queries {
    fn new(first: usize, filters: &[Filter], rarity: &Rarity) -> Self {
        let mut queries = Queries {
            first,
            pops: Vec::with_capacity(filters.len()),
            bits: Vec::new(),
            ends: Vec::with_capacity(filters.len()),
        };
        for filter in filters {
            // set the bits at their places in the rarity order, then read them back in that order
            let mut ranked = [0u64; 16];
            for (word, &value) in filter.iter().enumerate() {
                let mut value = value;
                while value != 0 {
                    let place = rarity.place[64 * word + value.trailing_zeros() as usize] as usize;
                    ranked[place / 64] |= 1 << (place % 64);
                    value &= value - 1;
                }
            }
            for (word, &value) in ranked.iter().enumerate() {
                let mut value = value;
                while value != 0 {
                    queries
                        .bits
                        .push(rarity.bits[64 * word + value.trailing_zeros() as usize]);
                    value &= value - 1;
                }
            }
            let padded = queries.bits.len().next_multiple_of(16);
            queries.bits.resize(padded, BITS as u16);
            queries.ends.push(padded);
            queries.pops.push(popcount(filter));
        }
        queries
    }
}

/// The matching `(query, library row)` pairs found in a tile for a run of
/// queries are appended to the output.
type Scan = unsafe fn(&Tile, &Queries, Rule, &mut Vec<(u32, u32)>);

/// Bit-sliced counters of 11 bits, least significant plane first.
type Counts = [Lanes; 11];

#[inline(always)]
fn csa(a: Lanes, b: Lanes, c: Lanes) -> (Lanes, Lanes) {
    let u = a ^ b;
    ((a & b) | (u & c), u ^ c)
}

/// Add 16 planes to the counts, in a Harley-Seal carry-save tree.
#[inline(always)]
fn add16(counts: &mut Counts, planes: &[Lanes; BITS + 1], bits: &[u16; 16]) {
    let p = |k: usize| planes[usize::from(bits[k]).min(BITS)];
    let (twos_a, ones) = csa(counts[0], p(0), p(1));
    let (twos_b, ones) = csa(ones, p(2), p(3));
    let (fours_a, twos) = csa(counts[1], twos_a, twos_b);
    let (twos_a, ones) = csa(ones, p(4), p(5));
    let (twos_b, ones) = csa(ones, p(6), p(7));
    let (fours_b, twos) = csa(twos, twos_a, twos_b);
    let (eights_a, fours) = csa(counts[2], fours_a, fours_b);
    let (twos_a, ones) = csa(ones, p(8), p(9));
    let (twos_b, ones) = csa(ones, p(10), p(11));
    let (fours_a, twos) = csa(twos, twos_a, twos_b);
    let (twos_a, ones) = csa(ones, p(12), p(13));
    let (twos_b, ones) = csa(ones, p(14), p(15));
    let (fours_b, twos) = csa(twos, twos_a, twos_b);
    let (eights_b, fours) = csa(fours, fours_a, fours_b);
    let (sixteens, eights) = csa(counts[3], eights_a, eights_b);
    counts[0] = ones;
    counts[1] = twos;
    counts[2] = fours;
    counts[3] = eights;
    let mut carry = sixteens;
    for level in &mut counts[4..] {
        let next = *level & carry;
        *level = *level ^ carry;
        carry = next;
    }
}

/// The lanes whose count is `least` or more, for `least` below 2,048.
#[inline(always)]
fn at_least(counts: &Counts, least: u32) -> Lanes {
    let mut greater = Lanes::default();
    let mut equal = !Lanes::default();
    for level in (0..counts.len()).rev() {
        if (least >> level) & 1 == 1 {
            equal = equal & counts[level];
        } else {
            greater = greater | (equal & counts[level]);
            equal = equal & !counts[level];
        }
    }
    greater | equal
}

#[inline(always)]
fn scan_tile(tile: &Tile, queries: &Queries, rule: Rule, out: &mut Vec<(u32, u32)>) {
    // the tile is sorted by popcount, so its first row needs the fewest common bits
    let pb_least = tile.pops[0];
    let mut start = 0;
    for (query, (&end, &pa)) in queries.ends.iter().zip(&queries.pops).enumerate() {
        let (rounds, _) = queries.bits[start..end].as_chunks::<16>();
        start = end;
        let least = rule.least(pa, pb_least);
        if least > pa {
            continue;
        }
        let mut counts = Counts::default();
        let mut alive = true;
        for (round, bits) in rounds.iter().enumerate() {
            add16(&mut counts, &tile.planes, bits);
            let left = pa.saturating_sub(16 * (round as u32 + 1));
            if least > left && !(at_least(&counts, least - left) & tile.valid).any() {
                alive = false;
                break;
            }
        }
        if !alive {
            continue;
        }
        let candidates = at_least(&counts, least) & tile.valid;
        for (word, &mask) in candidates.0.iter().enumerate() {
            let mut mask = mask;
            while mask != 0 {
                let bit = mask.trailing_zeros();
                mask &= mask - 1;
                let common = counts.iter().enumerate().fold(0, |sum, (level, plane)| {
                    sum | (((plane.0[word] >> bit) & 1) as u32) << level
                });
                let lane = 64 * word + bit as usize;
                if rule.pass(common, pa, tile.pops[lane]) {
                    out.push(((queries.first + query) as u32, tile.rows[lane]));
                }
            }
        }
    }
}

fn scan_portable(tile: &Tile, queries: &Queries, rule: Rule, out: &mut Vec<(u32, u32)>) {
    scan_tile(tile, queries, rule, out)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
fn scan_avx2(tile: &Tile, queries: &Queries, rule: Rule, out: &mut Vec<(u32, u32)>) {
    scan_tile(tile, queries, rule, out)
}

fn scanner() -> Scan {
    #[cfg(target_arch = "x86_64")]
    if is_x86_feature_detected!("avx2") {
        return scan_avx2;
    }
    scan_portable
}

/// The matches of each query: the library rows of query `i`, ascending, are
/// `indices[offsets[i]..offsets[i + 1]]`.
pub struct Matches {
    pub offsets: Vec<usize>,
    pub indices: Vec<u32>,
}

impl Matches {
    /// The library rows that match query `query`, ascending.
    pub fn row(&self, query: usize) -> &[u32] {
        &self.indices[self.offsets[query]..self.offsets[query + 1]]
    }

    fn gather(queries: usize, found: Vec<Vec<(u32, u32)>>) -> Self {
        let mut offsets = vec![0usize; queries + 1];
        for &(query, _) in found.iter().flatten() {
            offsets[query as usize + 1] += 1;
        }
        for query in 0..queries {
            offsets[query + 1] += offsets[query];
        }
        let mut next = offsets.clone();
        let mut indices = vec![0u32; offsets[queries]];
        for &(query, row) in found.iter().flatten() {
            indices[next[query as usize]] = row;
            next[query as usize] += 1;
        }
        for span in offsets.windows(2) {
            indices[span[0]..span[1]].sort_unstable();
        }
        Matches { offsets, indices }
    }
}

/// The rows of `library` that each of `queries` matches at the Dice threshold
/// `numerator / denominator`, which the caller keeps in `(0, 1]` with
/// `denominator` at most 127. Runs on the current rayon pool.
pub fn dice_matches(
    queries: &[Filter],
    library: &[Filter],
    numerator: u32,
    denominator: u32,
) -> Matches {
    matches_with(
        scanner(),
        queries,
        library,
        Rule::new(numerator, denominator),
    )
}

fn matches_with(scan: Scan, queries: &[Filter], library: &[Filter], rule: Rule) -> Matches {
    let tiles = tiles(library);
    let rarity = Rarity::new(&tiles);
    let mut found = Vec::new();
    // a batch at a time, which bounds the memory of the queries' bit lists
    for (batch, chunk) in queries.chunks(QUERY_BATCH).enumerate() {
        let runs: Vec<Queries> = chunk
            .par_chunks(QUERY_CHUNK)
            .enumerate()
            .map(|(run, filters)| {
                Queries::new(batch * QUERY_BATCH + run * QUERY_CHUNK, filters, &rarity)
            })
            .collect();
        // one item for each tile and run of queries, tile-major so a thread keeps a tile's planes in cache
        found.par_extend((0..tiles.len() * runs.len()).into_par_iter().fold(
            Vec::new,
            |mut out, item| {
                let (tile, run) = (&tiles[item / runs.len()], &runs[item % runs.len()]);
                // SAFETY: `scan` is `scan_avx2` only where the CPU has AVX2
                unsafe { scan(tile, run, rule, &mut out) };
                out
            },
        ));
    }
    Matches::gather(queries.len(), found)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One pair at a time, with the rule as written.
    fn reference(queries: &[Filter], library: &[Filter], rule: Rule) -> Vec<Vec<u32>> {
        queries
            .iter()
            .map(|a| {
                (0..library.len() as u32)
                    .filter(|&row| {
                        let b = &library[row as usize];
                        let common = a.iter().zip(b).map(|(x, y)| (x & y).count_ones()).sum();
                        rule.pass(common, popcount(a), popcount(b))
                    })
                    .collect()
            })
            .collect()
    }

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            // xorshift64*
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }

        /// A filter with each bit set with probability `density`.
        fn filter(&mut self, density: f64) -> Filter {
            let cut = (density * (1u64 << 32) as f64) as u64;
            let mut filter = [0u64; 16];
            for bit in 0..BITS {
                if self.next() >> 32 < cut {
                    filter[bit / 64] |= 1 << (bit % 64);
                }
            }
            filter
        }

        /// `filter` with `flips` of its bits flipped at random, some perhaps twice.
        fn near(&mut self, filter: &Filter, flips: usize) -> Filter {
            let mut near = *filter;
            for _ in 0..flips {
                let bit = (self.next() % BITS as u64) as usize;
                near[bit / 64] ^= 1 << (bit % 64);
            }
            near
        }
    }

    fn scans() -> Vec<(&'static str, Scan)> {
        #[allow(unused_mut)]
        let mut scans: Vec<(&'static str, Scan)> = vec![("portable", scan_portable)];
        #[cfg(target_arch = "x86_64")]
        if is_x86_feature_detected!("avx2") {
            scans.push(("avx2", scan_avx2));
        }
        scans
    }

    fn check(queries: &[Filter], library: &[Filter], numerator: u32, denominator: u32) {
        let rule = Rule::new(numerator, denominator);
        let expected = reference(queries, library, rule);
        for (name, scan) in scans() {
            let matches = matches_with(scan, queries, library, rule);
            assert_eq!(matches.offsets.len(), queries.len() + 1);
            for (query, rows) in expected.iter().enumerate() {
                assert_eq!(
                    matches.row(query),
                    rows.as_slice(),
                    "{name} scan, query {query}, threshold {numerator}/{denominator}"
                );
            }
        }
    }

    const THRESHOLDS: [(u32, u32); 7] =
        [(1, 127), (1, 4), (1, 2), (3, 4), (4, 5), (126, 127), (1, 1)];

    #[test]
    fn random_filters_match_the_reference_at_several_densities() {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for density in [0.01, 0.1, 0.25, 0.5, 0.9] {
            // 600 rows is two full tiles and a tail of 88
            let library: Vec<Filter> = (0..600).map(|_| rng.filter(density)).collect();
            let mut queries: Vec<Filter> = (0..150).map(|_| rng.filter(density)).collect();
            // queries near library rows, so each threshold has matches to find
            for (row, flips) in [(0, 0), (5, 3), (300, 20), (599, 60), (512, 150)] {
                queries.push(rng.near(&library[row], flips));
            }
            for (numerator, denominator) in THRESHOLDS {
                check(&queries, &library, numerator, denominator);
            }
        }
    }

    #[test]
    fn filters_of_mixed_density_match_the_reference() {
        let mut rng = Rng(7);
        let densities = [0.0, 0.02, 0.2, 0.4, 0.7, 1.0];
        let library: Vec<Filter> = (0..700).map(|i| rng.filter(densities[i % 6])).collect();
        let queries: Vec<Filter> = (0..120).map(|i| rng.filter(densities[i % 6])).collect();
        for (numerator, denominator) in THRESHOLDS {
            check(&queries, &library, numerator, denominator);
        }
    }

    /// A filter with bits `from..to` set.
    fn span(from: usize, to: usize) -> Filter {
        let mut filter = [0u64; 16];
        for bit in from..to {
            filter[bit / 64] |= 1 << (bit % 64);
        }
        filter
    }

    #[test]
    fn a_pair_exactly_at_the_threshold_matches() {
        // a = bits 0..4k and b = bits k..5k have pa = pb = 4k and c = 3k, so
        // 2 * 4 * c == 3 * (pa + pb): Dice 3/4 exactly; b shifted by one more bit is below
        for k in [1, 2, 10, 64, 100, 204] {
            let a = span(0, 4 * k);
            let at = span(k, 5 * k);
            let below = span(k + 1, 5 * k + 1);
            let rule = Rule::new(3, 4);
            assert!(rule.pass(3 * k as u32, 4 * k as u32, 4 * k as u32));
            for (_, scan) in scans() {
                let matches = matches_with(scan, &[a], &[below, at, a], rule);
                assert_eq!(matches.row(0), &[1, 2]);
            }
            check(&[a], &[below, at, a], 3, 4);
        }
    }

    #[test]
    fn threshold_one_matches_only_equal_filters() {
        let mut rng = Rng(11);
        let library: Vec<Filter> = (0..300).map(|_| rng.filter(0.25)).collect();
        let mut queries = vec![library[0], library[299], rng.near(&library[7], 1)];
        queries.push(library[42]);
        let matches = dice_matches(&queries, &library, 1, 1);
        assert_eq!(matches.row(0), &[0]);
        assert_eq!(matches.row(1), &[299]);
        assert_eq!(matches.row(2), &[] as &[u32]);
        assert_eq!(matches.row(3), &[42]);
        check(&queries, &library, 1, 1);
    }

    #[test]
    fn all_zero_filters_match_each_other() {
        let zero = [0u64; 16];
        let one = span(0, 1);
        let library = [one, zero, span(0, 1024), zero];
        for (numerator, denominator) in THRESHOLDS {
            let matches = dice_matches(&[zero, one], &library, numerator, denominator);
            assert_eq!(matches.row(0), &[1, 3]);
            check(&[zero, one], &library, numerator, denominator);
        }
    }

    #[test]
    fn an_empty_library_or_no_queries_give_no_matches() {
        let mut rng = Rng(3);
        let filters: Vec<Filter> = (0..10).map(|_| rng.filter(0.3)).collect();
        let matches = dice_matches(&filters, &[], 3, 4);
        assert_eq!(matches.offsets, vec![0; 11]);
        assert!(matches.indices.is_empty());
        let matches = dice_matches(&[], &filters, 3, 4);
        assert_eq!(matches.offsets, vec![0]);
        assert!(matches.indices.is_empty());
    }

    #[test]
    fn queries_in_several_runs_and_batches_keep_their_rows() {
        let mut rng = Rng(5);
        let library: Vec<Filter> = (0..40).map(|_| rng.filter(0.25)).collect();
        let queries: Vec<Filter> = (0..QUERY_BATCH + 2 * QUERY_CHUNK + 3)
            .map(|i| rng.near(&library[i % 40], i % 40))
            .collect();
        check(&queries, &library, 4, 5);
    }
}
