//! Comparing release versions, and checking them against the ranges in security advisories.

use std::cmp::Ordering;

/// A version like `1.2.3` or `2.0-rc1`. Trailing zeros don't matter: `1.2` equals `1.2.0`.
#[derive(Debug, Clone)]
pub struct Version {
    numbers: Vec<u64>,
    /// Empty for proper releases.
    pre: Vec<Part>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Part {
    Number(u64),
    Word(String),
}

impl Version {
    /// Strict: returns `None` for anything that might not be a plain version.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        let text = text.strip_prefix(['v', 'V']).unwrap_or(text);
        let text = text.split('+').next()?.to_lowercase(); // Build metadata has no meaning.

        let end = text.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(text.len());
        let (numbers, rest) = text.split_at(end);
        // In "1.2.rc1" the dot belongs to the suffix.
        let numbers = if rest.is_empty() { numbers } else { numbers.strip_suffix('.').unwrap_or(numbers) };
        let numbers = numbers.split('.').map(|n| n.parse().ok()).collect::<Option<Vec<u64>>>()?;

        const PRE_RELEASES: [&str; 7] = ["rc", "alpha", "beta", "pre", "dev", "nightly", "preview"];
        let pre = match rest.strip_prefix('-') {
            Some("") => return None,
            Some(pre) => pre,
            None if rest.is_empty() || PRE_RELEASES.iter().any(|p| rest.starts_with(p)) => rest,
            None => return None,
        };
        let pre = parts(pre)?;
        // "7.1.1-43" comes after "7.1.1", not before.
        let is_revision = !pre.is_empty() && pre.iter().all(|p| matches!(p, Part::Number(_)));
        if is_revision {
            let revision = pre.iter().filter_map(|p| if let Part::Number(n) = p { Some(*n) } else { None });
            return Some(Version { numbers: numbers.into_iter().chain(revision).collect(), pre: Vec::new() });
        }
        Some(Version { numbers, pre })
    }

    pub fn is_pre_release(&self) -> bool {
        !self.pre.is_empty()
    }

    /// Extracts the version from a release tag such as `v1.2.3`, `jq-1.8` or `cli/v2.0`.
    pub fn from_tag(tag: &str) -> Option<Self> {
        let number = number(tag)?;
        // Dates: 2026-12-14 is not a pre-release of 2026.
        let is_date = number.len() == 10
            && number.bytes().enumerate().all(|(i, b)| if i == 4 || i == 7 { b == b'-' } else { b.is_ascii_digit() });
        if is_date { Self::parse(&number.replace('-', ".")) } else { Self::parse(number) }
    }
}

/// The part of a tag that changes from release to release: `1.8.2` for `jq-1.8.2`.
pub fn number(tag: &str) -> Option<&str> {
    let tag = tag.rsplit(['/', '@']).next()?;
    let bytes = tag.as_bytes();
    // Prefer a number that starts a word, so that "k3s-1.30" gives 1.30.
    let starts_word = |i: usize| {
        let before = if i > 0 && bytes[i - 1].eq_ignore_ascii_case(&b'v') { i - 1 } else { i };
        before == 0 || !bytes[before - 1].is_ascii_alphanumeric()
    };
    let digits = || (0..bytes.len()).filter(|&i| bytes[i].is_ascii_digit());
    let start = digits().find(|&i| starts_word(i)).or_else(|| digits().next())?;
    Some(&tag[start..])
}

/// Splits `rc.10` and `rc10` alike into a word and a number, so that rc10 comes after rc2.
fn parts(text: &str) -> Option<Vec<Part>> {
    let mut parts = Vec::new();
    for piece in text.split(|c: char| !c.is_ascii_alphanumeric()).filter(|p| !p.is_empty()) {
        let mut rest = piece;
        while let Some(first) = rest.chars().next() {
            let digits = first.is_ascii_digit();
            let end = rest.find(|c: char| c.is_ascii_digit() != digits).unwrap_or(rest.len());
            let (part, tail) = rest.split_at(end);
            parts.push(if digits { Part::Number(part.parse().ok()?) } else { Part::Word(part.into()) });
            rest = tail;
        }
    }
    Some(parts)
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        let len = self.numbers.len().max(other.numbers.len());
        let padded = |v: &Self| v.numbers.iter().copied().chain(std::iter::repeat(0)).take(len).collect::<Vec<_>>();
        padded(self)
            .cmp(&padded(other))
            // A pre-release comes before its release.
            .then_with(|| self.pre.is_empty().cmp(&other.pre.is_empty()))
            .then_with(|| self.pre.cmp(&other.pre))
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Version {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for Version {}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Op {
    Less,
    LessEqual,
    Greater,
    GreaterEqual,
    Equal,
}

/// Checks a version against a range like `>= 1.2, < 1.4.1`. People write these by hand, so
/// `None` means that the range could not be understood.
pub fn in_range(range: &str, version: &Version) -> Option<bool> {
    let mut found = false;
    for alternative in range.split("||") {
        if matches!(alternative.trim().to_lowercase().as_str(), "*" | "all" | "all versions") {
            return Some(true);
        }
        let clauses = clauses(alternative)?;
        // Several ranges may be strung together: "< 1.2, >= 2.0, < 2.3". A new one starts
        // wherever another condition could not sensibly narrow down the current one.
        let mut groups: Vec<Vec<(Op, Version)>> = Vec::new();
        let is_pair = clauses.len() == 2 && clauses.iter().all(|(op, _)| *op != Op::Equal);
        for (op, bound) in clauses {
            let joins = groups.last().is_some_and(|group| {
                let has_upper = group.iter().any(|(op, _)| matches!(op, Op::Less | Op::LessEqual));
                let has_equal = group.iter().any(|(op, _)| *op == Op::Equal);
                is_pair || (op != Op::Equal && !has_equal && !has_upper)
            });
            if joins {
                groups.last_mut()?.push((op, bound));
            } else {
                groups.push(vec![(op, bound)]);
            }
        }
        found |= groups.iter().any(|group| {
            group.iter().all(|(op, bound)| match op {
                Op::Less => version < bound,
                Op::LessEqual => version <= bound,
                Op::Greater => version > bound,
                Op::GreaterEqual => version >= bound,
                Op::Equal => version == bound,
            })
        });
    }
    Some(found)
}

/// Splits `>=1.2 <1.4` or `>= 1.2, < 1.4` into conditions. A bare version means equality.
fn clauses(text: &str) -> Option<Vec<(Op, Version)>> {
    let is_op = |c: char| matches!(c, '<' | '>' | '=');
    let mut clauses = Vec::new();
    for piece in text.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let mut rest = piece;
        while !rest.is_empty() {
            let op_end = rest.find(|c| !is_op(c))?;
            let end = rest[op_end..].find(is_op).map_or(rest.len(), |i| op_end + i);
            let op = match &rest[..op_end] {
                "<" => Op::Less,
                "<=" | "=<" => Op::LessEqual,
                ">" => Op::Greater,
                ">=" | "=>" => Op::GreaterEqual,
                "" | "=" | "==" => Op::Equal,
                _ => return None,
            };
            clauses.push((op, Version::parse(&rest[op_end..end])?));
            rest = &rest[end..];
        }
    }
    (!clauses.is_empty()).then_some(clauses)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap_or_else(|| panic!("{s} should parse"))
    }

    #[test]
    fn ordering() {
        let sorted = [
            "0.9",
            "1.0-alpha",
            "1.0-beta.2",
            "1.0.0-rc2",
            "1.0rc10",
            "1.0",
            "1.0-1",
            "1.0-12",
            "1.0.13",
            "1.10",
            "2026.12.14",
        ];
        for pair in sorted.windows(2) {
            assert!(v(pair[0]) < v(pair[1]), "{} < {}", pair[0], pair[1]);
        }
        assert_eq!(v("v1.2"), v("1.2.0+build5"));
        for bad in ["", "v", "nightly", "1.2.x", "1..2", "9aaaf980f0ba", "1.1.1w", "1.0-", "1.2 (all)"] {
            assert!(Version::parse(bad).is_none(), "{bad} should not parse");
        }
    }

    #[test]
    fn tags() {
        for (tag, want) in [
            ("v1.2.3", "1.2.3"),
            ("jq-1.8.2", "1.8.2"),
            ("cli/v2.0.1", "2.0.1"),
            ("@biomejs/biome@2.4.0", "2.4.0"),
            ("bun-v1.4.5", "1.4.5"),
            ("k3s-v1.30.2+k3s1", "1.30.2+k3s1"),
            ("b4321", "4321"),
        ] {
            assert_eq!(number(tag), Some(want), "{tag}");
            assert_eq!(Version::from_tag(tag), Some(v(want)), "{tag}");
        }
        assert_eq!(Version::from_tag("2026-12-14"), Some(v("2026.12.14")));
        assert_eq!(Version::from_tag("nightly"), None);
    }

    // Ranges below are taken from real advisories where possible.
    #[test]
    fn ranges() {
        let check = |range, version| in_range(range, &v(version));
        for (range, inside, outside) in [
            (">= v2.97.0, <= v2.105.0", "2.100.1", "2.106.0"),
            ("<=1.8.1", "1.7", "1.8.2"),
            ("< 0.13", "0.12.7", "0.13.0"),
            (">= 0.8.0, < 0.13.1", "0.13.0", "0.13.1"),
            ("< 2.0, >= 1.0", "1.5", "0.9"),
            (">=4.0.0 <=4.1.3", "4.1.3", "3.9"),
            ("= 1.7", "1.7.0", "1.7.1"),
            ("1.7, 1.9", "1.9", "1.8"),
            ("< 1.2, >= 2.0, < 2.3", "2.1", "1.5"),
            ("< 1.2 || >= 2.0", "2.1", "1.5"),
        ] {
            assert_eq!(check(range, inside), Some(true), "{inside} in {range}");
            assert_eq!(check(range, outside), Some(false), "{outside} not in {range}");
        }
        assert_eq!(check("all versions", "1"), Some(true));
        for unclear in ["", "3.x", "before 1.2", "< 1.2 (Windows)", "<<1", ">="] {
            assert_eq!(check(unclear, "1.0"), None, "{unclear}");
        }
    }
}
