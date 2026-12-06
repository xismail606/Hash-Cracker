//! Candidate sources: dictionary streaming and hashlist parsing, mirroring
//! `src/hash_cracker/candidates.py`.

use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

/// Default candidates per batch (pinned to the Python engine).
pub const DEFAULT_BATCH_SIZE: usize = 8192;

/// Maximum wordlist upload size accepted by the dashboard (256 MiB).
pub const MAX_UPLOAD_BYTES: u64 = 256 * 1024 * 1024;

/// One hashlist target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashlistTarget {
    pub id: usize,
    pub algorithm: &'static str,
    pub hash: String,
    pub line: usize,
}

/// Errors from candidate sources (messages are part of the API contract).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateError(pub String);

impl std::fmt::Display for CandidateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CandidateError {}

/// Stream dictionary candidates in batches. Encoding matches Python:
/// UTF-8 with replacement, only `\r\n`/`\n` stripped, blank lines preserved
/// as empty-string candidates, duplicates kept in file order.
pub struct DictionarySource {
    reader: BufReader<File>,
    batch_size: usize,
    buffer: Vec<String>,
    done: bool,
}

impl DictionarySource {
    pub fn open(path: &Path) -> Result<Self, CandidateError> {
        let file = File::open(path)
            .map_err(|e| CandidateError(format!("Cannot open wordlist {}: {e}", path.display())))?;
        Ok(Self {
            reader: BufReader::new(file),
            batch_size: DEFAULT_BATCH_SIZE,
            buffer: Vec::with_capacity(DEFAULT_BATCH_SIZE),
            done: false,
        })
    }

    /// Total line count (best effort; `None` on I/O error), matching
    /// `count_dictionary_lines`: `\n` bytes counted in 1 MiB chunks.
    pub fn count_lines(path: &Path) -> Option<u64> {
        let mut file = File::open(path).ok()?;
        let mut count = 0u64;
        let mut chunk = vec![0u8; 1024 * 1024];
        loop {
            let read = file.read(&mut chunk).ok()?;
            if read == 0 {
                break;
            }
            count += chunk[..read].iter().filter(|&&b| b == b'\n').count() as u64;
        }
        Some(count)
    }

    /// Next batch of candidates; `None` when the source is exhausted.
    pub fn read_batch(&mut self) -> Option<Vec<String>> {
        if self.done {
            return None;
        }
        self.buffer.clear();
        let mut line = String::new();
        while self.buffer.len() < self.batch_size {
            line.clear();
            match self.reader.read_line(&mut line) {
                Ok(0) => {
                    self.done = true;
                    break;
                }
                Ok(_) => {
                    // Only \r\n/\n are stripped (no trim()).
                    let line = line.strip_suffix('\n').unwrap_or(&line);
                    let line = line.strip_suffix('\r').unwrap_or(line);
                    self.buffer.push(line.to_string());
                }
                Err(_) => {
                    // Hard I/O errors end the stream with whatever was read.
                    self.done = true;
                    return Some(std::mem::take(&mut self.buffer));
                }
            }
        }
        if self.buffer.is_empty() && self.done {
            None
        } else {
            Some(std::mem::take(&mut self.buffer))
        }
    }
}

impl crate::engine::CandidateStream for DictionarySource {
    fn next_batch(&mut self, _max: usize) -> Option<Vec<String>> {
        self.read_batch()
    }
}

/// Resolve one hashlist line per `contracts/formats.md` §6.
///
/// The order is: neighbour error, prefix signature, structure detector,
/// explicit `algorithm:` prefix, bare hex. Salted formats are the only ones
/// refused; the new self-contained formats are parsed strictly.
fn resolve_line(line: &str, lineno: usize) -> Result<(&'static str, String), CandidateError> {
    let wrap = |message: String| CandidateError(format!("Hashlist line {lineno}: {message}"));

    crate::identify::neighbour_error(line).map_err(|error| wrap(error.0))?;

    if let Some(format) = crate::formats::prefix_signature(line) {
        if crate::structured::is_structured(format.name) {
            crate::structured::parse_target(format.name, line)
                .map_err(|error| wrap(error.message()))?;
        }
        return Ok((format.name, line.to_string()));
    }

    match crate::structured::detect_structured(line) {
        Ok(Some(algorithm)) => {
            let name = crate::formats::format_by_name(algorithm)
                .expect("detected algorithm missing from registry")
                .name;
            return Ok((name, line.to_string()));
        }
        Ok(None) => {}
        Err(error) => return Err(wrap(error.message())),
    }

    if let Some((prefix, value)) = line.split_once(':') {
        let algorithm = prefix.trim().to_lowercase();
        let format = crate::formats::format_by_name(&algorithm)
            .ok_or_else(|| wrap(format!("unknown algorithm '{algorithm}'.")))?;
        if format.is_salted() {
            return Err(wrap(format!(
                "format {algorithm} is not supported in hashlists."
            )));
        }
        let (assessment, selected) =
            crate::identify::select_algorithm(value.trim(), Some(&algorithm))
                .map_err(|error| wrap(error.0))?;
        let name = crate::formats::format_by_name(&selected)
            .expect("selected algorithm missing from registry")
            .name;
        return Ok((name, assessment.normalized));
    }

    let (assessment, selected) =
        crate::identify::select_algorithm(line, None).map_err(|error| wrap(error.0))?;
    let name = crate::formats::format_by_name(&selected)
        .expect("selected algorithm missing from registry")
        .name;
    Ok((name, assessment.normalized))
}

/// Parse a hashlist file: one target per line, `#` comments and blank lines
/// skipped. Every error carries the line number.
pub fn parse_hashlist(content: &str) -> Result<Vec<HashlistTarget>, CandidateError> {
    let mut targets = Vec::new();
    for (i, raw) in content.lines().enumerate() {
        let lineno = i + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (algorithm, normalized) = resolve_line(line, lineno)?;
        targets.push(HashlistTarget {
            id: targets.len(),
            algorithm,
            hash: normalized,
            line: lineno,
        });
    }
    if targets.is_empty() {
        return Err(CandidateError(
            "The hashlist file contains no targets.".to_string(),
        ));
    }
    Ok(targets)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn temp_wordlist(content: &str) -> tempfile::NamedTempFile {
        let mut f = tempfile::NamedTempFile::new().unwrap();
        write!(f, "{content}").unwrap();
        f
    }

    #[test]
    fn dictionary_preserves_blank_lines_and_duplicates() {
        let f = temp_wordlist("hashcat\n\nmonkey\nhashcat\ntrailing");
        let mut src = DictionarySource::open(f.path()).unwrap();
        let mut all = Vec::new();
        while let Some(batch) = src.read_batch() {
            all.extend(batch);
        }
        assert_eq!(all, vec!["hashcat", "", "monkey", "hashcat", "trailing"]);
    }

    #[test]
    fn dictionary_only_strips_newlines() {
        let f = temp_wordlist("  spaced  \r\n\t tabbed\t\n");
        let mut src = DictionarySource::open(f.path()).unwrap();
        let mut all = Vec::new();
        while let Some(batch) = src.read_batch() {
            all.extend(batch);
        }
        assert_eq!(all, vec!["  spaced  ", "\t tabbed\t"]);
    }

    #[test]
    fn count_lines_matches_newline_bytes() {
        let f = temp_wordlist("a\nb\nc\n");
        assert_eq!(DictionarySource::count_lines(f.path()), Some(3));
    }

    #[test]
    fn hashlist_parses_prefixes_and_skips_comments() {
        let content = "# comment\n\n\
                       e52cac67419a9a22\n\
                       md5:900150983cd24fb0d6963f7d28e17f72\n\
                       ntlm:b4b9b02e6f09a9bd760f388b67351e2b\n";
        let targets = parse_hashlist(content).unwrap();
        assert_eq!(targets.len(), 3);
        assert_eq!(targets[0].id, 0);
        // Bare 16-hex resolves unambiguously to lm.
        assert_eq!(targets[0].algorithm, "lm");
        assert_eq!(targets[1].algorithm, "md5");
        assert_eq!(targets[2].algorithm, "ntlm");
        assert_eq!(targets[0].line, 3);
        assert_eq!(targets[1].line, 4);
        assert_eq!(targets[2].line, 5);
    }

    #[test]
    fn hashlist_rejects_bare_ambiguous_shapes() {
        // 32-hex is always ambiguous (md5/ntlm/md4/lm); 40-hex (sha1/ripemd160).
        for shape in [
            "8743b52063cd84097a65d1633f5c74f5",
            "a9993e364706816aba3e25717850c26c9cd0d89d",
        ] {
            let err = parse_hashlist(&format!("{shape}\n")).unwrap_err();
            assert!(
                err.0.contains("matches more than one supported format"),
                "{err}"
            );
            assert!(err.0.contains("Hashlist line 1:"), "{err}");
        }
    }

    #[test]
    fn hashlist_rejects_salted_prefixes() {
        // Salted formats are still refused; the explicit prefix rule checks the
        // registry before trying select_algorithm.
        let err = parse_hashlist("md5_pass_salt:8743b52063cd84097a65d1633f5c74f5\n").unwrap_err();
        assert_eq!(
            err.0,
            "Hashlist line 1: format md5_pass_salt is not supported in hashlists."
        );
    }

    #[test]
    fn hashlist_accepts_prefix_signature_wholesale() {
        // Contract §6 rule 2: prefix-signature lines are taken as written,
        // including bcrypt/sha512crypt/phpass which carry no separate salt.
        let targets = parse_hashlist("bcrypt:$2b$12$abcdefghijklmnopqrstuvwx\n").unwrap();
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].algorithm, "bcrypt");
        assert_eq!(targets[0].hash, "$2b$12$abcdefghijklmnopqrstuvwx");
    }

    #[test]
    fn hashlist_rejects_unknown_algorithm_and_empty_file() {
        let err = parse_hashlist("nope:8743\n").unwrap_err();
        assert_eq!(err.0, "Hashlist line 1: unknown algorithm 'nope'.");
        let err = parse_hashlist("# only comments\n\n").unwrap_err();
        assert_eq!(err.0, "The hashlist file contains no targets.");
    }
}
