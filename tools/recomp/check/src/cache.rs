//! Verdicts kept between runs, one file a routine, reused while nothing they came from has changed.

use std::path::{Path, PathBuf};

use anyhow::Result;
use sha2::{Digest, Sha256};

use crate::check::Verdict;

#[derive(serde::Serialize, serde::Deserialize)]
struct Entry {
    key: String,
    verdict: Verdict,
}

pub struct Cache {
    dir: PathBuf,
    shared: Sha256,
}

impl Cache {
    /// `shared` is everything every verdict of the run depends on.
    pub fn open(dir: &Path, shared: &[&[u8]]) -> Result<Cache> {
        std::fs::create_dir_all(dir)?;
        let mut hash = Sha256::new();
        for part in shared {
            hash.update((part.len() as u64).to_le_bytes());
            hash.update(part);
        }
        Ok(Cache { dir: dir.to_owned(), shared: hash })
    }

    fn entry(&self, address: u64, unit: &[u8]) -> (PathBuf, String) {
        let key = self.shared.clone().chain_update(unit).finalize();
        (self.dir.join(format!("{address:016x}.json")), key.iter().map(|b| format!("{b:02x}")).collect())
    }

    pub fn get(&self, address: u64, unit: &[u8]) -> Option<Verdict> {
        let (path, key) = self.entry(address, unit);
        let entry: Entry = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
        (entry.key == key).then_some(entry.verdict)
    }

    /// A failure to keep a verdict only costs the next run the time to find it again.
    pub fn put(&self, address: u64, unit: &[u8], verdict: &Verdict) {
        let (path, key) = self.entry(address, unit);
        let partial = path.with_extension(format!("{}.tmp", std::process::id()));
        let kept = serde_json::to_vec(&Entry { key, verdict: verdict.clone() })
            .map_err(anyhow::Error::from)
            .and_then(|bytes| Ok(std::fs::write(&partial, bytes).and_then(|()| std::fs::rename(&partial, &path))?));
        if let Err(e) = kept {
            eprintln!("cannot keep the verdict of {address:#x}: {e:#}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_verdict_is_reused_only_for_the_same_inputs() {
        let dir = std::env::temp_dir().join(format!("sgi-check-cache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cache = Cache::open(&dir, &[b"image", b"checker"]).unwrap();
        assert_eq!(cache.get(0x80, b"unit"), None);
        let verdict = Verdict::Differs("calls".into(), "call 0".into());
        cache.put(0x80, b"unit", &verdict);
        assert_eq!(cache.get(0x80, b"unit"), Some(verdict));
        assert_eq!(cache.get(0x80, b"unit, changed"), None);
        assert_eq!(cache.get(0x90, b"unit"), None);
        // the parts do not run together
        assert_eq!(Cache::open(&dir, &[b"imagec", b"hecker"]).unwrap().get(0x80, b"unit"), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
