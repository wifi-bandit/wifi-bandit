use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub path: PathBuf,
    pub tags: Vec<String>,
}

pub fn catalog_path() -> io::Result<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let base = if cfg!(target_os = "macos") {
        home.map(|p| p.join("Library/Application Support"))
    } else if cfg!(windows) {
        std::env::var_os("LOCALAPPDATA").map(PathBuf::from)
    } else {
        std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| home.map(|p| p.join(".local/share")))
    };
    base.map(|p| p.join("Audit Desk/catalog.json"))
        .ok_or_else(|| io::Error::other("Could not find your application data folder."))
}

pub fn load(path: &Path) -> io::Result<Vec<Entry>> {
    match fs::File::open(path) {
        Ok(file) => Ok(serde_json::from_reader(file)?),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

pub fn tags(input: &str) -> Vec<String> {
    let mut tags: Vec<_> = input
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase)
        .collect();
    tags.sort();
    tags.dedup();
    tags
}

// Re-read under a lock so edits in another open window survive this save.
pub fn save(
    path: &Path,
    original: Option<&Entry>,
    replacement: Option<Entry>,
) -> io::Result<Vec<Entry>> {
    let dir = path
        .parent()
        .ok_or_else(|| io::Error::other("Invalid catalog path"))?;
    fs::create_dir_all(dir)?;
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join("catalog.lock"))?;
    lock.lock()?;
    let mut entries = load(path)?;
    if let Some(old) = original {
        let index = entries.iter().position(|e| e == old).ok_or_else(|| {
            io::Error::other("This entry changed in another window. Reload the catalog.")
        })?;
        entries.remove(index);
    }
    if let Some(entry) = replacement {
        if !entry.path.is_absolute() {
            return Err(io::Error::other("Enter an absolute file path."));
        }
        if entries.iter().any(|e| e.path == entry.path) {
            return Err(io::Error::other("This path is already in the catalog."));
        }
        entries.push(entry);
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    serde_json::to_writer_pretty(file.as_file_mut(), &entries)?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    Ok(entries)
}

pub fn file_status(path: &Path) -> &'static str {
    match fs::metadata(path) {
        Ok(m) if m.is_file() => "Available",
        Ok(_) => "Not a file",
        Err(e) if e.kind() == io::ErrorKind::NotFound => "Missing",
        Err(_) => "Inaccessible",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn edits_merge_and_stale_updates_are_rejected() {
        let temp = tempfile::tempdir().unwrap();
        let catalog = temp.path().join("catalog.json");
        let a = Entry {
            path: temp.path().join("one"),
            tags: tags(" Team, team, QA "),
        };
        assert_eq!(a.tags, vec!["qa", "team"]);
        let b = Entry {
            path: temp.path().join("two"),
            tags: vec![],
        };
        save(&catalog, None, Some(a.clone())).unwrap();
        save(&catalog, None, Some(b.clone())).unwrap();
        assert!(save(&catalog, None, Some(b.clone())).is_err());
        save(&catalog, Some(&a), None).unwrap();
        assert!(save(&catalog, Some(&a), Some(a.clone())).is_err());
        assert_eq!(load(&catalog).unwrap(), vec![b]);
        assert_eq!(file_status(&a.path), "Missing");
    }
}
