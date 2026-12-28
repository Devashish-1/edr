use std::{collections::BTreeSet, path::PathBuf};

#[derive(Default)]
pub struct Mounts {
    previous: Option<BTreeSet<PathBuf>>,
}

impl Mounts {
    pub fn poll(&mut self) -> Option<(BTreeSet<PathBuf>, BTreeSet<PathBuf>)> {
        let current = present()?;
        let added = self.observe(current.clone());
        Some((current, added))
    }

    fn observe(&mut self, current: BTreeSet<PathBuf>) -> BTreeSet<PathBuf> {
        let added = self
            .previous
            .as_ref()
            .map_or_else(BTreeSet::new, |previous| {
                current.difference(previous).cloned().collect()
            });
        self.previous = Some(current);
        added
    }
}

#[cfg(windows)]
pub fn present() -> Option<BTreeSet<PathBuf>> {
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
    const DRIVE_REMOVABLE: u32 = 2;
    // Windows returns zero on enumeration failure, not a valid empty baseline.
    let mask = unsafe { GetLogicalDrives() };
    if mask == 0 {
        return None;
    }
    let mut roots = BTreeSet::new();
    for index in 0..26 {
        if mask & (1 << index) == 0 {
            continue;
        }
        let letter = b'A' + index as u8;
        let wide = [u16::from(letter), b':' as u16, b'\\' as u16, 0];
        if unsafe { GetDriveTypeW(wide.as_ptr()) } == DRIVE_REMOVABLE {
            roots.insert(PathBuf::from(format!("{}:\\", char::from(letter))));
        }
    }
    Some(roots)
}

#[cfg(not(windows))]
pub fn present() -> Option<BTreeSet<PathBuf>> {
    None
}

#[cfg(test)]
#[test]
fn only_new_mounts_are_reported() {
    let mut mounts = Mounts::default();
    let first = BTreeSet::from([PathBuf::from("E:\\")]);
    let second = BTreeSet::from([PathBuf::from("F:\\")]);
    assert!(mounts.observe(first.clone()).is_empty());
    assert!(mounts.observe(first).is_empty());
    assert_eq!(mounts.observe(second.clone()), second);
    assert!(mounts.observe(BTreeSet::new()).is_empty());
    assert_eq!(mounts.observe(second.clone()), second);
}
