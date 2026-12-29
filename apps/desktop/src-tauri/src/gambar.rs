//! Simpan gambar hasil cap air ke folder Unduhan, tanpa menimpa berkas yang ada.

use std::io::Write;
use std::path::{Path, PathBuf};

const MAX_BYTES: usize = 40 << 20;

pub fn save(dir: &Path, name: &str, data: &[u8]) -> Result<PathBuf, String> {
    let (stem, extension) = name.rsplit_once('.').ok_or("invalid file name")?;
    // Isinya harus sesuai ekstensi, jadi tidak bisa dipakai menulis berkas lain.
    let magic: &[u8] = match extension {
        "png" => b"\x89PNG",
        "jpg" => b"\xFF\xD8\xFF",
        _ => return Err("only PNG and JPG can be saved".into()),
    };
    if data.len() > MAX_BYTES || !data.starts_with(magic) {
        return Err("that is not a valid image".into());
    }
    let stem: String = stem
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || " -_".contains(c) {
                c
            } else {
                '_'
            }
        })
        .take(80)
        .collect();
    for n in 1..1000 {
        let suffix = if n == 1 {
            String::new()
        } else {
            format!(" ({n})")
        };
        let path = dir.join(format!("{stem}{suffix}.{extension}"));
        match std::fs::File::create_new(&path) {
            Ok(mut file) => {
                return file
                    .write_all(data)
                    .map(|()| path.clone())
                    .map_err(|e| format!("{}: {e}", path.display()));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("{}: {e}", path.display())),
        }
    }
    Err("too many files with that name".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simpan_tanpa_menimpa_dan_tanpa_keluar_folder() {
        let dir = std::env::temp_dir().join(format!("ronda-cap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let png = b"\x89PNG rest";
        let first = save(&dir, "../../ktp.png", png).unwrap();
        let second = save(&dir, "../../ktp.png", png).unwrap();
        assert_eq!(first.parent(), Some(dir.as_path()));
        assert_ne!(first, second);
        assert!(save(&dir, "x.exe", png).is_err());
        assert!(save(&dir, "x.png", b"MZ").is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
