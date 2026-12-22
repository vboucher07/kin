//! Durable FIFO storage for opaque sealed values. Callers supply authenticated
//! producer and queue IDs. Only one process can own a directory at a time.
//! Each file contains KSV1, queue, producer, expiry (LE seconds), then the value.
//! File names give the insertion order across restarts.
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

type Queue = [u8; 16];
type Producer = [u8; 32];
const HEADER: u64 = 60;
#[derive(Debug)]
struct Entry {
    queue: Queue,
    producer: Producer,
    expires: u64,
    len: u64,
}

/// Disk-backed sealed values. Quotas count payload bytes per queue and per
/// producer within a queue. Keep the directory private to this service.
#[derive(Debug)]
pub struct Spool {
    root: PathBuf,
    _lock: File,
    limit: u64,
    per_producer: u64,
    next: u64,
    entries: BTreeMap<u64, Entry>,
    expiries: BTreeSet<(u64, u64)>,
    totals: HashMap<Queue, u64>,
    usage: HashMap<(Queue, Producer), u64>,
}
fn path(root: &Path, id: u64) -> PathBuf {
    root.join(format!("{id:016x}.ksv"))
}
fn sync(root: &Path) -> io::Result<()> {
    #[cfg(unix)]
    File::open(root)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = root;
    Ok(())
}
impl Spool {
    /// Recover the index and remove incomplete writes.
    pub fn open(root: &Path, limit: u64, per_producer: u64) -> io::Result<Self> {
        fs::create_dir_all(root)?;
        let lock = File::options()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(root.join(".lock"))?;
        lock.try_lock()?;
        let mut s = Self {
            root: root.into(),
            _lock: lock,
            limit,
            per_producer,
            next: 0,
            entries: BTreeMap::new(),
            expiries: BTreeSet::new(),
            totals: HashMap::new(),
            usage: HashMap::new(),
        };
        let tmp = root.join(".pending");
        if tmp.try_exists()? {
            fs::remove_file(tmp)?;
        }
        for file in fs::read_dir(root)? {
            let file = file?;
            let p = file.path();
            if p.extension().is_none_or(|x| x != "ksv") {
                continue;
            }
            let id = p
                .file_stem()
                .and_then(|v| v.to_str())
                .and_then(|v| u64::from_str_radix(v, 16).ok())
                .ok_or(io::ErrorKind::InvalidData)?;
            if path(root, id) != p || !file.file_type()?.is_file() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let mut f = File::open(p)?;
            let mut header = [0; 60];
            f.read_exact(&mut header)?;
            let len = f.metadata()?.len() - HEADER;
            if &header[..4] != b"KSV1" || len == 0 || len > u32::MAX as u64 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let e = Entry {
                queue: header[4..20].try_into().unwrap(),
                producer: header[20..52].try_into().unwrap(),
                expires: u64::from_le_bytes(header[52..].try_into().unwrap()),
                len,
            };
            s.index(id, e);
        }
        Ok(s)
    }
    fn index(&mut self, id: u64, e: Entry) {
        self.next = self.next.max(id.saturating_add(1));
        *self.totals.entry(e.queue).or_default() += e.len;
        *self.usage.entry((e.queue, e.producer)).or_default() += e.len;
        self.expiries.insert((e.expires, id));
        self.entries.insert(id, e);
    }
    /// Atomically append a value. False means a quota was reached.
    pub fn put(
        &mut self,
        queue: Queue,
        producer: Producer,
        expires: u64,
        value: &[u8],
    ) -> io::Result<bool> {
        let len = value.len() as u64;
        if len == 0 || len > u32::MAX as u64 || self.next == u64::MAX {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if len
            > self
                .limit
                .saturating_sub(*self.totals.get(&queue).unwrap_or(&0))
            || len
                > self
                    .per_producer
                    .saturating_sub(*self.usage.get(&(queue, producer)).unwrap_or(&0))
        {
            return Ok(false);
        }
        let tmp = self.root.join(".pending");
        let mut file = File::create(&tmp)?;
        for data in [
            b"KSV1".as_slice(),
            &queue,
            &producer,
            &expires.to_le_bytes(),
            value,
        ] {
            file.write_all(data)?;
        }
        file.sync_all()?;
        drop(file);
        fs::rename(tmp, path(&self.root, self.next))?;
        self.index(
            self.next,
            Entry {
                queue,
                producer,
                expires,
                len,
            },
        );
        sync(&self.root)?;
        Ok(true)
    }
    /// Read the oldest value without consuming it. The handle is valid only
    /// during this instance's lifetime. Call expire before selection.
    pub fn first(&self, queue: Queue, max: usize) -> io::Result<Option<(u64, Vec<u8>)>> {
        let Some((&id, e)) = self.entries.iter().find(|(_, e)| e.queue == queue) else {
            return Ok(None);
        };
        if e.len > max as u64 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut f = File::open(path(&self.root, id))?;
        let mut data = vec![0; e.len as usize];
        f.read_exact(&mut [0; 60])?;
        f.read_exact(&mut data)?;
        Ok(Some((id, data)))
    }
    /// Delete an acknowledged value. Concurrent acknowledgments are idempotent.
    pub fn remove(&mut self, id: u64) -> io::Result<()> {
        let Some(e) = self.entries.get(&id) else {
            return Ok(());
        };
        fs::remove_file(path(&self.root, id))?;
        let total = self.totals.get_mut(&e.queue).unwrap();
        *total -= e.len;
        if *total == 0 {
            self.totals.remove(&e.queue);
        }
        let key = (e.queue, e.producer);
        let used = self.usage.get_mut(&key).unwrap();
        *used -= e.len;
        if *used == 0 {
            self.usage.remove(&key);
        }
        self.expiries.remove(&(e.expires, id));
        self.entries.remove(&id);
        sync(&self.root)
    }
    /// Reclaim expired entries and their quota.
    pub fn expire(&mut self, now: u64) -> io::Result<()> {
        while let Some(&(expiry, id)) = self.expiries.first() {
            if expiry > now {
                break;
            }
            self.remove(id)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recovery_order_and_quota() {
        let dir = std::env::temp_dir().join(format!("kin-spool-{}", std::process::id()));
        let open = || Spool::open(&dir, 6, 4);
        let mut s = open().unwrap();
        assert!(open().is_err());
        let a = [1; 16];
        let b = [2; 16];
        let x = [3; 32];
        let y = [4; 32];
        assert!(s.put(a, x, 25, b"1234").unwrap());
        assert!(!s.put(a, x, 25, b"5").unwrap());
        assert!(s.put(a, y, 15, b"56").unwrap());
        assert!(!s.put(a, y, 25, b"7").unwrap());
        assert!(s.put(b, x, 35, b"789").unwrap());
        drop(s);
        fs::write(dir.join(".pending"), b"incomplete").unwrap();
        let mut s = open().unwrap();
        assert!(!s.put(a, y, 25, b"7").unwrap());
        let (id, data) = s.first(a, 4).unwrap().unwrap();
        assert_eq!(data, b"1234");
        s.expire(15).unwrap();
        assert!(s.put(a, y, 35, b"78").unwrap());
        s.remove(id).unwrap();
        s.remove(id).unwrap();
        assert_eq!(s.first(a, 4).unwrap().unwrap().1, b"78");
        assert_eq!(s.first(b, 4).unwrap().unwrap().1, b"789");
        s.expire(35).unwrap();
        assert!(s.first(a, 4).unwrap().is_none());
        drop(s);
        fs::remove_dir_all(dir).unwrap();
    }
}
