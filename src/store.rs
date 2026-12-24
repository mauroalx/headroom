//! Local storage: one SQLite database, `<dir>/headroom.db`, in WAL mode.
//!
//! It holds saved reviews, watch campaign state and the raw samples of
//! campaigns. The directory is mode 0700 and the database (with its `-wal`
//! and `-shm` companions, which SQLite creates with the database's mode) is
//! 0600: reviews contain process command lines.
//!
//! Every [`Store`] operation opens its own connection and closes it before
//! returning, so no SQLite handle is ever inherited across the `fork()` of
//! `watch --detach`. The long-lived [`CampaignWriter`] is created by the
//! process that uses it. Concurrent readers (`watch status`) and the campaign
//! writer do not block each other in WAL mode.
//!
//! Review and campaign IDs are validated against a strict character set
//! before use, and every blob is size-checked before it is read.

use std::fs;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, ErrorCode, OpenFlags, OptionalExtension, params};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::model::{REVIEW_SCHEMA_VERSION, Review, Sample};

/// Database file name inside the store directory.
pub const DB_FILE: &str = "headroom.db";
/// Layout version recorded in `PRAGMA user_version`.
const DB_LAYOUT_VERSION: i64 = 1;
/// How long a writer waits for another process holding the write lock.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
/// Largest review accepted when saving or loading.
const MAX_REVIEW_BYTES: i64 = 64 * 1024 * 1024;
/// Largest review header or campaign state accepted when reading.
const MAX_SMALL_BYTES: i64 = 1024 * 1024;
/// Bound on ID suffixes tried by [`Store::save`].
const MAX_ID_ATTEMPTS: u32 = 100;
/// Maximum number of reviews listed or resolved.
const MAX_LISTED: usize = 10_000;

const SCHEMA: &str = "
CREATE TABLE reviews (
    id     TEXT PRIMARY KEY,
    header TEXT NOT NULL,
    body   TEXT NOT NULL
) STRICT;
CREATE TABLE campaigns (
    id    TEXT PRIMARY KEY,
    state TEXT NOT NULL
) STRICT;
CREATE TABLE samples (
    seq      INTEGER PRIMARY KEY,
    campaign TEXT NOT NULL REFERENCES campaigns(id),
    body     TEXT NOT NULL
) STRICT;
CREATE INDEX samples_by_campaign ON samples(campaign, seq);
";

pub struct Store {
    dir: PathBuf,
}

/// Whether a store exists in `dir`, distinguishing "absent" from "exists
/// but this user cannot reach it" (typically created by root with sudo).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Presence {
    Present,
    Absent,
    Inaccessible(String),
}

pub fn presence(dir: &Path) -> Presence {
    match fs::metadata(dir.join(DB_FILE)) {
        Ok(m) if m.is_file() => Presence::Present,
        Ok(_) => Presence::Inaccessible(format!("{DB_FILE} is not a regular file")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Presence::Absent,
        Err(e) => Presence::Inaccessible(e.to_string()),
    }
}

/// Error text for a store this user cannot reach.
pub fn inaccessible(dir: &Path, err: &str) -> String {
    let owner = fs::metadata(dir)
        .map(|m| {
            use std::os::unix::fs::MetadataExt;
            if m.uid() == 0 {
                " (owned by root: it was created with sudo)"
            } else {
                ""
            }
        })
        .unwrap_or("");
    format!(
        "the store in {} cannot be accessed: {err}{owner}; run the same command with sudo",
        dir.display()
    )
}

/// Points at the store of the other privilege level when it exists.
pub fn other_store_hint() -> String {
    // SAFETY: geteuid has no preconditions.
    let root = unsafe { libc::geteuid() } == 0;
    if !root && Path::new("/var/lib/headroom").exists() {
        return "reviews saved with sudo are in /var/lib/headroom: use sudo".into();
    }
    if root {
        if let Some(home) = sudo_user_home() {
            let p = home.join(".local/state/headroom");
            if p.join(DB_FILE).exists() {
                return format!("reviews saved without sudo are in {}", p.display());
            }
        }
    }
    "reviews saved with sudo live in /var/lib/headroom; set HEADROOM_HOME to choose".into()
}

/// Home directory of the user who invoked sudo, from `SUDO_USER` and
/// `/etc/passwd`.
fn sudo_user_home() -> Option<PathBuf> {
    let user = std::env::var("SUDO_USER")
        .ok()
        .filter(|u| !u.is_empty() && u != "root")?;
    let passwd = fs::read_to_string("/etc/passwd").ok()?;
    passwd.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.len() >= 6 && f[0] == user && f[5].starts_with('/')).then(|| PathBuf::from(f[5]))
    })
}

/// What `flush` will delete. Built by [`Store::flush_plan`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FlushPlan {
    pub reviews: Vec<String>,
    pub campaigns: Vec<String>,
    /// Campaigns kept because they are still running (or unreadable).
    pub kept_campaigns: Vec<String>,
    /// Stored bytes of the selected rows (before compaction).
    pub bytes: u64,
}

impl FlushPlan {
    pub fn is_empty(&self) -> bool {
        self.reviews.is_empty() && self.campaigns.is_empty()
    }
}

/// Resolves the store directory: `$HEADROOM_HOME`, else `/var/lib/headroom`
/// for root, else `$XDG_STATE_HOME/headroom` or `~/.local/state/headroom`.
pub fn default_dir(euid_root: bool) -> Result<PathBuf, String> {
    if let Some(d) = std::env::var_os("HEADROOM_HOME").filter(|d| !d.is_empty()) {
        return Ok(PathBuf::from(d));
    }
    if euid_root {
        return Ok(PathBuf::from("/var/lib/headroom"));
    }
    if let Some(d) = std::env::var_os("XDG_STATE_HOME").filter(|d| Path::new(d).is_absolute()) {
        return Ok(PathBuf::from(d).join("headroom"));
    }
    match std::env::var_os("HOME").filter(|d| Path::new(d).is_absolute()) {
        Some(h) => Ok(PathBuf::from(h).join(".local/state/headroom")),
        None => Err("cannot locate a state directory: set HEADROOM_HOME".into()),
    }
}

/// A review or campaign ID (or prefix) is `[A-Za-z0-9-]{1,64}`; anything
/// else (slashes, dots, NUL) is rejected before it reaches a query or path.
pub fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// An ID and its parsed header, or why it could not be read.
pub type Listed<T> = (String, Result<T, String>);

/// Listing entry: enough to show `headroom reviews` without the findings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReviewHeader {
    pub id: String,
    pub created_unix_ms: u64,
    pub mode: crate::model::ReviewMode,
    #[serde(default)]
    pub tag: Option<String>,
    pub host: crate::model::HostContext,
    #[serde(default)]
    pub window: Option<crate::model::WindowSummary>,
    pub findings: Vec<HeaderFinding>,
    pub privileges: crate::model::PrivilegeState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeaderFinding {
    pub outcome: crate::model::Outcome,
}

impl ReviewHeader {
    fn of(r: &Review) -> Self {
        ReviewHeader {
            id: r.id.clone(),
            created_unix_ms: r.created_unix_ms,
            mode: r.mode,
            tag: r.tag.clone(),
            host: r.host.clone(),
            window: r.window.clone(),
            findings: r
                .findings
                .iter()
                .map(|f| HeaderFinding { outcome: f.outcome })
                .collect(),
            privileges: r.privileges.clone(),
        }
    }
}

fn is_primary_key_conflict(e: &rusqlite::Error) -> bool {
    matches!(e, rusqlite::Error::SqliteFailure(f, _)
        if f.code == ErrorCode::ConstraintViolation
            && f.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_PRIMARYKEY)
}

/// Opens the database with headroom's connection settings and checks (or,
/// for a new file, creates) the layout.
fn connect(db: &Path) -> Result<Connection, String> {
    let ctx = |e: rusqlite::Error| format!("{}: {e}", db.display());
    // No SQLITE_OPEN_CREATE: the file is created by `Store::open` with
    // mode 0600, never implicitly with the process umask.
    let conn = Connection::open_with_flags(
        db,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(ctx)?;
    conn.busy_timeout(BUSY_TIMEOUT).map_err(ctx)?;
    let mode: String = conn
        .query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))
        .map_err(ctx)?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(format!(
            "{}: cannot enable WAL journaling (got {mode})",
            db.display()
        ));
    }
    conn.execute_batch("PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON;")
        .map_err(ctx)?;
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(ctx)?;
    match version {
        DB_LAYOUT_VERSION => Ok(conn),
        0 => {
            // Two processes may initialise a fresh file at once: take the
            // write lock first and re-check inside the transaction.
            conn.execute_batch("BEGIN IMMEDIATE").map_err(ctx)?;
            let init = (|| -> rusqlite::Result<()> {
                let v: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
                if v == 0 {
                    conn.execute_batch(SCHEMA)?;
                    conn.execute_batch(&format!("PRAGMA user_version = {DB_LAYOUT_VERSION}"))?;
                }
                conn.execute_batch("COMMIT")
            })();
            if let Err(e) = init {
                let _ = conn.execute_batch("ROLLBACK");
                return Err(ctx(e));
            }
            Ok(conn)
        }
        v => Err(format!(
            "{}: store layout v{v}, but this headroom reads v{DB_LAYOUT_VERSION}",
            db.display()
        )),
    }
}

/// Reads a TEXT column after checking its size, so a corrupt or hostile
/// row cannot force an arbitrarily large allocation.
fn bounded_text(
    conn: &Connection,
    sql_len: &str,
    sql_get: &str,
    id: &str,
    max: i64,
) -> Result<Option<String>, String> {
    let len: Option<i64> = conn
        .query_row(sql_len, [id], |r| r.get(0))
        .optional()
        .map_err(|e| e.to_string())?;
    match len {
        None => Ok(None),
        Some(n) if n > max => Err(format!("{id}: stored entry is larger than {max} bytes")),
        Some(_) => conn
            .query_row(sql_get, [id], |r| r.get(0))
            .map(Some)
            .map_err(|e| e.to_string()),
    }
}

impl Store {
    /// Opens the store, creating the directory (0700) and database (0600)
    /// if needed.
    pub fn open(dir: PathBuf) -> Result<Store, String> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        let db = dir.join(DB_FILE);
        let f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&db)
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::PermissionDenied {
                    inaccessible(&dir, &e.to_string())
                } else {
                    format!("cannot create {}: {e}", db.display())
                }
            })?;
        f.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("{}: {e}", db.display()))?;
        drop(f);
        connect(&db)?;
        Ok(Store { dir })
    }

    /// Opens an existing store without creating it (read-only commands).
    pub fn existing(dir: PathBuf) -> Result<Store, String> {
        match presence(&dir) {
            Presence::Present => {}
            Presence::Absent => {
                return Err(format!(
                    "no reviews stored in {} ({})",
                    dir.display(),
                    other_store_hint()
                ));
            }
            Presence::Inaccessible(e) => return Err(inaccessible(&dir, &e)),
        }
        let st = Store { dir };
        st.conn()?;
        Ok(st)
    }

    fn db(&self) -> PathBuf {
        self.dir.join(DB_FILE)
    }

    fn conn(&self) -> Result<Connection, String> {
        connect(&self.db())
    }

    /// Persists a review under a unique ID; returns the bytes stored.
    ///
    /// Never overwrites: if the ID is taken (two runs in the same second
    /// with the same random suffix, or a fixture with a fixed clock) a `-2`,
    /// `-3`, ... suffix is tried; the primary key makes the claim atomic
    /// across processes. `review.id` is updated to the ID actually used.
    pub fn save(&self, review: &mut Review) -> Result<u64, String> {
        let conn = self.conn()?;
        let base = review.id.clone();
        if !valid_id(&base) {
            return Err(format!("invalid review id {base:?}"));
        }
        for n in 1..=MAX_ID_ATTEMPTS {
            let id = if n == 1 {
                base.clone()
            } else {
                format!("{base}-{n}")
            };
            if !valid_id(&id) {
                break;
            }
            let taken = conn
                .query_row("SELECT 1 FROM reviews WHERE id = ?1", [&id], |_| Ok(()))
                .optional()
                .map_err(|e| e.to_string())?
                .is_some();
            if taken {
                continue;
            }
            review.id = id;
            let body = serde_json::to_string(review).map_err(|e| e.to_string())?;
            if body.len() as i64 > MAX_REVIEW_BYTES {
                review.id = base;
                return Err(format!(
                    "review is {} bytes, above the {MAX_REVIEW_BYTES}-byte limit; not saved",
                    body.len()
                ));
            }
            let header =
                serde_json::to_string(&ReviewHeader::of(review)).map_err(|e| e.to_string())?;
            match conn.execute(
                "INSERT INTO reviews (id, header, body) VALUES (?1, ?2, ?3)",
                params![review.id, header, body],
            ) {
                Ok(_) => return Ok(body.len() as u64),
                // Claimed by a concurrent process between the check and the
                // insert: try the next suffix.
                Err(e) if is_primary_key_conflict(&e) => continue,
                Err(e) => {
                    review.id = base;
                    return Err(format!("cannot save review: {e}"));
                }
            }
        }
        review.id = base.clone();
        Err(format!(
            "could not allocate a unique review ID after {MAX_ID_ATTEMPTS} attempts (base {base})"
        ))
    }

    fn ids(&self, conn: &Connection) -> Result<Vec<String>, String> {
        let mut stmt = conn
            .prepare("SELECT id FROM reviews ORDER BY id LIMIT ?1")
            .map_err(|e| e.to_string())?;
        let ids = stmt
            .query_map([MAX_LISTED as i64 + 1], |r| r.get::<_, String>(0))
            .and_then(|rows| rows.collect::<rusqlite::Result<Vec<_>>>())
            .map_err(|e| e.to_string())?;
        if ids.len() > MAX_LISTED {
            return Err(format!(
                "more than {MAX_LISTED} reviews in {}; prune old ones",
                self.db().display()
            ));
        }
        // IDs start with a UTC timestamp, so byte order is chronological.
        Ok(ids)
    }

    #[cfg(test)]
    fn resolve(&self, query: &str) -> Result<String, String> {
        let conn = self.conn()?;
        self.resolve_with(&conn, query)
    }

    /// Resolves `latest`, a full ID, or a unique prefix or suffix.
    fn resolve_with(&self, conn: &Connection, query: &str) -> Result<String, String> {
        let ids = self.ids(conn)?;
        if query == "latest" {
            return ids
                .last()
                .cloned()
                .ok_or_else(|| "no reviews stored yet; run `headroom inspect`".into());
        }
        if !valid_id(query) {
            return Err(format!("invalid review id {query:?}"));
        }
        if ids.iter().any(|i| i == query) {
            return Ok(query.to_string());
        }
        let matches: Vec<_> = ids
            .iter()
            .filter(|i| i.starts_with(query) || i.ends_with(query))
            .collect();
        match matches.as_slice() {
            [one] => Ok((*one).clone()),
            [] => Err(format!(
                "no review matches {query:?} (see `headroom reviews`)"
            )),
            many => Err(format!(
                "{query:?} is ambiguous: {} reviews match",
                many.len()
            )),
        }
    }

    pub fn load(&self, query: &str) -> Result<Review, String> {
        let conn = self.conn()?;
        let id = self.resolve_with(&conn, query)?;
        let body = bounded_text(
            &conn,
            "SELECT octet_length(body) FROM reviews WHERE id = ?1",
            "SELECT body FROM reviews WHERE id = ?1",
            &id,
            MAX_REVIEW_BYTES,
        )?
        .ok_or_else(|| format!("review {id} disappeared while loading"))?;
        let review: Review =
            serde_json::from_str(&body).map_err(|e| format!("review {id}: corrupt review: {e}"))?;
        if review.schema_version != REVIEW_SCHEMA_VERSION {
            return Err(format!(
                "review {id} uses format v{} but this headroom reads v{REVIEW_SCHEMA_VERSION}",
                review.schema_version
            ));
        }
        if review.id != id {
            return Err(format!(
                "review {id}: stored body does not match review id {}",
                review.id
            ));
        }
        Ok(review)
    }

    /// Headers of all reviews, oldest first. Unreadable entries are returned
    /// as errors next to their ID rather than skipped.
    pub fn list(&self) -> Result<Vec<Listed<ReviewHeader>>, String> {
        let conn = self.conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, octet_length(header),
                        CASE WHEN octet_length(header) <= ?1 THEN header END
                 FROM reviews ORDER BY id LIMIT ?2",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![MAX_SMALL_BYTES, MAX_LISTED as i64 + 1], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, Option<String>>(2)?,
                ))
            })
            .and_then(|rows| rows.collect::<rusqlite::Result<Vec<_>>>())
            .map_err(|e| e.to_string())?;
        if rows.len() > MAX_LISTED {
            return Err(format!(
                "more than {MAX_LISTED} reviews in {}; prune old ones",
                self.db().display()
            ));
        }
        Ok(rows
            .into_iter()
            .map(|(id, len, header)| {
                let h = match header {
                    None => Err(format!("header of {len} bytes is too large")),
                    Some(h) => serde_json::from_str::<ReviewHeader>(&h)
                        .map_err(|e| format!("corrupt: {e}")),
                };
                (id, h)
            })
            .collect())
    }

    /// Directory holding the database and campaign log directories.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Bytes used by the database and its WAL and shared-memory files.
    pub fn db_bytes(&self) -> u64 {
        let size = |suffix: &str| {
            fs::metadata(self.dir.join(format!("{DB_FILE}{suffix}")))
                .map(|m| m.len())
                .unwrap_or(0)
        };
        size("") + size("-wal") + size("-shm")
    }

    /// Selects what `flush` would delete, without deleting anything.
    ///
    /// Reviews are selected when created before `cutoff_ms` (all when
    /// `None`). Campaigns are selected when started before `cutoff_ms` and
    /// `keep(id, state)` is false; `state` is `None` when the stored state
    /// is unreadable or oversized.
    pub fn flush_plan(
        &self,
        cutoff_ms: Option<u64>,
        keep: &dyn Fn(&str, Option<&str>) -> bool,
    ) -> Result<FlushPlan, String> {
        let conn = self.conn()?;
        let cutoff = cutoff_ms.map(|c| i64::try_from(c).unwrap_or(i64::MAX));
        let mut plan = FlushPlan::default();
        let mut stmt = conn
            .prepare(
                "SELECT id, octet_length(header) + octet_length(body) FROM reviews
                 WHERE ?1 IS NULL OR coalesce(json_extract(header, '$.created_unix_ms'), 0) < ?1",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![cutoff], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
            })
            .and_then(|r| r.collect::<rusqlite::Result<Vec<_>>>())
            .map_err(|e| e.to_string())?;
        for (id, bytes) in rows {
            plan.bytes = plan.bytes.saturating_add(u64::try_from(bytes).unwrap_or(0));
            plan.reviews.push(id);
        }
        let mut stmt = conn
            .prepare(
                "SELECT c.id,
                        CASE WHEN octet_length(c.state) <= ?2 THEN c.state END,
                        octet_length(c.state)
                          + (SELECT coalesce(sum(octet_length(body)), 0) FROM samples WHERE campaign = c.id)
                 FROM campaigns c
                 WHERE ?1 IS NULL
                    OR coalesce(CASE WHEN json_valid(c.state) THEN json_extract(c.state, '$.started_unix_ms') END, 0) < ?1",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![cutoff, MAX_SMALL_BYTES], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })
            .and_then(|r| r.collect::<rusqlite::Result<Vec<_>>>())
            .map_err(|e| e.to_string())?;
        for (id, state, bytes) in rows {
            if keep(&id, state.as_deref()) {
                plan.kept_campaigns.push(id);
            } else {
                plan.bytes = plan.bytes.saturating_add(u64::try_from(bytes).unwrap_or(0));
                plan.campaigns.push(id);
            }
        }
        Ok(plan)
    }

    /// Deletes exactly what `plan` lists (rows added since it was made are
    /// untouched), compacts the database and removes the deleted campaigns'
    /// directories. Returns the database bytes freed on disk.
    pub fn flush(&self, plan: &FlushPlan) -> Result<u64, String> {
        let before = self.db_bytes();
        let conn = self.conn()?;
        let ctx = |e: rusqlite::Error| format!("{}: {e}", self.db().display());
        conn.execute_batch("BEGIN IMMEDIATE").map_err(ctx)?;
        let res = (|| -> rusqlite::Result<()> {
            let mut del_review = conn.prepare("DELETE FROM reviews WHERE id = ?1")?;
            for id in &plan.reviews {
                del_review.execute([id])?;
            }
            let mut del_samples = conn.prepare("DELETE FROM samples WHERE campaign = ?1")?;
            let mut del_campaign = conn.prepare("DELETE FROM campaigns WHERE id = ?1")?;
            for id in &plan.campaigns {
                del_samples.execute([id])?;
                del_campaign.execute([id])?;
            }
            Ok(())
        })();
        match res {
            Ok(()) => conn.execute_batch("COMMIT").map_err(ctx)?,
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                return Err(ctx(e));
            }
        }
        // VACUUM rewrites the file so freed pages return to the filesystem;
        // the checkpoint empties the WAL that held the deleted pages.
        conn.execute_batch("VACUUM; PRAGMA wal_checkpoint(TRUNCATE);")
            .map_err(ctx)?;
        drop(conn);
        let dir = self.dir.join("campaigns");
        for id in &plan.campaigns {
            if !valid_id(id) {
                continue;
            }
            match fs::remove_dir_all(dir.join(id)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("{}: {e}", dir.join(id).display())),
            }
        }
        Ok(before.saturating_sub(self.db_bytes()))
    }

    /// Directory for per-campaign log files (`watch.log`).
    pub fn campaigns_dir(&self) -> Result<PathBuf, String> {
        let d = self.dir.join("campaigns");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&d)
            .map_err(|e| format!("cannot create {}: {e}", d.display()))?;
        Ok(d)
    }

    /// Registers a new campaign with its initial state and returns the
    /// writer for its samples. Fails if the ID already exists.
    pub fn create_campaign<T: Serialize>(
        &self,
        id: &str,
        state: &T,
        sample_budget: u64,
    ) -> Result<CampaignWriter, String> {
        if !valid_id(id) {
            return Err(format!("invalid campaign id {id:?}"));
        }
        let conn = self.conn()?;
        let body = serde_json::to_string(state).map_err(|e| e.to_string())?;
        conn.execute(
            "INSERT INTO campaigns (id, state) VALUES (?1, ?2)",
            params![id, body],
        )
        .map_err(|e| {
            if is_primary_key_conflict(&e) {
                format!("campaign {id} already exists")
            } else {
                format!("cannot record campaign {id}: {e}")
            }
        })?;
        Ok(CampaignWriter {
            conn,
            id: id.to_string(),
            written: 0,
            budget: sample_budget,
            capped: false,
        })
    }

    /// Replaces the stored state of an existing campaign.
    pub fn put_campaign_state<T: Serialize>(&self, id: &str, state: &T) -> Result<(), String> {
        put_state(&self.conn()?, id, state)
    }

    /// The stored state of one campaign.
    pub fn campaign_state<T: DeserializeOwned>(&self, id: &str) -> Result<T, String> {
        if !valid_id(id) {
            return Err(format!("invalid campaign id {id:?}"));
        }
        let conn = self.conn()?;
        let raw = bounded_text(
            &conn,
            "SELECT octet_length(state) FROM campaigns WHERE id = ?1",
            "SELECT state FROM campaigns WHERE id = ?1",
            id,
            MAX_SMALL_BYTES,
        )?
        .ok_or_else(|| format!("no campaign {id}"))?;
        serde_json::from_str(&raw).map_err(|e| format!("campaign {id}: corrupt state: {e}"))
    }

    /// States of the newest `limit` campaigns, newest first.
    pub fn campaign_states<T: DeserializeOwned>(
        &self,
        limit: usize,
    ) -> Result<Vec<Listed<T>>, String> {
        let conn = self.conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, CASE WHEN octet_length(state) <= ?1 THEN state END
                 FROM campaigns ORDER BY id DESC LIMIT ?2",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![MAX_SMALL_BYTES, limit as i64], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
            })
            .and_then(|rows| rows.collect::<rusqlite::Result<Vec<_>>>())
            .map_err(|e| e.to_string())?;
        Ok(rows
            .into_iter()
            .map(|(id, raw)| {
                let st = match raw {
                    None => Err("state is too large".to_string()),
                    Some(raw) => {
                        serde_json::from_str::<T>(&raw).map_err(|e| format!("corrupt: {e}"))
                    }
                };
                (id, st)
            })
            .collect())
    }

    /// Streams a campaign's samples in the order they were recorded.
    /// Rows that cannot be decoded are counted in the result, never
    /// silently dropped.
    pub fn for_each_sample(
        &self,
        id: &str,
        mut f: impl FnMut(Sample),
    ) -> Result<SampleScan, String> {
        if !valid_id(id) {
            return Err(format!("invalid campaign id {id:?}"));
        }
        let conn = self.conn()?;
        // Oversized rows are never materialised: they come back as NULL and
        // count as unreadable.
        let mut stmt = conn
            .prepare(
                "SELECT octet_length(body), CASE WHEN octet_length(body) <= ?2 THEN body END
                 FROM samples WHERE campaign = ?1 ORDER BY seq",
            )
            .map_err(|e| e.to_string())?;
        let mut rows = stmt
            .query(params![id, MAX_REVIEW_BYTES])
            .map_err(|e| e.to_string())?;
        let mut scan = SampleScan::default();
        while let Some(row) = rows.next().map_err(|e| e.to_string())? {
            let len: i64 = row.get(0).map_err(|e| e.to_string())?;
            let body: Option<String> = row.get(1).map_err(|e| e.to_string())?;
            scan.bytes = scan.bytes.saturating_add(u64::try_from(len).unwrap_or(0));
            match body.as_deref().map(serde_json::from_str::<Sample>) {
                Some(Ok(s)) => f(s),
                _ => scan.unreadable += 1,
            }
        }
        Ok(scan)
    }
}

/// Result of reading a campaign's stored samples.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SampleScan {
    /// Rows that could not be decoded.
    pub unreadable: u64,
    /// Payload bytes read, decodable or not (same measure as
    /// [`CampaignWriter::written`]).
    pub bytes: u64,
}

fn put_state<T: Serialize>(conn: &Connection, id: &str, state: &T) -> Result<(), String> {
    let body = serde_json::to_string(state).map_err(|e| e.to_string())?;
    let n = conn
        .execute(
            "UPDATE campaigns SET state = ?2 WHERE id = ?1",
            params![id, body],
        )
        .map_err(|e| format!("cannot update campaign {id}: {e}"))?;
    if n != 1 {
        return Err(format!("no campaign {id}"));
    }
    Ok(())
}

/// Appends a campaign's raw samples, up to a byte budget. Past the budget
/// samples are no longer persisted (aggregation continues in memory) and the
/// cut-off is recorded in [`CampaignWriter::capped`].
pub struct CampaignWriter {
    conn: Connection,
    id: String,
    written: u64,
    budget: u64,
    pub capped: bool,
}

impl CampaignWriter {
    /// Sample payload bytes persisted so far.
    pub fn written(&self) -> u64 {
        self.written
    }

    pub fn append(&mut self, s: &Sample) -> Result<(), String> {
        if self.capped {
            return Ok(());
        }
        let body = serde_json::to_string(s).map_err(|e| e.to_string())?;
        // The budget is charged before writing: a sample that would exceed
        // it is not stored at all.
        let cost = body.len() as u64;
        if self.written.saturating_add(cost) > self.budget {
            self.capped = true;
            return Ok(());
        }
        self.conn
            .execute(
                "INSERT INTO samples (campaign, body) VALUES (?1, ?2)",
                params![self.id, body],
            )
            .map_err(|e| format!("cannot store sample: {e}"))?;
        self.written += cost;
        Ok(())
    }

    pub fn put_state<T: Serialize>(&self, state: &T) -> Result<(), String> {
        put_state(&self.conn, &self.id, state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::*;
    use crate::testutil::FixtureDir;

    fn review(id: &str) -> Review {
        Review {
            schema_version: REVIEW_SCHEMA_VERSION,
            id: id.into(),
            tool_version: "t".into(),
            created_unix_ms: 1,
            mode: ReviewMode::Instant,
            tag: None,
            focus: Focus::default(),
            host: HostContext::default(),
            privileges: PrivilegeState::default(),
            window: None,
            findings: vec![Finding::new("NET-001", Outcome::Healthy, Scope::Host, "x")],
            coverage_gaps: vec![],
            overhead: SelfOverhead::default(),
            redacted: false,
        }
    }

    fn mode_of(p: &Path) -> u32 {
        fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    /// Writes a raw row, bypassing the API, to simulate corruption.
    fn raw(st: &Store, sql: &str, p: impl rusqlite::Params) {
        st.conn().unwrap().execute(sql, p).unwrap();
    }

    #[test]
    fn id_validation_rejects_traversal() {
        for bad in [
            "",
            "../x",
            "a/b",
            "a.b",
            "a\0b",
            "a%",
            "a_b",
            &"a".repeat(65),
        ] {
            assert!(!valid_id(bad), "{bad:?}");
        }
        assert!(valid_id(&"a".repeat(64)));
        assert!(valid_id("20261224-101500-ab12"));
    }

    #[test]
    fn save_load_resolve_and_permissions() {
        let fx = FixtureDir::new("store");
        let st = Store::open(fx.dir().join("h")).unwrap();
        st.save(&mut review("20261224-100000-aaaa")).unwrap();
        let mut first = review("20261224-110000-bbbb");
        st.save(&mut first).unwrap();
        let mut second = review("20261224-110000-bbbb");
        second.tag = Some("second".into());
        st.save(&mut second).unwrap();
        assert_eq!(
            second.id, "20261224-110000-bbbb-2",
            "collision gets a suffix, never overwrites"
        );
        assert_eq!(
            st.load("20261224-110000-bbbb").unwrap().tag,
            first.tag,
            "first review intact"
        );
        assert_eq!(
            st.load("20261224-110000-bbbb-2").unwrap().tag.as_deref(),
            Some("second")
        );
        assert_eq!(st.resolve("latest").unwrap(), "20261224-110000-bbbb-2");
        assert_eq!(st.resolve("aaaa").unwrap(), "20261224-100000-aaaa");
        assert!(st.resolve("20261224").unwrap_err().contains("ambiguous"));
        assert!(
            st.resolve("../../etc/passwd")
                .unwrap_err()
                .contains("invalid")
        );
        // Prefix matching is case-sensitive, like the IDs themselves.
        assert!(st.resolve("AAAA").unwrap_err().contains("no review"));
        assert_eq!(st.load("bbbb").unwrap(), review("20261224-110000-bbbb"));
        let h = fx.dir().join("h");
        assert_eq!(mode_of(&h), 0o700);
        assert_eq!(mode_of(&h.join(DB_FILE)), 0o600);
        // The WAL and shared-memory files exist only while a connection is
        // open (the last close checkpoints and removes them); hold one open
        // and check that they took the database's mode, not the umask.
        let mut w = st.create_campaign("perm", &0u32, 1 << 20).unwrap();
        w.append(&Sample::default()).unwrap();
        for side in ["-wal", "-shm"] {
            assert_eq!(
                mode_of(&h.join(format!("{DB_FILE}{side}"))),
                0o600,
                "{side} inherits the database mode"
            );
        }
        drop(w);
        let list = st.list().unwrap();
        assert_eq!(list.len(), 3);
        assert!(list.iter().all(|(_, h)| h.is_ok()));
        assert_eq!(list[0].0, "20261224-100000-aaaa", "oldest first");
        // A second handle on the same directory sees the same data.
        let again = Store::existing(h).unwrap();
        assert_eq!(again.resolve("latest").unwrap(), "20261224-110000-bbbb-2");
    }

    #[test]
    fn id_suffixes_are_bounded() {
        let fx = FixtureDir::new("store-ids");
        let st = Store::open(fx.dir().to_path_buf()).unwrap();
        let base = "20261224-120000-zzzz";
        for _ in 0..MAX_ID_ATTEMPTS {
            st.save(&mut review(base)).unwrap();
        }
        let mut r = review(base);
        let err = st.save(&mut r).unwrap_err();
        assert!(err.contains("unique review ID"), "{err}");
        assert_eq!(r.id, base, "failed save leaves the id untouched");
        assert_eq!(st.list().unwrap().len(), MAX_ID_ATTEMPTS as usize);
    }

    #[test]
    fn existing_requires_a_store() {
        let fx = FixtureDir::new("store-none");
        let err = Store::existing(fx.dir().join("nope")).err().unwrap();
        assert!(err.contains("no reviews stored"), "{err}");
        assert!(!fx.dir().join("nope").exists(), "read path creates nothing");
    }

    #[test]
    fn newer_layout_is_refused() {
        let fx = FixtureDir::new("store-layout");
        let st = Store::open(fx.dir().to_path_buf()).unwrap();
        st.conn()
            .unwrap()
            .execute_batch("PRAGMA user_version = 2")
            .unwrap();
        let err = Store::existing(fx.dir().to_path_buf()).err().unwrap();
        assert!(err.contains("layout v2"), "{err}");
    }

    #[test]
    fn corrupt_and_mismatched_reviews_fail_closed() {
        let fx = FixtureDir::new("store-bad");
        let st = Store::open(fx.dir().to_path_buf()).unwrap();
        raw(
            &st,
            "INSERT INTO reviews VALUES ('20261224-000000-cccc', '{', '{not json')",
            [],
        );
        assert!(st.load("cccc").unwrap_err().contains("corrupt"));
        let mut r = review("20261224-000000-dddd");
        r.id = "20261224-000000-eeee".into();
        let body = serde_json::to_string(&r).unwrap();
        raw(
            &st,
            "INSERT INTO reviews VALUES ('20261224-000000-dddd', '{}', ?1)",
            [&body],
        );
        assert!(st.load("dddd").unwrap_err().contains("does not match"));
        let mut r = review("20261224-000000-ffff");
        r.schema_version = 99;
        let body = serde_json::to_string(&r).unwrap();
        raw(
            &st,
            "INSERT INTO reviews VALUES ('20261224-000000-ffff', '{}', ?1)",
            [&body],
        );
        assert!(st.load("ffff").unwrap_err().contains("format v99"));
        let listed = st.list().unwrap();
        assert_eq!(listed.len(), 3);
        assert!(listed.iter().all(|(_, h)| h.is_err()), "{listed:?}");
    }

    #[test]
    fn oversized_rows_are_refused_before_reading() {
        let fx = FixtureDir::new("store-big");
        let st = Store::open(fx.dir().to_path_buf()).unwrap();
        // zeroblob keeps the test cheap; the size check runs before the read.
        raw(
            &st,
            "INSERT INTO reviews VALUES ('20261224-000000-big', '{}',
                CAST(zeroblob(?1) AS TEXT))",
            [MAX_REVIEW_BYTES + 1],
        );
        assert!(st.load("big").unwrap_err().contains("larger than"));
        raw(
            &st,
            "INSERT INTO campaigns VALUES ('c1', CAST(zeroblob(?1) AS TEXT))",
            [MAX_SMALL_BYTES + 1],
        );
        let err = st.campaign_state::<serde_json::Value>("c1").unwrap_err();
        assert!(err.contains("larger than"), "{err}");
        let listed = st.campaign_states::<serde_json::Value>(10).unwrap();
        assert!(listed[0].1.is_err());
    }

    fn sample(seq: u64) -> Sample {
        Sample {
            seq,
            ..Default::default()
        }
    }

    #[test]
    fn campaign_writer_charges_budget_before_writing() {
        let fx = FixtureDir::new("store-budget");
        let st = Store::open(fx.dir().to_path_buf()).unwrap();
        let one = serde_json::to_string(&sample(1)).unwrap().len() as u64;
        // Budget for exactly two samples: the third is refused, nothing
        // partial is stored.
        let mut w = st.create_campaign("c1", &"s0", one * 2).unwrap();
        for _ in 0..3 {
            w.append(&sample(1)).unwrap();
        }
        assert!(w.capped);
        assert_eq!(w.written(), one * 2);
        let mut n = 0;
        let scan = st.for_each_sample("c1", |_| n += 1).unwrap();
        assert_eq!(
            scan,
            SampleScan {
                unreadable: 0,
                bytes: one * 2
            }
        );
        assert_eq!(n, 2);
        // Exact fit is accepted (limit, not limit-1); limit-1 is not.
        let mut w = st.create_campaign("c2", &"s0", one).unwrap();
        w.append(&sample(1)).unwrap();
        assert!(!w.capped);
        let mut w = st.create_campaign("c3", &"s0", one - 1).unwrap();
        w.append(&sample(1)).unwrap();
        assert!(w.capped);
        assert_eq!(w.written(), 0);
        let err = st.create_campaign("c2", &"s0", one).err().unwrap();
        assert!(err.contains("already exists"), "{err}");
        assert_eq!(
            st.campaign_state::<String>("c2").unwrap(),
            "s0",
            "existing campaign untouched"
        );
    }

    #[test]
    fn campaign_state_and_samples_round_trip() {
        let fx = FixtureDir::new("store-campaign");
        let st = Store::open(fx.dir().to_path_buf()).unwrap();
        let mut w = st.create_campaign("20261224-a", &1u32, 1 << 20).unwrap();
        for i in 0..5 {
            w.append(&sample(i)).unwrap();
        }
        // A concurrent reader sees state while the writer is open.
        w.put_state(&2u32).unwrap();
        assert_eq!(st.campaign_state::<u32>("20261224-a").unwrap(), 2);
        st.create_campaign("20261224-b", &3u32, 1 << 20).unwrap();
        st.put_campaign_state("20261224-b", &4u32).unwrap();
        let states = st.campaign_states::<u32>(10).unwrap();
        let ids: Vec<_> = states.iter().map(|(i, _)| i.as_str()).collect();
        assert_eq!(ids, ["20261224-b", "20261224-a"], "newest first");
        assert_eq!(st.campaign_states::<u32>(1).unwrap().len(), 1);
        assert!(st.put_campaign_state("nope", &0u32).is_err());
        assert!(st.campaign_state::<u32>("../x").is_err());
        // Samples come back in order; a corrupt row is counted, not hidden.
        raw(
            &st,
            "INSERT INTO samples (campaign, body) VALUES ('20261224-a', 'torn')",
            [],
        );
        let mut seqs = vec![];
        let bad = st
            .for_each_sample("20261224-a", |s| seqs.push(s.seq))
            .unwrap();
        assert_eq!(seqs, [0, 1, 2, 3, 4]);
        assert_eq!(bad.unreadable, 1);
        assert_eq!(bad.bytes, w.written() + "torn".len() as u64);
        // An oversized row is counted (with its size) but never loaded.
        raw(
            &st,
            "INSERT INTO samples (campaign, body) VALUES ('20261224-a', hex(zeroblob(?1)))",
            [MAX_REVIEW_BYTES / 2 + 1],
        );
        let mut n = 0;
        let big = st.for_each_sample("20261224-a", |_| n += 1).unwrap();
        assert_eq!(n, 5);
        assert_eq!(big.unreadable, 2);
        assert_eq!(big.bytes, bad.bytes + MAX_REVIEW_BYTES as u64 + 2);
        // Samples of one campaign never leak into another.
        let mut other = 0;
        st.for_each_sample("20261224-b", |_| other += 1).unwrap();
        assert_eq!(other, 0);
    }

    #[test]
    fn on_disk_size_tracks_the_sample_budget() {
        let fx = FixtureDir::new("store-size");
        let st = Store::open(fx.dir().to_path_buf()).unwrap();
        // A realistic sample: a few hundred metrics.
        let mut s = sample(0);
        for i in 0..400 {
            s.counters.insert(
                format!("cg./system.slice/svc{i}.service.cpu.nr_periods"),
                i * 7919,
            );
        }
        let budget = 2 << 20;
        let mut w = st.create_campaign("c", &0u32, budget).unwrap();
        while !w.capped {
            w.append(&s).unwrap();
        }
        drop(w);
        let size = |name: &str| {
            fs::metadata(fx.dir().join(name))
                .map(|m| m.len())
                .unwrap_or(0)
        };
        let on_disk =
            size(DB_FILE) + size(&format!("{DB_FILE}-wal")) + size(&format!("{DB_FILE}-shm"));
        // Page overhead plus the WAL (checkpointed every ~1000 pages) stay
        // within a fixed slack above the payload budget.
        assert!(
            on_disk <= budget + budget / 4 + (5 << 20),
            "{on_disk} bytes on disk for a {budget}-byte budget"
        );
    }

    #[test]
    fn flush_selects_by_age_keeps_what_policy_keeps_and_shrinks_the_file() {
        let fx = FixtureDir::new("store-flush");
        let st = Store::open(fx.dir().to_path_buf()).unwrap();
        for (id, ms) in [
            ("20261201-a", 1_000u64),
            ("20261201-b", 2_000),
            ("20261201-c", 3_000),
        ] {
            let mut r = review(id);
            r.created_unix_ms = ms;
            st.save(&mut r).unwrap();
        }
        let state = |status: &str, started: u64| serde_json::json!({ "status": status, "started_unix_ms": started });
        let mut old = st
            .create_campaign("c-old", &state("finished", 1_000), 1 << 30)
            .unwrap();
        let big = Sample {
            gauges: (0..2000).map(|i| (format!("g{i}"), i as f64)).collect(),
            ..Default::default()
        };
        for _ in 0..50 {
            old.append(&big).unwrap();
        }
        drop(old);
        st.create_campaign("c-run", &state("running", 1_000), 1 << 20)
            .unwrap();
        st.create_campaign("c-new", &state("finished", 9_000), 1 << 20)
            .unwrap();
        std::fs::create_dir_all(fx.dir().join("campaigns/c-old")).unwrap();
        std::fs::write(fx.dir().join("campaigns/c-old/watch.log"), "x").unwrap();
        std::fs::create_dir_all(fx.dir().join("campaigns/c-run")).unwrap();

        let keep = |_: &str, s: Option<&str>| s.is_some_and(|s| s.contains("\"running\""));
        // Cutoff 2000: strictly older only (1000), not the one at 2000.
        let p = st.flush_plan(Some(2_000), &keep).unwrap();
        assert_eq!(p.reviews, vec!["20261201-a".to_string()]);
        assert_eq!(p.campaigns, vec!["c-old".to_string()]);
        assert_eq!(p.kept_campaigns, vec!["c-run".to_string()]);
        let p2001 = st.flush_plan(Some(2_001), &keep).unwrap();
        assert_eq!(
            p2001.reviews.len(),
            2,
            "cutoff + 1 ms includes the 2000 review"
        );

        let before = st.db_bytes();
        let freed = st.flush(&p).unwrap();
        assert!(
            freed > 0 && st.db_bytes() < before,
            "freed {freed}, {before} -> {}",
            st.db_bytes()
        );
        assert!(
            !fx.dir().join("campaigns/c-old").exists(),
            "watch.log removed with its campaign"
        );
        assert!(
            fx.dir().join("campaigns/c-run").exists(),
            "kept campaign untouched"
        );
        assert!(st.load("20261201-a").is_err());
        assert!(st.load("20261201-b").is_ok());
        assert!(st.campaign_state::<serde_json::Value>("c-run").is_ok());

        // A review saved after the plan was made is not deleted by it.
        let all = st.flush_plan(None, &|_, _| false).unwrap();
        st.save(&mut review("20261201-late")).unwrap();
        st.flush(&all).unwrap();
        assert!(st.load("20261201-late").is_ok());
        assert_eq!(
            st.flush_plan(None, &|_, _| false).unwrap().reviews,
            vec!["20261201-late".to_string()]
        );
        assert!(
            st.flush_plan(None, &|_, _| false)
                .unwrap()
                .campaigns
                .is_empty()
        );
    }

    #[test]
    fn presence_tells_absent_from_inaccessible() {
        let fx = FixtureDir::new("store-presence");
        let d = fx.dir().join("s");
        assert_eq!(presence(&d), Presence::Absent);
        Store::open(d.clone()).unwrap();
        assert_eq!(presence(&d), Presence::Present);
        std::fs::remove_file(d.join(DB_FILE)).unwrap();
        std::fs::create_dir(d.join(DB_FILE)).unwrap();
        assert!(matches!(presence(&d), Presence::Inaccessible(_)));
        // A directory this user cannot traverse (as a root-created 0700
        // store is for other users). Root bypasses permissions, so the
        // check only means something when the tests run unprivileged.
        let locked = fx.dir().join("locked");
        Store::open(locked.clone()).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            assert!(matches!(presence(&locked), Presence::Inaccessible(_)));
            let err = Store::existing(locked.clone()).err().unwrap();
            assert!(
                err.contains("cannot be accessed") && err.contains("sudo"),
                "{err}"
            );
            let err = Store::open(locked.clone()).err().unwrap();
            assert!(err.contains("cannot be accessed"), "{err}");
        }
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
}
