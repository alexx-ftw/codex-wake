use anyhow::{Context, Result, ensure};
use std::collections::HashMap;
use std::{
    fs,
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
};

pub const DATABASE_ID: i32 = 0x43574b45;

// SQLite stores the original CREATE INDEX definition (without IF NOT EXISTS).
// Unknown definitions are preserved, even when their names resemble Wake's.
const OWN_INDEXES: &[&str] = &[
    "CREATE UNIQUE INDEX circular_active_wait ON circular_waits(thread,waits_for) WHERE active=1",
    "CREATE INDEX condition_alerts_thread ON condition_alerts(target_thread,created,id)",
    "CREATE INDEX condition_groups_ready ON condition_groups(state,created,id)",
    "CREATE INDEX condition_members_matched_event ON condition_members(matched_event_key) WHERE matched_event_key IS NOT NULL",
    "CREATE INDEX condition_members_waiting ON condition_members(kind,repo,resource,event,outcome) WHERE matched=0",
    "CREATE INDEX automatic_pr_notifications_event_time ON automatic_pr_notifications(kind,repo,pr,event,event_at_sec)",
    "CREATE INDEX delivery_evidence_pending ON delivery_evidence(identity_verified,coverage_state,target_thread)",
    "CREATE INDEX native_condition_observers_due ON native_condition_observers(next_poll_ms)",
    "CREATE INDEX native_observers_due ON native_observers(next_poll_ms)",
    "CREATE UNIQUE INDEX obligation_transfers_confirmation_code ON obligation_transfers(confirmation_code_hash) WHERE confirmation_code_hash IS NOT NULL",
    "CREATE UNIQUE INDEX obligation_transfers_pending ON obligation_transfers(obligation_id) WHERE state='pending'",
    "CREATE INDEX obligation_transfers_target ON obligation_transfers(target_thread, state)",
    "CREATE INDEX obligations_pending ON obligations(thread, resolved)",
    "CREATE INDEX obligations_publication ON obligations(kind, repo, resource, outcome, resolved)",
    "CREATE INDEX observers_due ON observers(next_poll)",
    "CREATE INDEX pr_ci_delivery_lease ON pr_ci_deliveries(state,lease_until_ms)",
    "CREATE INDEX pr_ci_delivery_queue ON pr_ci_deliveries(state,id)",
    "CREATE INDEX pr_ci_delivery_retry_due ON pr_ci_delivery_retry_after(available_at_ms,delivery_id)",
    "CREATE INDEX pr_ci_due ON pr_ci_trackers(active,next_poll_ms)",
    "CREATE INDEX pr_hook_active_pre_expiry ON pr_hook_pre_observations(expires_at_ms) WHERE state IN ('pending','ambiguous')",
    "CREATE INDEX pr_hook_candidate_state ON pr_hook_candidates(state, updated_at_ms)",
    "CREATE UNIQUE INDEX pr_hook_pre_call_identity ON pr_hook_pre_observations(session_id, turn_id, tool_use_id) WHERE session_id IS NOT NULL AND turn_id IS NOT NULL AND tool_use_id IS NOT NULL",
    "CREATE INDEX subscriptions_expiry_due ON subscriptions(state,expires_at_ms) WHERE expires_at_ms IS NOT NULL",
    "CREATE INDEX subscriptions_goal_reconcile ON subscriptions(state,goal_stage,COALESCE(goal_sender_next_check,0),id)",
    "CREATE INDEX subscriptions_ready ON subscriptions(state,updated)",
    "CREATE INDEX user_message_observations_identity ON user_message_observations(client_user_message_id,item_id)",
];

fn known_index_definition(sql: &str) -> bool {
    let normalized = sql.split_whitespace().collect::<Vec<_>>().join(" ");
    OWN_INDEXES.contains(&normalized.as_str())
}

type Column = (String, String, i64, Option<String>, i64);
type TableDefinition = (Vec<Column>, String);

fn normalized_sql(sql: &str) -> String {
    sql.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn table_columns(db: &rusqlite::Connection, table: &str) -> Result<Vec<Column>> {
    let mut statement = db.prepare(
        "SELECT name,type,\"notnull\",dflt_value,pk
         FROM pragma_table_info(?1) ORDER BY cid",
    )?;
    Ok(statement
        .query_map([table], |row| {
            Ok((
                row.get(0)?,
                row.get::<_, String>(1)?.to_ascii_uppercase(),
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        })?
        .collect::<rusqlite::Result<_>>()?)
}

// Build the current table catalog in an isolated database using production initializers.
fn owned_table_catalog() -> Result<HashMap<String, TableDefinition>> {
    let temp = tempfile::tempdir()?;
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700))?;
    let db = crate::bridge::connect(&temp.path().join("catalog.sqlite3"))?;
    crate::subscriptions::initialize(&db)?;
    crate::rules::initialize(&db)?;
    crate::polling::initialize(&db)?;
    crate::observers::initialize(&db)?;
    crate::native_poll::initialize(&db)?;
    crate::steer::initialize(&db)?;
    crate::conditions::initialize(&db)?;
    crate::condition_alerts::initialize(&db)?;
    crate::obligations::initialize(&db)?;
    crate::validation_obligations::initialize(&db)?;
    crate::circular_waits::initialize(&db)?;
    crate::delivery_evidence::initialize(&db)?;
    crate::pr_observation::initialize(&db)?;
    crate::pr_registration::initialize_registration(&db)?;
    crate::initialize_coordinator_hook_events(&db)?;
    crate::result_conflicts::record(
        &db,
        "catalog",
        "resource",
        "execution",
        1,
        "success",
        &serde_json::json!({}),
    )?;
    codex_wake::pr_ci_runtime::record_unattributed_native_wake_recovery(
        &db,
        "11111111-1111-4111-8111-111111111111",
        "native_queue_resume_warning",
    )?;
    let mut statement = db.prepare(
        "SELECT name,sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
    )?;
    let names = statement
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    names
        .into_iter()
        .map(|(name, sql)| {
            Ok((
                name.clone(),
                (table_columns(&db, &name)?, normalized_sql(&sql)),
            ))
        })
        .collect()
}

pub fn validate_external_database(path: &Path) -> Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    ensure!(
        metadata.is_file() && metadata.uid() == current_uid()?,
        "Database is not an owned regular file"
    );
    let db =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let id: i32 = db.pragma_query_value(None, "application_id", |row| row.get(0))?;
    let table_catalog = owned_table_catalog()?;
    let mut tables = db.prepare(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
    )?;
    let names = tables
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut unrelated = false;
    for name in names {
        let Some((expected_columns, expected_sql)) = table_catalog.get(&name) else {
            unrelated = true;
            continue;
        };
        let actual = table_columns(&db, &name)?;
        let actual_sql: String = db.query_row(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name=?1",
            [&name],
            |row| row.get(0),
        )?;
        unrelated |= actual != *expected_columns || normalized_sql(&actual_sql) != *expected_sql;
    }
    let unrelated_schema: i64 = db.query_row(
        "SELECT count(*) FROM sqlite_master WHERE type IN ('view','trigger')
         OR (type='table' AND name LIKE 'sqlite_%' AND lower(substr(name,1,7))!='sqlite_')",
        [],
        |row| row.get(0),
    )?;
    let mut indexes =
        db.prepare("SELECT sql FROM sqlite_master WHERE type='index' AND sql IS NOT NULL")?;
    let definitions = indexes.query_map([], |row| row.get::<_, String>(0))?;
    let mut unrelated_index = false;
    for definition in definitions {
        unrelated_index |= !known_index_definition(&definition?);
    }
    ensure!(
        id == DATABASE_ID && !unrelated && unrelated_schema == 0 && !unrelated_index,
        "Database ownership could not be verified; unrelated data was preserved"
    );
    Ok(())
}

pub fn remove_external_database(path: &Path) -> Result<()> {
    validate_external_database(path)?;
    if !path.try_exists()? {
        return Ok(());
    }
    let _poll_guard = crate::polling::lock_database_parent(&path.canonicalize()?, true)?;
    validate_external_database(path)?;
    fs::remove_file(path)?;
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut sidecar = path.as_os_str().to_owned();
        sidecar.push(suffix);
        match fs::remove_file(sidecar) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn current_uid() -> Result<u32> {
    Ok(fs::metadata("/proc/self")?.uid())
}

fn has_parent_component(path: &Path) -> bool {
    path.components()
        .any(|component| component == Component::ParentDir)
}

/// Remove an owned codex-wake directory without following links inside it.
pub fn validate_owned_tree(path: &Path) -> Result<()> {
    ensure!(path.is_absolute(), "Cleanup path must be absolute");
    ensure!(
        !has_parent_component(path),
        "Cleanup path cannot contain '..'"
    );
    ensure!(
        path.file_name().is_some_and(|name| name == "codex-wake"),
        "Cleanup path must end in 'codex-wake'"
    );

    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    ensure!(
        metadata.file_type().is_dir(),
        "Cleanup root must be a nonsymlink directory"
    );
    ensure!(
        metadata.uid() == current_uid()?,
        "Cleanup root is not owned by this user"
    );
    Ok(())
}

pub fn remove_owned_tree(path: &Path) -> Result<()> {
    validate_owned_tree(path)?;
    if !path.try_exists()? {
        return Ok(());
    }
    fs::remove_dir_all(path).with_context(|| format!("Removing owned tree {}", path.display()))
}

/// Return the marketplace directory for an exact installed plugin root.
pub fn plugin_base(codex_home: &Path, root: &Path) -> Result<PathBuf> {
    ensure!(codex_home.is_absolute(), "CODEX_HOME must be absolute");
    ensure!(root.is_absolute(), "Plugin root must be absolute");
    ensure!(
        !has_parent_component(codex_home) && !has_parent_component(root),
        "Plugin paths cannot contain '..'"
    );
    let relative = root
        .strip_prefix(codex_home)
        .context("Plugin root is outside CODEX_HOME")?;
    let components: Vec<_> = relative.components().collect();
    ensure!(
        components.len() == 5
            && components[0] == Component::Normal("plugins".as_ref())
            && components[1] == Component::Normal("cache".as_ref())
            && matches!(components[2], Component::Normal(_))
            && components[3] == Component::Normal("codex-wake".as_ref())
            && matches!(components[4], Component::Normal(_)),
        "Plugin root must be CODEX_HOME/plugins/cache/<marketplace>/codex-wake/<version>"
    );
    Ok(codex_home
        .join("plugins/cache")
        .join(components[2].as_os_str())
        .join("codex-wake"))
}

/// Remove a unit file only when it is an owned regular file with exact contents.
pub fn remove_unit_file(path: &Path, expected: &str) -> Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    ensure!(
        metadata.file_type().is_file(),
        "Unit path must be a nonsymlink regular file"
    );
    ensure!(
        metadata.uid() == current_uid()?,
        "Unit file is not owned by this user"
    );
    ensure!(
        fs::read(path)? == expected.as_bytes(),
        "Unit file contents do not match"
    );
    fs::remove_file(path).with_context(|| format!("Removing unit file {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn cleanup_refuses_active_poll_lock_and_leaves_no_lock_sidecar() {
        fn wait_for(path: &Path) {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while !path.exists() {
                assert!(std::time::Instant::now() < deadline, "timed out");
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }
        if let Some(dir) = std::env::var_os("WAKE_CLEANUP_LOCK_TEST_DIR") {
            let dir = PathBuf::from(dir);
            let _held =
                crate::polling::lock_database_parent(&dir.join("state.sqlite3"), false).unwrap();
            std::fs::write(dir.join("held"), b"").unwrap();
            wait_for(&dir.join("release"));
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.sqlite3");
        let db = rusqlite::Connection::open(&path).unwrap();
        db.pragma_update(None, "application_id", DATABASE_ID)
            .unwrap();
        drop(db);
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "uninstall::tests::cleanup_refuses_active_poll_lock_and_leaves_no_lock_sidecar",
            ])
            .env("WAKE_CLEANUP_LOCK_TEST_DIR", dir.path())
            .spawn()
            .unwrap();
        wait_for(&dir.path().join("held"));
        assert!(remove_external_database(&path).is_err());
        assert!(path.exists());
        assert!(!dir.path().join("state.sqlite3.poll.lock").exists());
        std::fs::write(dir.path().join("release"), b"").unwrap();
        assert!(child.wait().unwrap().success());
        remove_external_database(&path).unwrap();
        assert!(!path.exists());
        assert!(!dir.path().join("state.sqlite3.poll.lock").exists());
    }
    #[test]
    fn external_database_cleanup_preserves_foreign_data() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let path = temp.path().join("custom.sqlite");
        let db = rusqlite::Connection::open(&path).unwrap();
        db.execute_batch("CREATE TABLE personal(value TEXT)")
            .unwrap();
        drop(db);
        assert!(remove_external_database(&path).is_err());
        assert!(path.exists());
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute_batch("DROP TABLE personal")
            .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        drop(crate::bridge::connect(&path).unwrap());
        remove_external_database(&path).unwrap();
        assert!(!path.exists());
        remove_external_database(&path).unwrap();
    }

    #[test]
    fn external_cleanup_preserves_foreign_views_and_triggers() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let path = temp.path().join("state.sqlite");
        let db = crate::bridge::connect(&path).unwrap();
        db.execute_batch(
            "INSERT INTO waits(repo,run_id,attempt,thread,sha) VALUES('keep',1,1,'thread','sha');
            CREATE VIEW personal_view AS SELECT repo AS value FROM waits;",
        )
        .unwrap();
        drop(db);
        assert!(remove_external_database(&path).is_err());
        let db = rusqlite::Connection::open(&path).unwrap();
        assert_eq!(
            db.query_row("SELECT value FROM personal_view", [], |row| row
                .get::<_, String>(0))
                .unwrap(),
            "keep"
        );
        db.execute_batch("DROP VIEW personal_view; CREATE TRIGGER personal_trigger AFTER INSERT ON waits BEGIN SELECT 1; END;").unwrap();
        drop(db);
        assert!(remove_external_database(&path).is_err());
        let db = rusqlite::Connection::open(&path).unwrap();
        let exists: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='trigger' AND name='personal_trigger')", [], |row| row.get(0)).unwrap();
        assert!(exists);
        assert_eq!(
            db.query_row("SELECT repo FROM waits", [], |row| row.get::<_, String>(0))
                .unwrap(),
            "keep"
        );
        db.execute_batch("DROP TRIGGER personal_trigger; CREATE TABLE sqliteXpersonal(value TEXT); INSERT INTO sqliteXpersonal VALUES('keep');").unwrap();
        drop(db);
        assert!(remove_external_database(&path).is_err());
        let db = rusqlite::Connection::open(&path).unwrap();
        assert_eq!(
            db.query_row("SELECT value FROM sqliteXpersonal", [], |row| row
                .get::<_, String>(0))
                .unwrap(),
            "keep"
        );
    }

    #[test]
    fn external_cleanup_preserves_unknown_and_impostor_indexes() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let path = temp.path().join("state.sqlite");
        let db = crate::bridge::connect(&path).unwrap();
        crate::observers::initialize(&db).unwrap();
        db.execute_batch(
            "INSERT INTO waits(repo,run_id,attempt,thread,sha) VALUES('keep',1,1,'thread','sha');
             CREATE INDEX personal_index ON waits(repo);",
        )
        .unwrap();
        drop(db);
        assert!(validate_external_database(&path).is_err());
        let db = rusqlite::Connection::open(&path).unwrap();
        db.execute_batch(
            "DROP INDEX personal_index; DROP INDEX observers_due;
            CREATE INDEX observers_due ON waits(repo);",
        )
        .unwrap();
        drop(db);
        assert!(validate_external_database(&path).is_err());
        let db = rusqlite::Connection::open(&path).unwrap();
        assert_eq!(
            db.query_row("SELECT repo FROM waits", [], |row| row.get::<_, String>(0))
                .unwrap(),
            "keep"
        );
        db.execute_batch(
            "DROP INDEX observers_due; CREATE INDEX observers_due ON observers(next_poll);",
        )
        .unwrap();
        drop(db);
        assert!(validate_external_database(&path).is_ok());
    }

    #[test]
    fn evidence_named_foreign_table_does_not_acquire_ownership() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let path = temp.path().join("foreign.sqlite");
        let db = rusqlite::Connection::open(&path).unwrap();
        db.execute_batch("CREATE TABLE validation_evidence(value TEXT)")
            .unwrap();
        drop(db);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        drop(crate::bridge::connect(&path).unwrap());
        assert!(remove_external_database(&path).is_err());
        assert!(path.exists());
    }

    #[test]
    fn polling_schema_cleanup_removes_only_plugin_state() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let path = temp.path().join("state.sqlite3");
        let artifact = temp.path().join("user-artifact");
        fs::write(&artifact, b"keep").unwrap();
        let db = crate::bridge::connect(&path).unwrap();
        crate::subscriptions::initialize(&db).unwrap();
        crate::conditions::initialize(&db).unwrap();
        crate::condition_alerts::initialize(&db).unwrap();
        crate::rules::initialize(&db).unwrap();
        crate::polling::initialize(&db).unwrap();
        crate::native_poll::initialize(&db).unwrap();
        crate::observers::initialize(&db).unwrap();
        crate::steer::initialize(&db).unwrap();
        crate::obligations::initialize(&db).unwrap();
        crate::validation_obligations::initialize(&db).unwrap();
        crate::circular_waits::initialize(&db).unwrap();
        crate::delivery_evidence::initialize(&db).unwrap();
        crate::pr_observation::initialize(&db).unwrap();
        crate::polling::pr_notifications::initialize(&db).unwrap();
        codex_wake::pr_ci::initialize(&db).unwrap();
        let application_id: i32 = db
            .pragma_query_value(None, "application_id", |row| row.get(0))
            .unwrap();
        assert_eq!(application_id, DATABASE_ID);
        let transfer_table: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='obligation_transfers')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(transfer_table);
        for table in [
            "coordinators",
            "coordinator_alerts",
            "dependency_notice_uncertainties",
            "condition_groups",
            "condition_members",
            "condition_completions",
            "condition_publications",
            "condition_pending_events",
            "condition_publication_collisions",
            "condition_alerts",
            "condition_identity_candidates",
            "automatic_pr_notification_listeners",
            "automatic_pr_notifications",
            "native_condition_observers",
            "native_history_scan_checkpoint",
        ] {
            let exists: bool = db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
                    [table],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(exists, "{table}");
        }
        crate::result_conflicts::record(
            &db,
            "ci",
            "build",
            "run",
            1,
            "success",
            &serde_json::json!({}),
        )
        .unwrap();
        let id = crate::subscriptions::subscribe(
            &db,
            "artifact",
            "build",
            "package",
            "available",
            "11111111-1111-4111-8111-111111111111",
        )
        .unwrap();
        crate::observers::attach(
            &db,
            &id,
            &crate::observers::Observation::File {
                path: artifact.to_str().unwrap().into(),
            },
        )
        .unwrap();
        drop(db);
        validate_external_database(&path).unwrap();
        remove_external_database(&path).unwrap();
        assert!(!path.exists());
        assert_eq!(fs::read(&artifact).unwrap(), b"keep");
    }

    #[test]
    fn foreign_result_reports_table_does_not_establish_ownership() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let path = temp.path().join("foreign.sqlite3");
        let db = rusqlite::Connection::open(&path).unwrap();
        db.execute_batch("CREATE TABLE result_reports(value TEXT)")
            .unwrap();
        drop(db);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let db = crate::bridge::connect(&path).unwrap();
        let id: i32 = db
            .pragma_query_value(None, "application_id", |row| row.get(0))
            .unwrap();
        assert_eq!(id, 0);
        drop(db);
        assert!(remove_external_database(&path).is_err());
        assert!(path.exists());
    }

    #[test]
    fn foreign_validation_scope_links_table_does_not_establish_ownership() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let path = temp.path().join("foreign.sqlite3");
        let db = rusqlite::Connection::open(&path).unwrap();
        db.execute_batch("CREATE TABLE validation_scope_links(value TEXT)")
            .unwrap();
        drop(db);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let db = crate::bridge::connect(&path).unwrap();
        let id: i32 = db
            .pragma_query_value(None, "application_id", |row| row.get(0))
            .unwrap();
        assert_eq!(id, 0);
        drop(db);
        assert!(validate_external_database(&path).is_err());
        assert!(path.exists());
    }

    #[test]
    fn wake_validation_scope_links_table_is_accepted_for_uninstall() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("state").join("state.sqlite3");
        let db = crate::bridge::connect(&path).unwrap();
        crate::obligations::initialize(&db).unwrap();
        crate::validation_obligations::initialize(&db).unwrap();
        let id: i32 = db
            .pragma_query_value(None, "application_id", |row| row.get(0))
            .unwrap();
        assert_eq!(id, DATABASE_ID);
        let has_scope_links: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='validation_scope_links')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(has_scope_links);
        drop(db);
        validate_external_database(&path).unwrap();
    }

    #[test]
    fn transfer_table_does_not_bypass_application_id_check() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let path = temp.path().join("foreign.sqlite3");
        let db = rusqlite::Connection::open(&path).unwrap();
        db.execute_batch("CREATE TABLE obligation_transfers(id TEXT)")
            .unwrap();
        drop(db);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

        assert!(remove_external_database(&path).is_err());
        assert!(path.exists());
        let db = rusqlite::Connection::open(&path).unwrap();
        let application_id: i32 = db
            .pragma_query_value(None, "application_id", |row| row.get(0))
            .unwrap();
        assert_eq!(application_id, 0);
    }

    #[test]
    fn impostor_tables_with_current_and_legacy_wake_names_are_preserved() {
        for table in [
            "waits",
            "subscriptions",
            "observers",
            "result_reports",
            "automatic_pr_notification_listeners",
            "automatic_pr_rules",
            "coordinator_hook_events",
            "native_history_scan_checkpoint",
            "automatic_pr_event_journal_gc_state",
            "pr_ci_cleanup_uncertainties",
        ] {
            let temp = tempfile::tempdir().unwrap();
            let path = temp.path().join("foreign.sqlite3");
            let db = rusqlite::Connection::open(&path).unwrap();
            db.execute_batch(&format!(
                "CREATE TABLE {table} (user_data TEXT); INSERT INTO {table} VALUES ('keep');"
            ))
            .unwrap();
            db.pragma_update(None, "application_id", DATABASE_ID)
                .unwrap();
            drop(db);

            assert!(remove_external_database(&path).is_err(), "{table}");
            assert!(path.exists(), "{table}");
            let db = rusqlite::Connection::open(&path).unwrap();
            assert_eq!(
                db.query_row(&format!("SELECT user_data FROM {table}"), [], |row| row
                    .get::<_, String>(
                    0
                ))
                .unwrap(),
                "keep",
                "{table}"
            );
        }
    }

    #[test]
    fn impostor_with_one_matching_column_is_preserved() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("foreign.sqlite3");
        let db = rusqlite::Connection::open(&path).unwrap();
        db.execute_batch("CREATE TABLE waits(repo TEXT); INSERT INTO waits VALUES('keep');")
            .unwrap();
        db.pragma_update(None, "application_id", DATABASE_ID)
            .unwrap();
        drop(db);

        assert!(remove_external_database(&path).is_err());
        assert!(path.exists());
        let db = rusqlite::Connection::open(&path).unwrap();
        assert_eq!(
            db.query_row("SELECT repo FROM waits", [], |row| row.get::<_, String>(0))
                .unwrap(),
            "keep"
        );
    }

    #[test]
    fn unrecognized_legacy_waits_schema_is_preserved() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("legacy.sqlite3");
        let db = rusqlite::Connection::open(&path).unwrap();
        db.execute_batch(
            "CREATE TABLE waits (
                repo TEXT NOT NULL, run_id INTEGER NOT NULL, attempt INTEGER NOT NULL,
                thread TEXT NOT NULL, sha TEXT NOT NULL,
                state TEXT NOT NULL DEFAULT 'waiting', conclusion TEXT,
                reason TEXT, updated TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY(repo,run_id,attempt));",
        )
        .unwrap();
        db.pragma_update(None, "application_id", DATABASE_ID)
            .unwrap();
        drop(db);

        assert!(validate_external_database(&path).is_err());
        assert!(path.exists());
    }

    #[test]
    fn wake_metadata_tables_are_allowed_for_uninstall_only_when_database_is_identified() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("state").join("state.sqlite3");
        let db = crate::bridge::connect(&path).unwrap();
        crate::subscriptions::initialize(&db).unwrap();
        crate::rules::initialize(&db).unwrap();
        crate::polling::initialize(&db).unwrap();
        crate::observers::initialize(&db).unwrap();
        crate::native_poll::initialize(&db).unwrap();
        crate::steer::initialize(&db).unwrap();
        crate::conditions::initialize(&db).unwrap();
        crate::condition_alerts::initialize(&db).unwrap();
        crate::obligations::initialize(&db).unwrap();
        crate::validation_obligations::initialize(&db).unwrap();
        crate::circular_waits::initialize(&db).unwrap();
        crate::delivery_evidence::initialize(&db).unwrap();
        crate::pr_observation::initialize(&db).unwrap();
        crate::polling::pr_notifications::initialize(&db).unwrap();
        codex_wake::pr_ci::initialize(&db).unwrap();
        crate::result_conflicts::record(
            &db,
            "repo",
            "resource",
            "execution",
            1,
            "success",
            &serde_json::json!({}),
        )
        .unwrap();
        codex_wake::pr_ci_runtime::record_unattributed_native_wake_recovery(
            &db,
            "11111111-1111-4111-8111-111111111111",
            "native_queue_resume_warning",
        )
        .unwrap();
        drop(db);
        validate_external_database(&path).unwrap();
    }

    #[test]
    fn external_cleanup_accepts_real_pr_registration_and_coordinator_capture() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("state").join("state.sqlite3");
        let mut db = crate::bridge::connect(&path).unwrap();
        crate::pr_registration::register(
            &mut db,
            "owner/repo",
            "7",
            "11111111-1111-4111-8111-111111111111",
        )
        .unwrap();

        crate::obligations::initialize(&db).unwrap();
        let source = "11111111-1111-4111-8111-111111111111";
        let coordinator = "22222222-2222-4222-8222-222222222222";
        crate::obligations::register_coordinator(&db, source, coordinator).unwrap();
        db.execute(
            "INSERT INTO obligations(id,thread,kind,repo,resource,outcome,description)
             VALUES('fixture',?1,'artifact','repo','release','available','Pending')",
            [source],
        )
        .unwrap();
        let mut config = crate::manager::Config::from_env().unwrap();
        config.plugin_base = None;
        config.state = temp.path().join("state");
        config.db = path.clone();
        config.codex = temp.path().join("missing-codex");
        let event = serde_json::json!({
            "hook_event_name":"Interrupt",
            "session_id":source,
            "turn_id":"turn-1"
        });
        assert_eq!(
            crate::notify_coordinator(&config, &db, source, &event, true).unwrap(),
            Some((coordinator.into(), "ready".into()))
        );

        drop(db);
        remove_external_database(&path).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn removes_owned_tree_and_unlinks_nested_symlinks_without_following() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("codex-wake");
        fs::create_dir_all(root.join("nested")).unwrap();
        fs::write(root.join("nested/file"), "owned").unwrap();
        let outside = temp.path().join("outside");
        fs::write(&outside, "keep").unwrap();
        symlink(&outside, root.join("nested/link")).unwrap();

        remove_owned_tree(&root).unwrap();

        assert!(!root.exists());
        assert_eq!(fs::read_to_string(outside).unwrap(), "keep");
    }

    #[test]
    fn missing_tree_and_unit_are_idempotent() {
        let temp = tempfile::tempdir().unwrap();
        remove_owned_tree(&temp.path().join("codex-wake")).unwrap();
        remove_unit_file(&temp.path().join("codex-wake.service"), "expected").unwrap();
    }

    #[test]
    fn rejects_unowned_tree_names_and_root_symlinks() {
        let temp = tempfile::tempdir().unwrap();
        let unrelated = temp.path().join("unrelated");
        fs::create_dir(&unrelated).unwrap();
        assert!(remove_owned_tree(&unrelated).is_err());
        assert!(unrelated.is_dir());

        let target = temp.path().join("target");
        fs::create_dir(&target).unwrap();
        let root = temp.path().join("codex-wake");
        symlink(&target, &root).unwrap();
        assert!(remove_owned_tree(&root).is_err());
        assert!(target.is_dir());
    }

    #[test]
    fn accepts_only_the_exact_plugin_install_layout() {
        let home = Path::new("/tmp/codex");
        assert_eq!(
            plugin_base(home, &home.join("plugins/cache/example/codex-wake/1.2.3")).unwrap(),
            home.join("plugins/cache/example/codex-wake")
        );
        assert!(plugin_base(home, &home.join("plugins/cache/other/1.2.3")).is_err());
        assert!(plugin_base(home, &home.join("plugins/cache/../codex-wake/1")).is_err());
    }

    #[test]
    fn preserves_foreign_or_linked_unit_files() {
        let temp = tempfile::tempdir().unwrap();
        let unit = temp.path().join("codex-wake.service");
        fs::write(&unit, "foreign").unwrap();
        assert!(remove_unit_file(&unit, "expected").is_err());
        assert_eq!(fs::read_to_string(&unit).unwrap(), "foreign");

        let target = temp.path().join("target");
        fs::write(&target, "expected").unwrap();
        fs::remove_file(&unit).unwrap();
        symlink(&target, &unit).unwrap();
        assert!(remove_unit_file(&unit, "expected").is_err());
        assert_eq!(fs::read_to_string(target).unwrap(), "expected");
    }
}
