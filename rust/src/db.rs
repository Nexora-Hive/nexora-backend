use redb::{Database, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;

const USERS: TableDefinition<&str, &str> = TableDefinition::new("users");
const DEVICES: TableDefinition<&str, &str> = TableDefinition::new("devices");
const COMMANDS: TableDefinition<&str, &str> = TableDefinition::new("commands");

const KEY_SEP: char = '\u{1f}';

fn db_err(error: impl std::fmt::Display) -> String {
    error.to_string()
}

#[derive(Clone, Serialize, Deserialize)]
pub struct UserRecord {
    pub username: String,
    pub salt: String,
    pub hash: String,
    pub plan: String,
    pub created_at: i64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub device_id: String,
    pub name: String,
    pub platform: String,
    pub version: String,
    pub created_at: i64,
    pub last_seen: i64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct StoredCommand {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub payload: Value,
    pub from_device_id: String,
    pub created_at: i64,
    pub username: String,
    pub target: String,
}

pub struct Store {
    db: Database,
    path: String,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(db_err)?;
            }
        }
        let db = Database::create(path).map_err(db_err)?;
        {
            let txn = db.begin_write().map_err(db_err)?;
            {
                let _users = txn.open_table(USERS).map_err(db_err)?;
                let _devices = txn.open_table(DEVICES).map_err(db_err)?;
                let _commands = txn.open_table(COMMANDS).map_err(db_err)?;
            }
            txn.commit().map_err(db_err)?;
        }
        Ok(Self {
            db,
            path: path.to_string_lossy().to_string(),
        })
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn find_user(&self, username: &str) -> Result<Option<UserRecord>, String> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let table = txn.open_table(USERS).map_err(db_err)?;
        match table.get(username).map_err(db_err)? {
            Some(value) => {
                let record: UserRecord = serde_json::from_str(value.value()).map_err(db_err)?;
                Ok(Some(record))
            }
            None => Ok(None),
        }
    }

    pub fn create_user(&self, record: &UserRecord) -> Result<(), String> {
        let txn = self.db.begin_write().map_err(db_err)?;
        {
            let mut table = txn.open_table(USERS).map_err(db_err)?;
            if table.get(record.username.as_str()).map_err(db_err)?.is_some() {
                return Err("duplicate".to_string());
            }
            let body = serde_json::to_string(record).map_err(db_err)?;
            table
                .insert(record.username.as_str(), body.as_str())
                .map_err(db_err)?;
        }
        txn.commit().map_err(db_err)?;
        Ok(())
    }

    pub fn get_device(&self, username: &str, device_id: &str) -> Result<Option<DeviceRecord>, String> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let table = txn.open_table(DEVICES).map_err(db_err)?;
        let key = format!("{}{}{}", username, KEY_SEP, device_id);
        match table.get(key.as_str()).map_err(db_err)? {
            Some(value) => {
                let record: DeviceRecord = serde_json::from_str(value.value()).map_err(db_err)?;
                Ok(Some(record))
            }
            None => Ok(None),
        }
    }

    pub fn upsert_device(&self, username: &str, device: &DeviceRecord) -> Result<(), String> {
        let txn = self.db.begin_write().map_err(db_err)?;
        {
            let mut table = txn.open_table(DEVICES).map_err(db_err)?;
            let key = format!("{}{}{}", username, KEY_SEP, device.device_id);
            let body = serde_json::to_string(device).map_err(db_err)?;
            table.insert(key.as_str(), body.as_str()).map_err(db_err)?;
        }
        txn.commit().map_err(db_err)?;
        Ok(())
    }

    pub fn list_devices(&self, username: &str) -> Result<Vec<DeviceRecord>, String> {
        let txn = self.db.begin_read().map_err(db_err)?;
        let table = txn.open_table(DEVICES).map_err(db_err)?;
        let mut devices = Vec::new();
        let prefix = format!("{}{}", username, KEY_SEP);
        for entry in table.iter().map_err(db_err)? {
            let (key, value) = entry.map_err(db_err)?;
            if !key.value().starts_with(&prefix) {
                continue;
            }
            let device: DeviceRecord = serde_json::from_str(value.value()).map_err(db_err)?;
            devices.push(device);
        }
        devices.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));
        devices.truncate(50);
        Ok(devices)
    }

    pub fn push_command(&self, command: &StoredCommand) -> Result<(), String> {
        let txn = self.db.begin_write().map_err(db_err)?;
        {
            let mut table = txn.open_table(COMMANDS).map_err(db_err)?;
            let key = format!(
                "{}{}{}{}{}",
                command.username, KEY_SEP, command.target, KEY_SEP, command.id
            );
            let body = serde_json::to_string(command).map_err(db_err)?;
            table.insert(key.as_str(), body.as_str()).map_err(db_err)?;
        }
        txn.commit().map_err(db_err)?;
        Ok(())
    }

    pub fn take_commands(&self, username: &str, target: &str) -> Result<Vec<StoredCommand>, String> {
        let prefix = format!("{}{}{}{}", username, KEY_SEP, target, KEY_SEP);
        let txn = self.db.begin_write().map_err(db_err)?;
        let mut matched: Vec<(String, StoredCommand)> = Vec::new();
        {
            let mut table = txn.open_table(COMMANDS).map_err(db_err)?;
            for entry in table.iter().map_err(db_err)? {
                let (key, value) = entry.map_err(db_err)?;
                let key_text = key.value().to_string();
                if !key_text.starts_with(&prefix) {
                    continue;
                }
                if let Ok(command) = serde_json::from_str::<StoredCommand>(value.value()) {
                    matched.push((key_text, command));
                }
            }
            matched.sort_by(|a, b| a.1.created_at.cmp(&b.1.created_at));
            matched.truncate(20);
            for (key, _) in &matched {
                table.remove(key.as_str()).map_err(db_err)?;
            }
        }
        txn.commit().map_err(db_err)?;
        Ok(matched.into_iter().map(|(_, command)| command).collect())
    }
}
