// SPDX-License-Identifier: AGPL-3.0-only
use super::{Database, access, storage};
use pkgpod_model::{Appearance, Branding, Error, Result};
use rusqlite::{Connection, OptionalExtension, params};

fn load(db: &Connection) -> Result<Branding> {
    let data: Option<String> = db
        .query_row(
            "SELECT document FROM instance_branding WHERE id=1",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(storage)?;
    data.map(|text| serde_json::from_str(&text).map_err(storage))
        .unwrap_or_else(|| Ok(Branding::default()))
}

impl Appearance for Database {
    fn public_branding(&self) -> Result<Branding> {
        self.read(load)
    }
    fn set_branding(&self, mut input: Branding) -> Result<Branding> {
        self.write(|db|{
            access::require_admin(db,&self.actor)?;
            let current=load(db)?;
            if input.revision!=current.revision {return Err(Error::Conflict(current.revision))}
            input.revision+=1;
            let actor=access::identify(db,&self.actor)?;
            db.execute("INSERT INTO instance_branding(id,document,updated_by,updated_at) VALUES (1,?,?,unixepoch())
              ON CONFLICT(id) DO UPDATE SET document=excluded.document,updated_by=excluded.updated_by,updated_at=excluded.updated_at",
              params![serde_json::to_string(&input).map_err(storage)?,actor]).map_err(storage)?;
            Ok(input)
        })
    }
}
