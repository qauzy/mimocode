import { readMigrationFiles } from "drizzle-orm/migrator"

export function migrate(db: any, config: any) {
  if (Array.isArray(config)) {
    const migrations = config.map((d: any) => ({
      sql: d.sql.split("--> statement-breakpoint"),
      folderMillis: d.timestamp,
      hash: "",
      bps: true,
      name: d.name,
    }))
    return db.dialect.migrate(migrations, db.session, {})
  }
  const migrations = readMigrationFiles(config)
  return db.dialect.migrate(migrations, db.session, config)
}
