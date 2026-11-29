const fs = require("node:fs");
const path = require("node:path");
const Database = require("better-sqlite3");

const dbPath = path.resolve(process.env.DB_PATH || path.join(__dirname, "..", "data", "nearby.sqlite"));
fs.mkdirSync(path.dirname(dbPath), { recursive: true });

const db = new Database(dbPath);
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

db.exec(`
  CREATE TABLE IF NOT EXISTS owners (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS shops (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL REFERENCES owners(id) ON DELETE CASCADE,
    login_code_hash TEXT NOT NULL,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    address TEXT NOT NULL,
    map_url TEXT NOT NULL DEFAULT '',
    phone TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS workers (
    worker_id TEXT PRIMARY KEY,
    shop_id TEXT NOT NULL REFERENCES shops(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    phone TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT 'Staff',
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE INDEX IF NOT EXISTS workers_shop_id_idx ON workers(shop_id);
  CREATE TABLE IF NOT EXISTS customers (
    id TEXT PRIMARY KEY,
    contact TEXT NOT NULL UNIQUE COLLATE NOCASE,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('owner', 'worker', 'customer')),
    shop_id TEXT,
    expires_at INTEGER NOT NULL,
    revoked_at INTEGER
  );
  CREATE INDEX IF NOT EXISTS sessions_expiry_idx ON sessions(expires_at);
  CREATE TABLE IF NOT EXISTS products (
    id TEXT PRIMARY KEY,
    shop_id TEXT NOT NULL REFERENCES shops(id) ON DELETE CASCADE,
    category TEXT NOT NULL,
    name TEXT NOT NULL,
    price REAL NOT NULL CHECK (price > 0),
    offer REAL NOT NULL DEFAULT 0 CHECK (offer >= 0 AND offer <= 100),
    max_discount REAL NOT NULL DEFAULT 0 CHECK (max_discount >= 0 AND max_discount <= 100),
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE INDEX IF NOT EXISTS products_shop_category_idx ON products(shop_id, category);
  CREATE TABLE IF NOT EXISTS otp_codes (
    id TEXT PRIMARY KEY,
    contact TEXT NOT NULL COLLATE NOCASE,
    code_hash TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    consumed INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE INDEX IF NOT EXISTS otp_codes_contact_idx ON otp_codes(contact, created_at);
  CREATE TABLE IF NOT EXISTS sales (
    id TEXT PRIMARY KEY,
    shop_id TEXT NOT NULL REFERENCES shops(id) ON DELETE CASCADE,
    worker_id TEXT NOT NULL REFERENCES workers(worker_id),
    product_id TEXT NOT NULL REFERENCES products(id),
    product_name TEXT NOT NULL,
    quantity INTEGER NOT NULL CHECK (quantity > 0),
    discount REAL NOT NULL CHECK (discount >= 0 AND discount <= 100),
    final_price REAL NOT NULL CHECK (final_price >= 0),
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE INDEX IF NOT EXISTS sales_shop_id_idx ON sales(shop_id, created_at);
  CREATE INDEX IF NOT EXISTS sales_worker_id_idx ON sales(worker_id, created_at);
`);

const shopColumns = db.pragma("table_info(shops)").map(column => column.name);
if (!shopColumns.includes("login_code_hash")) {
  db.exec("ALTER TABLE shops ADD COLUMN login_code_hash TEXT NOT NULL DEFAULT ''");
}
const workerColumns = db.pragma("table_info(workers)").map(column => column.name);
if (!workerColumns.includes("phone")) db.exec("ALTER TABLE workers ADD COLUMN phone TEXT NOT NULL DEFAULT ''");
if (!workerColumns.includes("role")) db.exec("ALTER TABLE workers ADD COLUMN role TEXT NOT NULL DEFAULT 'Staff'");

module.exports = db;
