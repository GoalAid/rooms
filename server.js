require("dotenv").config();

const express = require("express");
const path = require("path");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

const app = express();

const publicDir = path.join(__dirname, "public");

app.use(express.json());
app.use(express.static(publicDir));
app.set("trust proxy", 1);

const JWT_SECRET = process.env.JWT_SECRET;

if (!JWT_SECRET) {
  throw new Error("Set JWT_SECRET in your .env file");
}

const { Pool } = require('pg');
const fs = require("fs");
const crypto = require("crypto");
const multer = require("multer");
const { rateLimit } = require("express-rate-limit");

const uploadDir = path.join(__dirname, "private-uploads");
fs.mkdirSync(uploadDir, { recursive: true });

const allowedFiles = {
  ".jpg": ["image/jpeg"],
  ".jpeg": ["image/jpeg"],
  ".png": ["image/png"],
  ".pdf": ["application/pdf"],
  ".doc": ["application/msword"],
  ".docx": [
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  ],
  ".txt": ["text/plain"],
};


const upload = multer({
  storage: multer.diskStorage({
    destination: (_req, _file, callback) => callback(null, uploadDir),
    filename: (_req, _file, callback) => {
      callback(null, `${crypto.randomUUID()}`);
    },
  }),
  limits: {
    fileSize: 2 * 1024 * 1024,
    files: 1,
    fields: 1,
  },
  fileFilter: (_req, file, callback) => {
    const extension = path.extname(file.originalname).toLowerCase();
    const allowedMimeTypes = allowedFiles[extension];

    if (!allowedMimeTypes || !allowedMimeTypes.includes(file.mimetype)) {
      return callback(new Error("Unsupported file type."));
    }

    callback(null, true);
  },
});

const messageLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: "draft-8",
  legacyHeaders: false,
});


const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: {
    ca: fs.readFileSync('./ca.pem', 'utf8'),
    rejectUnauthorized: true,
  },
});

async function createTables() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
      username TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      email TEXT,
      phone TEXT,
      hotel_name TEXT,
      address TEXT,
      trial_ends_at TIMESTAMPTZ NOT NULL,
      subscription_ends_at TIMESTAMPTZ
    )
  `);

  await pool.query(`
  CREATE TABLE IF NOT EXISTS payment_requests (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES users(id),
    plan TEXT NOT NULL,
    transaction_reference TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    received_at TIMESTAMPTZ,
    approved_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL
  )
`);

  await pool.query(`
  CREATE TABLE IF NOT EXISTS visitor_messages (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    message TEXT NOT NULL DEFAULT '',
    attachment_name TEXT,
    attachment_path TEXT,
    attachment_type TEXT,
    attachment_size BIGINT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )
`);

  await pool.query(`
  ALTER TABLE visitor_messages
  ADD COLUMN IF NOT EXISTS visitor_hash TEXT
`);

await pool.query(`
  CREATE TABLE IF NOT EXISTS blocked_visitors (
    visitor_hash TEXT PRIMARY KEY,
    reason TEXT,
    blocked_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )
`);
}

createTables().catch((error) => {
  console.error('Database initialization failed:', error);
  process.exit(1);
});

function addDays(date, days) {
  const result = new Date(date);
  result.setUTCDate(result.getUTCDate() + days);
  return result;
}

function createToken(user) {
  return jwt.sign(
    { userId: user.id },
    process.env.JWT_SECRET,
    { expiresIn: "7d" }
  );
}

function requireLogin(req, res, next) {
  const header = req.get("Authorization") || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";

  if (!token) {
    return res.status(401).json({ error: "Authentication required." });
  }

  try {
    const payload = jwt.verify(token, process.env.JWT_SECRET);

    if (!payload.userId) {
      return res.status(401).json({ error: "Invalid token." });
    }

    req.auth = payload;
    return next();
  } catch {
    return res.status(401).json({ error: "Invalid or expired token." });
  }
}

async function getUser(userId) {
  const result = await pool.query(
    'SELECT * FROM users WHERE id = $1',
    [userId]
  );
  return result.rows[0] ?? null;
}

function hasServiceAccess(user) {
  const now = Date.now();
  const trialEnd = Date.parse(user.trial_ends_at);
  const subscriptionEnd = user.subscription_ends_at
    ? Date.parse(user.subscription_ends_at)
    : 0;

  return now < trialEnd || now < subscriptionEnd;
}

// Serve the two HTML pages explicitly.
  app.get("/", (req, res) => {
  res.sendFile(path.join(publicDir, "index.html"));
});

app.get("/dashboard", (req, res) => {
     return res.sendFile(path.join(publicDir, "dashboard.html"));

  const account = getAccountStatus(user);

  res.render("dashboard", { user, account });
});

// Register.
app.post("/api/register", async (req, res) => {
  const { username, password, hotel_name, address, email = null, phone = null } = req.body || {};

  if (
    typeof username !== "string" ||
    username.trim().length < 3 ||
    typeof password !== "string" ||
    password.length < 6
  ) {
    return res.status(400).json({
      error: "用户名不少于3个字符，密码至少6位",
    });
  }

  try {
    const passwordHash = await bcrypt.hash(password, 12);
    const trialEndsAt = addDays(new Date(), 7).toISOString();

    const result = await pool.query(
  `INSERT INTO users
     (username, password_hash, hotel_name, address, email, phone, trial_ends_at)
   VALUES ($1, $2, $3, $4, $5, $6, $7)
   RETURNING id`,
  [
    username.trim(),
    passwordHash,
    hotel_name,
    address,
    email || null,
    phone || null,
    trialEndsAt,
  ]
    );

    const user = await getUser(result.rows[0].id);

    return res.status(201).json({
      token: createToken(user),
      username: user.username,
      trialEndsAt: user.trial_ends_at,
    });
  } catch (error) {
    if (String(error).includes("UNIQUE")) {
      return res.status(409).json({ error: "用户名已被注册" });
    }

    console.error("Registration error:", error);
    return res.status(500).json({ error: "无法创建账号" });
  }
});

// Login.
app.post("/api/login", async (req, res) => {
  const { username, password } = req.body || {};

  if (typeof username !== "string" || typeof password !== "string") {
    return res.status(400).json({ error: "请输入用户名和密码" });
  }

  try {
    const result = await pool.query(
      "SELECT * FROM users WHERE username = $1",
      [username.trim()]
    );
   const user = result.rows[0];

  if (!user || !(await bcrypt.compare(password, user.password_hash))) {
    return res.status(401).json({ error: "❗️用户名或密码不正确" });
  }

  return res.json({
      token: createToken(user),
      username: user.username,
    });
  } catch (error) {
    console.error("Login failed:", error);
    return res.status(500).json({ error: "Login failed." });
  }
});

app.get("/api/subscription/status", requireLogin, async (req, res) => {
  try {
    const user = await getUser(req.auth.userId);
    if (!user) return res.status(401).json({ error: "⚠️该用户不存在" });

    const now = Date.now();
    const trialEnd = Date.parse(user.trial_ends_at);
    const paidEnd = Date.parse(user.subscription_ends_at || "");

    const entitled =
      (Number.isFinite(trialEnd) && now < trialEnd) ||
      (Number.isFinite(paidEnd) && now < paidEnd);

    res.json({
      entitled,
      hotelName: user.hotel_name,
      trialEndsAt: user.trial_ends_at,
      subscriptionEndsAt: user.subscription_ends_at
    });
  } catch (error) {
    console.error("Subscription status error:", error);
    res.status(500).json({ error: "Could not verify subscription." });
  }
});

  app.get("/api/hotel/dashboard", requireLogin, async (req, res) => {
  try {
    if (!req.auth?.userId) {
      return res.status(401).json({ error: "Authentication required." });
    }

    const user = await getUser(req.auth.userId);

    if (!user) {
      return res.status(401).json({ error: "⚠️该用户不存在" });
    }

    const now = Date.now();
    const subscriptionExpiry = Date.parse(user.subscription_ends_at || "");
    const trialExpiry = Date.parse(user.trial_ends_at || "");

    const paidActive =
      Number.isFinite(subscriptionExpiry) && subscriptionExpiry > now;
    const trialActive =
      Number.isFinite(trialExpiry) && trialExpiry > now;

    if (!paidActive && !trialActive) {
      return res.status(403).json({
        error: "⚠️您的试用/订阅已过期",
      });
    }

    return res.json({
      username: user.username,
      hotelName: user.hotel_name,
      status: paidActive ? "Active" : "Trial",
      expiresAt: paidActive
        ? user.subscription_ends_at
        : user.trial_ends_at,
    });
  } catch (error) {
    console.error("Dashboard API error:", error);
    return res.status(500).json({ error: "Could not load account status." });
  }
});

app.post(
  "/api/messages",
  messageLimiter,
  visitorIdentity,
  rejectBlockedVisitor,
  (req, res, next) => {
    upload.single("attachment")(req, res, (error) => {
      if (!error) return next();

      if (req.file?.path) {
        fs.unlink(req.file.path, () => {});
      }

      if (error instanceof multer.MulterError) {
        const status = error.code === "LIMIT_FILE_SIZE" ? 413 : 400;
        return res.status(status).json({
          error:
            error.code === "LIMIT_FILE_SIZE"
              ? "File must be 2 MB or smaller."
              : "Invalid upload.",
        });
      }

      return res.status(400).json({ error: error.message });
    });
  },
  async (req, res) => {
    const message =
      typeof req.body.message === "string" ? req.body.message.trim() : "";
    const file = req.file;

    if (message.length > 5000) {
      if (file) fs.unlink(file.path, () => {});
      return res.status(400).json({ error: "Message is too long." });
    }

    if (!message && !file) {
      return res.status(400).json({
        error: "Enter a message or attach a file.",
      });
    }

    const originalName = file
      ? path.basename(file.originalname).replace(/[\r\n]/g, "").slice(0, 255)
      : null;
    
logVisitorIdentity("POST /api/messages", req);
    
    try {
      const savedMessage = await pool.query(
        `INSERT INTO visitor_messages
          (message, attachment_name, attachment_path, attachment_type, attachment_size, visitor_hash)
         VALUES ($1, $2, $3, $4, $5, $6)
         RETURNING id`,
        [
          message,
          originalName,
          file ? path.basename(file.path) : null,
          file?.mimetype ?? null,
          file?.size ?? null,
          req.visitorHash,
        ]
      );

      // This should not prevent a successfully saved message from returning.
      void notifyAdminOfNewMessage(savedMessage.rows[0].id);

      return res.status(201).json({ ok: true });
    } catch (error) {
      if (file) fs.unlink(file.path, () => {});
      console.error("Visitor message error:", error);
      return res.status(500).json({ error: "Could not save your message." });
    }
  }
);

function safeEqualString(a, b) {
  const aBuffer = Buffer.from(a);
  const bBuffer = Buffer.from(b);

  return aBuffer.length === bBuffer.length &&
    crypto.timingSafeEqual(aBuffer, bBuffer);
}

function requireAdmin(req, res, next) {
  const expectedUser = process.env.ADMIN_USER || "";
  const expectedPassword = process.env.ADMIN_PASSWORD || "";

  if (!expectedUser || !expectedPassword) {
    return res.status(503).send("Admin access is not configured.");
  }

  const header = req.get("Authorization") || "";
  const encodedCredentials = header.startsWith("Basic ")
    ? header.slice(6)
    : "";

  let suppliedUser = "";
  let suppliedPassword = "";

  try {
    const decoded = Buffer.from(encodedCredentials, "base64").toString("utf8");
    const separator = decoded.indexOf(":");

    if (separator >= 0) {
      suppliedUser = decoded.slice(0, separator);
      suppliedPassword = decoded.slice(separator + 1);
    }
  } catch {
    // Invalid credentials are rejected below.
  }

  const valid =
    safeEqualString(suppliedUser, expectedUser) &&
    safeEqualString(suppliedPassword, expectedPassword);

  if (!valid) {
    res.set("WWW-Authenticate", 'Basic realm="Admin inbox"');
    return res.status(401).send("Authentication required.");
  }

  return next();
}

function visitorIdentity(req, res, next) {
  const cookies = (req.headers.cookie || "").split(";");
  const cookie = cookies
    .map((part) => part.trim())
    .find((part) => part.startsWith("visitor_id="));

  let token = cookie ? cookie.slice("visitor_id=".length) : "";

  if (!/^[a-f0-9]{64}$/.test(token)) {
    token = crypto.randomBytes(32).toString("hex");

    const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
    res.append(
      "Set-Cookie",
      `visitor_id=${token}; Path=/; Max-Age=31536000; HttpOnly; SameSite=Lax${secure}`
    );
  }

  req.visitorHash = crypto
    .createHash("sha256")
    .update(token)
    .digest("hex");

  next();
}

function logVisitorIdentity(label, req) {
  console.log(label, {
    host: req.get("host"),
    cookiePresent: Boolean(req.headers.cookie?.includes("visitor_id=")),
    hashPrefix: req.visitorHash?.slice(0, 8),
  });
}

async function rejectBlockedVisitor(req, res, next) {
  try {
    const result = await pool.query(
      "SELECT 1 FROM blocked_visitors WHERE visitor_hash = $1",
      [req.visitorHash]
    );

    if (result.rowCount) {
      return res.status(403).json({
        error: "This browser is not allowed to submit messages.",
      });
    }

    return next();
  } catch (error) {
    console.error("Visitor block check failed:", error);
    return res.status(500).json({ error: "Could not accept the message." });
  }
}

app.get("/api/messages/mine", visitorIdentity, async (req, res) => {
  res.set("Cache-Control", "no-store");
  
logVisitorIdentity("GET /api/messages/mine", req);
console.log("GET /api/messages/mine rows:", result.rowCount);
  try {
    const result = await pool.query(
      `SELECT id, message, attachment_name, admin_reply, created_at
       FROM visitor_messages
       WHERE visitor_hash = $1
       ORDER BY id DESC
       LIMIT 100`,
      [req.visitorHash]
    );

    // Return the latest 100 in chronological order.
    res.json({ messages: result.rows.reverse() });
  } catch (error) {
    console.error("Could not load visitor messages:", error);
    res.status(500).json({ error: "Could not load messages." });
  }
});

app.post(
  "/api/admin/messages/:id/reply",
  requireAdmin,
  async (req, res) => {
    const id = Number(req.params.id);
    const reply =
      typeof req.body?.reply === "string" ? req.body.reply.trim() : "";

    if (!Number.isSafeInteger(id) || id < 1) {
      return res.status(400).json({ error: "Invalid message ID." });
    }

    if (!reply || reply.length > 5000) {
      return res.status(400).json({
        error: "Reply must be between 1 and 5000 characters.",
      });
    }

    try {
      const result = await pool.query(
        `UPDATE visitor_messages
         SET admin_reply = $1
         WHERE id = $2
         RETURNING id`,
        [reply, id]
      );

      if (result.rowCount === 0) {
        return res.status(404).json({ error: "Message not found." });
      }

      res.json({ ok: true });
    } catch (error) {
      console.error("Could not save admin reply:", error);
      res.status(500).json({ error: "Could not save the reply." });
    }
  }
);

app.post(
  "/api/admin/visitors/:visitorHash/block",
  requireAdmin,
  async (req, res) => {
    const visitorHash = req.params.visitorHash;

    if (!/^[a-f0-9]{64}$/.test(visitorHash)) {
      return res.status(400).json({ error: "Invalid visitor identifier." });
    }

    const reason =
      typeof req.body?.reason === "string"
        ? req.body.reason.trim().slice(0, 500)
        : null;

    try {
      await pool.query(
        `INSERT INTO blocked_visitors (visitor_hash, reason)
         VALUES ($1, $2)
         ON CONFLICT (visitor_hash)
         DO UPDATE SET reason = EXCLUDED.reason`,
        [visitorHash, reason]
      );

      return res.json({ ok: true });
    } catch (error) {
      console.error("Block visitor error:", error);
      return res.status(500).json({ error: "Could not block visitor." });
    }
  }
);

app.get("/api/admin/messages/:id/preview", requireAdmin, async (req, res) => {
  if (!/^\d+$/.test(req.params.id)) {
    return res.status(400).send("Invalid message ID.");
  }

        let storedName;

  try {
    const result = await pool.query(
      `SELECT attachment_path
       FROM visitor_messages
       WHERE id = $1 AND attachment_path IS NOT NULL`,
      [req.params.id]
    );

        storedName = result.rows[0]?.attachment_path;
    if (!storedName || path.basename(storedName) !== storedName) {
      return res.status(404).send("Attachment not found.");
    }

    const filePath = path.join(uploadDir, storedName);
    const file = await fs.promises.open(filePath, "r");
    let header;

    try {
      header = Buffer.alloc(8);
      const { bytesRead } = await file.read(header, 0, 8, 0);
      header = header.subarray(0, bytesRead);
    } finally {
      await file.close();
    }

    const isPng =
      header.length >= 8 &&
      header.subarray(0, 8).equals(
        Buffer.from([137, 80, 78, 71, 13, 10, 26, 10])
      );
    const isJpeg =
      header.length >= 3 &&
      header[0] === 0xff &&
      header[1] === 0xd8 &&
      header[2] === 0xff;

    if (!isPng && !isJpeg) {
      return res.status(415).send("Only JPG and PNG previews are supported.");
    }

    return res.sendFile(filePath, {
      headers: {
        "Content-Type": isPng ? "image/png" : "image/jpeg",
        "Content-Disposition": "inline",
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "private, no-store",
      },
    });
  } catch (error) {
    if (error.code === "ENOENT") {
      console.error("Preview file missing:", {
    messageId: req.params.id,
    storedName,
  });

      return res.status(404).send("The file is missing from the server.");
    }

    console.error("Image preview error:", error);
    return res.status(500).send("Could not display the image.");
  }
});


// Delete a message and, if present, its stored attachment.
app.delete("/api/admin/messages/:id", requireAdmin, async (req, res) => {
  if (!/^\d+$/.test(req.params.id)) {
    return res.status(400).json({ error: "Invalid message ID." });
  }

  try {
    const result = await pool.query(
      `DELETE FROM visitor_messages
       WHERE id = $1
       RETURNING attachment_path`,
      [req.params.id]
    );

    if (!result.rowCount) {
      return res.status(404).json({ error: "Message not found." });
    }

    const storedName = result.rows[0].attachment_path;

    if (storedName && path.basename(storedName) === storedName) {
      try {
        await fs.promises.unlink(path.join(uploadDir, storedName));
      } catch (error) {
        // The database row is deleted; a missing file is already cleaned up.
        if (error.code !== "ENOENT") {
          console.error("Could not remove message attachment:", error);
        }
      }
    }

    return res.json({ ok: true });
  } catch (error) {
    console.error("Delete message error:", error);
    return res.status(500).json({ error: "Could not delete the message." });
  }
});

// The HTML file is outside public, so static hosting cannot bypass this check.
app.get("/admin/inbox", requireAdmin, (_req, res) => {
  res.sendFile(path.join(__dirname, "admin-inbox.html"));
});

// List the newest 100 messages. Never return the server's file paths.
app.get("/api/admin/messages", requireAdmin, async (_req, res) => {
  try {
    const result = await pool.query(`
      SELECT
        id::text AS id,
        message,
        attachment_name,
        created_at,
        visitor_hash
      FROM visitor_messages
      ORDER BY created_at DESC
      LIMIT 100
    `);  
    return res.json({ messages: result.rows });
  } catch (error) {
    console.error("Admin inbox error:", error);
    return res.status(500).json({ error: "Could not load messages." });
  }
});

// Download an attachment by looking it up in the database.
app.get("/api/admin/messages/:id/attachment", requireAdmin, async (req, res) => {
  if (!/^\d+$/.test(req.params.id)) {
    return res.status(400).send("Invalid message ID.");
  }

  try {
    const result = await pool.query(
      `SELECT attachment_name, attachment_path
       FROM visitor_messages
       WHERE id = $1 AND attachment_path IS NOT NULL`,
      [req.params.id]
    );

    const row = result.rows[0];
    if (!row) {
      return res.status(404).send("Attachment not found.");
    }

    const storedName = row.attachment_path;

    if (!storedName || path.basename(storedName) !== storedName) {
      return res.status(400).send("Invalid stored attachment.");
    }

    const filePath = path.join(uploadDir, storedName);
    const exists = fs.existsSync(filePath);

    if (!exists) {
      return res.status(404).send("The file is missing from the server.");
    }

    res.set("Content-Type", "application/octet-stream");
    return res.download(filePath, row.attachment_name || "attachment");
  } catch (error) {
    console.error("Attachment download error:", error);
    return res.status(500).send("Could not download attachment.");
  }
});

app.get("/api/visitor/status", visitorIdentity, async (req, res) => { 
   res.set("Cache-Control", "no-store");

  try {
    const result = await pool.query(
      "SELECT 1 FROM blocked_visitors WHERE visitor_hash = $1",
      [req.visitorHash]
    );

    return res.json({ blocked: result.rowCount > 0 });
  } catch (error) {
    console.error("Visitor status check failed:", error);
    return res.status(500).json({ error: "Could not check visitor status." });
  }
});

async function notifyAdminOfNewMessage(messageId) {
  const topic = process.env.NTFY_TOPIC;
  if (!topic) return;

  const server = process.env.NTFY_SERVER || "https://ntfy.sh";

  try {
    const response = await fetch(
      `${server}/${encodeURIComponent(topic)}`,
      {
        method: "POST",
        headers: {
          Title: "New website message",
          Priority: "high",
        },
        body: `A visitor submitted a message. Message ID: ${messageId}`,
        signal: AbortSignal.timeout(5000),
      }
    );

    if (!response.ok) {
      console.error("ntfy notification failed:", response.status);
    }
  } catch (error) {
    // A notification failure must not undo the saved message.
    console.error("Could not send ntfy notification:", error.message);
  }
}

// Keep admin HTML outside the public/static directory.
app.get("/admin/notice", requireAdmin, (_req, res) => {
  res.sendFile(path.join(__dirname, "notice.html"));
});

// Public read endpoint for index.html.
app.get("/api/notice", async (_req, res) => {
  try {
    const { rows } = await pool.query(
      "SELECT message FROM site_notice WHERE id = 1"
    );
    res.set("Cache-Control", "no-store");
    res.json({ message: rows[0]?.message ?? "" });
  } catch (error) {
    console.error("Could not load notice:", error);
    res.status(500).json({ error: "Could not load notice." });
  }
});

// Protected write endpoint. Submitting an empty message clears the notice.
app.post("/api/admin/notice", requireAdmin, async (req, res) => {
  const message = typeof req.body?.message === "string"
    ? req.body.message.trim()
    : null;

  if (message === null) {
    return res.status(400).json({ error: "A notice message is required." });
  }

  if (message.length > 2000) {
    return res.status(400).json({ error: "Notice must be 2000 characters or fewer." });
  }

  try {
    await pool.query(
      `INSERT INTO site_notice (id, message)
       VALUES (1, $1)
       ON CONFLICT (id) DO UPDATE SET message = EXCLUDED.message`,
      [message]
    );
    res.json({ ok: true });
  } catch (error) {
    console.error("Could not save notice:", error);
    res.status(500).json({ error: "Could not save notice." });
  }
});

// Unknown API paths should return JSON, not the HTML page.
app.use("/api", (req, res) => {
  res.status(404).json({ error: "API endpoint not found." });
});

// Unknown page paths.
app.use((req, res) => {
  res.status(404).send("Page not found.");
});

const port = Number(process.env.PORT || 3000);

app.listen(port, "0.0.0.0", () => {
  console.log(`Server listening on http://localhost:${port}`);
});
