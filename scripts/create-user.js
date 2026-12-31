const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const readline = require("node:readline");

if (!process.env.DATABASE_URL) {
  console.error("Set DATABASE_URL before running this script.");
  process.exit(1);
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false },
  max: 1
});

function ask(question) {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  return new Promise((resolve) => rl.question(question, (answer) => {
    rl.close();
    resolve(answer.trim());
  }));
}

async function askPasswordHidden(prompt) {
  if (!process.stdin.isTTY || typeof process.stdin.setRawMode !== "function") {
    const value = await ask(prompt + " (input will be visible in this terminal): ");
    return value;
  }
  return new Promise((resolve) => {
    const stdin = process.stdin;
    const stdout = process.stdout;
    stdout.write(prompt);
    let value = "";
    const onData = (key) => {
      const char = key.toString();
      if (char === "\u0003") {
        stdout.write("\nCancelled.\n");
        stdin.setRawMode(false);
        stdin.pause();
        process.exit(1);
      }
      if (char === "\r" || char === "\n") {
        stdout.write("\n");
        stdin.setRawMode(false);
        stdin.pause();
        stdin.removeListener("data", onData);
        resolve(value);
      } else if (char === "\u007f" || char === "\b") {
        value = value.slice(0, -1);
      } else if (char.length === 1 && char >= " ") {
        value += char;
      }
    };
    stdin.setRawMode(true);
    stdin.resume();
    stdin.on("data", onData);
  });
}

(async () => {
  try {
    const username = await ask("Username (e.g. mobile number): ");
    const fullName = await ask("Full name to display after login: ");
    const password = await askPasswordHidden("Password: ");
    if (!username || !fullName || password.length < 10) {
      throw new Error("Username and full name are required; password must be at least 10 characters.");
    }
    const passwordHash = await bcrypt.hash(password, 12);
    await pool.query(
      `INSERT INTO users (username, password_hash, full_name)
       VALUES ($1, $2, $3)
       ON CONFLICT ((LOWER(username)))
       DO UPDATE SET password_hash = EXCLUDED.password_hash,
                     full_name = EXCLUDED.full_name,
                     is_active = TRUE`,
      [username, passwordHash, fullName]
    );
    console.log(`User "${fullName}" (${username}) is ready.`);
  } catch (error) {
    console.error("Could not create user:", error.message);
    process.exitCode = 1;
  } finally {
    await pool.end();
  }
})();
