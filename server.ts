import express from "express";
import { createServer as createViteServer } from "vite";
import path from "path";
import crypto from "crypto";
import { fileURLToPath } from "url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

async function startServer() {
  const app = express();
  const PORT = 3000;

  app.use(express.json());

  // In-memory data
  const users = {
    admin: {
      passwordHash: crypto.createHash("sha256").update("password123").digest("hex"),
    },
  };

  const otpStore = new Map<string, { otp: string; attempts: number; expires: number }>();

  // API Routes
  app.post("/api/login", (req, res) => {
    const { username, password } = req.body;
    const user = users[username as keyof typeof users];

    if (!user) {
      return res.status(401).json({ message: "Invalid credentials" });
    }

    const hash = crypto.createHash("sha256").update(password).digest("hex");
    if (hash === user.passwordHash) {
      // Generate OTP
      const otp = Math.floor(100000 + Math.random() * 900000).toString();
      const expires = Date.now() + 5 * 60 * 1000; // 5 mins
      otpStore.set(username, { otp, attempts: 0, expires });
      
      console.log(`\n[SECURE DELIVERY] OTP for ${username}: ${otp}\n`);
      
      return res.json({ message: "Credentials valid, proceed to MFA" });
    }

    res.status(401).json({ message: "Invalid credentials" });
  });

  app.post("/api/verify-otp", (req, res) => {
    const { username, otp } = req.body;
    const stored = otpStore.get(username);

    if (!stored) {
      return res.status(400).json({ message: "No OTP requested" });
    }

    if (Date.now() > stored.expires) {
      otpStore.delete(username);
      return res.status(400).json({ message: "OTP expired" });
    }

    if (stored.otp === otp) {
      otpStore.delete(username);
      return res.json({ success: true, message: "MFA Successful" });
    } else {
      stored.attempts++;
      if (stored.attempts >= 3) {
        console.log(`\n[SECURITY ALERT] Too many failed attempts for ${username}. Correct OTP was: ${stored.otp}\n`);
        otpStore.delete(username);
        return res.status(403).json({ message: "Too many failed attempts", lockout: true });
      }
      return res.status(401).json({ message: `Invalid OTP. Attempts left: ${3 - stored.attempts}`, attemptsLeft: 3 - stored.attempts });
    }
  });

  // Simulated SCADA data endpoint
  app.get("/api/scada/status", (req, res) => {
    // Simulate some logic
    const isUnderThreat = Math.random() > 0.85;
    const gridStatus = {
      timestamp: new Date().toISOString(),
      gridLoad: Math.floor(65 + Math.random() * 20),
      frequency: (49.9 + Math.random() * 0.2).toFixed(2),
      activePlants: Math.floor(12 + Math.random() * 3),
      status: isUnderThreat ? "Under Threat" : "Safe",
      threatLevel: isUnderThreat ? "High" : "Low",
      alerts: isUnderThreat ? [
        { id: 1, type: "MITM", severity: "High", message: "Unauthorized packet injection detected in Substation Kyiv-4" },
        { id: 2, type: "DDoS", severity: "Medium", message: "Traffic spike on management interface" }
      ] : []
    };
    res.json(gridStatus);
  });

  // Vite middleware for development
  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), "dist");
    app.use(express.static(distPath));
    app.get("*", (req, res) => {
      res.sendFile(path.join(distPath, "index.html"));
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Server running on http://localhost:${PORT}`);
  });
}

startServer();
