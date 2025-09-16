import express from "express";
import { PrismaClient } from "@prisma/client";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import multer from "multer";
import path from "path";
import fs from "fs";
import cors from "cors";
import nodemailer from "nodemailer";
import crypto from "crypto";

const JWT_SECRET = process.env.JWT_SECRET || "fallback_secret";
const EMAIL_USER = process.env.EMAIL_USER || "";
const EMAIL_PASS = process.env.EMAIL_PASS || "";

const app = express();
const prisma = new PrismaClient();

app.use(
  cors({
    origin: "http://localhost:3000",
    credentials: true,
  })
);

app.get("/", (req, res) => {
  res.send("🚀 API is running! Server is up and connected.");
});

app.use(express.json());
app.use("/uploads", express.static(path.join(process.cwd(), "uploads")));

const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    const uploadDir = "uploads/";
    if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir);
    cb(null, uploadDir);
  },
  filename: (req, file, cb) => {
    const uniqueSuffix = Date.now() + "-" + Math.round(Math.random() * 1e9);
    cb(null, uniqueSuffix + path.extname(file.originalname));
  },
});
const upload = multer({ storage });

const transporter = nodemailer.createTransport({
  service: "gmail",
  auth: {
    user: EMAIL_USER,
    pass: EMAIL_PASS,
  },
});

app.post("/auth/register", upload.single("photo"), async (req, res) => {
  const { name, email, password, mobile, address, dob, gender, nationality } = req.body;
  const photo = req.file ? `/uploads/${req.file.filename}` : undefined;

  if (!name || !email || !password) {
    return res.status(400).json({ error: "Name, email, and password are required" });
  }

  try {
    const existingUser = await prisma.user.findUnique({ where: { email } });
    if (existingUser) return res.status(400).json({ error: "Email already exists" });

    const hashedPassword = await bcrypt.hash(password, 10);
    const otp = Math.floor(100000 + Math.random() * 900000).toString();
    const otpExpiry = new Date(Date.now() + 10 * 60 * 1000); // 10 mins

    const user = await prisma.user.create({
      data: { name, email, password: hashedPassword, otp, otpExpiresAt: otpExpiry },
    });

    const parsedDob = dob && !isNaN(Date.parse(dob)) ? new Date(dob) : new Date();
    await prisma.patient.create({
      data: {
        userId: user.id,
        name,
        email,
        mobile: mobile || "",
        address: address || "",
        dob: parsedDob,
        gender: gender || "",
        nationality: nationality || "",
        photo,
      },
    });

    await transporter.sendMail({
      from: EMAIL_USER,
      to: email,
      subject: "Verify your email",
      text: `Your OTP is ${otp}`,
    });

    res.status(201).json({ message: "Registration successful, verify email with OTP" });
  } catch (err: any) {
    console.error("Registration error:", err);
    res.status(400).json({ error: err.message || "Failed to register" });
  }
});

app.post("/auth/verify-otp", async (req, res) => {
  const { email, otp } = req.body;
  try {
    const user = await prisma.user.findUnique({ where: { email } });
    if (!user || user.otp !== otp || !user.otpExpiresAt || user.otpExpiresAt < new Date()) {
      return res.status(400).json({ error: "Invalid or expired OTP" });
    }
    await prisma.user.update({
      where: { id: user.id },
      data: { isVerified: true, otp: null, otpExpiresAt: null },
    });
    res.json({ message: "Email verified successfully" });
  } catch (err: any) {
    res.status(400).json({ error: err.message || "OTP verification failed" });
  }
});

app.post("/auth/login", async (req, res) => {
  const { email, password } = req.body;
  try {
    const user = await prisma.user.findUnique({ where: { email } });
    if (!user || !user.password) return res.status(404).json({ error: "User not found" });
    if (!user.isVerified) return res.status(403).json({ error: "Email not verified" });

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) return res.status(400).json({ error: "Invalid credentials" });

    const token = jwt.sign({ userId: user.id }, JWT_SECRET, { expiresIn: "1h" });
    res.json({ message: "Login successful", token });
  } catch (err: any) {
    res.status(400).json({ error: err.message || "Login failed" });
  }
});

app.post("/auth/forgot-password", async (req, res) => {
  const { email } = req.body;
  try {
    const user = await prisma.user.findUnique({ where: { email } });
    if (!user) return res.status(404).json({ error: "User not found" });

    const resetToken = crypto.randomBytes(20).toString("hex");
    const resetExpiry = new Date(Date.now() + 15 * 60 * 1000);

    await prisma.user.update({
      where: { id: user.id },
      data: { resetToken, resetExpiresAt: resetExpiry },
    });

    const resetUrl = `http://localhost:3000/reset-password/${resetToken}`;

    await transporter.sendMail({
      from: EMAIL_USER,
      to: email,
      subject: "Password Reset",
      text: `Click the link to reset your password: ${resetUrl}`,
    });

    res.json({ message: "Password reset link sent to email" });
  } catch (err: any) {
    res.status(400).json({ error: err.message || "Failed to send reset link" });
  }
});

app.post("/auth/reset-password", async (req, res) => {
  const { token, newPassword } = req.body;
  try {
    const user = await prisma.user.findFirst({ where: { resetToken: token, resetExpiresAt: { gt: new Date() } } });
    if (!user) return res.status(400).json({ error: "Invalid or expired token" });

    const hashedPassword = await bcrypt.hash(newPassword, 10);

    await prisma.user.update({
      where: { id: user.id },
      data: { password: hashedPassword, resetToken: null, resetExpiresAt: null },
    });

    res.json({ message: "Password reset successful" });
  } catch (err: any) {
    res.status(400).json({ error: err.message || "Password reset failed" });
  }
});


function authMiddleware(req: any, res: any, next: any) {
  const authHeader = req.headers["authorization"];
  const token = authHeader && authHeader.split(" ")[1];
  if (!token) return res.status(401).json({ error: "Access denied" });

  try {
    const decoded: any = jwt.verify(token, JWT_SECRET);
    req.userId = decoded.userId;
    next();
  } catch {
    res.status(403).json({ error: "Invalid token" });
  }
}

app.get("/profile", authMiddleware, async (req: any, res) => {
  try {
    const patient = await prisma.patient.findUnique({
      where: { userId: req.userId },
      include: { allergies: true },
    });
    res.json(patient);
  } catch (err: any) {
    res.status(400).json({ error: err.message || "Failed to fetch profile" });
  }
});

app.put("/profile", authMiddleware, upload.single("photo"), async (req: any, res) => {
  const { mobile, address } = req.body;
  const photo = req.file ? `/uploads/${req.file.filename}` : undefined;

  try {
    const updatedPatient = await prisma.patient.update({
      where: { userId: req.userId },
      data: { mobile, address, ...(photo ? { photo } : {}) },
    });
    res.json(updatedPatient);
  } catch (err: any) {
    res.status(400).json({ error: err.message || "Failed to update profile" });
  }
});

app.post("/allergies", authMiddleware, async (req: any, res) => {
  const { type, remarks } = req.body;
  try {
    const allergy = await prisma.allergy.create({
      data: {
        type,
        remarks,
        patientId: req.userId,
      },
    });
    res.status(201).json(allergy);
  } catch (err: any) {
    res.status(400).json({ error: err.message || "Failed to add allergy" });
  }
});

app.get("/allergies", authMiddleware, async (req: any, res) => {
  try {
    const allergies = await prisma.allergy.findMany({
      where: { patientId: req.userId },
    });
    res.json(allergies);
  } catch (err: any) {
    res.status(400).json({ error: err.message || "Failed to fetch allergies" });
  }
});

app.delete("/allergies/:id", authMiddleware, async (req: any, res) => {
  const { id } = req.params;
  try {
    await prisma.allergy.delete({ where: { id } });
    res.json({ message: "Allergy deleted" });
  } catch (err: any) {
    res.status(400).json({ error: err.message || "Failed to delete allergy" });
  }
});

const PORT = 5000;
app.listen(PORT, () => console.log(`✅ Server running on http://localhost:${PORT}`));
